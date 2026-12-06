import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const TOKEN_VERSION = 'v1';
export const MIN_SECRET_BYTES = 32;

const EXPIRES_AT_REGEX = /^\d{1,16}$/;
const NONCE_HEX_REGEX = /^[0-9a-f]{32}$/;
const SIG_HEX_REGEX = /^[0-9a-f]{64}$/;

const TRANSPORT_ARG_KEYS = new Set(['mode', 'confirmationToken', 'proposalId']);

/**
 * Recursively canonicalizes any JSON-serializable value by sorting object keys
 * at every nesting depth and dropping `undefined` object properties.
 */
export function canonicalizeValue(value: unknown, seen: WeakSet<object> = new WeakSet()): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new TypeError('Cannot canonicalize non-finite number (NaN or Infinity).');
    }
    return JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify(value);
  if (kind === 'undefined') return 'null';

  if (kind === 'object') {
    const obj = value as object;
    if (seen.has(obj)) {
      throw new TypeError('Cannot canonicalize circular object reference.');
    }
    seen.add(obj);
    try {
      if (Array.isArray(obj)) {
        const items = obj.map((item) => (item === undefined ? 'null' : canonicalizeValue(item, seen)));
        return `[${items.join(',')}]`;
      }
      if (obj instanceof Date) {
        return JSON.stringify(obj.toISOString());
      }
      const record = obj as Record<string, unknown>;
      const sortedKeys = Object.keys(record).sort();
      const pairs: string[] = [];
      for (const key of sortedKeys) {
        const propVal = record[key];
        if (propVal === undefined) continue;
        pairs.push(`${JSON.stringify(key)}:${canonicalizeValue(propVal, seen)}`);
      }
      return `{${pairs.join(',')}}`;
    } finally {
      seen.delete(obj);
    }
  }

  throw new TypeError(`Unsupported value type in canonical serialization: ${kind}`);
}

/**
 * Strips transport-only fields (`mode`, `confirmationToken`, `proposalId`) and
 * returns a deterministic recursive canonical JSON string of tool arguments.
 */
export function canonicalizeArgs(args: Record<string, unknown>): string {
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(args).sort()) {
    if (TRANSPORT_ARG_KEYS.has(key)) continue;
    const val = args[key];
    if (val !== undefined) {
      clean[key] = val;
    }
  }
  return canonicalizeValue(clean);
}

export interface ConfirmationClaims {
  toolName: string;
  proposalId: string;
  operatorId: string;
  args: Record<string, unknown>;
  expectedStateHash: string;
}

export type TokenVerifyCode =
  | 'missing_token'
  | 'malformed_token'
  | 'invalid_signature'
  | 'token_expired'
  | 'token_replayed';

export type TokenVerifyResult =
  | { valid: true; expiresAt: number; nonce: string }
  | { valid: false; code: TokenVerifyCode; reason: string };

export interface ConfirmationTokenServiceOptions {
  secret?: string;
  ttlMs?: number;
  maxConsumedNonces?: number;
  warnOnEphemeralSecret?: boolean;
}

interface ParsedToken {
  expiresAt: number;
  nonce: string;
  sigHex: string;
}

/**
 * Issues and verifies non-malleable, single-use, argument-bound, operator-bound,
 * and state-version-bound HMAC-SHA256 confirmation tokens.
 */
export class ConfirmationTokenService {
  private readonly secret: Buffer;
  private readonly ttlMs: number;
  private readonly maxConsumedNonces: number;
  private readonly consumedNonces = new Map<string, number>();

  constructor(optionsOrSecret?: string | ConfirmationTokenServiceOptions, ttlMsLegacy?: number) {
    const opts: ConfirmationTokenServiceOptions =
      typeof optionsOrSecret === 'string'
        ? { secret: optionsOrSecret, ...(ttlMsLegacy !== undefined ? { ttlMs: ttlMsLegacy } : {}) }
        : { ...(optionsOrSecret ?? {}), ...(ttlMsLegacy !== undefined ? { ttlMs: ttlMsLegacy } : {}) };

    const ttlMs = opts.ttlMs ?? 5 * 60 * 1000;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new RangeError(`ConfirmationTokenService ttlMs must be a positive finite number, got ${String(ttlMs)}`);
    }
    this.ttlMs = Math.floor(ttlMs);

    const maxConsumed = opts.maxConsumedNonces ?? 10_000;
    if (!Number.isInteger(maxConsumed) || maxConsumed < 1) {
      throw new RangeError(`maxConsumedNonces must be a positive integer, got ${String(maxConsumed)}`);
    }
    this.maxConsumedNonces = maxConsumed;

    if (opts.secret !== undefined && opts.secret !== '') {
      const buf = Buffer.from(opts.secret, 'utf8');
      if (buf.length < MIN_SECRET_BYTES) {
        throw new Error(
          `CONFIRMATION_HMAC_SECRET must be at least ${MIN_SECRET_BYTES} bytes (256 bits); got ${buf.length} bytes.`,
        );
      }
      this.secret = buf;
    } else {
      this.secret = randomBytes(32);
      if (opts.warnOnEphemeralSecret !== false) {
        process.stderr.write(
          '[opsguard-mcp] WARN: CONFIRMATION_HMAC_SECRET unset; using ephemeral 256-bit key for this process.\n',
        );
      }
    }
  }

  get defaultTtlMs(): number {
    return this.ttlMs;
  }

  get consumedNonceCount(): number {
    return this.consumedNonces.size;
  }

  private buildPayload(claims: ConfirmationClaims, expiresAt: number, nonce: string): string {
    return JSON.stringify([
      TOKEN_VERSION,
      claims.toolName,
      claims.proposalId,
      claims.operatorId,
      expiresAt,
      nonce,
      canonicalizeArgs(claims.args),
      claims.expectedStateHash,
    ]);
  }

  private computeSigHex(claims: ConfirmationClaims, expiresAt: number, nonce: string): string {
    const payload = this.buildPayload(claims, expiresAt, nonce);
    return createHmac('sha256', this.secret).update(payload, 'utf8').digest('hex');
  }

  private parseStrict(token: string | undefined): { ok: true; parsed: ParsedToken } | { ok: false; code: TokenVerifyCode; reason: string } {
    if (!token) {
      return {
        ok: false,
        code: 'missing_token',
        reason: 'Missing confirmationToken. Operator must approve the dry_run proposal out-of-band.',
      };
    }

    const parts = token.split('.');
    if (parts.length !== 4) {
      return { ok: false, code: 'malformed_token', reason: 'Malformed confirmationToken format.' };
    }

    const [version, expRaw, nonce, sigHex] = parts;
    if (
      version !== TOKEN_VERSION ||
      !expRaw ||
      !nonce ||
      !sigHex ||
      !EXPIRES_AT_REGEX.test(expRaw) ||
      !NONCE_HEX_REGEX.test(nonce) ||
      !SIG_HEX_REGEX.test(sigHex)
    ) {
      return { ok: false, code: 'malformed_token', reason: 'Malformed confirmationToken encoding or version.' };
    }

    const expiresAt = Number(expRaw);
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0) {
      return { ok: false, code: 'malformed_token', reason: 'Invalid confirmationToken expiration timestamp.' };
    }

    return { ok: true, parsed: { expiresAt, nonce, sigHex } };
  }

  private sweepExpiredNonces(nowMs: number): void {
    for (const [nonce, exp] of this.consumedNonces.entries()) {
      if (nowMs > exp) {
        this.consumedNonces.delete(nonce);
      }
    }
  }

  issue(claims: ConfirmationClaims, nowMs: number = Date.now()): { token: string; expiresAt: number } {
    if (!claims.toolName || !claims.proposalId || !claims.operatorId || !claims.expectedStateHash) {
      throw new Error('Cannot issue confirmation token with incomplete claims.');
    }
    const nonce = randomBytes(16).toString('hex');
    const expiresAt = nowMs + this.ttlMs;
    const sigHex = this.computeSigHex(claims, expiresAt, nonce);
    return {
      token: `${TOKEN_VERSION}.${expiresAt}.${nonce}.${sigHex}`,
      expiresAt,
    };
  }

  /**
   * Verifies token format, HMAC signature (via timingSafeEqual BEFORE any nonce check),
   * expiry, and replay state WITHOUT consuming the nonce.
   */
  verify(token: string | undefined, claims: ConfirmationClaims, nowMs: number = Date.now()): TokenVerifyResult {
    const strict = this.parseStrict(token);
    if (!strict.ok) {
      return { valid: false, code: strict.code, reason: strict.reason };
    }

    const { expiresAt, nonce, sigHex } = strict.parsed;

    // 1. Cryptographic signature check FIRST (eliminates nonce-existence & expiry oracles).
    const expectedSigHex = this.computeSigHex(claims, expiresAt, nonce);
    const actualBuf = Buffer.from(sigHex, 'hex');
    const expectedBuf = Buffer.from(expectedSigHex, 'hex');
    if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
      return {
        valid: false,
        code: 'invalid_signature',
        reason: 'confirmationToken signature does not match tool, proposal, operator, exact arguments, or state hash.',
      };
    }

    // 2. Sweep expired entries, then enforce TTL.
    this.sweepExpiredNonces(nowMs);
    if (nowMs > expiresAt) {
      return {
        valid: false,
        code: 'token_expired',
        reason: 'confirmationToken expired; create and approve a fresh dry_run proposal.',
      };
    }

    // 3. Enforce single-use replay protection.
    if (this.consumedNonces.has(nonce)) {
      return {
        valid: false,
        code: 'token_replayed',
        reason: 'confirmationToken already consumed (single-use).',
      };
    }

    return { valid: true, expiresAt, nonce };
  }

  /**
   * Verifies the token and atomically marks its nonce consumed inside a bounded map.
   */
  verifyAndConsume(
    token: string | undefined,
    claims: ConfirmationClaims,
    nowMs: number = Date.now(),
  ): TokenVerifyResult {
    const check = this.verify(token, claims, nowMs);
    if (!check.valid) return check;

    if (this.consumedNonces.size >= this.maxConsumedNonces) {
      this.sweepExpiredNonces(nowMs);
      while (this.consumedNonces.size >= this.maxConsumedNonces) {
        const oldestKey = this.consumedNonces.keys().next().value;
        if (oldestKey === undefined) break;
        this.consumedNonces.delete(oldestKey);
      }
    }

    this.consumedNonces.set(check.nonce, check.expiresAt);
    return check;
  }
}
