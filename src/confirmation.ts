import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

function canonicalizeArgs(args: Record<string, unknown>): string {
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(args).sort()) {
    if (key === 'mode' || key === 'confirmationToken') continue;
    if (args[key] !== undefined) clean[key] = args[key];
  }
  return JSON.stringify(clean);
}

/**
 * Issues and verifies single-use, argument-bound HMAC confirmation tokens
 * so state-changing MCP calls cannot execute without a matching dry-run preview.
 */
export class ConfirmationTokenService {
  private readonly secret: Buffer;
  private readonly consumedNonces = new Set<string>();

  constructor(
    secretString?: string,
    private readonly ttlMs: number = 5 * 60 * 1000,
  ) {
    this.secret = secretString ? Buffer.from(secretString, 'utf8') : randomBytes(32);
  }

  issue(toolName: string, args: Record<string, unknown>, nowMs: number = Date.now()): string {
    const nonce = randomBytes(8).toString('hex');
    const expiresAt = nowMs + this.ttlMs;
    const payload = `${toolName}|${expiresAt}|${nonce}|${canonicalizeArgs(args)}`;
    const sig = createHmac('sha256', this.secret).update(payload).digest('hex');
    return `${expiresAt}.${nonce}.${sig}`;
  }

  verifyAndConsume(
    token: string | undefined,
    toolName: string,
    args: Record<string, unknown>,
    nowMs: number = Date.now(),
  ): { valid: true } | { valid: false; reason: string } {
    if (!token) {
      return { valid: false, reason: 'Missing confirmationToken. Run with mode="dry_run" first.' };
    }

    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, reason: 'Malformed confirmationToken format.' };
    }

    const [expRaw, nonce, sigHex] = parts;
    const expiresAt = Number.parseInt(expRaw ?? '', 10);
    if (!Number.isFinite(expiresAt) || !nonce || !sigHex) {
      return { valid: false, reason: 'Invalid confirmationToken metadata.' };
    }

    if (nowMs > expiresAt) {
      return { valid: false, reason: 'confirmationToken expired; re-run dry_run.' };
    }

    if (this.consumedNonces.has(nonce)) {
      return { valid: false, reason: 'confirmationToken already consumed (single-use).' };
    }

    const expectedPayload = `${toolName}|${expiresAt}|${nonce}|${canonicalizeArgs(args)}`;
    const expectedSig = createHmac('sha256', this.secret).update(expectedPayload).digest('hex');

    const actualBuf = Buffer.from(sigHex, 'hex');
    const expectedBuf = Buffer.from(expectedSig, 'hex');
    if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
      return { valid: false, reason: 'confirmationToken does not match tool name or exact arguments.' };
    }

    this.consumedNonces.add(nonce);
    return { valid: true };
  }
}
