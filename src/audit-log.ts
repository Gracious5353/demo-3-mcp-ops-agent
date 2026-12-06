import { createHash, randomBytes } from 'node:crypto';
import { appendFile, chmod, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { canonicalizeValue } from './confirmation.js';

export const GENESIS_HASH = '0'.repeat(64);

const SENSITIVE_KEY_SUBSTRINGS = [
  'token',
  'secret',
  'password',
  'passwd',
  'apikey',
  'api_key',
  'authorization',
  'cookie',
  'credential',
  'private_key',
  'privatekey',
  'sessionid',
  'session_id',
];

const INLINE_SECRET_PATTERNS: Array<{ regex: RegExp; replacement: string }> = [
  { regex: /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi, replacement: '$1 [REDACTED]' },
  { regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g, replacement: '[REDACTED]' },
  { regex: /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g, replacement: '[REDACTED]' },
  { regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[REDACTED]' },
  { regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: '[REDACTED]' },
  { regex: /\bv1\.\d{1,16}\.[0-9a-f]{32}\.[0-9a-f]{64}\b/g, replacement: '[REDACTED]' },
  {
    regex: /(\b(?:token|api[_-]?key|secret|password|authorization|cookie|credential)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
    replacement: '$1[REDACTED]',
  },
];

function isSensitiveKey(key: string): boolean {
  const lower = key.toLowerCase();
  return SENSITIVE_KEY_SUBSTRINGS.some((needle) => lower.includes(needle));
}

export function redactInlineSecrets(text: string): string {
  let out = text;
  for (const { regex, replacement } of INLINE_SECRET_PATTERNS) {
    out = out.replace(regex, replacement);
  }
  return out;
}

/**
 * Deeply redacts sensitive keys (case-insensitive substring match) and inline
 * secret patterns across arbitrary nested structures with WeakSet cycle protection.
 */
export function redactSensitiveValues(value: unknown, seen: WeakSet<object> = new WeakSet()): unknown {
  if (typeof value === 'string') {
    return redactInlineSecrets(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => redactSensitiveValues(item, seen));
    }
    if (value instanceof Date) {
      return value.toISOString();
    }
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (val === undefined) continue;
      out[key] = isSensitiveKey(key) ? '[REDACTED]' : redactSensitiveValues(val, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export type AuditOutcome = 'allowed' | 'dry_run_preview' | 'denied' | 'executed' | 'error';

export interface AuditRecordInput {
  timestamp: string;
  actor: string;
  operatorId?: string;
  toolName: string;
  mode: 'read' | 'dry_run' | 'execute';
  args: Record<string, unknown>;
  outcome: AuditOutcome;
  code?: string;
  proposalId?: string;
  diff?: Record<string, unknown>;
  resultSummary?: Record<string, unknown>;
  error?: string;
  durationMs: number;
}

export interface AuditEntry extends AuditRecordInput {
  seq: number;
  eventId: string;
  prevHash: string;
  entryHash: string;
}

export interface AuditIntegrityReport {
  valid: boolean;
  totalEntries: number;
  lastHash: string;
  errors: Array<{ line: number; reason: string }>;
}

export function computeAuditEntryHash(entryWithoutHash: Omit<AuditEntry, 'entryHash'>): string {
  const canonical = canonicalizeValue(entryWithoutHash);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Verifies a raw JSONL string's SHA-256 tamper-evident hash chain line by line.
 * Tolerates blank lines; catches 1-character mutations, deletions, insertions,
 * sequence tampering, and corrupted/truncated trailing JSON lines.
 */
export function verifyAuditJsonlContent(
  raw: string,
  options?: { allowNonGenesisStart?: boolean },
): {
  entries: AuditEntry[];
  integrity: AuditIntegrityReport;
} {
  const lines = raw.split(/\r?\n/);
  const entries: AuditEntry[] = [];
  const errors: Array<{ line: number; reason: string }> = [];

  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_HASH;
  let seenFirstEntry = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const trimmed = lines[idx]?.trim() ?? '';
    if (!trimmed) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      errors.push({
        line: lineNo,
        reason: `Corrupted JSON line: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      errors.push({ line: lineNo, reason: 'Audit entry is not a JSON object.' });
      continue;
    }

    const entry = parsed as Partial<AuditEntry>;
    if (
      typeof entry.seq !== 'number' ||
      typeof entry.eventId !== 'string' ||
      typeof entry.prevHash !== 'string' ||
      typeof entry.entryHash !== 'string'
    ) {
      errors.push({ line: lineNo, reason: 'Missing required hash-chain metadata (seq, eventId, prevHash, entryHash).' });
      continue;
    }

    if (!seenFirstEntry && options?.allowNonGenesisStart && entry.seq > 1) {
      expectedSeq = entry.seq;
      expectedPrevHash = entry.prevHash;
    }
    seenFirstEntry = true;

    if (entry.seq !== expectedSeq) {
      errors.push({
        line: lineNo,
        reason: `Sequence mismatch: expected seq=${expectedSeq}, got seq=${entry.seq}.`,
      });
    }

    if (entry.prevHash !== expectedPrevHash) {
      errors.push({
        line: lineNo,
        reason: `Broken hash chain link: expected prevHash=${expectedPrevHash.slice(0, 12)}..., got ${entry.prevHash.slice(0, 12)}...`,
      });
    }

    const { entryHash, ...body } = entry as AuditEntry;
    const recomputed = computeAuditEntryHash(body);
    if (entryHash !== recomputed) {
      errors.push({
        line: lineNo,
        reason: `Tampered payload detected at seq=${entry.seq}: entryHash mismatch.`,
      });
    }

    entries.push(entry as AuditEntry);
    expectedSeq = entry.seq + 1;
    expectedPrevHash = entryHash;
  }

  return {
    entries,
    integrity: {
      valid: errors.length === 0,
      totalEntries: entries.length,
      lastHash: expectedPrevHash,
      errors,
    },
  };
}

export async function verifyAuditLogFile(filePath: string): Promise<AuditIntegrityReport> {
  const raw = await readFile(filePath, 'utf8');
  return verifyAuditJsonlContent(raw).integrity;
}

export interface FlightRecorderOptions {
  maxMemoryEntries?: number;
}

/**
 * Append-only, SHA-256 hash-chained JSONL flight recorder logging every MCP read,
 * schema validation rejection, dry-run preview, denied write, and executed mutation
 * with deep secret redaction, serialized disk appends, and owner-only 0o600 permissions.
 */
export class FlightRecorderAuditLog {
  private readonly memoryEntries: AuditEntry[] = [];
  private readonly maxMemoryEntries: number;
  private writeQueue: Promise<void> = Promise.resolve();
  private chainInitialized = false;
  private lastSeq = 0;
  private lastHash = GENESIS_HASH;
  private filePermissionsApplied = false;

  constructor(
    private readonly filePath?: string,
    options?: FlightRecorderOptions,
  ) {
    const max = options?.maxMemoryEntries ?? 1000;
    if (!Number.isInteger(max) || max < 1) {
      throw new RangeError(`maxMemoryEntries must be a positive integer, got ${String(max)}`);
    }
    this.maxMemoryEntries = max;
  }

  get logFilePath(): string | undefined {
    return this.filePath;
  }

  private async ensureChainInitialized(): Promise<void> {
    if (this.chainInitialized) return;
    this.chainInitialized = true;

    if (!this.filePath) return;

    try {
      const raw = await readFile(this.filePath, 'utf8');
      const { entries } = verifyAuditJsonlContent(raw);
      const last = entries[entries.length - 1];
      if (last) {
        this.lastSeq = last.seq;
        this.lastHash = last.entryHash;
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }

  private sanitizeInput(entry: AuditRecordInput): AuditRecordInput {
    const sanitized: AuditRecordInput = {
      timestamp: entry.timestamp,
      actor: redactInlineSecrets(entry.actor),
      ...(entry.operatorId !== undefined ? { operatorId: redactInlineSecrets(entry.operatorId) } : {}),
      toolName: entry.toolName,
      mode: entry.mode,
      args: redactSensitiveValues(entry.args) as Record<string, unknown>,
      outcome: entry.outcome,
      ...(entry.code !== undefined ? { code: entry.code } : {}),
      ...(entry.proposalId !== undefined ? { proposalId: entry.proposalId } : {}),
      ...(entry.diff !== undefined ? { diff: redactSensitiveValues(entry.diff) as Record<string, unknown> } : {}),
      ...(entry.resultSummary !== undefined
        ? { resultSummary: redactSensitiveValues(entry.resultSummary) as Record<string, unknown> }
        : {}),
      ...(entry.error !== undefined ? { error: redactInlineSecrets(entry.error) } : {}),
      durationMs: entry.durationMs,
    };
    return sanitized;
  }

  record(entry: AuditRecordInput): Promise<AuditEntry> {
    const task = this.writeQueue.then(async () => {
      await this.ensureChainInitialized();
      const sanitized = this.sanitizeInput(entry);
      const seq = this.lastSeq + 1;
      const eventId = `evt_${randomBytes(8).toString('hex')}`;
      const prevHash = this.lastHash;

      const body: Omit<AuditEntry, 'entryHash'> = {
        seq,
        eventId,
        prevHash,
        ...sanitized,
      };
      const entryHash = computeAuditEntryHash(body);
      const fullEntry: AuditEntry = { ...body, entryHash };

      this.lastSeq = seq;
      this.lastHash = entryHash;

      this.memoryEntries.push(fullEntry);
      if (this.memoryEntries.length > this.maxMemoryEntries) {
        this.memoryEntries.shift();
      }

      if (this.filePath) {
        await mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
        await appendFile(this.filePath, `${JSON.stringify(fullEntry)}\n`, {
          encoding: 'utf8',
          mode: 0o600,
        });
        if (!this.filePermissionsApplied) {
          await chmod(this.filePath, 0o600).catch(() => {
            // Ignore on platforms where chmod is unsupported
          });
          this.filePermissionsApplied = true;
        }
      }

      return fullEntry;
    });

    // Keep queue alive even if one write fails
    this.writeQueue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  async flush(): Promise<void> {
    await this.writeQueue;
  }

  async readWithIntegrity(): Promise<{ entries: AuditEntry[]; integrity: AuditIntegrityReport }> {
    await this.writeQueue;
    if (!this.filePath) {
      const raw = this.memoryEntries.map((e) => JSON.stringify(e)).join('\n');
      return verifyAuditJsonlContent(raw, { allowNonGenesisStart: true });
    }
    try {
      const raw = await readFile(this.filePath, 'utf8');
      return verifyAuditJsonlContent(raw);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        const raw = this.memoryEntries.map((e) => JSON.stringify(e)).join('\n');
        return verifyAuditJsonlContent(raw, { allowNonGenesisStart: true });
      }
      throw err;
    }
  }

  async readAll(): Promise<AuditEntry[]> {
    const { entries } = await this.readWithIntegrity();
    return entries;
  }

  async readRecent(limit: number = 25): Promise<{ entries: AuditEntry[]; integrity: AuditIntegrityReport }> {
    const { entries, integrity } = await this.readWithIntegrity();
    return {
      entries: entries.slice(-Math.max(1, limit)),
      integrity,
    };
  }

  async verifyHashChain(): Promise<AuditIntegrityReport> {
    const { integrity } = await this.readWithIntegrity();
    return integrity;
  }
}
