import { appendFile, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const REDACTED_KEYS = new Set(['confirmationToken', 'token', 'apiKey', 'secret', 'password', 'authorization']);

function redactSensitiveValues(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redactSensitiveValues);
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      out[key] = REDACTED_KEYS.has(key) ? '[REDACTED]' : redactSensitiveValues(val);
    }
    return out;
  }
  return value;
}

export type AuditOutcome = 'allowed' | 'dry_run_preview' | 'denied' | 'executed' | 'error';

export interface AuditEntry {
  timestamp: string;
  actor: string;
  toolName: string;
  mode: 'read' | 'dry_run' | 'execute';
  args: Record<string, unknown>;
  outcome: AuditOutcome;
  diff?: Record<string, unknown>;
  error?: string;
  durationMs: number;
}

/**
 * Append-only JSONL flight recorder logging every MCP read, dry-run preview,
 * denied write, and executed mutation with automatic secret redaction.
 */
export class FlightRecorderAuditLog {
  private readonly memoryEntries: AuditEntry[] = [];

  constructor(private readonly filePath?: string) {}

  async record(entry: AuditEntry): Promise<void> {
    const sanitized: AuditEntry = {
      ...entry,
      args: redactSensitiveValues(entry.args) as Record<string, unknown>,
    };
    this.memoryEntries.push(sanitized);

    if (this.filePath) {
      await mkdir(path.dirname(this.filePath), { recursive: true });
      await appendFile(this.filePath, `${JSON.stringify(sanitized)}\n`, 'utf8');
    }
  }

  async readAll(): Promise<AuditEntry[]> {
    if (!this.filePath) {
      return [...this.memoryEntries];
    }
    try {
      const raw = await readFile(this.filePath, 'utf8');
      return raw
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => JSON.parse(line) as AuditEntry);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return [...this.memoryEntries];
      }
      throw err;
    }
  }
}
