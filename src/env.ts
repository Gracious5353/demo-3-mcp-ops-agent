import { accessSync, constants, existsSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

let envLoaded = false;

/**
 * Loads `.env` via Node's native `process.loadEnvFile` if present, without
 * overwriting already-set environment variables and without ever printing to stdout.
 */
export function loadEnvironment(envFilePath?: string): void {
  if (envLoaded && !envFilePath) return;
  const candidates = envFilePath ? [envFilePath] : [path.resolve(process.cwd(), '.env')];
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    try {
      if (typeof process.loadEnvFile === 'function') {
        process.loadEnvFile(candidate);
      }
    } catch {
      // Ignore unreadable .env files in locked-down host environments (e.g., Claude Desktop cwd="/")
    }
  }
  if (!envFilePath) {
    envLoaded = true;
  }
}

function isWritableDirectory(dirPath: string): boolean {
  try {
    accessSync(dirPath, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves a safe writable path for the JSONL flight-recorder audit log.
 * Defaults to `~/.opsguard-mcp/flight-recorder.jsonl` (falling back to `os.tmpdir()`)
 * so launching under read-only working directories like `/` in Claude Desktop never crashes.
 */
export function resolveDefaultAuditLogPath(explicitPath?: string): string {
  const configured = explicitPath?.trim() || process.env.AUDIT_LOG_PATH?.trim();
  if (configured) {
    if (path.isAbsolute(configured)) {
      return configured;
    }
    const cwd = process.cwd();
    if (cwd !== '/' && isWritableDirectory(cwd)) {
      return path.resolve(cwd, configured);
    }
  }

  const home = homedir();
  if (home && home !== '/' && isWritableDirectory(home)) {
    return path.join(home, '.opsguard-mcp', 'flight-recorder.jsonl');
  }

  return path.join(tmpdir(), 'opsguard-mcp', 'flight-recorder.jsonl');
}

/**
 * Resolves the SQLite database path. Defaults to `:memory:` for ephemeral
 * single-session runs, or honors `OPS_DB_PATH` for durable local persistence.
 */
export function resolveSqliteDbPath(explicitPath?: string): string {
  const configured = explicitPath?.trim() || process.env.OPS_DB_PATH?.trim();
  if (!configured || configured === ':memory:') {
    return ':memory:';
  }
  if (path.isAbsolute(configured)) {
    return configured;
  }
  const cwd = process.cwd();
  if (cwd !== '/' && isWritableDirectory(cwd)) {
    return path.resolve(cwd, configured);
  }
  return path.join(tmpdir(), 'opsguard-mcp', path.basename(configured));
}
