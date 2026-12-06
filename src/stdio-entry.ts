#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { format } from 'node:util';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { OperatorApprovalBroker } from './approval-broker.js';
import { FlightRecorderAuditLog } from './audit-log.js';
import { ConfirmationTokenService } from './confirmation.js';
import { loadEnvironment, resolveDefaultAuditLogPath, resolveSqliteDbPath } from './env.js';
import { createOpsMcpServer } from './mcp-server.js';
import { OpsDataStore } from './store.js';

/**
 * Redirects accidental console stdout writes to stderr BEFORE connecting
 * StdioServerTransport so JSON-RPC framing on stdout can never be corrupted.
 */
export function guardStdoutForMcp(): void {
  const writeStderr = (...args: unknown[]): void => {
    process.stderr.write(`${format(...args)}\n`);
  };
  console.log = writeStderr;
  console.info = writeStderr;
  console.debug = writeStderr;
  console.warn = writeStderr;
}

export async function startStdioServer(): Promise<void> {
  guardStdoutForMcp();
  loadEnvironment();

  const auditPath = resolveDefaultAuditLogPath();
  const dbPath = resolveSqliteDbPath();

  const store = new OpsDataStore(dbPath);
  const auditLog = new FlightRecorderAuditLog(auditPath);
  const tokens = new ConfirmationTokenService({
    secret: process.env.CONFIRMATION_HMAC_SECRET || undefined,
  });
  const approvalBroker = new OperatorApprovalBroker(tokens);

  const server = createOpsMcpServer({
    store,
    auditLog,
    approvalBroker,
    actor: process.env.OPSGUARD_ACTOR || 'mcp-stdio-client',
  });

  const transport = new StdioServerTransport();

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(`[opsguard-mcp] Shutting down (${signal})...\n`);
    try {
      await server.close();
      await auditLog.flush();
      store.close();
    } catch (err) {
      process.stderr.write(
        `[opsguard-mcp] Error during shutdown: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    } finally {
      process.exit(0);
    }
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.stdin.on('end', () => void shutdown('stdin-eof'));
  process.stdin.on('close', () => void shutdown('stdin-close'));

  await server.connect(transport);
}

function isDirectExecution(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  startStdioServer().catch((err) => {
    process.stderr.write(
      `[opsguard-mcp] Fatal startup error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
}
