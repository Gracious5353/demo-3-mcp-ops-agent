#!/usr/bin/env node
import { verifyAuditLogFile } from './audit-log.js';
import { loadEnvironment, resolveDefaultAuditLogPath } from './env.js';

async function main(): Promise<void> {
  loadEnvironment();
  const targetPath = process.argv[2] ? process.argv[2] : resolveDefaultAuditLogPath();

  try {
    const report = await verifyAuditLogFile(targetPath);
    if (report.valid) {
      console.log(
        JSON.stringify(
          {
            status: 'VALID',
            file: targetPath,
            totalEntries: report.totalEntries,
            headHash: report.lastHash,
          },
          null,
          2,
        ),
      );
      process.exit(0);
    }

    console.error(
      JSON.stringify(
        {
          status: 'TAMPERED_OR_CORRUPTED',
          file: targetPath,
          totalEntries: report.totalEntries,
          errors: report.errors,
        },
        null,
        2,
      ),
    );
    process.exit(1);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(
      JSON.stringify(
        {
          status: 'ERROR',
          file: targetPath,
          error: message,
        },
        null,
        2,
      ),
    );
    process.exit(1);
  }
}

void main();
