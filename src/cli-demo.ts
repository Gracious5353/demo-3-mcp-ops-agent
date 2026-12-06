import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { SafeOpsAgent } from './agent.js';
import { FlightRecorderAuditLog } from './audit-log.js';
import { ConfirmationTokenService } from './confirmation.js';
import { OpsDataStore } from './store.js';

async function main(): Promise<void> {
  const tempDir = mkdtempSync(path.join(tmpdir(), 'mcp-ops-demo-'));
  try {
    const auditLog = new FlightRecorderAuditLog(path.join(tempDir, 'flight-recorder.jsonl'));
    const store = new OpsDataStore();
    const tokens = new ConfirmationTokenService('demo-session-hmac-key');
    const agent = new SafeOpsAgent({ store, auditLog, tokens });

    console.log('1) Running bounded triage (read + dry_run only)...');
    const triage = await agent.runTriage('Escalate SLA-breaching enterprise webhook outage');
    console.log({
      status: triage.status,
      discoveredTools: triage.discoveredTools,
      findings: triage.findings,
      pendingWriteCount: triage.pendingActions.length,
    });

    console.log('\n2) Proposed diffs awaiting human confirmation:');
    for (const action of triage.pendingActions) {
      console.log(`- ${action.toolName}:`, JSON.stringify(action.diff));
    }

    console.log('\n3) Operator approves -> executing guarded writes...');
    const executed = await agent.approveAndExecute(triage.pendingActions);
    console.log(
      'Executed results:',
      executed.map((e) => ({ tool: e.toolName, status: (e.result as Record<string, unknown>).status })),
    );

    const logEntries = await auditLog.readAll();
    console.log(`\n4) Flight Recorder JSONL captured ${logEntries.length} total tool calls.`);
    console.log(
      logEntries.map((entry) => ({
        tool: entry.toolName,
        mode: entry.mode,
        outcome: entry.outcome,
      })),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
