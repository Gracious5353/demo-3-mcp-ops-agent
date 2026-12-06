import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { SafeOpsAgent } from './agent.js';
import { OperatorApprovalBroker } from './approval-broker.js';
import { FlightRecorderAuditLog } from './audit-log.js';
import { ConfirmationTokenService } from './confirmation.js';
import { loadEnvironment } from './env.js';
import { OpsDataStore } from './store.js';

async function main(): Promise<void> {
  loadEnvironment();

  const tempDir = mkdtempSync(path.join(tmpdir(), 'opsguard-mcp-demo-'));
  const auditPath = process.env.DEMO_AUDIT_LOG_PATH || path.join(tempDir, 'flight-recorder.jsonl');
  const keepTempAudit = Boolean(process.env.DEMO_AUDIT_LOG_PATH);

  const store = new OpsDataStore(':memory:');
  const auditLog = new FlightRecorderAuditLog(auditPath);
  const tokens = new ConfirmationTokenService({
    secret:
      process.env.CONFIRMATION_HMAC_SECRET ||
      'opsguard-demo-hmac-secret-key-256bit-minimum-entropy-01',
  });
  const approvalBroker = new OperatorApprovalBroker(tokens);
  const agent = new SafeOpsAgent({ store, auditLog, approvalBroker, actor: 'opsguard-triage-agent' });

  try {
    console.log('1) Bounded triage (read-only + dry_run proposals across ALL SLA-at-risk tickets)...');
    const triage = await agent.runTriage('Escalate SLA-at-risk enterprise support incidents');
    const resources = await agent.listResources();
    console.log({
      status: triage.status,
      plannerMode: triage.plannerMode,
      discoveredTools: triage.discoveredTools,
      discoveredResources: resources.resources.map((r) => r.uri),
      findings: triage.findings,
      pendingProposalCount: triage.pendingProposals.length,
      tokenExposedToAgent: triage.pendingProposals.some((p) => 'confirmationToken' in p),
    });

    console.log('\n2) Proposed diffs staged in Out-of-Band Operator Queue (NO executable tokens in LLM output):');
    for (const proposal of triage.pendingProposals) {
      console.log(
        `- [${proposal.proposalId}] ${proposal.toolName} (stateHash=${proposal.stateVersionHash.slice(0, 12)}...):`,
        JSON.stringify(proposal.diff),
      );
    }

    console.log('\n3) Simulating prompt-injected LLM attempting autonomous execute without operator approval...');
    const firstProposal = triage.pendingProposals[0];
    if (firstProposal) {
      const blockedAttempt = await agent.callMcpToolDetailed(firstProposal.toolName, {
        ...firstProposal.args,
        mode: 'execute',
        proposalId: firstProposal.proposalId,
      });
      console.log('Autonomous execute blocked:', {
        isError: blockedAttempt.isError,
        status: blockedAttempt.data.status,
        code: blockedAttempt.data.code,
      });
    }

    console.log('\n4) Trusted human operator (`ops-lead@northstar`) approves proposals out-of-band -> executing...');
    const grants = triage.pendingProposals.map((p) =>
      approvalBroker.approveProposal(p.proposalId, 'ops-lead@northstar'),
    );
    const executed = await agent.executeApprovedGrants(grants);
    console.log(
      'Executed results:',
      executed.map((e) => ({
        proposalId: e.proposalId,
        tool: e.toolName,
        status: e.result.data.status,
        operatorId: e.result.data.operatorId,
      })),
    );

    const integrity = await auditLog.verifyHashChain();
    const entries = await auditLog.readAll();
    console.log(
      `\n5) Tamper-evident SHA-256 Flight Recorder verified (${integrity.valid ? 'VALID' : 'INVALID'}, ${entries.length} entries, head=${integrity.lastHash.slice(0, 16)}...):`,
    );
    console.log(
      entries.map((entry) => ({
        seq: entry.seq,
        tool: entry.toolName,
        mode: entry.mode,
        outcome: entry.outcome,
        ...(entry.code ? { code: entry.code } : {}),
        ...(entry.operatorId ? { operatorId: entry.operatorId } : {}),
      })),
    );
  } finally {
    await agent.close({ closeStore: true });
    if (!keepTempAudit) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
