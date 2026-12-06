import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SafeOpsAgent } from '../src/agent.js';
import { FlightRecorderAuditLog } from '../src/audit-log.js';
import { ConfirmationTokenService } from '../src/confirmation.js';
import { OpsDataStore } from '../src/store.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'demo3-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('Demo 3 — Custom TypeScript MCP Server + Safe Ops Agent', () => {
  it('discovers all 5 MCP tools and executes read-only queries cleanly', async () => {
    const dir = makeTempDir();
    const auditLog = new FlightRecorderAuditLog(path.join(dir, 'audit.jsonl'));
    const agent = new SafeOpsAgent({
      store: new OpsDataStore(),
      auditLog,
      tokens: new ConfirmationTokenService('test-secret'),
    });

    const tools = await agent.connect();
    expect(tools).toEqual(
      expect.arrayContaining([
        'tickets_search',
        'crm_lookup_account',
        'db_query_readonly',
        'tickets_update_status',
        'crm_log_escalation',
      ]),
    );

    const search = await agent.callMcpTool('tickets_search', { priority: 'urgent', limit: 5 });
    expect(search.count).toBe(1);

    const account = await agent.callMcpTool('crm_lookup_account', { domain: 'northstarfreight.com' });
    expect(account.id).toBe('ACC-101');
    expect(account.planTier).toBe('enterprise');
  });

  it('blocks unconfirmed writes, argument tampering, and confirmation token replay', async () => {
    const dir = makeTempDir();
    const store = new OpsDataStore();
    const auditLog = new FlightRecorderAuditLog(path.join(dir, 'audit.jsonl'));
    const agent = new SafeOpsAgent({
      store,
      auditLog,
      tokens: new ConfirmationTokenService('hmac-secret-key'),
    });

    // 1. Direct execute without token must fail and leave ticket untouched
    const deniedNoToken = await agent.callMcpTool('tickets_update_status', {
      ticketId: 'TCK-401',
      newStatus: 'escalated',
      internalNote: 'Trying to bypass dry_run',
      mode: 'execute',
    });
    expect(deniedNoToken.status).toBe('denied');
    expect(store.getTicket('TCK-401')?.status).toBe('open');

    // 2. Dry run yields preview + token without mutating ticket
    const preview = await agent.callMcpTool('tickets_update_status', {
      ticketId: 'TCK-401',
      newStatus: 'escalated',
      assignee: 'oncall-senior-eng',
      internalNote: 'Confirmed SLA escalation',
      mode: 'dry_run',
    });
    expect(preview.status).toBe('dry_run_preview');
    expect(typeof preview.confirmationToken).toBe('string');
    expect(store.getTicket('TCK-401')?.status).toBe('open');

    // 3. Tampering with newStatus while supplying the token must be rejected
    const tampered = await agent.callMcpTool('tickets_update_status', {
      ticketId: 'TCK-401',
      newStatus: 'resolved',
      assignee: 'oncall-senior-eng',
      internalNote: 'Confirmed SLA escalation',
      mode: 'execute',
      confirmationToken: preview.confirmationToken,
    });
    expect(tampered.status).toBe('denied');
    expect(store.getTicket('TCK-401')?.status).toBe('open');

    // 4. Exact matching execute succeeds once
    const executed = await agent.callMcpTool('tickets_update_status', {
      ticketId: 'TCK-401',
      newStatus: 'escalated',
      assignee: 'oncall-senior-eng',
      internalNote: 'Confirmed SLA escalation',
      mode: 'execute',
      confirmationToken: preview.confirmationToken,
    });
    expect(executed.status).toBe('executed');
    expect(store.getTicket('TCK-401')?.status).toBe('escalated');

    // 5. Replaying the same single-use token is denied
    const replay = await agent.callMcpTool('tickets_update_status', {
      ticketId: 'TCK-401',
      newStatus: 'escalated',
      assignee: 'oncall-senior-eng',
      internalNote: 'Confirmed SLA escalation',
      mode: 'execute',
      confirmationToken: preview.confirmationToken,
    });
    expect(replay.status).toBe('denied');

    const entries = await auditLog.readAll();
    const deniedCount = entries.filter((e) => e.outcome === 'denied').length;
    expect(deniedCount).toBe(3);
  });

  it('pauses triage at awaiting_confirmation and records redacted JSONL flight-recorder entries', async () => {
    const dir = makeTempDir();
    const logPath = path.join(dir, 'flight-recorder.jsonl');
    const store = new OpsDataStore();
    const auditLog = new FlightRecorderAuditLog(logPath);
    const agent = new SafeOpsAgent({
      store,
      auditLog,
      tokens: new ConfirmationTokenService('flight-recorder-secret'),
    });

    const triage = await agent.runTriage('Handle enterprise webhook outage');
    expect(triage.status).toBe('awaiting_confirmation');
    expect(triage.findings).toEqual({
      slaAtRiskCount: 2,
      accountName: 'Northstar Freight Ops',
      overdueInvoicesCount: 1,
    });
    expect(triage.pendingActions).toHaveLength(2);
    // Nothing mutated before human approval
    expect(store.getTicket('TCK-401')?.status).toBe('open');
    expect(store.lookupAccount({ accountId: 'ACC-101' })?.escalationFlags).toHaveLength(0);

    const executed = await agent.approveAndExecute(triage.pendingActions);
    expect(executed).toHaveLength(2);
    expect(store.getTicket('TCK-401')?.status).toBe('escalated');
    expect(store.lookupAccount({ accountId: 'ACC-101' })?.escalationFlags).toHaveLength(1);

    const rawJsonl = readFileSync(logPath, 'utf8');
    expect(rawJsonl).toContain('[REDACTED]');
    expect(rawJsonl).not.toContain(triage.pendingActions[0]?.confirmationToken);
    const parsedEntries = await auditLog.readAll();
    expect(parsedEntries.map((e) => e.outcome)).toEqual([
      'allowed',
      'allowed',
      'allowed',
      'dry_run_preview',
      'dry_run_preview',
      'executed',
      'executed',
    ]);
  });

  it('rejects invalid lookup args and logs an error entry without crashing the MCP server', async () => {
    const dir = makeTempDir();
    const auditLog = new FlightRecorderAuditLog(path.join(dir, 'audit.jsonl'));
    const agent = new SafeOpsAgent({
      store: new OpsDataStore(),
      auditLog,
      tokens: new ConfirmationTokenService('test-secret'),
    });

    const missingId = await agent.callMcpTool('crm_lookup_account', {});
    expect(missingId.error).toContain('Provide either accountId or domain');

    const entries = await auditLog.readAll();
    expect(entries).toHaveLength(1);
    expect(entries[0]?.outcome).toBe('error');
  });
});
