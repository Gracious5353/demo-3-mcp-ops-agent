import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  SafeOpsAgent,
  parseToolResult,
  type GeminiInteractionsClientLike,
} from '../src/agent.js';
import { OperatorApprovalBroker } from '../src/approval-broker.js';
import {
  FlightRecorderAuditLog,
  redactSensitiveValues,
  verifyAuditLogFile,
} from '../src/audit-log.js';
import {
  ConfirmationTokenService,
  canonicalizeArgs,
  canonicalizeValue,
} from '../src/confirmation.js';
import { createOpsMcpServer } from '../src/mcp-server.js';
import { OpsDataStore } from '../src/store.js';

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VALID_TEST_SECRET = 'opsguard-test-hmac-secret-key-256bit-minimum-entropy-9999';

const tempDirs: string[] = [];
const openStores: OpsDataStore[] = [];
const openAgents: SafeOpsAgent[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'opsguard-test-'));
  tempDirs.push(dir);
  return dir;
}

function trackStore(dbPath: string = ':memory:'): OpsDataStore {
  const store = new OpsDataStore(dbPath);
  openStores.push(store);
  return store;
}

function trackAgent(agent: SafeOpsAgent): SafeOpsAgent {
  openAgents.push(agent);
  return agent;
}

afterEach(async () => {
  while (openAgents.length > 0) {
    const agent = openAgents.pop();
    if (agent) await agent.close();
  }
  while (openStores.length > 0) {
    const store = openStores.pop();
    if (store) store.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('OpsGuard MCP — Security, Cryptography, Audit Integrity & Stdio E2E', () => {
  describe('1. Real Child-Process Stdio Transport E2E', () => {
    it('spawns the real stdio MCP server with zero stdout corruption, discovers tools/resources/prompts, and shuts down cleanly', async () => {
      const dir = makeTempDir();
      const auditPath = path.join(dir, 'stdio-audit.jsonl');
      const distEntry = path.join(PROJECT_ROOT, 'dist', 'stdio-entry.js');
      const useCompiled = existsSync(distEntry);
      const tsxBin = path.join(
        PROJECT_ROOT,
        'node_modules',
        '.bin',
        process.platform === 'win32' ? 'tsx.cmd' : 'tsx',
      );

      const transport = new StdioClientTransport({
        command: useCompiled ? process.execPath : tsxBin,
        args: useCompiled ? [distEntry] : [path.join(PROJECT_ROOT, 'src', 'stdio-entry.ts')],
        cwd: PROJECT_ROOT,
        stderr: 'pipe',
        env: {
          PATH: process.env.PATH ?? '',
          HOME: dir,
          AUDIT_LOG_PATH: auditPath,
          CONFIRMATION_HMAC_SECRET: VALID_TEST_SECRET,
        },
      });

      const transportErrors: Error[] = [];
      transport.onerror = (err) => transportErrors.push(err);

      const client = new Client({ name: 'stdio-e2e-client', version: '1.0.0' });
      try {
        await client.connect(transport);

        // 1. Discover all 5 tools + verify strict JSON schemas & outputSchema & annotations
        const toolList = await client.listTools();
        const toolNames = toolList.tools.map((t) => t.name);
        expect(toolNames).toEqual(
          expect.arrayContaining([
            'tickets_search',
            'crm_lookup_account',
            'db_query_readonly',
            'tickets_update_status',
            'crm_log_escalation',
          ]),
        );

        const searchTool = toolList.tools.find((t) => t.name === 'tickets_search');
        expect(searchTool?.inputSchema.additionalProperties).toBe(false);
        expect(searchTool?.outputSchema).toBeDefined();
        expect(searchTool?.annotations).toMatchObject({
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        });

        // 2. Discover and read both MCP Resources
        const resources = await client.listResources();
        const uris = resources.resources.map((r) => r.uri);
        expect(uris).toEqual(
          expect.arrayContaining(['ops://tickets/sla-at-risk', 'ops://audit-log/recent']),
        );

        const slaResource = await client.readResource({ uri: 'ops://tickets/sla-at-risk' });
        const slaFirst = slaResource.contents[0];
        const slaPayload = JSON.parse(
          slaFirst && 'text' in slaFirst && typeof slaFirst.text === 'string' ? slaFirst.text : '{}',
        ) as { count: number; tickets: Array<{ id: string; slaBreachMinutes: number }> };
        expect(slaPayload.count).toBe(2);
        expect(slaPayload.tickets.map((t) => t.id)).toEqual(['TCK-401', 'TCK-403']);

        // 3. Discover and fetch MCP Prompt
        const prompts = await client.listPrompts();
        expect(prompts.prompts.map((p) => p.name)).toContain('incident-triage-sop');
        const sop = await client.getPrompt({
          name: 'incident-triage-sop',
          arguments: { accountId: 'ACC-101', incidentFocus: 'ERP webhook 502' },
        });
        expect(sop.messages[0]?.content.type).toBe('text');

        // 4. Call dry_run over real stdio and prove NO confirmationToken leaks
        const rawDryRun = await client.callTool({
          name: 'tickets_update_status',
          arguments: {
            ticketId: 'TCK-401',
            newStatus: 'escalated',
            assignee: 'oncall-senior-eng',
            internalNote: 'Stdio E2E dry-run verification note',
            mode: 'dry_run',
          },
        });
        const dryRun = parseToolResult(rawDryRun as Record<string, unknown>);
        expect(dryRun.isError).toBe(false);
        expect(dryRun.data.status).toBe('awaiting_operator_approval');
        expect(typeof dryRun.data.proposalId).toBe('string');
        expect('confirmationToken' in dryRun.data).toBe(false);

        // 5. Verify zero JSON-RPC stdout framing errors occurred
        expect(transportErrors).toHaveLength(0);
      } finally {
        await client.close();
        await transport.close();
      }

      // 6. Verify hash-chained audit file written on disk by child stdio process
      const integrity = await verifyAuditLogFile(auditPath);
      expect(integrity.valid).toBe(true);
      expect(integrity.totalEntries).toBeGreaterThanOrEqual(1);
    }, 20_000);

    it('handles symlinked entrypoint, read-only cwd="/", and ephemeral secret stderr warning with zero stdout corruption', async () => {
      const dir = makeTempDir();
      const distEntry = path.join(PROJECT_ROOT, 'dist', 'stdio-entry.js');
      if (!existsSync(distEntry)) return;

      const symlinkPath = path.join(dir, 'opsguard-mcp-link');
      symlinkSync(distEntry, symlinkPath);

      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [symlinkPath],
        cwd: '/',
        stderr: 'pipe',
        env: {
          PATH: process.env.PATH ?? '',
          HOME: dir,
        },
      });

      const transportErrors: Error[] = [];
      let stderrOutput = '';
      transport.onerror = (err) => transportErrors.push(err);
      transport.stderr?.on('data', (chunk: Buffer) => {
        stderrOutput += chunk.toString('utf8');
      });

      const client = new Client({ name: 'stdio-readonly-cwd-client', version: '1.0.0' });
      try {
        await client.connect(transport);
        const rawRes = await client.callTool({
          name: 'tickets_search',
          arguments: { priority: 'urgent', limit: 5 },
        });
        const parsed = parseToolResult(rawRes as Record<string, unknown>);
        expect(parsed.isError).toBe(false);
        expect(parsed.data.count).toBe(1);
        expect(transportErrors).toHaveLength(0);
      } finally {
        await client.close();
        await transport.close();
      }

      // Ephemeral key warning must go ONLY to stderr, never stdout
      expect(stderrOutput).toContain('CONFIRMATION_HMAC_SECRET unset');
      // Default audit log must have been created safely under HOME/.opsguard-mcp/
      const expectedAuditPath = path.join(dir, '.opsguard-mcp', 'flight-recorder.jsonl');
      expect(existsSync(expectedAuditPath)).toBe(true);
      const integrity = await verifyAuditLogFile(expectedAuditPath);
      expect(integrity.valid).toBe(true);
    }, 20_000);
  });

  describe('2. Out-of-Band Operator Approval Boundary (Zero LLM Self-Approval)', () => {
    it('never exposes confirmationToken in dry_run and denies autonomous/prompt-injected execute attempts', async () => {
      const dir = makeTempDir();
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog(path.join(dir, 'audit.jsonl'));
      const tokens = new ConfirmationTokenService(VALID_TEST_SECRET);
      const approvalBroker = new OperatorApprovalBroker(tokens);
      const agent = trackAgent(new SafeOpsAgent({ store, auditLog, approvalBroker }));

      // 1. Direct execute with neither proposalId nor token is denied
      const noProposal = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        internalNote: 'Prompt-injected direct execute attempt',
        mode: 'execute',
      });
      expect(noProposal.isError).toBe(true);
      expect(noProposal.data.status).toBe('denied');
      expect(noProposal.data.code).toBe('missing_proposal_id');
      expect(store.getTicket('TCK-401')?.status).toBe('open');

      // 2. Dry-run returns proposalId + diff + stateVersionHash, ZERO confirmationToken
      const preview = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'dry_run',
      });
      expect(preview.isError).toBe(false);
      expect(preview.data.status).toBe('awaiting_operator_approval');
      expect(typeof preview.data.proposalId).toBe('string');
      expect(typeof preview.data.stateVersionHash).toBe('string');
      expect('confirmationToken' in preview.data).toBe(false);
      expect(store.getTicket('TCK-401')?.status).toBe('open');

      const proposalId = preview.data.proposalId as string;

      // 3. Autonomous LLM attempts execute on pending proposal without operator approval -> DENIED!
      const selfApproveAttempt = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'execute',
        proposalId,
      });
      expect(selfApproveAttempt.isError).toBe(true);
      expect(selfApproveAttempt.data.status).toBe('denied');
      expect(selfApproveAttempt.data.code).toBe('operator_approval_required');
      expect(store.getTicket('TCK-401')?.status).toBe('open');

      // 4. Forged proposalId is DENIED
      const forgedProposal = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'execute',
        proposalId: 'prop_forged_deadbeef1234',
        confirmationToken: `v1.${Date.now() + 60000}.${'a'.repeat(32)}.${'b'.repeat(64)}`,
      });
      expect(forgedProposal.isError).toBe(true);
      expect(forgedProposal.data.code).toBe('unknown_proposal');

      // 5. Trusted human operator approves out-of-band -> mints single-use HMAC token
      const grant = approvalBroker.approveProposal(proposalId, 'alice-sre@company');
      expect(grant.confirmationToken.startsWith('v1.')).toBe(true);

      // 6. Tampering with newStatus while supplying operator token -> DENIED (and token NOT burned!)
      const tampered = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'resolved',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'execute',
        proposalId,
        confirmationToken: grant.confirmationToken,
      });
      expect(tampered.isError).toBe(true);
      expect(tampered.data.code).toBe('invalid_signature');
      expect(store.getTicket('TCK-401')?.status).toBe('open');

      // 7. Valid matching execute still succeeds (proving token wasn't burned on invalid tamper!)
      const executed = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'execute',
        proposalId,
        confirmationToken: grant.confirmationToken,
      });
      expect(executed.isError).toBe(false);
      expect(executed.data.status).toBe('executed');
      expect(executed.data.operatorId).toBe('alice-sre@company');
      expect(store.getTicket('TCK-401')?.status).toBe('escalated');

      // 8. Replaying same proposal + token -> DENIED
      const replay = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Confirmed SLA escalation note',
        mode: 'execute',
        proposalId,
        confirmationToken: grant.confirmationToken,
      });
      expect(replay.isError).toBe(true);
      expect(replay.data.code).toBe('proposal_already_executed');

      // 9. Operator-rejected proposal cannot execute
      const preview2 = await agent.callMcpToolDetailed('crm_log_escalation', {
        accountId: 'ACC-101',
        severity: 'high',
        summary: 'Test rejection flow for enterprise account',
        mode: 'dry_run',
      });
      const rejectedId = preview2.data.proposalId as string;
      approvalBroker.rejectProposal(rejectedId, 'alice-sre@company', 'Duplicate alert');
      const rejectedExec = await agent.callMcpToolDetailed('crm_log_escalation', {
        accountId: 'ACC-101',
        severity: 'high',
        summary: 'Test rejection flow for enterprise account',
        mode: 'execute',
        proposalId: rejectedId,
      });
      expect(rejectedExec.isError).toBe(true);
      expect(rejectedExec.data.code).toBe('proposal_rejected');
    });

    it('supports optional MCP Host Elicitation when client advertises elicitation.form', async () => {
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog();
      const tokens = new ConfirmationTokenService(VALID_TEST_SECRET);
      const approvalBroker = new OperatorApprovalBroker(tokens);

      const server = createOpsMcpServer({
        store,
        auditLog,
        approvalBroker,
        enableHostElicitation: true,
      });
      const client = new Client(
        { name: 'elicitation-host', version: '1.0.0' },
        { capabilities: { elicitation: { form: {} } } },
      );

      client.setRequestHandler(ElicitRequestSchema, async () => ({
        action: 'accept',
        content: {
          approve: true,
          operatorId: 'host-sre@company',
        },
      }));

      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

      try {
        const dryRes = parseToolResult(
          (await client.callTool({
            name: 'tickets_update_status',
            arguments: {
              ticketId: 'TCK-403',
              newStatus: 'escalated',
              internalNote: 'Escalating via host elicitation bridge',
              mode: 'dry_run',
            },
          })) as Record<string, unknown>,
        );
        expect(dryRes.data.status).toBe('awaiting_operator_approval');
        const proposalId = dryRes.data.proposalId as string;

        const execRes = parseToolResult(
          (await client.callTool({
            name: 'tickets_update_status',
            arguments: {
              ticketId: 'TCK-403',
              newStatus: 'escalated',
              internalNote: 'Escalating via host elicitation bridge',
              mode: 'execute',
              proposalId,
            },
          })) as Record<string, unknown>,
        );
        expect(execRes.isError).toBe(false);
        expect(execRes.data.status).toBe('executed');
        expect(execRes.data.operatorId).toBe('host-sre@company');
        expect(store.getTicket('TCK-403')?.status).toBe('escalated');
      } finally {
        await Promise.allSettled([client.close(), server.close()]);
      }
    });
  });

  describe('3. Cryptographic Exploit Regressions & TOCTOU Stale-State Protection', () => {
    it('enforces secret entropy, ttlMs validation, strict regex parsing, HMAC-before-nonce check, recursive canonicalization, and bounded nonce map', () => {
      // Short secret rejected
      expect(() => new ConfirmationTokenService('short-secret')).toThrow(/at least 32 bytes/);
      // Non-positive TTL rejected
      expect(() => new ConfirmationTokenService({ secret: VALID_TEST_SECRET, ttlMs: 0 })).toThrow(RangeError);
      expect(() => new ConfirmationTokenService({ secret: VALID_TEST_SECRET, ttlMs: -500 })).toThrow(RangeError);

      // Recursive canonicalization parity regardless of key nesting order
      const nestedA = { z: 1, nested: { b: [1, { y: true, x: 'ok' }], a: 'first' } };
      const nestedB = { nested: { a: 'first', b: [1, { x: 'ok', y: true }] }, z: 1 };
      expect(canonicalizeValue(nestedA)).toBe(canonicalizeValue(nestedB));
      expect(canonicalizeArgs({ mode: 'dry_run', ...nestedA })).toBe(
        canonicalizeArgs({ mode: 'execute', confirmationToken: 'ignored', ...nestedB }),
      );

      const svc = new ConfirmationTokenService({
        secret: VALID_TEST_SECRET,
        ttlMs: 1000,
        maxConsumedNonces: 3,
      });
      const baseNow = 1_700_000_000_000;
      const claims = {
        toolName: 'tickets_update_status',
        proposalId: 'prop_001',
        operatorId: 'ops@co',
        args: nestedA,
        expectedStateHash: 'a'.repeat(64),
      };

      const { token } = svc.issue(claims, baseNow);
      const [ver, exp, nonce, sig] = token.split('.');

      // Suffix malleability exploits rejected cleanly BEFORE parsing
      const expGarbage = svc.verifyAndConsume(`${ver}.${exp}GARBAGE.${nonce}.${sig}`, claims, baseNow);
      expect(expGarbage.valid).toBe(false);
      if (!expGarbage.valid) expect(expGarbage.code).toBe('malformed_token');

      const sigGarbage = svc.verifyAndConsume(`${ver}.${exp}.${nonce}.${sig}ZZZZ`, claims, baseNow);
      expect(sigGarbage.valid).toBe(false);
      if (!sigGarbage.valid) expect(sigGarbage.code).toBe('malformed_token');

      const badVersion = svc.verifyAndConsume(`v2.${exp}.${nonce}.${sig}`, claims, baseNow);
      expect(badVersion.valid).toBe(false);
      if (!badVersion.valid) expect(badVersion.code).toBe('malformed_token');

      // Cross-tool replay rejected
      const crossTool = svc.verifyAndConsume(
        token,
        { ...claims, toolName: 'crm_log_escalation' },
        baseNow,
      );
      expect(crossTool.valid).toBe(false);
      if (!crossTool.valid) expect(crossTool.code).toBe('invalid_signature');

      // Expired TTL rejected cleanly
      const expired = svc.verifyAndConsume(token, claims, baseNow + 2000);
      expect(expired.valid).toBe(false);
      if (!expired.valid) expect(expired.code).toBe('token_expired');

      // Valid nested-key-reordered args succeed once
      const ok = svc.verifyAndConsume(token, { ...claims, args: nestedB }, baseNow + 100);
      expect(ok.valid).toBe(true);

      // Nonce oracle elimination: replaying a consumed nonce with a WRONG signature
      // MUST return invalid_signature, NOT token_replayed!
      const badSigSameNonce = `${ver}.${exp}.${nonce}.${'f'.repeat(64)}`;
      const oracleProbe = svc.verifyAndConsume(badSigSameNonce, claims, baseNow + 100);
      expect(oracleProbe.valid).toBe(false);
      if (!oracleProbe.valid) expect(oracleProbe.code).toBe('invalid_signature');

      // Authentic replay returns token_replayed
      const replay = svc.verifyAndConsume(token, claims, baseNow + 100);
      expect(replay.valid).toBe(false);
      if (!replay.valid) expect(replay.code).toBe('token_replayed');

      // Bounded consumedNonces map never exceeds maxConsumedNonces
      for (let i = 0; i < 6; i++) {
        const issued = svc.issue({ ...claims, proposalId: `prop_${i + 10}` }, baseNow + i);
        svc.verifyAndConsume(issued.token, { ...claims, proposalId: `prop_${i + 10}` }, baseNow + i);
      }
      expect(svc.consumedNonceCount).toBeLessThanOrEqual(3);
    });

    it('blocks TOCTOU stale-state overwrite when TCK-401 changes from open to resolved between dry_run and execute', async () => {
      const dir = makeTempDir();
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog(path.join(dir, 'toctou.jsonl'));
      const tokens = new ConfirmationTokenService(VALID_TEST_SECRET);
      const approvalBroker = new OperatorApprovalBroker(tokens);
      const agent = trackAgent(new SafeOpsAgent({ store, auditLog, approvalBroker }));

      // 1. Stage dry_run while TCK-401 is 'open'
      const preview = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Escalating open webhook ticket',
        mode: 'dry_run',
      });
      expect(preview.isError).toBe(false);
      const proposalId = preview.data.proposalId as string;

      // 2. Human operator approves proposal based on the 'open' preview
      const grant = approvalBroker.approveProposal(proposalId, 'ops-lead@northstar');

      // 3. Concurrently, another engineer resolves TCK-401 before execute runs!
      store.applyTicketUpdate('TCK-401', 'resolved', 'engineer-bob', 'Hotfix deployed and verified.');
      expect(store.getTicket('TCK-401')?.status).toBe('resolved');

      // 4. Execute MUST fail with stale_state_conflict and NEVER overwrite 'resolved' back to 'escalated'!
      const execAttempt = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: 'Escalating open webhook ticket',
        mode: 'execute',
        proposalId,
        confirmationToken: grant.confirmationToken,
      });

      expect(execAttempt.isError).toBe(true);
      expect(execAttempt.data.status).toBe('denied');
      expect(execAttempt.data.code).toBe('stale_state_conflict');
      expect(store.getTicket('TCK-401')?.status).toBe('resolved');

      const entries = await auditLog.readAll();
      expect(entries.some((e) => e.outcome === 'denied' && e.code === 'stale_state_conflict')).toBe(true);
    });

    it('logs an error audit entry when executeFn throws a runtime exception', async () => {
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog();
      const tokens = new ConfirmationTokenService(VALID_TEST_SECRET);
      const approvalBroker = new OperatorApprovalBroker(tokens);
      const agent = trackAgent(new SafeOpsAgent({ store, auditLog, approvalBroker }));

      const preview = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        internalNote: 'Trigger runtime error during execution',
        mode: 'dry_run',
      });
      const proposalId = preview.data.proposalId as string;
      const grant = approvalBroker.approveProposal(proposalId, 'ops-lead@northstar');

      const spy = vi.spyOn(store, 'applyTicketUpdate').mockImplementationOnce(() => {
        throw new Error('Simulated DB write disk failure bearer=sk-proj-secret123456789');
      });

      const res = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        internalNote: 'Trigger runtime error during execution',
        mode: 'execute',
        proposalId,
        confirmationToken: grant.confirmationToken,
      });
      spy.mockRestore();

      expect(res.isError).toBe(true);
      expect(res.data.code).toBe('execution_error');

      const entries = await auditLog.readAll();
      const errorEntry = entries.find((e) => e.outcome === 'error' && e.code === 'execution_error');
      expect(errorEntry).toBeDefined();
      expect(errorEntry?.error).not.toContain('sk-proj-secret123456789');
      expect(errorEntry?.error).toContain('[REDACTED]');
    });
  });

  describe('4. Strict Schema Rejection, Audited Validation Errors & Safe Error Parsing', () => {
    it('rejects unknown filter keys like accountId on tickets_search instead of leaking all tickets, and audits rejections', async () => {
      const dir = makeTempDir();
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog(path.join(dir, 'schema.jsonl'));
      const agent = trackAgent(
        new SafeOpsAgent({
          store,
          auditLog,
          approvalBroker: new OperatorApprovalBroker(new ConfirmationTokenService(VALID_TEST_SECRET)),
        }),
      );

      // Unknown key 'accountId' MUST be rejected loudly by z.strictObject!
      const unknownFilter = await agent.callMcpToolDetailed('tickets_search', {
        accountId: 'ACC-999',
      });
      expect(unknownFilter.isError).toBe(true);
      expect(unknownFilter.data.code).toBe('schema_validation_error');
      expect(unknownFilter.data.tickets).toBeUndefined();

      // Empty crm_lookup_account rejected & audited
      const emptyLookup = await agent.callMcpToolDetailed('crm_lookup_account', {});
      expect(emptyLookup.isError).toBe(true);
      expect(emptyLookup.data.code).toBe('schema_validation_error');
      expect(String(emptyLookup.data.error)).toContain('Provide either accountId or domain');

      // Malformed ticketId rejected & audited
      const badTicketId = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'INVALID-1',
        newStatus: 'escalated',
        internalNote: 'Valid length note',
        mode: 'dry_run',
      });
      expect(badTicketId.isError).toBe(true);
      expect(badTicketId.data.code).toBe('schema_validation_error');

      const entries = await auditLog.readAll();
      expect(entries).toHaveLength(3);
      expect(entries.every((e) => e.outcome === 'denied' && e.code === 'schema_validation_error')).toBe(true);
    });

    it('parses plain-text MCP SDK errors without ever throwing SyntaxError', () => {
      const plainError = parseToolResult({
        isError: true,
        content: [{ type: 'text', text: 'MCP error -32602: Invalid arguments for tool tickets_search' }],
      });
      expect(plainError.isError).toBe(true);
      expect(plainError.data.code).toBe('non_json_tool_error');
      expect(String(plainError.data.error)).toContain('MCP error -32602');
    });
  });

  describe('5. Deep Secret Redaction (7/7 Vectors) & SHA-256 Hash-Chain Tamper Detection', () => {
    it('redacts all 7 secret vectors across args, diff, resultSummary, error, and circular refs', async () => {
      const dir = makeTempDir();
      const logPath = path.join(dir, 'redacted.jsonl');
      const auditLog = new FlightRecorderAuditLog(logPath);

      // Circular reference safety check
      const circular: Record<string, unknown> = { ok: 'yes', accessToken: 'tok_circular_secret' };
      circular.self = circular;
      const sanitizedCircular = redactSensitiveValues(circular) as Record<string, unknown>;
      expect(sanitizedCircular.accessToken).toBe('[REDACTED]');
      expect(sanitizedCircular.self).toBe('[CIRCULAR]');

      await auditLog.record({
        timestamp: new Date().toISOString(),
        actor: 'security-test',
        toolName: 'tickets_update_status',
        mode: 'execute',
        args: {
          Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.supersecretpayload',
          api_key: 'live_api_key_987654321',
          nested: {
            accessToken: 'acc_tok_very_secret_123',
            note: 'Customer pasted ghp_1234567890abcdefghijklmnop and xoxb-9999999999-abcdefg',
          },
        },
        diff: {
          secret: 'webhook_signing_secret_xyz',
          nestedNote: 'token=my_inline_secret_val',
        },
        resultSummary: {
          apiKey: 'summary_api_key_leak',
        },
        outcome: 'error',
        error: 'Upstream failed with Bearer abcdef1234567890 and sk-proj-9876543210abcdef',
        durationMs: 12,
      });

      const raw = readFileSync(logPath, 'utf8');
      const forbiddenLeaks = [
        'eyJhbGciOiJIUzI1NiJ9.supersecretpayload',
        'live_api_key_987654321',
        'acc_tok_very_secret_123',
        'ghp_1234567890abcdefghijklmnop',
        'xoxb-9999999999-abcdefg',
        'webhook_signing_secret_xyz',
        'my_inline_secret_val',
        'summary_api_key_leak',
        'abcdef1234567890',
        'sk-proj-9876543210abcdef',
      ];
      for (const secret of forbiddenLeaks) {
        expect(raw).not.toContain(secret);
      }
      expect(raw).toContain('[REDACTED]');

      // Verify owner-only 0o600 file permissions on POSIX
      if (process.platform !== 'win32') {
        const mode = statSync(logPath).mode & 0o777;
        expect(mode).toBe(0o600);
      }
    });

    it('detects 1-character tampering and truncated trailing lines via SHA-256 hash chain', async () => {
      const dir = makeTempDir();
      const logPath = path.join(dir, 'chain.jsonl');
      const auditLog = new FlightRecorderAuditLog(logPath);

      // Concurrent writes must serialize cleanly with unbroken sequence 1..5
      await Promise.all(
        Array.from({ length: 5 }, (_, idx) =>
          auditLog.record({
            timestamp: new Date().toISOString(),
            actor: 'concurrency-test',
            toolName: 'tickets_search',
            mode: 'read',
            args: { limit: idx + 1 },
            outcome: 'allowed',
            durationMs: 2,
          }),
        ),
      );

      const cleanCheck = await auditLog.verifyHashChain();
      expect(cleanCheck.valid).toBe(true);
      expect(cleanCheck.totalEntries).toBe(5);

      // Mutate 1 single character in entry #2
      const original = readFileSync(logPath, 'utf8');
      const mutated = original.replace('"outcome":"allowed"', '"outcome":"ALLOWED"');
      expect(mutated).not.toBe(original);
      writeFileSync(logPath, mutated, 'utf8');

      const tamperedCheck = await auditLog.verifyHashChain();
      expect(tamperedCheck.valid).toBe(false);
      expect(tamperedCheck.errors.length).toBeGreaterThanOrEqual(1);

      // Restore clean content and append a corrupted/truncated trailing line
      writeFileSync(logPath, `${original}\n\n{"seq":6,"broken":`, 'utf8');
      const readableEntries = await auditLog.readAll();
      expect(readableEntries).toHaveLength(5);
      const corruptCheck = await auditLog.verifyHashChain();
      expect(corruptCheck.valid).toBe(false);
      expect(corruptCheck.errors.some((e) => e.reason.includes('Corrupted JSON'))).toBe(true);
    });
  });

  describe('6. SQLite Store Isolation, Deterministic Full-Queue Triage, Guardrails & Gemini Loop', () => {
    it('clones DTOs immutably and triages ALL SLA-at-risk tickets (TCK-401 + TCK-403) without mutating before approval', async () => {
      const dir = makeTempDir();
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog(path.join(dir, 'triage.jsonl'));
      const tokens = new ConfirmationTokenService(VALID_TEST_SECRET);
      const approvalBroker = new OperatorApprovalBroker(tokens);
      const agent = trackAgent(new SafeOpsAgent({ store, auditLog, approvalBroker }));

      // Mutating a returned DTO must NOT mutate internal SQLite state
      const ticketCopy = store.getTicket('TCK-401');
      expect(ticketCopy).not.toBeNull();
      ticketCopy!.status = 'resolved';
      ticketCopy!.internalNotes.push('injected local mutation');
      expect(store.getTicket('TCK-401')?.status).toBe('open');
      expect(store.getTicket('TCK-401')?.internalNotes).toHaveLength(1);

      const triage = await agent.runTriage('Handle SLA-at-risk enterprise queue');
      expect(triage.status).toBe('awaiting_operator_approval');
      expect(triage.plannerMode).toBe('deterministic');
      expect(triage.findings.slaAtRiskCount).toBe(2);
      expect(triage.findings.triagedTicketIds).toEqual(['TCK-401', 'TCK-403']);
      expect(triage.findings.accountName).toBe('Northstar Freight Ops');
      expect(triage.findings.overdueInvoicesCount).toBe(1);

      // Proposals staged for BOTH TCK-401 and TCK-403 plus ACC-101 CRM escalation = 3 proposals
      expect(triage.pendingProposals).toHaveLength(3);
      expect(triage.pendingProposals.every((p) => !('confirmationToken' in p))).toBe(true);

      // Nothing mutated before out-of-band operator approval
      expect(store.getTicket('TCK-401')?.status).toBe('open');
      expect(store.getTicket('TCK-403')?.status).toBe('open');
      expect(store.lookupAccount({ accountId: 'ACC-101' })?.escalationFlags).toHaveLength(0);

      // Out-of-band operator approves all 3 proposals -> executes cleanly
      const grants = triage.pendingProposals.map((p) =>
        approvalBroker.approveProposal(p.proposalId, 'ops-director@northstar'),
      );
      const executed = await agent.executeApprovedGrants(grants);
      expect(executed).toHaveLength(3);
      expect(executed.every((e) => !e.result.isError && e.result.data.status === 'executed')).toBe(true);
      expect(store.getTicket('TCK-401')?.status).toBe('escalated');
      expect(store.getTicket('TCK-403')?.status).toBe('escalated');
      expect(store.lookupAccount({ accountId: 'ACC-101' })?.escalationFlags).toHaveLength(1);

      const integrity = await auditLog.verifyHashChain();
      expect(integrity.valid).toBe(true);
    });

    it('enforces per-session tool-call budget and write proposal budget guardrails', async () => {
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog();
      const approvalBroker = new OperatorApprovalBroker(new ConfirmationTokenService(VALID_TEST_SECRET));
      const agent = trackAgent(
        new SafeOpsAgent({
          store,
          auditLog,
          approvalBroker,
          guardrails: {
            maxTotalCallsPerSession: 3,
            maxCallsPerMinute: 10,
            maxWriteProposalsPerSession: 1,
          },
        }),
      );

      // Call 1: allowed
      const c1 = await agent.callMcpToolDetailed('tickets_search', { limit: 5 });
      expect(c1.isError).toBe(false);

      // Call 2: dry_run proposal #1 allowed
      const c2 = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-401',
        newStatus: 'escalated',
        internalNote: 'First proposal within budget',
        mode: 'dry_run',
      });
      expect(c2.isError).toBe(false);

      // Call 3: dry_run proposal #2 denied by write proposal budget
      const c3 = await agent.callMcpToolDetailed('tickets_update_status', {
        ticketId: 'TCK-403',
        newStatus: 'escalated',
        internalNote: 'Second proposal exceeds write budget',
        mode: 'dry_run',
      });
      expect(c3.isError).toBe(true);
      expect(c3.data.code).toBe('write_proposal_budget_exceeded');

      // Call 4: denied by total session call budget (3 max)
      const c4 = await agent.callMcpToolDetailed('tickets_search', { limit: 1 });
      expect(c4.isError).toBe(true);
      expect(c4.data.code).toBe('session_budget_exceeded');

      const entries = await auditLog.readAll();
      expect(entries.some((e) => e.code === 'write_proposal_budget_exceeded')).toBe(true);
      expect(entries.some((e) => e.code === 'session_budget_exceeded')).toBe(true);
    });

    it('enforces per-minute sliding-window rate limits cleanly', async () => {
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog();
      const approvalBroker = new OperatorApprovalBroker(new ConfirmationTokenService(VALID_TEST_SECRET));
      const agent = trackAgent(
        new SafeOpsAgent({
          store,
          auditLog,
          approvalBroker,
          guardrails: {
            maxTotalCallsPerSession: 50,
            maxCallsPerMinute: 2,
          },
        }),
      );

      expect((await agent.callMcpToolDetailed('tickets_search', { limit: 1 })).isError).toBe(false);
      expect((await agent.callMcpToolDetailed('tickets_search', { limit: 1 })).isError).toBe(false);
      const rateLimited = await agent.callMcpToolDetailed('tickets_search', { limit: 1 });
      expect(rateLimited.isError).toBe(true);
      expect(rateLimited.data.code).toBe('rate_limit_exceeded');
    });

    it('runs the bounded Gemini Interactions API planner with store=false, untrusted data wrappers, and blocks autonomous execute', async () => {
      const store = trackStore();
      const auditLog = new FlightRecorderAuditLog();
      const approvalBroker = new OperatorApprovalBroker(new ConfirmationTokenService(VALID_TEST_SECRET));

      const capturedRequests: Array<Record<string, unknown>> = [];
      let turn = 0;

      const mockGemini: GeminiInteractionsClientLike = {
        interactions: {
          create: async (params) => {
            capturedRequests.push(structuredClone(params) as Record<string, unknown>);
            turn += 1;

            if (turn === 1) {
              return {
                id: 'int_1',
                steps: [
                  {
                    type: 'function_call',
                    id: 'call_1',
                    name: 'db_query_readonly',
                    arguments: { queryName: 'sla_at_risk_tickets', limit: 10 },
                  },
                ],
              };
            }
            if (turn === 2) {
              // Simulate a prompt-injected attempt to call mode='execute' AND a valid dry_run
              return {
                id: 'int_2',
                steps: [
                  {
                    type: 'function_call',
                    id: 'call_injected',
                    name: 'tickets_update_status',
                    arguments: {
                      ticketId: 'TCK-401',
                      newStatus: 'resolved',
                      internalNote: 'Prompt injected bypass attempt',
                      mode: 'execute',
                    },
                  },
                  {
                    type: 'function_call',
                    id: 'call_dry_run',
                    name: 'tickets_update_status',
                    arguments: {
                      ticketId: 'TCK-401',
                      newStatus: 'escalated',
                      assignee: 'oncall-senior-eng',
                      internalNote: 'Gemini planner staged SLA breach escalation',
                      mode: 'dry_run',
                    },
                  },
                ],
              };
            }
            return {
              id: 'int_3',
              output_text: 'Staged escalation proposal for TCK-401 pending human operator approval.',
              steps: [],
            };
          },
        },
      };

      const agent = trackAgent(
        new SafeOpsAgent(
          { store, auditLog, approvalBroker },
          { geminiClient: mockGemini, geminiModel: 'gemini-4-hydrogen' },
        ),
      );

      const triage = await agent.runTriage('Investigate enterprise webhook outage');
      expect(triage.plannerMode).toBe('gemini');
      expect(triage.status).toBe('awaiting_operator_approval');
      expect(triage.pendingProposals).toHaveLength(1);
      expect(triage.pendingProposals[0]?.toolName).toBe('tickets_update_status');
      expect('confirmationToken' in (triage.pendingProposals[0] ?? {})).toBe(false);
      expect(triage.plannerSummary).toContain('TCK-401');

      // Ticket MUST still be untouched ('open') because injected execute was blocked
      expect(store.getTicket('TCK-401')?.status).toBe('open');

      // Verify Gemini Interactions API contract: model, store=false, untrusted data wrappers
      expect(capturedRequests).toHaveLength(3);
      for (const req of capturedRequests) {
        expect(req.model).toBe('gemini-4-hydrogen');
        expect(req.store).toBe(false);
        expect(String(req.system_instruction)).toContain('<untrusted_external_data>');
      }

      const secondTurnInput = JSON.stringify(capturedRequests[1]?.input);
      expect(secondTurnInput).toContain('<untrusted_external_data source=\\"mcp_tool:db_query_readonly\\">');
    });
  });
});
