import { pathToFileURL } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { FlightRecorderAuditLog } from './audit-log.js';
import { ConfirmationTokenService } from './confirmation.js';
import {
  CrmLogEscalationArgsSchema,
  CrmLookupAccountArgsSchema,
  DbQueryReadonlyArgsSchema,
  TicketsSearchArgsSchema,
  TicketsUpdateStatusArgsSchema,
} from './schemas.js';
import { OpsDataStore } from './store.js';

export interface OpsMcpServerDeps {
  store: OpsDataStore;
  auditLog: FlightRecorderAuditLog;
  tokens: ConfirmationTokenService;
  actor?: string;
}

function jsonContent(data: unknown, isError = false) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

/**
 * Builds the custom TypeScript MCP Server exposing read-only operational queries
 * and dry-run/confirmation-gated write tools with JSONL flight-recorder auditing.
 */
export function createOpsMcpServer(deps: OpsMcpServerDeps): McpServer {
  const actor = deps.actor ?? 'mcp-ops-agent';
  const server = new McpServer({
    name: 'ops-guard-mcp',
    version: '1.0.0',
  });

  async function runReadTool<TArgs extends Record<string, unknown>>(
    toolName: string,
    rawArgs: TArgs,
    fn: () => unknown,
  ) {
    const start = Date.now();
    try {
      const result = fn();
      await deps.auditLog.record({
        timestamp: new Date().toISOString(),
        actor,
        toolName,
        mode: 'read',
        args: rawArgs,
        outcome: 'allowed',
        durationMs: Date.now() - start,
      });
      return jsonContent(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      await deps.auditLog.record({
        timestamp: new Date().toISOString(),
        actor,
        toolName,
        mode: 'read',
        args: rawArgs,
        outcome: 'error',
        error: message,
        durationMs: Date.now() - start,
      });
      return jsonContent({ error: message }, true);
    }
  }

  async function runGuardedWriteTool<TArgs extends { mode: 'dry_run' | 'execute'; confirmationToken?: string }>(
    toolName: string,
    rawArgs: TArgs,
    previewFn: () => Record<string, unknown> | null,
    executeFn: () => unknown,
  ) {
    const start = Date.now();
    const diff = previewFn();
    if (!diff) {
      const error = `Target resource not found for ${toolName}`;
      await deps.auditLog.record({
        timestamp: new Date().toISOString(),
        actor,
        toolName,
        mode: rawArgs.mode,
        args: rawArgs as Record<string, unknown>,
        outcome: 'error',
        error,
        durationMs: Date.now() - start,
      });
      return jsonContent({ error }, true);
    }

    if (rawArgs.mode === 'dry_run') {
      const confirmationToken = deps.tokens.issue(toolName, rawArgs as Record<string, unknown>);
      await deps.auditLog.record({
        timestamp: new Date().toISOString(),
        actor,
        toolName,
        mode: 'dry_run',
        args: rawArgs as Record<string, unknown>,
        outcome: 'dry_run_preview',
        diff,
        durationMs: Date.now() - start,
      });
      return jsonContent({
        status: 'dry_run_preview',
        diff,
        confirmationToken,
        instruction: 'Re-invoke with mode="execute" and this exact confirmationToken to apply changes.',
      });
    }

    const check = deps.tokens.verifyAndConsume(
      rawArgs.confirmationToken,
      toolName,
      rawArgs as Record<string, unknown>,
    );
    if (!check.valid) {
      await deps.auditLog.record({
        timestamp: new Date().toISOString(),
        actor,
        toolName,
        mode: 'execute',
        args: rawArgs as Record<string, unknown>,
        outcome: 'denied',
        diff,
        error: check.reason,
        durationMs: Date.now() - start,
      });
      return jsonContent({ status: 'denied', error: check.reason }, true);
    }

    const updated = executeFn();
    await deps.auditLog.record({
      timestamp: new Date().toISOString(),
      actor,
      toolName,
      mode: 'execute',
      args: rawArgs as Record<string, unknown>,
      outcome: 'executed',
      diff,
      durationMs: Date.now() - start,
    });
    return jsonContent({ status: 'executed', diff, result: updated });
  }

  server.registerTool(
    'tickets_search',
    {
      title: 'Search Support Tickets',
      description: 'Search support tickets by status, priority, or keyword (read-only).',
      inputSchema: TicketsSearchArgsSchema.shape,
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async (args) =>
      runReadTool('tickets_search', args, () => {
        const parsed = TicketsSearchArgsSchema.parse(args);
        const tickets = deps.store.searchTickets({
          ...(parsed.status ? { status: parsed.status } : {}),
          ...(parsed.priority ? { priority: parsed.priority } : {}),
          ...(parsed.query ? { query: parsed.query } : {}),
          limit: parsed.limit,
        });
        return { count: tickets.length, tickets };
      }),
  );

  server.registerTool(
    'crm_lookup_account',
    {
      title: 'Lookup CRM Account',
      description: 'Retrieve customer CRM account, plan tier, ARR, and escalation history by accountId or domain.',
      inputSchema: {
        accountId: z.string().trim().min(1).optional(),
        domain: z.string().trim().min(1).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async (args) =>
      runReadTool('crm_lookup_account', args, () => {
        const parsed = CrmLookupAccountArgsSchema.parse(args);
        const account = deps.store.lookupAccount({
          ...(parsed.accountId ? { accountId: parsed.accountId } : {}),
          ...(parsed.domain ? { domain: parsed.domain } : {}),
        });
        if (!account) {
          throw new Error('CRM account not found');
        }
        return account;
      }),
  );

  server.registerTool(
    'db_query_readonly',
    {
      title: 'Run Parameterized Operational Query',
      description: 'Execute allowlisted read-only operational database queries (overdue_invoices, sla_at_risk_tickets, account_health_summary).',
      inputSchema: DbQueryReadonlyArgsSchema.shape,
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async (args) =>
      runReadTool('db_query_readonly', args, () => {
        const parsed = DbQueryReadonlyArgsSchema.parse(args);
        return {
          queryName: parsed.queryName,
          rows: deps.store.runAllowlistedQuery(parsed.queryName, parsed.accountId),
        };
      }),
  );

  server.registerTool(
    'tickets_update_status',
    {
      title: 'Update Support Ticket (Dry-Run / Confirm)',
      description: 'Update ticket status, assignee, and internal note. Must run mode="dry_run" first to obtain a single-use confirmationToken before mode="execute".',
      inputSchema: TicketsUpdateStatusArgsSchema.shape,
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async (args) => {
      const parsed = TicketsUpdateStatusArgsSchema.parse(args);
      return runGuardedWriteTool(
        'tickets_update_status',
        parsed,
        () => deps.store.previewTicketUpdate(parsed.ticketId, parsed.newStatus, parsed.assignee, parsed.internalNote),
        () => deps.store.applyTicketUpdate(parsed.ticketId, parsed.newStatus, parsed.assignee, parsed.internalNote),
      );
    },
  );

  server.registerTool(
    'crm_log_escalation',
    {
      title: 'Log CRM Account Escalation (Dry-Run / Confirm)',
      description: 'Attach an escalation flag to a CRM account. Requires mode="dry_run" preview + confirmationToken before mode="execute".',
      inputSchema: CrmLogEscalationArgsSchema.shape,
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async (args) => {
      const parsed = CrmLogEscalationArgsSchema.parse(args);
      return runGuardedWriteTool(
        'crm_log_escalation',
        parsed,
        () => deps.store.previewAccountEscalation(parsed.accountId, parsed.severity, parsed.summary),
        () => deps.store.applyAccountEscalation(parsed.accountId, parsed.severity, parsed.summary),
      );
    },
  );

  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const store = new OpsDataStore();
  const auditLog = new FlightRecorderAuditLog(process.env.AUDIT_LOG_PATH || '.data/flight-recorder.jsonl');
  const tokens = new ConfirmationTokenService(process.env.CONFIRMATION_HMAC_SECRET || undefined);
  const server = createOpsMcpServer({ store, auditLog, tokens });
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
