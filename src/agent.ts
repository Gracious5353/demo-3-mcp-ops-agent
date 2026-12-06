import { GoogleGenAI, Type, type FunctionDeclaration } from '@google/genai';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createOpsMcpServer, type OpsMcpServerDeps } from './mcp-server.js';

export interface PendingWriteAction {
  toolName: 'tickets_update_status' | 'crm_log_escalation';
  args: Record<string, unknown>;
  diff: Record<string, unknown>;
  confirmationToken: string;
}

export interface AgentTriageResult {
  status: 'awaiting_confirmation' | 'completed';
  discoveredTools: string[];
  findings: {
    slaAtRiskCount: number;
    accountName: string | null;
    overdueInvoicesCount: number;
  };
  pendingActions: PendingWriteAction[];
  executedResults: Array<{ toolName: string; result: unknown }>;
}

function parseToolText(result: Record<string, unknown>): Record<string, unknown> {
  const items = Array.isArray(result.content) ? result.content : [];
  const firstText = items.find(
    (item): item is { type: string; text: string } =>
      Boolean(item && typeof item === 'object' && 'text' in item && typeof item.text === 'string'),
  );
  if (!firstText) return {};
  return JSON.parse(firstText.text) as Record<string, unknown>;
}

/**
 * Operations Agent connecting to the MCP server as a real protocol Client.
 * Performs reads + dry-run previews first, pauses for explicit human confirmation,
 * and then executes state changes with single-use HMAC tokens.
 */
export class SafeOpsAgent {
  private readonly client: Client;
  private readonly serverDeps: OpsMcpServerDeps;
  private connected = false;

  constructor(deps: OpsMcpServerDeps) {
    this.serverDeps = deps;
    this.client = new Client({ name: 'ops-triage-agent', version: '1.0.0' });
  }

  async connect(): Promise<string[]> {
    if (!this.connected) {
      const server = createOpsMcpServer(this.serverDeps);
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(serverTransport), this.client.connect(clientTransport)]);
      this.connected = true;
    }
    const tools = await this.client.listTools();
    return tools.tools.map((t) => t.name);
  }

  async callMcpTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
    await this.connect();
    const res = await this.client.callTool({ name, arguments: args });
    return parseToolText(res);
  }

  /**
   * Runs bounded triage: inspects SLA-at-risk tickets, account health, and overdue invoices,
   * then stages dry-run write proposals without mutating production records.
   */
  async runTriage(goal: string): Promise<AgentTriageResult> {
    const discoveredTools = await this.connect();

    const slaRes = await this.callMcpTool('db_query_readonly', { queryName: 'sla_at_risk_tickets' });
    const atRiskRows = Array.isArray(slaRes.rows) ? (slaRes.rows as Array<Record<string, unknown>>) : [];
    const primaryTicket = atRiskRows[0];

    let accountName: string | null = null;
    let overdueInvoicesCount = 0;
    const pendingActions: PendingWriteAction[] = [];

    if (primaryTicket && typeof primaryTicket.accountId === 'string' && typeof primaryTicket.id === 'string') {
      const account = await this.callMcpTool('crm_lookup_account', { accountId: primaryTicket.accountId });
      accountName = typeof account.name === 'string' ? account.name : null;

      const invoicesRes = await this.callMcpTool('db_query_readonly', {
        queryName: 'overdue_invoices',
        accountId: primaryTicket.accountId,
      });
      const overdueRows = Array.isArray(invoicesRes.rows) ? invoicesRes.rows : [];
      overdueInvoicesCount = overdueRows.length;

      const ticketDryRunArgs = {
        ticketId: primaryTicket.id,
        newStatus: 'escalated',
        assignee: 'oncall-senior-eng',
        internalNote: `Triage (${goal}): Enterprise SLA breach with ${overdueInvoicesCount} overdue invoice(s).`,
        mode: 'dry_run',
      };
      const ticketPreview = await this.callMcpTool('tickets_update_status', ticketDryRunArgs);
      if (typeof ticketPreview.confirmationToken === 'string' && ticketPreview.diff) {
        pendingActions.push({
          toolName: 'tickets_update_status',
          args: ticketDryRunArgs,
          diff: ticketPreview.diff as Record<string, unknown>,
          confirmationToken: ticketPreview.confirmationToken,
        });
      }

      const crmDryRunArgs = {
        accountId: primaryTicket.accountId,
        severity: 'critical',
        summary: `Ticket ${primaryTicket.id} SLA breach on enterprise account (${accountName ?? primaryTicket.accountId}).`,
        mode: 'dry_run',
      };
      const crmPreview = await this.callMcpTool('crm_log_escalation', crmDryRunArgs);
      if (typeof crmPreview.confirmationToken === 'string' && crmPreview.diff) {
        pendingActions.push({
          toolName: 'crm_log_escalation',
          args: crmDryRunArgs,
          diff: crmPreview.diff as Record<string, unknown>,
          confirmationToken: crmPreview.confirmationToken,
        });
      }
    }

    return {
      status: pendingActions.length > 0 ? 'awaiting_confirmation' : 'completed',
      discoveredTools,
      findings: {
        slaAtRiskCount: atRiskRows.length,
        accountName,
        overdueInvoicesCount,
      },
      pendingActions,
      executedResults: [],
    };
  }

  /**
   * Executes human-approved pending write proposals using their single-use confirmationTokens.
   */
  async approveAndExecute(pendingActions: PendingWriteAction[]): Promise<Array<{ toolName: string; result: unknown }>> {
    const executedResults: Array<{ toolName: string; result: unknown }> = [];
    for (const action of pendingActions) {
      const execArgs = {
        ...action.args,
        mode: 'execute',
        confirmationToken: action.confirmationToken,
      };
      const result = await this.callMcpTool(action.toolName, execArgs);
      executedResults.push({ toolName: action.toolName, result });
    }
    return executedResults;
  }

  /**
   * Optional live Gemini 4 Hydrogen planner demonstrating native function calling wired over MCP.
   */
  async suggestNextReadStepWithGemini(apiKey: string, prompt: string, model: string = 'gemini-4-hydrogen'): Promise<string> {
    const ai = new GoogleGenAI({ apiKey });
    const declaration: FunctionDeclaration = {
      name: 'db_query_readonly',
      description: 'Run safe read-only operational query',
      parameters: {
        type: Type.OBJECT,
        properties: {
          queryName: { type: Type.STRING, description: 'overdue_invoices | sla_at_risk_tickets | account_health_summary' },
        },
        required: ['queryName'],
      },
    };
    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: { tools: [{ functionDeclarations: [declaration] }] },
    });
    return response.text ?? JSON.stringify(response.functionCalls ?? []);
  }
}
