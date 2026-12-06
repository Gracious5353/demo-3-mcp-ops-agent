# Demo 3: Custom TypeScript MCP Server + Safe AI Operations Agent

A runnable Model Context Protocol (MCP) server and human-in-the-loop Operations Agent built with `@modelcontextprotocol/sdk`, strict `zod` schemas, single-use confirmation tokens, and a JSONL flight-recorder audit log.

Most AI agent integrations hand the model unrestricted production write access on turn one. This server keeps reads open, forces every mutation through a `dry_run` preview with an argument-bound HMAC confirmation token, and logs every call with redacted credentials.

## Architecture

```mermaid
flowchart LR
    A["Operations Agent / MCP Client"] -- "InMemory or Stdio Transport" --> B["OpsGuard McpServer"]
    B --> C{"Tool Category"}
    C -- "Read-Only" --> D["tickets_search / crm_lookup_account / db_query_readonly"]
    C -- "State Mutation" --> E["mode = dry_run"]
    E --> F["Compute Exact Diff + Single-Use HMAC Token"]
    F --> G{"Human Operator Approves?"}
    G -- "No / Tampered Args / Replay" --> H["Denied (State Untouched)"]
    G -- "Yes (mode = execute)" --> I["Verify & Consume Token -> Apply Change"]
    D & F & H & I --> J["JSONL Flight Recorder (Redacted Args + Diff + Timing)"]
```

## Safety & Production Design

- **Strict Read/Write Separation:** `tickets_search`, `crm_lookup_account`, and `db_query_readonly` (allowlisted queries only, zero raw SQL) run immediately with `readOnlyHint: true`.
- **Dry-Run + Confirm-Before-Write (`src/confirmation.ts`):** `tickets_update_status` and `crm_log_escalation` reject `mode: "execute"` unless supplied with a fresh, single-use SHA-256 HMAC `confirmationToken` bound to the exact tool name and arguments from a prior `dry_run`.
- **Tamper & Replay Protection:** Modifying any argument (such as switching `newStatus` from `escalated` to `resolved`) or reusing a token a second time fails verification cleanly.
- **Flight Recorder JSONL (`src/audit-log.ts`):** Records every tool call (`allowed`, `dry_run_preview`, `denied`, `executed`, `error`) with millisecond duration and automatic redaction of token/secret fields.

## Quickstart

```bash
npm install
cp .env.example .env

# Run strict TypeScript check and MCP integration tests
npm run typecheck
npm test

# Run the end-to-end triage + dry-run + operator confirmation + audit demo
npm run demo

# Launch as a standard MCP stdio server (Claude Desktop / Cursor / Antigravity)
npm run mcp:stdio
```

## Sample Output (`npm run demo`)

```text
1) Running bounded triage (read + dry_run only)...
{
  status: 'awaiting_confirmation',
  discoveredTools: [ 'tickets_search', 'crm_lookup_account', 'db_query_readonly', 'tickets_update_status', 'crm_log_escalation' ],
  findings: { slaAtRiskCount: 2, accountName: 'Northstar Freight Ops', overdueInvoicesCount: 1 },
  pendingWriteCount: 2
}

2) Proposed diffs awaiting human confirmation:
- tickets_update_status: {"ticketId":"TCK-401","before":{"status":"open",...},"after":{"status":"escalated",...}}
- crm_log_escalation: {"accountId":"ACC-101","accountName":"Northstar Freight Ops","beforeEscalationCount":0,"afterEscalationCount":1,...}

3) Operator approves -> executing guarded writes...
Executed results: [ { tool: 'tickets_update_status', status: 'executed' }, { tool: 'crm_log_escalation', status: 'executed' } ]
```
