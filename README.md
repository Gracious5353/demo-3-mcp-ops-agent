# OpsGuard MCP: Guardrailed TypeScript MCP Server & Safe AI Operations Agent

[![CI](https://github.com/Gracious5353/demo-3-mcp-ops-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Gracious5353/demo-3-mcp-ops-agent/actions/workflows/ci.yml)
![Node >=24](https://img.shields.io/badge/node-%3E%3D24-339933)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6)
![MCP Protocol](https://img.shields.io/badge/MCP-Stdio%20%2B%20Resources%20%2B%20Prompts-111827)

A production-hardened Model Context Protocol (MCP) server and bounded AI Operations Agent built in TypeScript (`@modelcontextprotocol/sdk`, strict `zod` v4, built-in `node:sqlite`, and `@google/genai` Interactions API).

Most agent demos hand the LLM unrestricted write access—or worse, return an executable confirmation token straight back to the untrusted model in a `dry_run` tool response, allowing any prompt-injected model to self-approve its own writes. **OpsGuard MCP eliminates LLM self-approval completely** via an out-of-band `OperatorApprovalBroker`, state-version-bound HMAC tokens that block TOCTOU overwrites, strict `.strict()` schemas, and a SHA-256 hash-chained flight recorder.

## Architecture & Out-of-Band Approval Boundary

```mermaid
flowchart LR
    A["LLM / AI Agent (Untrusted Caller)"] -- "MCP Stdio or InMemory" --> B["OpsGuard McpServer"]
    B --> C{"Session Guardrails + Strict Zod"}
    C -- "Invalid / Unknown Key / Rate Limit" --> K["Audited Denial (JSONL)"]
    C -- "Read-Only Tool" --> D["SQLite Parameterized Store (tickets / CRM / allowlisted SQL)"]
    C -- "Write Tool: mode=dry_run" --> E["Stage Proposal + Compute stateVersionHash"]
    E -- "Return ONLY proposalId + diff (NO Token)" --> A
    E -- "Pending Proposal Queue" --> F["Out-of-Band Operator Boundary (Dashboard / Slack / MCP Elicitation)"]
    F -- "Human Approves Diff -> Mint v1 HMAC Token" --> G["OperatorApprovalGrant"]
    G -- "mode=execute + proposalId + HMAC Token" --> H{"Verify HMAC + Nonce + Live stateVersionHash"}
    H -- "Tampered / Unapproved / Replay / Stale State" --> K
    H -- "Valid & Fresh" --> I["Atomic SQLite Transaction + Version Bump"]
    D & E & I & K --> J["Tamper-Evident SHA-256 Hash-Chained JSONL (0o600, Deep Redaction)"]
```

## Production Security Controls

| Control | Implementation | Threat Neutralized |
| --- | --- | --- |
| **Zero LLM Self-Approval** | `src/approval-broker.ts` (`OperatorApprovalBroker`) + optional MCP Host Elicitation (`elicitation.form`) | Prompt-injected LLM cannot mint or read an executable token from `dry_run` output. Only a trusted human operator calling `approveProposal(proposalId, operatorId)` mints a token. |
| **Non-Malleable State-Bound HMAC Tokens** | `src/confirmation.ts` (`v1.<exp>.<32hexNonce>.<64hexSig>`) with recursive key-sorted canonical JSON + `timingSafeEqual` **before** nonce lookup | Prevents suffix-malleability (`${exp}GARBAGE`, `${sig}ZZZZ`), nonce-existence timing/oracle leaks, cross-tool replay, argument tampering, and **TOCTOU stale-preview overwrites** (`stale_state_conflict`). |
| **Strict Schema & Output Contracts** | `src/schemas.ts` (`z.strictObject` + ID regexes + row `limit` cap + `outputSchema` / `structuredContent`) | Unknown filters (e.g., `{ accountId: "ACC-999" }` on `tickets_search`) are loudly rejected and audited instead of silently stripped to leak every customer's tickets. |
| **Tamper-Evident Flight Recorder** | `src/audit-log.ts` + `npm run audit:verify` (SHA-256 chain `seq`/`eventId`/`prevHash`/`entryHash`, deep recursive + inline secret redaction, `0o600` perms, serialized write queue) | 1-character edits, deletions, or truncation in the JSONL audit log fail cryptographic verification. Credentials in `args`, `diff`, `resultSummary`, and `error` are redacted automatically. |
| **SQLite Parameterized Store** | `src/store.ts` (`node:sqlite` `DatabaseSync`, prepared statements, cloned DTOs, `version` + `BEGIN IMMEDIATE` optimistic locking) | Zero raw SQL interpolation, zero caller mutation of internal state, deterministic SLA ordering (`slaBreachMinutes ASC`), atomic conflict checks. |
| **Zero-Stdout-Corruption Stdio CLI** | `src/stdio-entry.ts` redirects `console.*` to `stderr` before `StdioServerTransport`, resolves symlinks via `realpathSync`, handles `SIGINT`/`SIGTERM`/EOF, safe `~/.opsguard-mcp` audit path when `cwd="/"` | Prevents broken JSON-RPC framing in Claude Desktop, Cursor, and Antigravity hosts. |
| **Session Budgets & Bounded Agent Loop** | `src/mcp-server.ts` (calls/min, max calls/session, max proposals/session, tool timeout) + `src/agent.ts` (`@google/genai` Interactions API with `store: false`, `<untrusted_external_data>` boundaries) | Prevents runaway loops, denial-of-wallet, server-side prompt retention, and indirect prompt injection via customer ticket fields. |

## Exposed MCP Surface

- **Read-Only Tools** (`readOnlyHint: true, idempotentHint: true, openWorldHint: false`):
  - `tickets_search` — strictly filtered ticket search (`status`, `priority`, `query`, `limit`).
  - `crm_lookup_account` — lookup by `ACC-<digits>` or validated `domain`.
  - `db_query_readonly` — allowlisted parameterized SQLite views (`overdue_invoices`, `sla_at_risk_tickets`, `account_health_summary`) with enforced `limit`.
- **Guarded Write Tools** (`readOnlyHint: false, openWorldHint: false`):
  - `tickets_update_status` — stages `dry_run` proposal (`awaiting_operator_approval`); `execute` requires out-of-band approval grant + live `stateVersionHash` match.
  - `crm_log_escalation` — stages `dry_run` CRM escalation; `execute` requires out-of-band approval grant + live `stateVersionHash` match.
- **MCP Resources**:
  - `ops://tickets/sla-at-risk` — live sorted SLA-at-risk queue.
  - `ops://audit-log/recent` — recent redacted audit entries + live SHA-256 chain integrity report.
- **MCP Prompt**:
  - `incident-triage-sop` — Standard Operating Procedure enforcing read-first discovery, untrusted-data isolation, and `dry_run`-only staging.

## Quickstart

```bash
npm install
cp .env.example .env

# 1. Strict TypeScript check (src + tests) and production build
npm run typecheck
npm run build

# 2. Run the security, cryptographic exploit, and real stdio E2E test suite
npm test

# 3. Run the end-to-end triage + blocked self-approval + operator approval + hash-chain demo
npm run demo

# 4. Verify any flight-recorder JSONL audit log's SHA-256 hash chain
npm run audit:verify -- /path/to/flight-recorder.jsonl
```

## Connecting to Claude Desktop & Cursor (Stdio MCP)

> **Important:** Always launch the compiled binary (`node dist/stdio-entry.js`) or `npm run --silent mcp:stdio`. Never use plain `npm run mcp:stdio` in an MCP client config, because `npm` prints banner lines to `stdout` and corrupts JSON-RPC framing.

### `claude_desktop_config.json`

```json
{
  "mcpServers": {
    "opsguard-mcp": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/demo-3-mcp-ops-agent/dist/stdio-entry.js"],
      "env": {
        "CONFIRMATION_HMAC_SECRET": "replace-with-a-32-plus-byte-random-hex-secret",
        "AUDIT_LOG_PATH": "/tmp/opsguard-mcp/flight-recorder.jsonl"
      }
    }
  }
}
```

### `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "opsguard-mcp": {
      "command": "node",
      "args": ["dist/stdio-entry.js"],
      "env": {
        "CONFIRMATION_HMAC_SECRET": "replace-with-a-32-plus-byte-random-hex-secret"
      }
    }
  }
}
```

### Docker (Non-Root `node:24-slim`)

```bash
docker build -t opsguard-mcp:latest .
docker run -i --rm \
  -e CONFIRMATION_HMAC_SECRET="replace-with-a-32-plus-byte-random-hex-secret" \
  opsguard-mcp:latest
```

## Security & Verification Test Matrix (`tests/mcp-ops-agent.test.ts`)

| Category | Verified Behavior |
| --- | --- |
| **Real Child-Process Stdio E2E** | Spawns compiled `dist/stdio-entry.js` via `StdioClientTransport`, verifies zero stdout corruption, discovers all 5 tools + 2 resources + 1 prompt, reads live resources, and shuts down cleanly. |
| **Zero LLM Self-Approval** | Proves `dry_run` returns NO `confirmationToken`, and autonomous/prompt-injected `execute` with pending or forged `proposalId` is denied (`operator_approval_required` / `unknown_proposal`). |
| **MCP Host Elicitation Hook** | Verifies optional out-of-band `elicitation/create` flow when client advertises `elicitation.form`, approving or denying execution based on human host input. |
| **Cryptographic Exploit Regressions** | Rejects `${exp}GARBAGE`, `${sig}ZZZZ`, bad versions, short secrets (`< 32B`), invalid `ttlMs <= 0`, expired TTLs, cross-tool replay, nested-object canonicalization parity, and verifies HMAC before nonce lookup. |
| **TOCTOU Stale-State Conflict** | Modifies `TCK-401` (`open` -> `resolved`) between `dry_run` and `execute`; proves execution is blocked with `stale_state_conflict` without overwriting `resolved`. |
| **Strict Schema & Error Safety** | Rejects unknown filter `{ accountId: "ACC-999" }` on `tickets_search` (audited as `denied` instead of leaking all tickets); `parseToolResult` safely handles plain-text `"MCP error -32602: ..."` without `SyntaxError`. |
| **7/7 Secret Redaction & Hash-Chain Tamper Detection** | Redacts `Authorization`, `api_key`, `accessToken`, inline `ghp_...`, `Bearer ...`, `diff.secret`, `error` secrets, and circular refs; mutating 1 character in JSONL causes `verifyHashChain()` to return `valid: false`. |
| **Guardrails & Gemini Planner Loop** | Enforces per-session call budget & rate limit; verifies multi-step `@google/genai` Interactions API loop passes `store: false`, `model: 'gemini-4-hydrogen'`, wraps untrusted tool output, and blocks autonomous writes. |
