import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  AccountHealthSummary,
  AllowlistedQueryName,
  CrmAccount,
  EscalationFlag,
  EscalationSeverity,
  InvoiceRecord,
  Ticket,
  TicketPriority,
  TicketStatus,
} from './schemas.js';

export class StaleStateConflictError extends Error {
  readonly code = 'stale_state_conflict' as const;
  constructor(
    public readonly resourceId: string,
    public readonly expectedStateHash: string,
    public readonly currentStateHash: string,
  ) {
    super(
      `Stale state conflict on "${resourceId}": state changed since dry_run preview (expected ${expectedStateHash.slice(0, 12)}, current ${currentStateHash.slice(0, 12)}). Re-run dry_run.`,
    );
    this.name = 'StaleStateConflictError';
  }
}

export interface PreviewResult {
  diff: Record<string, unknown>;
  stateVersionHash: string;
}

interface TicketRow {
  id: string;
  account_id: string;
  subject: string;
  status: TicketStatus;
  priority: TicketPriority;
  assignee: string;
  sla_breach_minutes: number;
  internal_notes_json: string;
  version: number;
  updated_at: string;
}

interface AccountRow {
  id: string;
  name: string;
  domain: string;
  plan_tier: 'starter' | 'growth' | 'enterprise';
  arr_usd: number;
  account_owner: string;
  version: number;
  updated_at: string;
}

interface EscalationRow {
  severity: EscalationSeverity;
  summary: string;
  logged_at: string;
}

interface InvoiceRow {
  id: string;
  account_id: string;
  amount_usd: number;
  status: 'paid' | 'due' | 'overdue';
  days_past_due: number;
}

function sha256Hex(payload: string): string {
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

export function computeTicketStateHash(ticket: Ticket): string {
  return sha256Hex(
    JSON.stringify({
      assignee: ticket.assignee,
      id: ticket.id,
      noteCount: ticket.internalNotes.length,
      priority: ticket.priority,
      status: ticket.status,
      updatedAt: ticket.updatedAt,
      version: ticket.version,
    }),
  );
}

export function computeAccountStateHash(account: CrmAccount): string {
  return sha256Hex(
    JSON.stringify({
      accountOwner: account.accountOwner,
      escalationCount: account.escalationFlags.length,
      id: account.id,
      planTier: account.planTier,
      updatedAt: account.updatedAt,
      version: account.version,
    }),
  );
}

/**
 * SQLite-backed operational data store (`node:sqlite`) using prepared parameterized
 * statements, cloned immutable DTO returns, and optimistic concurrency version hashes
 * to eliminate TOCTOU stale-preview overwrites.
 */
export class OpsDataStore {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string = ':memory:') {
    if (dbPath !== ':memory:') {
      mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.initSchema();
    this.seedIfEmpty();
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error('OpsDataStore SQLite connection is closed.');
    }
  }

  close(): void {
    if (!this.closed) {
      this.db.close();
      this.closed = true;
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        domain TEXT NOT NULL UNIQUE,
        plan_tier TEXT NOT NULL CHECK (plan_tier IN ('starter', 'growth', 'enterprise')),
        arr_usd REAL NOT NULL CHECK (arr_usd >= 0),
        account_owner TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS account_escalations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        severity TEXT NOT NULL CHECK (severity IN ('high', 'critical')),
        summary TEXT NOT NULL,
        logged_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tickets (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        subject TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'escalated', 'resolved')),
        priority TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'urgent')),
        assignee TEXT NOT NULL,
        sla_breach_minutes INTEGER NOT NULL,
        internal_notes_json TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS invoices (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        amount_usd REAL NOT NULL CHECK (amount_usd > 0),
        status TEXT NOT NULL CHECK (status IN ('paid', 'due', 'overdue')),
        days_past_due INTEGER NOT NULL CHECK (days_past_due >= 0)
      );

      CREATE INDEX IF NOT EXISTS idx_tickets_account_id ON tickets(account_id);
      CREATE INDEX IF NOT EXISTS idx_tickets_sla ON tickets(status, sla_breach_minutes);
      CREATE INDEX IF NOT EXISTS idx_invoices_account_status ON invoices(account_id, status);
      CREATE INDEX IF NOT EXISTS idx_escalations_account ON account_escalations(account_id);
    `);
  }

  private seedIfEmpty(): void {
    const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM accounts').get() as { count: number };
    if (countRow.count > 0) return;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const insertAccount = this.db.prepare(`
        INSERT INTO accounts (id, name, domain, plan_tier, arr_usd, account_owner, version, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `);
      insertAccount.run(
        'ACC-101',
        'Northstar Freight Ops',
        'northstarfreight.com',
        'enterprise',
        48000,
        'liam-ae',
        1,
        '2026-12-06T08:00:00.000Z',
      );
      insertAccount.run(
        'ACC-102',
        'Apex Build Partners',
        'apexbuild.io',
        'growth',
        14400,
        'nina-ae',
        1,
        '2026-12-06T08:00:00.000Z',
      );

      const insertTicket = this.db.prepare(`
        INSERT INTO tickets (
          id, account_id, subject, status, priority, assignee,
          sla_breach_minutes, internal_notes_json, version, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      insertTicket.run(
        'TCK-401',
        'ACC-101',
        'Webhook sync failing 502 on ERP order export',
        'open',
        'urgent',
        'tier1-queue',
        -15,
        JSON.stringify(['Customer reported missing order webhooks since 08:15 UTC.']),
        1,
        '2026-12-06T09:00:00.000Z',
      );
      insertTicket.run(
        'TCK-402',
        'ACC-102',
        'Need additional HubSpot custom field mapping',
        'in_progress',
        'medium',
        'maya-ops',
        180,
        JSON.stringify(['Assigned to onboarding specialist.']),
        1,
        '2026-12-06T11:30:00.000Z',
      );
      insertTicket.run(
        'TCK-403',
        'ACC-101',
        'Invoice export CSV shows rounding mismatch',
        'open',
        'high',
        'tier1-queue',
        12,
        JSON.stringify([]),
        1,
        '2026-12-06T12:10:00.000Z',
      );

      const insertInvoice = this.db.prepare(`
        INSERT INTO invoices (id, account_id, amount_usd, status, days_past_due)
        VALUES (?, ?, ?, ?, ?)
      `);
      insertInvoice.run('INV-901', 'ACC-101', 4000, 'overdue', 14);
      insertInvoice.run('INV-902', 'ACC-102', 1200, 'paid', 0);

      this.db.exec('COMMIT;');
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  private mapTicketRow(row: TicketRow): Ticket {
    const parsedNotes = JSON.parse(row.internal_notes_json) as string[];
    return {
      id: row.id,
      accountId: row.account_id,
      subject: row.subject,
      status: row.status,
      priority: row.priority,
      assignee: row.assignee,
      slaBreachMinutes: row.sla_breach_minutes,
      internalNotes: [...parsedNotes],
      version: row.version,
      updatedAt: row.updated_at,
    };
  }

  private mapAccountRow(row: AccountRow): CrmAccount {
    const escRows = this.db
      .prepare(
        'SELECT severity, summary, logged_at FROM account_escalations WHERE account_id = ? ORDER BY id ASC',
      )
      .all(row.id) as unknown as EscalationRow[];

    const escalationFlags: EscalationFlag[] = escRows.map((e) => ({
      severity: e.severity,
      summary: e.summary,
      loggedAt: e.logged_at,
    }));

    return {
      id: row.id,
      name: row.name,
      domain: row.domain,
      planTier: row.plan_tier,
      arrUsd: row.arr_usd,
      accountOwner: row.account_owner,
      escalationFlags,
      version: row.version,
      updatedAt: row.updated_at,
    };
  }

  private mapInvoiceRow(row: InvoiceRow): InvoiceRecord {
    return {
      id: row.id,
      accountId: row.account_id,
      amountUsd: row.amount_usd,
      status: row.status,
      daysPastDue: row.days_past_due,
    };
  }

  searchTickets(filters: {
    status?: TicketStatus;
    priority?: TicketPriority;
    query?: string;
    limit: number;
  }): Ticket[] {
    this.assertOpen();
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters.status) {
      clauses.push('status = ?');
      params.push(filters.status);
    }
    if (filters.priority) {
      clauses.push('priority = ?');
      params.push(filters.priority);
    }
    if (filters.query) {
      clauses.push('(LOWER(subject) LIKE ? ESCAPE \'\\\' OR LOWER(id) LIKE ? ESCAPE \'\\\')');
      const escaped = filters.query.toLowerCase().replace(/[\\%_]/g, '\\$&');
      const pattern = `%${escaped}%`;
      params.push(pattern, pattern);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const sql = `
      SELECT id, account_id, subject, status, priority, assignee,
             sla_breach_minutes, internal_notes_json, version, updated_at
      FROM tickets
      ${where}
      ORDER BY sla_breach_minutes ASC, id ASC
      LIMIT ?
    `;
    params.push(filters.limit);

    const rows = this.db.prepare(sql).all(...params) as unknown as TicketRow[];
    return rows.map((row) => this.mapTicketRow(row));
  }

  lookupAccount(params: { accountId?: string; domain?: string }): CrmAccount | null {
    this.assertOpen();
    if (params.accountId) {
      const row = this.db
        .prepare(
          'SELECT id, name, domain, plan_tier, arr_usd, account_owner, version, updated_at FROM accounts WHERE id = ?',
        )
        .get(params.accountId) as unknown as AccountRow | undefined;
      return row ? this.mapAccountRow(row) : null;
    }
    if (params.domain) {
      const row = this.db
        .prepare(
          'SELECT id, name, domain, plan_tier, arr_usd, account_owner, version, updated_at FROM accounts WHERE LOWER(domain) = LOWER(?)',
        )
        .get(params.domain) as unknown as AccountRow | undefined;
      return row ? this.mapAccountRow(row) : null;
    }
    return null;
  }

  runAllowlistedQuery(
    queryName: AllowlistedQueryName,
    accountId?: string,
    limit: number = 25,
  ): Array<InvoiceRecord | Ticket | AccountHealthSummary> {
    this.assertOpen();
    if (queryName === 'overdue_invoices') {
      const sql = accountId
        ? `
          SELECT id, account_id, amount_usd, status, days_past_due
          FROM invoices
          WHERE status = 'overdue' AND account_id = ?
          ORDER BY days_past_due DESC, id ASC
          LIMIT ?
        `
        : `
          SELECT id, account_id, amount_usd, status, days_past_due
          FROM invoices
          WHERE status = 'overdue'
          ORDER BY days_past_due DESC, id ASC
          LIMIT ?
        `;
      const rows = (
        accountId ? this.db.prepare(sql).all(accountId, limit) : this.db.prepare(sql).all(limit)
      ) as unknown as InvoiceRow[];
      return rows.map((r) => this.mapInvoiceRow(r));
    }

    if (queryName === 'sla_at_risk_tickets') {
      const sql = accountId
        ? `
          SELECT id, account_id, subject, status, priority, assignee,
                 sla_breach_minutes, internal_notes_json, version, updated_at
          FROM tickets
          WHERE status != 'resolved' AND sla_breach_minutes <= 30 AND account_id = ?
          ORDER BY sla_breach_minutes ASC, id ASC
          LIMIT ?
        `
        : `
          SELECT id, account_id, subject, status, priority, assignee,
                 sla_breach_minutes, internal_notes_json, version, updated_at
          FROM tickets
          WHERE status != 'resolved' AND sla_breach_minutes <= 30
          ORDER BY sla_breach_minutes ASC, id ASC
          LIMIT ?
        `;
      const rows = (
        accountId ? this.db.prepare(sql).all(accountId, limit) : this.db.prepare(sql).all(limit)
      ) as unknown as TicketRow[];
      return rows.map((r) => this.mapTicketRow(r));
    }

    const sql = accountId
      ? `
        SELECT
          a.id AS account_id,
          a.name AS name,
          a.arr_usd AS arr_usd,
          (SELECT COUNT(*) FROM tickets t WHERE t.account_id = a.id AND t.status != 'resolved') AS open_tickets,
          (SELECT COUNT(*) FROM invoices i WHERE i.account_id = a.id AND i.status = 'overdue') AS overdue_invoices,
          (SELECT COUNT(*) FROM account_escalations e WHERE e.account_id = a.id) AS escalation_count
        FROM accounts a
        WHERE a.id = ?
        ORDER BY a.arr_usd DESC, a.id ASC
        LIMIT ?
      `
      : `
        SELECT
          a.id AS account_id,
          a.name AS name,
          a.arr_usd AS arr_usd,
          (SELECT COUNT(*) FROM tickets t WHERE t.account_id = a.id AND t.status != 'resolved') AS open_tickets,
          (SELECT COUNT(*) FROM invoices i WHERE i.account_id = a.id AND i.status = 'overdue') AS overdue_invoices,
          (SELECT COUNT(*) FROM account_escalations e WHERE e.account_id = a.id) AS escalation_count
        FROM accounts a
        ORDER BY a.arr_usd DESC, a.id ASC
        LIMIT ?
      `;

    const rows = (
      accountId ? this.db.prepare(sql).all(accountId, limit) : this.db.prepare(sql).all(limit)
    ) as unknown as Array<{
      account_id: string;
      name: string;
      arr_usd: number;
      open_tickets: number;
      overdue_invoices: number;
      escalation_count: number;
    }>;

    return rows.map((row) => ({
      accountId: row.account_id,
      name: row.name,
      arrUsd: row.arr_usd,
      openTickets: row.open_tickets,
      overdueInvoices: row.overdue_invoices,
      escalationCount: row.escalation_count,
    }));
  }

  getTicket(ticketId: string): Ticket | null {
    this.assertOpen();
    const row = this.db
      .prepare(
        `
        SELECT id, account_id, subject, status, priority, assignee,
               sla_breach_minutes, internal_notes_json, version, updated_at
        FROM tickets
        WHERE id = ?
      `,
      )
      .get(ticketId) as unknown as TicketRow | undefined;
    return row ? this.mapTicketRow(row) : null;
  }

  getTicketStateHash(ticketId: string): string | null {
    const ticket = this.getTicket(ticketId);
    return ticket ? computeTicketStateHash(ticket) : null;
  }

  getAccountStateHash(accountId: string): string | null {
    const account = this.lookupAccount({ accountId });
    return account ? computeAccountStateHash(account) : null;
  }

  previewTicketUpdate(
    ticketId: string,
    newStatus: TicketStatus,
    assignee: string | undefined,
    internalNote: string,
  ): PreviewResult | null {
    const existing = this.getTicket(ticketId);
    if (!existing) return null;
    const stateVersionHash = computeTicketStateHash(existing);
    return {
      stateVersionHash,
      diff: {
        ticketId,
        before: {
          status: existing.status,
          assignee: existing.assignee,
          noteCount: existing.internalNotes.length,
          version: existing.version,
        },
        after: {
          status: newStatus,
          assignee: assignee ?? existing.assignee,
          noteCount: existing.internalNotes.length + 1,
          addedNote: internalNote,
          version: existing.version + 1,
        },
      },
    };
  }

  applyTicketUpdate(
    ticketId: string,
    newStatus: TicketStatus,
    assignee: string | undefined,
    internalNote: string,
    expectedStateHash?: string,
  ): Ticket {
    this.assertOpen();
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.getTicket(ticketId);
      if (!existing) {
        throw new Error(`Ticket "${ticketId}" not found`);
      }

      const currentHash = computeTicketStateHash(existing);
      if (expectedStateHash && currentHash !== expectedStateHash) {
        throw new StaleStateConflictError(ticketId, expectedStateHash, currentHash);
      }

      const updatedNotes = [...existing.internalNotes, internalNote];
      const nextAssignee = assignee ?? existing.assignee;
      const nextVersion = existing.version + 1;
      const nowIso = new Date().toISOString();

      const res = this.db
        .prepare(
          `
          UPDATE tickets
          SET status = ?, assignee = ?, internal_notes_json = ?, version = ?, updated_at = ?
          WHERE id = ? AND version = ?
        `,
        )
        .run(newStatus, nextAssignee, JSON.stringify(updatedNotes), nextVersion, nowIso, ticketId, existing.version);

      if (res.changes !== 1) {
        throw new StaleStateConflictError(ticketId, expectedStateHash ?? currentHash, 'concurrent_update');
      }

      this.db.exec('COMMIT;');
      const updated = this.getTicket(ticketId);
      if (!updated) {
        throw new Error(`Ticket "${ticketId}" disappeared after update`);
      }
      return updated;
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  previewAccountEscalation(
    accountId: string,
    severity: EscalationSeverity,
    summary: string,
  ): PreviewResult | null {
    const existing = this.lookupAccount({ accountId });
    if (!existing) return null;
    const stateVersionHash = computeAccountStateHash(existing);
    return {
      stateVersionHash,
      diff: {
        accountId,
        accountName: existing.name,
        before: {
          escalationCount: existing.escalationFlags.length,
          version: existing.version,
        },
        after: {
          escalationCount: existing.escalationFlags.length + 1,
          version: existing.version + 1,
          newFlag: { severity, summary },
        },
      },
    };
  }

  applyAccountEscalation(
    accountId: string,
    severity: EscalationSeverity,
    summary: string,
    expectedStateHash?: string,
  ): CrmAccount {
    this.assertOpen();
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.lookupAccount({ accountId });
      if (!existing) {
        throw new Error(`CRM account "${accountId}" not found`);
      }

      const currentHash = computeAccountStateHash(existing);
      if (expectedStateHash && currentHash !== expectedStateHash) {
        throw new StaleStateConflictError(accountId, expectedStateHash, currentHash);
      }

      const nowIso = new Date().toISOString();
      const nextVersion = existing.version + 1;

      this.db
        .prepare(
          `
          INSERT INTO account_escalations (account_id, severity, summary, logged_at)
          VALUES (?, ?, ?, ?)
        `,
        )
        .run(accountId, severity, summary, nowIso);

      const res = this.db
        .prepare('UPDATE accounts SET version = ?, updated_at = ? WHERE id = ? AND version = ?')
        .run(nextVersion, nowIso, accountId, existing.version);

      if (res.changes !== 1) {
        throw new StaleStateConflictError(accountId, expectedStateHash ?? currentHash, 'concurrent_update');
      }

      this.db.exec('COMMIT;');
      const updated = this.lookupAccount({ accountId });
      if (!updated) {
        throw new Error(`CRM account "${accountId}" disappeared after escalation`);
      }
      return updated;
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }
}
