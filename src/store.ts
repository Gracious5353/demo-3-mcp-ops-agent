import type { CrmAccount, InvoiceRecord, Ticket, TicketPriority, TicketStatus } from './schemas.js';

/**
 * Seeded operational data store representing live tickets, CRM accounts, and billing records.
 */
export class OpsDataStore {
  private readonly tickets: Map<string, Ticket>;
  private readonly accounts: Map<string, CrmAccount>;
  private readonly invoices: InvoiceRecord[];

  constructor() {
    this.tickets = new Map<string, Ticket>([
      [
        'TCK-401',
        {
          id: 'TCK-401',
          accountId: 'ACC-101',
          subject: 'Webhook sync failing 502 on ERP order export',
          status: 'open',
          priority: 'urgent',
          assignee: 'tier1-queue',
          slaBreachMinutes: -15,
          internalNotes: ['Customer reported missing order webhooks since 08:15 UTC.'],
          updatedAt: '2026-12-06T09:00:00.000Z',
        },
      ],
      [
        'TCK-402',
        {
          id: 'TCK-402',
          accountId: 'ACC-102',
          subject: 'Need additional HubSpot custom field mapping',
          status: 'in_progress',
          priority: 'medium',
          assignee: 'maya-ops',
          slaBreachMinutes: 180,
          internalNotes: ['Assigned to onboarding specialist.'],
          updatedAt: '2026-12-06T11:30:00.000Z',
        },
      ],
      [
        'TCK-403',
        {
          id: 'TCK-403',
          accountId: 'ACC-101',
          subject: 'Invoice export CSV shows rounding mismatch',
          status: 'open',
          priority: 'high',
          assignee: 'tier1-queue',
          slaBreachMinutes: 12,
          internalNotes: [],
          updatedAt: '2026-12-06T12:10:00.000Z',
        },
      ],
    ]);

    this.accounts = new Map<string, CrmAccount>([
      [
        'ACC-101',
        {
          id: 'ACC-101',
          name: 'Northstar Freight Ops',
          domain: 'northstarfreight.com',
          planTier: 'enterprise',
          arrUsd: 48000,
          accountOwner: 'liam-ae',
          escalationFlags: [],
        },
      ],
      [
        'ACC-102',
        {
          id: 'ACC-102',
          name: 'Apex Build Partners',
          domain: 'apexbuild.io',
          planTier: 'growth',
          arrUsd: 14400,
          accountOwner: 'nina-ae',
          escalationFlags: [],
        },
      ],
    ]);

    this.invoices = [
      { id: 'INV-901', accountId: 'ACC-101', amountUsd: 4000, status: 'overdue', daysPastDue: 14 },
      { id: 'INV-902', accountId: 'ACC-102', amountUsd: 1200, status: 'paid', daysPastDue: 0 },
    ];
  }

  searchTickets(filters: {
    status?: TicketStatus;
    priority?: TicketPriority;
    query?: string;
    limit: number;
  }): Ticket[] {
    const q = filters.query?.toLowerCase();
    return Array.from(this.tickets.values())
      .filter((t) => (!filters.status || t.status === filters.status))
      .filter((t) => (!filters.priority || t.priority === filters.priority))
      .filter((t) => (!q || t.subject.toLowerCase().includes(q) || t.id.toLowerCase().includes(q)))
      .slice(0, filters.limit);
  }

  lookupAccount(params: { accountId?: string; domain?: string }): CrmAccount | null {
    if (params.accountId) {
      return this.accounts.get(params.accountId) ?? null;
    }
    if (params.domain) {
      const normalized = params.domain.toLowerCase();
      return Array.from(this.accounts.values()).find((a) => a.domain.toLowerCase() === normalized) ?? null;
    }
    return null;
  }

  runAllowlistedQuery(
    queryName: 'overdue_invoices' | 'sla_at_risk_tickets' | 'account_health_summary',
    accountId?: string,
  ): unknown {
    if (queryName === 'overdue_invoices') {
      return this.invoices.filter(
        (inv) => inv.status === 'overdue' && (!accountId || inv.accountId === accountId),
      );
    }
    if (queryName === 'sla_at_risk_tickets') {
      return Array.from(this.tickets.values()).filter(
        (t) => t.status !== 'resolved' && t.slaBreachMinutes <= 30 && (!accountId || t.accountId === accountId),
      );
    }
    const targetAccounts = accountId
      ? [this.accounts.get(accountId)].filter((a): a is CrmAccount => Boolean(a))
      : Array.from(this.accounts.values());

    return targetAccounts.map((acc) => ({
      accountId: acc.id,
      name: acc.name,
      arrUsd: acc.arrUsd,
      openTickets: Array.from(this.tickets.values()).filter(
        (t) => t.accountId === acc.id && t.status !== 'resolved',
      ).length,
      overdueInvoices: this.invoices.filter(
        (i) => i.accountId === acc.id && i.status === 'overdue',
      ).length,
      escalationCount: acc.escalationFlags.length,
    }));
  }

  getTicket(ticketId: string): Ticket | null {
    return this.tickets.get(ticketId) ?? null;
  }

  previewTicketUpdate(
    ticketId: string,
    newStatus: TicketStatus,
    assignee: string | undefined,
    internalNote: string,
  ): Record<string, unknown> | null {
    const existing = this.tickets.get(ticketId);
    if (!existing) return null;
    return {
      ticketId,
      before: { status: existing.status, assignee: existing.assignee, noteCount: existing.internalNotes.length },
      after: {
        status: newStatus,
        assignee: assignee ?? existing.assignee,
        addedNote: internalNote,
      },
    };
  }

  applyTicketUpdate(
    ticketId: string,
    newStatus: TicketStatus,
    assignee: string | undefined,
    internalNote: string,
  ): Ticket {
    const existing = this.tickets.get(ticketId);
    if (!existing) {
      throw new Error(`Ticket "${ticketId}" not found`);
    }
    const updated: Ticket = {
      ...existing,
      status: newStatus,
      assignee: assignee ?? existing.assignee,
      internalNotes: [...existing.internalNotes, internalNote],
      updatedAt: new Date().toISOString(),
    };
    this.tickets.set(ticketId, updated);
    return updated;
  }

  previewAccountEscalation(
    accountId: string,
    severity: 'high' | 'critical',
    summary: string,
  ): Record<string, unknown> | null {
    const existing = this.accounts.get(accountId);
    if (!existing) return null;
    return {
      accountId,
      accountName: existing.name,
      beforeEscalationCount: existing.escalationFlags.length,
      afterEscalationCount: existing.escalationFlags.length + 1,
      newFlag: { severity, summary },
    };
  }

  applyAccountEscalation(
    accountId: string,
    severity: 'high' | 'critical',
    summary: string,
  ): CrmAccount {
    const existing = this.accounts.get(accountId);
    if (!existing) {
      throw new Error(`CRM account "${accountId}" not found`);
    }
    const updated: CrmAccount = {
      ...existing,
      escalationFlags: [
        ...existing.escalationFlags,
        { severity, summary, loggedAt: new Date().toISOString() },
      ],
    };
    this.accounts.set(accountId, updated);
    return updated;
  }
}
