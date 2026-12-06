import { z } from 'zod';

export const TicketStatusSchema = z.enum(['open', 'in_progress', 'escalated', 'resolved']);
export type TicketStatus = z.infer<typeof TicketStatusSchema>;

export const TicketPrioritySchema = z.enum(['low', 'medium', 'high', 'urgent']);
export type TicketPriority = z.infer<typeof TicketPrioritySchema>;

export const TicketSchema = z.object({
  id: z.string(),
  accountId: z.string(),
  subject: z.string(),
  status: TicketStatusSchema,
  priority: TicketPrioritySchema,
  assignee: z.string(),
  slaBreachMinutes: z.number().int(),
  internalNotes: z.array(z.string()),
  updatedAt: z.string().datetime(),
});
export type Ticket = z.infer<typeof TicketSchema>;

export const CrmAccountSchema = z.object({
  id: z.string(),
  name: z.string(),
  domain: z.string(),
  planTier: z.enum(['starter', 'growth', 'enterprise']),
  arrUsd: z.number().nonnegative(),
  accountOwner: z.string(),
  escalationFlags: z.array(
    z.object({
      severity: z.enum(['high', 'critical']),
      summary: z.string(),
      loggedAt: z.string().datetime(),
    }),
  ),
});
export type CrmAccount = z.infer<typeof CrmAccountSchema>;

export const InvoiceRecordSchema = z.object({
  id: z.string(),
  accountId: z.string(),
  amountUsd: z.number().positive(),
  status: z.enum(['paid', 'due', 'overdue']),
  daysPastDue: z.number().int().nonnegative(),
});
export type InvoiceRecord = z.infer<typeof InvoiceRecordSchema>;

export const TicketsSearchArgsSchema = z.object({
  status: TicketStatusSchema.optional(),
  priority: TicketPrioritySchema.optional(),
  query: z.string().trim().max(120).optional(),
  limit: z.number().int().min(1).max(25).default(10),
});

export const CrmLookupAccountArgsSchema = z
  .object({
    accountId: z.string().trim().min(1).optional(),
    domain: z.string().trim().min(1).optional(),
  })
  .refine((v) => Boolean(v.accountId || v.domain), {
    message: 'Provide either accountId or domain',
  });

export const DbQueryReadonlyArgsSchema = z.object({
  queryName: z.enum(['overdue_invoices', 'sla_at_risk_tickets', 'account_health_summary']),
  accountId: z.string().trim().min(1).optional(),
});

export const TicketsUpdateStatusArgsSchema = z.object({
  ticketId: z.string().trim().min(1),
  newStatus: TicketStatusSchema,
  assignee: z.string().trim().min(1).optional(),
  internalNote: z.string().trim().min(5).max(500),
  mode: z.enum(['dry_run', 'execute']).default('dry_run'),
  confirmationToken: z.string().trim().min(16).optional(),
});

export const CrmLogEscalationArgsSchema = z.object({
  accountId: z.string().trim().min(1),
  severity: z.enum(['high', 'critical']),
  summary: z.string().trim().min(10).max(500),
  mode: z.enum(['dry_run', 'execute']).default('dry_run'),
  confirmationToken: z.string().trim().min(16).optional(),
});
