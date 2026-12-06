import { z } from 'zod';

export const TICKET_ID_REGEX = /^TCK-\d{1,8}$/;
export const ACCOUNT_ID_REGEX = /^ACC-\d{1,8}$/;
export const PROPOSAL_ID_REGEX = /^[a-zA-Z0-9_-]{6,64}$/;
export const DOMAIN_REGEX =
  /^(?=.{3,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

export const TicketStatusSchema = z.enum(['open', 'in_progress', 'escalated', 'resolved']);
export type TicketStatus = z.infer<typeof TicketStatusSchema>;

export const TicketPrioritySchema = z.enum(['low', 'medium', 'high', 'urgent']);
export type TicketPriority = z.infer<typeof TicketPrioritySchema>;

export const EscalationSeveritySchema = z.enum(['high', 'critical']);
export type EscalationSeverity = z.infer<typeof EscalationSeveritySchema>;

export const EscalationFlagSchema = z.strictObject({
  severity: EscalationSeveritySchema,
  summary: z.string(),
  loggedAt: z.string().datetime(),
});
export type EscalationFlag = z.infer<typeof EscalationFlagSchema>;

export const TicketSchema = z.strictObject({
  id: z.string().regex(TICKET_ID_REGEX),
  accountId: z.string().regex(ACCOUNT_ID_REGEX),
  subject: z.string(),
  status: TicketStatusSchema,
  priority: TicketPrioritySchema,
  assignee: z.string(),
  slaBreachMinutes: z.number().int(),
  internalNotes: z.array(z.string()),
  version: z.number().int().min(1),
  updatedAt: z.string().datetime(),
});
export type Ticket = z.infer<typeof TicketSchema>;

export const CrmAccountSchema = z.strictObject({
  id: z.string().regex(ACCOUNT_ID_REGEX),
  name: z.string(),
  domain: z.string(),
  planTier: z.enum(['starter', 'growth', 'enterprise']),
  arrUsd: z.number().nonnegative(),
  accountOwner: z.string(),
  escalationFlags: z.array(EscalationFlagSchema),
  version: z.number().int().min(1),
  updatedAt: z.string().datetime(),
});
export type CrmAccount = z.infer<typeof CrmAccountSchema>;

export const InvoiceRecordSchema = z.strictObject({
  id: z.string(),
  accountId: z.string().regex(ACCOUNT_ID_REGEX),
  amountUsd: z.number().positive(),
  status: z.enum(['paid', 'due', 'overdue']),
  daysPastDue: z.number().int().nonnegative(),
});
export type InvoiceRecord = z.infer<typeof InvoiceRecordSchema>;

export const AccountHealthSummarySchema = z.strictObject({
  accountId: z.string().regex(ACCOUNT_ID_REGEX),
  name: z.string(),
  arrUsd: z.number().nonnegative(),
  openTickets: z.number().int().nonnegative(),
  overdueInvoices: z.number().int().nonnegative(),
  escalationCount: z.number().int().nonnegative(),
});
export type AccountHealthSummary = z.infer<typeof AccountHealthSummarySchema>;

// --- Strict MCP Tool Input Schemas (additionalProperties: false) ---

export const TicketsSearchArgsSchema = z.strictObject({
  status: TicketStatusSchema.optional().describe('Filter by exact ticket status.'),
  priority: TicketPrioritySchema.optional().describe('Filter by exact ticket priority.'),
  query: z.string().trim().min(1).max(120).optional().describe('Case-insensitive substring match against subject or ID.'),
  limit: z.number().int().min(1).max(25).default(10).describe('Maximum tickets returned (1-25).'),
});
export type TicketsSearchArgs = z.infer<typeof TicketsSearchArgsSchema>;

export const CrmLookupAccountArgsSchema = z
  .strictObject({
    accountId: z
      .string()
      .trim()
      .regex(ACCOUNT_ID_REGEX, 'accountId must match ACC-<digits>')
      .optional()
      .describe('CRM account identifier (e.g. ACC-101).'),
    domain: z
      .string()
      .trim()
      .max(253)
      .regex(DOMAIN_REGEX, 'domain must be a valid hostname (e.g. northstarfreight.com)')
      .optional()
      .describe('Primary customer domain.'),
  })
  .refine((v) => Boolean(v.accountId || v.domain), {
    message: 'Provide either accountId or domain',
  });
export type CrmLookupAccountArgs = z.infer<typeof CrmLookupAccountArgsSchema>;

export const AllowlistedQueryNameSchema = z.enum([
  'overdue_invoices',
  'sla_at_risk_tickets',
  'account_health_summary',
]);
export type AllowlistedQueryName = z.infer<typeof AllowlistedQueryNameSchema>;

export const DbQueryReadonlyArgsSchema = z.strictObject({
  queryName: AllowlistedQueryNameSchema.describe('Allowlisted parameterized SQL query identifier.'),
  accountId: z
    .string()
    .trim()
    .regex(ACCOUNT_ID_REGEX, 'accountId must match ACC-<digits>')
    .optional()
    .describe('Optional account scope filter.'),
  limit: z.number().int().min(1).max(100).default(25).describe('Row cap enforced via SQL LIMIT (1-100).'),
});
export type DbQueryReadonlyArgs = z.infer<typeof DbQueryReadonlyArgsSchema>;

export const TicketsUpdateStatusArgsSchema = z.strictObject({
  ticketId: z
    .string()
    .trim()
    .regex(TICKET_ID_REGEX, 'ticketId must match TCK-<digits>')
    .describe('Target ticket identifier (e.g. TCK-401).'),
  newStatus: TicketStatusSchema.describe('Proposed target ticket status.'),
  assignee: z.string().trim().min(1).max(64).optional().describe('Optional new assignee handle.'),
  internalNote: z.string().trim().min(5).max(500).describe('Required internal triage note (5-500 chars).'),
  mode: z.enum(['dry_run', 'execute']).default('dry_run').describe('dry_run stages proposal; execute requires out-of-band operator approval.'),
  proposalId: z
    .string()
    .trim()
    .regex(PROPOSAL_ID_REGEX, 'Invalid proposalId format')
    .optional()
    .describe('Proposal ID returned by a prior dry_run call (required for execute).'),
  confirmationToken: z
    .string()
    .trim()
    .min(16)
    .max(512)
    .optional()
    .describe('Single-use HMAC token minted exclusively by the out-of-band OperatorApprovalBroker.'),
});
export type TicketsUpdateStatusArgs = z.infer<typeof TicketsUpdateStatusArgsSchema>;

export const CrmLogEscalationArgsSchema = z.strictObject({
  accountId: z
    .string()
    .trim()
    .regex(ACCOUNT_ID_REGEX, 'accountId must match ACC-<digits>')
    .describe('Target CRM account identifier (e.g. ACC-101).'),
  severity: EscalationSeveritySchema.describe('Escalation severity level.'),
  summary: z.string().trim().min(10).max(500).describe('Concise escalation summary (10-500 chars).'),
  mode: z.enum(['dry_run', 'execute']).default('dry_run').describe('dry_run stages proposal; execute requires out-of-band operator approval.'),
  proposalId: z
    .string()
    .trim()
    .regex(PROPOSAL_ID_REGEX, 'Invalid proposalId format')
    .optional()
    .describe('Proposal ID returned by a prior dry_run call (required for execute).'),
  confirmationToken: z
    .string()
    .trim()
    .min(16)
    .max(512)
    .optional()
    .describe('Single-use HMAC token minted exclusively by the out-of-band OperatorApprovalBroker.'),
});
export type CrmLogEscalationArgs = z.infer<typeof CrmLogEscalationArgsSchema>;

// --- MCP Tool Output Schemas (structuredContent validation & discovery) ---

export const TicketsSearchOutputSchema = z.object({
  count: z.number().int().nonnegative(),
  tickets: z.array(TicketSchema),
});

export const CrmLookupAccountOutputSchema = CrmAccountSchema;

export const DbQueryReadonlyOutputSchema = z.object({
  queryName: AllowlistedQueryNameSchema,
  rowCount: z.number().int().nonnegative(),
  limit: z.number().int().positive(),
  rows: z.array(z.union([InvoiceRecordSchema, TicketSchema, AccountHealthSummarySchema])),
});

export const GuardedWriteOutputSchema = z.object({
  status: z.enum(['awaiting_operator_approval', 'executed']),
  proposalId: z.string(),
  diff: z.record(z.string(), z.unknown()),
  stateVersionHash: z.string(),
  expiresAt: z.string().datetime().optional(),
  operatorId: z.string().optional(),
  instruction: z.string().optional(),
  result: z.union([TicketSchema, CrmAccountSchema]).optional(),
});
