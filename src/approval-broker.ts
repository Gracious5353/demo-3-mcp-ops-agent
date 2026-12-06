import { randomBytes } from 'node:crypto';
import { ConfirmationTokenService, type TokenVerifyCode } from './confirmation.js';

export type GuardedWriteToolName = 'tickets_update_status' | 'crm_log_escalation';

export type ProposalStatus = 'pending' | 'approved' | 'rejected' | 'executed' | 'expired';

export interface WriteProposal {
  proposalId: string;
  toolName: GuardedWriteToolName;
  actor: string;
  args: Record<string, unknown>;
  diff: Record<string, unknown>;
  stateVersionHash: string;
  createdAt: string;
  expiresAt: string;
  expiresAtMs: number;
  status: ProposalStatus;
  approvedBy?: string;
  approvedAt?: string;
  rejectedBy?: string;
  rejectionReason?: string;
}

/**
 * Public, non-secret preview returned to the untrusted LLM after `mode: "dry_run"`.
 * Intentionally omits any executable `confirmationToken`.
 */
export interface PublicWriteProposal {
  proposalId: string;
  toolName: GuardedWriteToolName;
  diff: Record<string, unknown>;
  stateVersionHash: string;
  expiresAt: string;
}

/**
 * Trusted grant minted EXCLUSIVELY by `approveProposal()` for an out-of-band operator
 * (e.g., Slack interactive button, admin dashboard, or MCP Host Elicitation UI).
 */
export interface OperatorApprovalGrant {
  proposalId: string;
  toolName: GuardedWriteToolName;
  args: Record<string, unknown>;
  diff: Record<string, unknown>;
  stateVersionHash: string;
  operatorId: string;
  expiresAt: string;
  confirmationToken: string;
}

export type ExecutionDenialCode =
  | 'missing_proposal_id'
  | 'unknown_proposal'
  | 'tool_mismatch'
  | 'operator_approval_required'
  | 'proposal_rejected'
  | 'proposal_expired'
  | 'proposal_already_executed'
  | 'stale_state_conflict'
  | TokenVerifyCode;

export type AuthorizationResult =
  | { authorized: true; operatorId: string; proposal: WriteProposal }
  | { authorized: false; code: ExecutionDenialCode; reason: string };

function cloneProposal(p: WriteProposal): WriteProposal {
  return structuredClone(p);
}

function stripTransportKeys(args: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k === 'mode' || k === 'confirmationToken' || k === 'proposalId') continue;
    if (v !== undefined) clean[k] = structuredClone(v);
  }
  return clean;
}

/**
 * Out-of-Band Operator Approval Boundary separating untrusted LLM dry-run proposals
 * from trusted human approval grants.
 *
 * Security invariant:
 * - `dry_run` calls `createProposal()` -> returns ONLY `{ proposalId, diff, stateVersionHash, expiresAt }`.
 * - No executable HMAC token is ever handed back to the LLM in tool output.
 * - Only a separate trusted operator channel invoking `approveProposal(proposalId, operatorId)`
 *   can mint a single-use, argument-bound, state-version-bound `confirmationToken`.
 */
export class OperatorApprovalBroker {
  private readonly proposals = new Map<string, WriteProposal>();
  private readonly maxProposals: number;

  constructor(
    private readonly tokens: ConfirmationTokenService,
    options?: { maxProposals?: number },
  ) {
    const max = options?.maxProposals ?? 1000;
    if (!Number.isInteger(max) || max < 1) {
      throw new RangeError(`maxProposals must be a positive integer, got ${String(max)}`);
    }
    this.maxProposals = max;
  }

  private sweepExpired(nowMs: number): void {
    for (const [id, proposal] of this.proposals.entries()) {
      if (nowMs > proposal.expiresAtMs && (proposal.status === 'pending' || proposal.status === 'approved')) {
        proposal.status = 'expired';
      }
      // Retain recently expired records until capacity requires eviction
      if (this.proposals.size > this.maxProposals && proposal.status !== 'pending') {
        this.proposals.delete(id);
      }
    }
  }

  createProposal(params: {
    toolName: GuardedWriteToolName;
    actor: string;
    args: Record<string, unknown>;
    diff: Record<string, unknown>;
    stateVersionHash: string;
    nowMs?: number;
  }): PublicWriteProposal {
    const nowMs = params.nowMs ?? Date.now();
    this.sweepExpired(nowMs);

    while (this.proposals.size >= this.maxProposals) {
      const oldestId = this.proposals.keys().next().value;
      if (oldestId === undefined) break;
      this.proposals.delete(oldestId);
    }

    const proposalId = `prop_${randomBytes(12).toString('hex')}`;
    const expiresAtMs = nowMs + this.tokens.defaultTtlMs;
    const proposal: WriteProposal = {
      proposalId,
      toolName: params.toolName,
      actor: params.actor,
      args: stripTransportKeys(params.args),
      diff: structuredClone(params.diff),
      stateVersionHash: params.stateVersionHash,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      status: 'pending',
    };
    this.proposals.set(proposalId, proposal);

    return {
      proposalId: proposal.proposalId,
      toolName: proposal.toolName,
      diff: structuredClone(proposal.diff),
      stateVersionHash: proposal.stateVersionHash,
      expiresAt: proposal.expiresAt,
    };
  }

  getProposal(proposalId: string, nowMs: number = Date.now()): WriteProposal | null {
    this.sweepExpired(nowMs);
    const proposal = this.proposals.get(proposalId);
    return proposal ? cloneProposal(proposal) : null;
  }

  listPendingProposals(nowMs: number = Date.now()): WriteProposal[] {
    this.sweepExpired(nowMs);
    return Array.from(this.proposals.values())
      .filter((p) => p.status === 'pending')
      .map(cloneProposal);
  }

  /**
   * Trusted out-of-band human operator action: reviews a pending proposal's diff
   * and mints the single-use HMAC confirmationToken bound to exact args + stateVersionHash.
   */
  approveProposal(proposalId: string, operatorId: string, nowMs: number = Date.now()): OperatorApprovalGrant {
    const normalizedOperator = operatorId.trim();
    if (!normalizedOperator || normalizedOperator.length < 2) {
      throw new Error('A valid non-empty human operatorId is required to approve a write proposal.');
    }

    this.sweepExpired(nowMs);
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal "${proposalId}" not found.`);
    }
    if (nowMs > proposal.expiresAtMs || proposal.status === 'expired') {
      proposal.status = 'expired';
      throw new Error(`Proposal "${proposalId}" has expired; stage a fresh dry_run.`);
    }
    if (proposal.status !== 'pending') {
      throw new Error(`Proposal "${proposalId}" cannot be approved in status "${proposal.status}".`);
    }

    proposal.status = 'approved';
    proposal.approvedBy = normalizedOperator;
    proposal.approvedAt = new Date(nowMs).toISOString();

    const { token, expiresAt } = this.tokens.issue(
      {
        toolName: proposal.toolName,
        proposalId: proposal.proposalId,
        operatorId: normalizedOperator,
        args: proposal.args,
        expectedStateHash: proposal.stateVersionHash,
      },
      nowMs,
    );
    proposal.expiresAtMs = Math.min(proposal.expiresAtMs, expiresAt);
    proposal.expiresAt = new Date(proposal.expiresAtMs).toISOString();

    return {
      proposalId: proposal.proposalId,
      toolName: proposal.toolName,
      args: structuredClone(proposal.args),
      diff: structuredClone(proposal.diff),
      stateVersionHash: proposal.stateVersionHash,
      operatorId: normalizedOperator,
      expiresAt: proposal.expiresAt,
      confirmationToken: token,
    };
  }

  rejectProposal(proposalId: string, operatorId: string, reason: string = 'Rejected by operator'): WriteProposal {
    const normalizedOperator = operatorId.trim();
    if (!normalizedOperator) {
      throw new Error('operatorId is required to reject a proposal.');
    }
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal "${proposalId}" not found.`);
    }
    if (proposal.status === 'executed') {
      throw new Error(`Proposal "${proposalId}" has already been executed.`);
    }
    proposal.status = 'rejected';
    proposal.rejectedBy = normalizedOperator;
    proposal.rejectionReason = reason;
    return cloneProposal(proposal);
  }

  /**
   * Authorizes and consumes an operator-approved execution request.
   * Rejects unapproved proposals, tampered arguments, forged/replayed/expired tokens,
   * and TOCTOU stale-state conflicts cleanly without burning tokens on invalid inputs.
   */
  authorizeExecution(params: {
    proposalId: string | undefined;
    toolName: GuardedWriteToolName;
    args: Record<string, unknown>;
    confirmationToken: string | undefined;
    currentStateHash: string;
    nowMs?: number;
  }): AuthorizationResult {
    const nowMs = params.nowMs ?? Date.now();
    this.sweepExpired(nowMs);

    if (!params.proposalId) {
      return {
        authorized: false,
        code: 'missing_proposal_id',
        reason: 'Missing proposalId. Run mode="dry_run" first and obtain out-of-band operator approval.',
      };
    }

    const proposal = this.proposals.get(params.proposalId);
    if (!proposal) {
      return {
        authorized: false,
        code: 'unknown_proposal',
        reason: `Unknown proposalId "${params.proposalId}". Proposals must be staged via dry_run first.`,
      };
    }

    if (proposal.toolName !== params.toolName) {
      return {
        authorized: false,
        code: 'tool_mismatch',
        reason: `Proposal "${params.proposalId}" belongs to tool "${proposal.toolName}", not "${params.toolName}".`,
      };
    }

    if (proposal.status === 'pending') {
      return {
        authorized: false,
        code: 'operator_approval_required',
        reason: `Proposal "${params.proposalId}" is awaiting out-of-band human operator approval. Autonomous execution is denied.`,
      };
    }

    if (proposal.status === 'rejected') {
      return {
        authorized: false,
        code: 'proposal_rejected',
        reason: `Proposal "${params.proposalId}" was rejected by ${proposal.rejectedBy ?? 'operator'}: ${proposal.rejectionReason ?? 'denied'}.`,
      };
    }

    if (proposal.status === 'expired' || nowMs > proposal.expiresAtMs) {
      proposal.status = 'expired';
      return {
        authorized: false,
        code: 'proposal_expired',
        reason: `Proposal "${params.proposalId}" expired; stage a fresh dry_run proposal.`,
      };
    }

    if (proposal.status === 'executed') {
      return {
        authorized: false,
        code: 'proposal_already_executed',
        reason: `Proposal "${params.proposalId}" was already executed (single-use).`,
      };
    }

    const operatorId = proposal.approvedBy;
    if (!operatorId) {
      return {
        authorized: false,
        code: 'operator_approval_required',
        reason: 'Proposal lacks recorded operator approval identity.',
      };
    }

    // Step 1: Verify HMAC authenticity against the proposal's approved snapshot FIRST
    // so forged or arg-tampered tokens are always denied with invalid_signature
    // without leaking whether underlying resource state drifted.
    const authCheck = this.tokens.verify(
      params.confirmationToken,
      {
        toolName: params.toolName,
        proposalId: proposal.proposalId,
        operatorId,
        args: params.args,
        expectedStateHash: proposal.stateVersionHash,
      },
      nowMs,
    );
    if (!authCheck.valid) {
      return { authorized: false, code: authCheck.code, reason: authCheck.reason };
    }

    // Step 2: TOCTOU optimistic concurrency guard against live resource state!
    if (params.currentStateHash !== proposal.stateVersionHash) {
      return {
        authorized: false,
        code: 'stale_state_conflict',
        reason: `Stale state conflict: resource state changed since dry_run preview (expected ${proposal.stateVersionHash.slice(0, 12)}, current ${params.currentStateHash.slice(0, 12)}). Re-run dry_run.`,
      };
    }

    // Step 3: Atomically verify & consume the single-use nonce bound to the live state hash.
    const consumed = this.tokens.verifyAndConsume(
      params.confirmationToken,
      {
        toolName: params.toolName,
        proposalId: proposal.proposalId,
        operatorId,
        args: params.args,
        expectedStateHash: params.currentStateHash,
      },
      nowMs,
    );
    if (!consumed.valid) {
      return { authorized: false, code: consumed.code, reason: consumed.reason };
    }

    proposal.status = 'executed';
    return {
      authorized: true,
      operatorId,
      proposal: cloneProposal(proposal),
    };
  }
}
