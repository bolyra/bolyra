/**
 * Approval evidence: selection of approval/execution records for a time window
 * and offline verification of a record set.
 *
 * Builds only on the existing approval-to-execution primitive (approval.ts):
 * the same envelope validators, the same signature verification and the same
 * nine link checks. No new receipt schema, no bundle envelope, no new
 * cryptography.
 *
 * What a passing verification does NOT establish is stated in
 * EVIDENCE_VERIFICATION_STATEMENT and returned with every result.
 *
 * No function here logs, writes files or makes network calls.
 */

import { computeReceiptHash } from './chain';
import { verifyReceipt } from './sign';
import {
  LINK_VERIFICATION_STATEMENT,
  validateApprovalEnvelope,
  validateExecutionEnvelope,
  verifyApprovalExecutionLink,
} from './approval';
import type { ApprovalReceiptPayload, ExecutionReceiptPayload, LinkCheck } from './approval';
import type { SignedReceipt } from './types';

// ---------------------------------------------------------------------------
// Constants and types
// ---------------------------------------------------------------------------

/** Fixed text returned with every evidence verification result. */
export const EVIDENCE_VERIFICATION_STATEMENT =
  LINK_VERIFICATION_STATEMENT +
  ' This check covers only the records supplied and only signers the caller listed as trusted. ' +
  'The records are signed assertions by those signers. They do not show that a tool was actually dispatched, ' +
  'that a human reviewed the request, that the action took effect, or that the record set is complete.';

const APPROVAL_KIND = 'bolyra.approval';
const EXECUTION_KIND = 'bolyra.execution';
const RFC3339_MS_Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const MAX_DETAIL_CHARS = 160;

/** RFC 3339 UTC with exactly 3-digit milliseconds and a Z suffix; half-open [from, to). */
export interface EvidenceWindow {
  from: string;
  to: string;
}

export interface EvidenceSelection {
  /** The parsed input envelopes, unchanged, in input order. */
  receipts: unknown[];
  executionsInWindow: number;
  approvalsIncluded: number;
  /** Included approvals whose decidedAt is outside the window. */
  approvalsOutsideWindow: number;
  /** Entries carrying another payload.kind; not selected. */
  otherKinds: { index: number; kind: string }[];
}

/** Invalid window or a malformed entry in the input to selectApprovalEvidence. */
export class EvidenceInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EvidenceInputError';
  }
}

export type EvidenceFindingCode =
  | 'linked'
  | 'link_failed'
  | 'approval_missing'
  | 'receipt_invalid'
  | 'untrusted_signer'
  | 'once_reused'
  | 'duplicate_attempt'
  | 'no_executions'
  | 'unrecognized'
  | 'duplicate_record'
  | 'approval_unused'
  | 'approval_denied';

export type EvidenceFindingStatus = 'PASS' | 'FAIL' | 'INFO';

export interface EvidenceFinding {
  code: EvidenceFindingCode;
  status: EvidenceFindingStatus;
  subject: string;
  detail: string;
  checks?: LinkCheck[];
}

export interface EvidenceVerification {
  ok: boolean;
  findings: EvidenceFinding[];
  counts: Record<EvidenceFindingCode, number>;
  statement: string;
}

export interface VerifyApprovalEvidenceParams {
  /** Untrusted input; every entry is validated as unknown. */
  receipts: unknown[];
  /** Addresses the caller trusts to sign approvals. Required, non-empty. */
  trustedApprovalSigners: string[];
  /** Addresses the caller trusts to sign execution observations. Required, non-empty. */
  trustedExecutionSigners: string[];
}

const FINDING_STATUS: Record<EvidenceFindingCode, EvidenceFindingStatus> = {
  linked: 'PASS',
  link_failed: 'FAIL',
  approval_missing: 'FAIL',
  receipt_invalid: 'FAIL',
  untrusted_signer: 'FAIL',
  once_reused: 'FAIL',
  duplicate_attempt: 'FAIL',
  no_executions: 'FAIL',
  unrecognized: 'FAIL',
  duplicate_record: 'INFO',
  approval_unused: 'INFO',
  approval_denied: 'INFO',
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function parseRfc3339MsZ(value: unknown): number | undefined {
  if (typeof value !== 'string' || !RFC3339_MS_Z.test(value)) return undefined;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return undefined;
  if (new Date(ms).toISOString() !== value) return undefined;
  return ms;
}

function truncate(text: string): string {
  return text.length > MAX_DETAIL_CHARS ? text.slice(0, MAX_DETAIL_CHARS - 1) + '…' : text;
}

function isObjectLike(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Reads payload.kind from an untrusted entry without throwing. Returns
 * undefined when the entry is not an object carrying a string payload.kind.
 */
function readKind(entry: unknown): string | undefined {
  try {
    if (!isObjectLike(entry)) return undefined;
    const payload = entry.payload;
    if (!isObjectLike(payload)) return undefined;
    const kind = payload.kind;
    return typeof kind === 'string' ? kind : undefined;
  } catch {
    return undefined;
  }
}

/** One structured clone per entry, so later reads cannot observe a changing value. */
function cloneEntry(entry: unknown): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: structuredClone(entry) };
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

/**
 * Selects the execution observations dispatched inside the half-open window
 * [from, to) and every approval entry they reference by receipt hash, wherever
 * that approval sits in time. Envelopes are returned as the same objects.
 *
 * Throws EvidenceInputError on an invalid window or on a malformed entry: an
 * entry that is not an object with a string payload.kind, or an approval or
 * execution record that fails its envelope validator. Malformed recognized
 * records are never silently excluded. Entries of another kind are listed in
 * `otherKinds`. Signatures are not checked here; that is verification's job.
 */
export function selectApprovalEvidence(receipts: unknown[], window: EvidenceWindow): EvidenceSelection {
  if (!Array.isArray(receipts)) throw new EvidenceInputError('receipts must be an array');
  if (!isObjectLike(window)) throw new EvidenceInputError('window must be an object with from and to');
  const fromMs = parseRfc3339MsZ(window.from);
  const toMs = parseRfc3339MsZ(window.to);
  if (fromMs === undefined) throw new EvidenceInputError('window.from must be RFC 3339 UTC with milliseconds and a Z suffix');
  if (toMs === undefined) throw new EvidenceInputError('window.to must be RFC 3339 UTC with milliseconds and a Z suffix');
  if (fromMs >= toMs) throw new EvidenceInputError('window.from must be earlier than window.to');

  const otherKinds: { index: number; kind: string }[] = [];
  const approvalsByHash = new Map<string, { index: number; decidedAtMs: number }[]>();
  const executions: { index: number; approvalReceiptHash: string }[] = [];

  const handle = (entry: unknown, index: number): void => {
    const kind = readKind(entry);
    if (kind === undefined) {
      throw new EvidenceInputError(`entry ${index}: not a receipt object with a string payload.kind`);
    }
    if (kind === APPROVAL_KIND) {
      const a = validateApprovalEnvelope(entry);
      if (!a.ok) throw new EvidenceInputError(`entry ${index}: approval receipt ${a.code}: ${truncate(a.detail)}`);
      const hash = computeReceiptHash(a.receipt);
      const decidedAtMs = parseRfc3339MsZ(a.receipt.payload.approval.decidedAt) as number;
      const list = approvalsByHash.get(hash);
      if (list) list.push({ index, decidedAtMs });
      else approvalsByHash.set(hash, [{ index, decidedAtMs }]);
    } else if (kind === EXECUTION_KIND) {
      const e = validateExecutionEnvelope(entry);
      if (!e.ok) throw new EvidenceInputError(`entry ${index}: execution observation ${e.code}: ${truncate(e.detail)}`);
      computeReceiptHash(e.receipt); // an unhashable record is malformed; throws, and is reported with its index
      const dispatchedAtMs = parseRfc3339MsZ(e.receipt.payload.execution.dispatchedAt) as number;
      if (dispatchedAtMs >= fromMs && dispatchedAtMs < toMs) {
        executions.push({ index, approvalReceiptHash: e.receipt.payload.execution.approvalReceiptHash });
      }
    } else {
      otherKinds.push({ index, kind: truncate(kind) });
    }
  };
  receipts.forEach((entry, index) => {
    try {
      handle(entry, index);
    } catch (e) {
      if (e instanceof EvidenceInputError) throw e;
      // A record that passes the envelope check can still be unhashable (for example a negative-zero number).
      throw new EvidenceInputError(`entry ${index}: record could not be processed`);
    }
  });

  const selected = new Set<number>();
  const includedApprovals = new Map<number, number>(); // index -> decidedAtMs
  for (const execution of executions) {
    selected.add(execution.index);
    for (const approval of approvalsByHash.get(execution.approvalReceiptHash) ?? []) {
      selected.add(approval.index);
      includedApprovals.set(approval.index, approval.decidedAtMs);
    }
  }

  let approvalsOutsideWindow = 0;
  for (const decidedAtMs of includedApprovals.values()) {
    if (decidedAtMs < fromMs || decidedAtMs >= toMs) approvalsOutsideWindow += 1;
  }

  return {
    receipts: receipts.filter((_, index) => selected.has(index)),
    executionsInWindow: executions.length,
    approvalsIncluded: includedApprovals.size,
    approvalsOutsideWindow,
    otherKinds,
  };
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

interface ValidApproval {
  index: number;
  receipt: SignedReceipt<ApprovalReceiptPayload>;
  signer: string;
  /** Signature-independent identity: verified lowercase signer + payloadHash. */
  identity: string;
  receiptHash: string;
  duplicate: boolean;
}

interface ValidExecution {
  index: number;
  receipt: SignedReceipt<ExecutionReceiptPayload>;
  signer: string;
  /** Signature-independent identity: verified lowercase signer + payloadHash. */
  identity: string;
  duplicate: boolean;
}

function normalizeAllowlist(value: unknown, name: string): Set<string> {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError(`${name} must be a non-empty array of 0x-prefixed 20-byte addresses`);
  }
  const out = new Set<string>();
  for (const item of value) {
    if (typeof item !== 'string' || !ADDRESS_PATTERN.test(item.trim())) {
      throw new TypeError(`${name} must contain only 0x-prefixed 20-byte hex addresses`);
    }
    out.add(item.trim().toLowerCase());
  }
  return out;
}

function emptyCounts(): Record<EvidenceFindingCode, number> {
  return {
    linked: 0,
    link_failed: 0,
    approval_missing: 0,
    receipt_invalid: 0,
    untrusted_signer: 0,
    once_reused: 0,
    duplicate_attempt: 0,
    no_executions: 0,
    unrecognized: 0,
    duplicate_record: 0,
    approval_unused: 0,
    approval_denied: 0,
  };
}

/**
 * Verifies a set of approval receipts and execution observations offline.
 *
 * Every entry is validated before it is classified: envelope, then signer
 * trust, then signature. A record's claimed signer is only a lookup hint into
 * the caller's allowlist for its kind; the signature must then recover to that
 * allowlisted address. Each execution is linked to its approval by RECOMPUTED
 * receipt hash and checked with verifyApprovalExecutionLink.
 *
 * Counting uses signature-independent identities (verified signer +
 * payloadHash), because different valid signatures over the same payload give
 * different receipt hashes. A second record with an identity already seen is a
 * duplicate, never a second dispatch.
 *
 * `ok` requires at least one valid execution and zero FAIL findings.
 *
 * Throws TypeError only for the caller's own parameters (a non-array record
 * set, an empty or malformed allowlist). Never throws on record content.
 */
export function verifyApprovalEvidence(params: VerifyApprovalEvidenceParams): EvidenceVerification {
  if (!isObjectLike(params)) throw new TypeError('params must be an object');
  const input = params.receipts;
  if (!Array.isArray(input)) throw new TypeError('receipts must be an array');
  const trustedApproval = normalizeAllowlist(params.trustedApprovalSigners, 'trustedApprovalSigners');
  const trustedExecution = normalizeAllowlist(params.trustedExecutionSigners, 'trustedExecutionSigners');
  const entries = Array.from(input);

  const findings: EvidenceFinding[] = [];
  const counts = emptyCounts();
  const add = (code: EvidenceFindingCode, subject: string, detail: string, checks?: LinkCheck[]): void => {
    counts[code] += 1;
    const finding: EvidenceFinding = { code, status: FINDING_STATUS[code], subject, detail: truncate(detail) };
    if (checks !== undefined) finding.checks = checks;
    findings.push(finding);
  };

  // Pass 1 — validate and classify every entry.
  const approvals: ValidApproval[] = [];
  const executions: ValidExecution[] = [];
  /** Envelope-valid approvals that were rejected, by receipt hash, so a referencing execution can say why. */
  const rejectedApprovals = new Map<string, string>();
  const seenApprovalIdentities = new Set<string>();
  const seenObservationIdentities = new Set<string>();

  const classify = (raw: unknown, index: number): void => {
    const cloned = cloneEntry(raw);
    const kind = cloned.ok ? readKind(cloned.value) : undefined;
    if (!cloned.ok || (kind !== APPROVAL_KIND && kind !== EXECUTION_KIND)) {
      add('unrecognized', `entry ${index}`, 'not an approval receipt or an execution observation');
      return;
    }

    if (kind === APPROVAL_KIND) {
      const a = validateApprovalEnvelope(cloned.value);
      if (!a.ok) {
        add('receipt_invalid', `entry ${index} (approval)`, `${a.code}: ${a.detail}`);
        return;
      }
      const receipt = a.receipt;
      const subject = `entry ${index} (approval ${receipt.id})`;
      const signer = receipt.signature.signer.toLowerCase();
      const receiptHash = computeReceiptHash(receipt);
      if (!trustedApproval.has(signer)) {
        rejectedApprovals.set(receiptHash, `claimed signer ${signer} is not a trusted approval signer`);
        add('untrusted_signer', subject, `claimed signer ${signer} is not in trustedApprovalSigners`);
        return;
      }
      if (!verifyReceipt(receipt, signer)) {
        rejectedApprovals.set(receiptHash, 'its signature does not verify for the claimed signer');
        add('receipt_invalid', subject, `signature does not verify for claimed signer ${signer}`);
        return;
      }
      const identity = `${signer}:${receipt.signature.payloadHash}`;
      const duplicate = seenApprovalIdentities.has(identity);
      seenApprovalIdentities.add(identity);
      approvals.push({ index, receipt, signer, identity, receiptHash, duplicate });
      if (duplicate) add('duplicate_record', subject, 'an approval with the same signer and payload was already seen; counted once');
      return;
    }

    const e = validateExecutionEnvelope(cloned.value);
    if (!e.ok) {
      add('receipt_invalid', `entry ${index} (execution)`, `${e.code}: ${e.detail}`);
      return;
    }
    const receipt = e.receipt;
    const subject = `entry ${index} (execution ${receipt.id})`;
    const signer = receipt.signature.signer.toLowerCase();
    if (!trustedExecution.has(signer)) {
      add('untrusted_signer', subject, `claimed signer ${signer} is not in trustedExecutionSigners`);
      return;
    }
    if (!verifyReceipt(receipt, signer)) {
      add('receipt_invalid', subject, `signature does not verify for claimed signer ${signer}`);
      return;
    }
    const identity = `${signer}:${receipt.signature.payloadHash}`;
    const duplicate = seenObservationIdentities.has(identity);
    seenObservationIdentities.add(identity);
    executions.push({ index, receipt, signer, identity, duplicate });
  };
  entries.forEach((raw, index) => {
    try {
      classify(raw, index);
    } catch {
      // Never throw on record content: a record that passes the envelope check can still be unhashable.
      add('receipt_invalid', `entry ${index}`, 'record could not be processed (it could not be hashed or read)');
    }
  });

  // Approval index for linkage only: receipt hash -> first valid entry with that hash.
  const approvalByHash = new Map<string, ValidApproval>();
  for (const approval of approvals) {
    if (!approvalByHash.has(approval.receiptHash)) approvalByHash.set(approval.receiptHash, approval);
  }

  // Pass 2 — link every valid execution; count only distinct observations.
  /** approval identity -> distinct observation identities that reference it. */
  const observationsByApproval = new Map<string, ValidExecution[]>();
  const referencedApprovalIdentities = new Set<string>();

  for (const execution of executions) {
    const subject = `entry ${execution.index} (execution ${execution.receipt.id})`;
    const fields = execution.receipt.payload.execution;
    const approval = approvalByHash.get(fields.approvalReceiptHash);
    if (!approval) {
      const rejected = rejectedApprovals.get(fields.approvalReceiptHash);
      if (rejected !== undefined) {
        add('link_failed', subject, `the referenced approval is present but was rejected: ${rejected}`);
      } else {
        add('approval_missing', subject, `no approval with receipt hash ${fields.approvalReceiptHash} is in the set`);
      }
      continue;
    }
    referencedApprovalIdentities.add(approval.identity);

    const link = verifyApprovalExecutionLink({
      approval: approval.receipt,
      observation: execution.receipt,
      expectedApprovalSigner: approval.signer,
      expectedExecutionSigner: execution.signer,
    });
    if (!link.ok) {
      const failed = link.checks.filter((c) => c.status === 'FAIL').map((c) => c.id).join(', ');
      add('link_failed', subject, `link checks failed: ${failed}`, link.checks);
      continue;
    }
    if (execution.duplicate) {
      add('duplicate_record', subject, 'an observation with the same signer and payload was already seen; counted once');
      continue;
    }
    add('linked', subject, `linked to approval ${approval.receipt.id} (entry ${approval.index})`, link.checks);
    const list = observationsByApproval.get(approval.identity);
    if (list) list.push(execution);
    else observationsByApproval.set(approval.identity, [execution]);
  }

  // Pass 3 — reuse and duplicate attempts, by signature-independent identity.
  const primaryApprovals = approvals.filter((a) => !a.duplicate);
  for (const approval of primaryApprovals) {
    const observations = observationsByApproval.get(approval.identity) ?? [];
    const subject = `approval ${approval.receipt.id} (entry ${approval.index})`;
    if (approval.receipt.payload.approval.validity.kind === 'once' && observations.length > 1) {
      const ids = observations.map((o) => `${o.receipt.id} (entry ${o.index})`).join(', ');
      add('once_reused', subject, `single-use approval has ${observations.length} distinct observations: ${ids}`);
    }
    const byAttempt = new Map<string, ValidExecution[]>();
    for (const o of observations) {
      const attemptId = o.receipt.payload.execution.attemptId;
      const list = byAttempt.get(attemptId);
      if (list) list.push(o);
      else byAttempt.set(attemptId, [o]);
    }
    for (const [attemptId, list] of byAttempt) {
      if (list.length > 1) {
        const ids = list.map((o) => `${o.receipt.id} (entry ${o.index})`).join(', ');
        add('duplicate_attempt', subject, `attemptId ${JSON.stringify(attemptId)} appears on ${list.length} distinct observations: ${ids}`);
      }
    }
  }

  // Pass 4 — informational: valid, trusted approvals nothing references.
  for (const approval of primaryApprovals) {
    if (referencedApprovalIdentities.has(approval.identity)) continue;
    const subject = `entry ${approval.index} (approval ${approval.receipt.id})`;
    if (approval.receipt.payload.approval.decision === 'denied') {
      add('approval_denied', subject, 'denied approval; no execution references it');
    } else {
      add('approval_unused', subject, 'approved approval with no execution in the set');
    }
  }

  const distinctExecutions = executions.filter((e) => !e.duplicate).length;
  if (distinctExecutions === 0) {
    add('no_executions', 'record set', 'the set contains no valid execution observation from a trusted signer');
  }

  return {
    ok: distinctExecutions > 0 && findings.every((f) => f.status !== 'FAIL'),
    findings,
    counts,
    statement: EVIDENCE_VERIFICATION_STATEMENT,
  };
}
