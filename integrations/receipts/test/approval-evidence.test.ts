import {
  EVIDENCE_VERIFICATION_STATEMENT,
  EvidenceInputError,
  LINK_VERIFICATION_STATEMENT,
  computeReceiptHash,
  createApprovalReceipt,
  executeApproved,
  selectApprovalEvidence,
  signReceipt,
  verifyApprovalEvidence,
  verifyReceipt,
  type ApprovalReceiptPayload,
  type ApprovalValidity,
  type EvidenceFindingCode,
  type EvidenceVerification,
  type ExecutionReceiptPayload,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '../src';

// SYNTHETIC keys only. Nothing here is a real approver, executor or credential.
const key = (byte: string): string => '0x' + byte.repeat(32);
const APPROVER_A: ReceiptSignerConfig = { issuer: 'approvals-a.synthetic.example', keyId: 'approver-a', privateKey: key('01') };
const APPROVER_B: ReceiptSignerConfig = { issuer: 'approvals-b.synthetic.example', keyId: 'approver-b', privateKey: key('03') };
const EXECUTOR_A: ReceiptSignerConfig = { issuer: 'executor-a.synthetic.example', keyId: 'executor-a', privateKey: key('02') };
const EXECUTOR_B: ReceiptSignerConfig = { issuer: 'executor-b.synthetic.example', keyId: 'executor-b', privateKey: key('04') };
const STRANGER: ReceiptSignerConfig = { issuer: 'stranger.synthetic.example', keyId: 'stranger', privateKey: key('05') };

const ARGS = JSON.stringify({ table: 'orders', ids: ['o-1', 'o-2'] });
const T0 = Date.parse('2026-12-01T10:00:00.000Z');
const iso = (ms: number): string => new Date(ms).toISOString();

type Approval = SignedReceipt<ApprovalReceiptPayload>;
type Observation = SignedReceipt<ExecutionReceiptPayload>;

interface PairOptions {
  op: string;
  attempt?: string;
  approver?: ReceiptSignerConfig;
  executor?: ReceiptSignerConfig;
  validity?: ApprovalValidity;
  decidedAtMs?: number;
  dispatchedAtMs?: number;
}

function makeApproval(o: PairOptions & { decision?: 'approved' | 'denied' }): Approval {
  const decidedAtMs = o.decidedAtMs ?? T0;
  return createApprovalReceipt(
    {
      issuedAt: Math.floor(decidedAtMs / 1000),
      binding: { requester: 'agent:ops', audience: 'mcp://records.synthetic.example', tool: 'delete_records', operationId: o.op },
      approval: {
        approver: 'Synthetic Approver',
        source: 'synthetic:queue',
        decision: o.decision ?? 'approved',
        decidedAt: iso(decidedAtMs),
        validity: o.validity ?? { kind: 'once' },
      },
      argumentsJson: ARGS,
    },
    o.approver ?? APPROVER_A,
  );
}

async function observe(approval: Approval, o: PairOptions): Promise<Observation> {
  const dispatchedAtMs = o.dispatchedAtMs ?? (o.decidedAtMs ?? T0) + 30_000;
  const result = await executeApproved(
    {
      receipt: approval,
      expectedSigner: approval.signature.signer,
      context: {
        requester: approval.payload.binding.requester,
        audience: approval.payload.binding.audience,
        tool: approval.payload.binding.tool,
        operationId: approval.payload.binding.operationId,
      },
      argumentsJson: ARGS,
      attemptId: o.attempt ?? 'attempt-1',
      consume: () => true, // tests build records directly; reuse is detected by the verifier under test
      observer: o.executor ?? EXECUTOR_A,
      clock: () => new Date(dispatchedAtMs),
    },
    () => 'done',
  );
  if (result.outcome !== 'returned' || !result.observation) throw new Error('fixture: expected an observation');
  return result.observation;
}

async function makePair(o: PairOptions): Promise<{ approval: Approval; observation: Observation }> {
  const approval = makeApproval(o);
  return { approval, observation: await observe(approval, o) };
}

const addr = (r: SignedReceipt<unknown>): string => r.signature.signer;

// Order of the secp256k1 group, for building a second valid signature (s -> n - s, recovery bit flipped).
const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
function signatureVariant<T>(receipt: SignedReceipt<T>): SignedReceipt<T> {
  const hex = receipt.signature.value.slice(2);
  const r = hex.slice(0, 64);
  const s = BigInt('0x' + hex.slice(64, 128));
  const v = parseInt(hex.slice(128, 130), 16);
  const s2 = (SECP256K1_N - s).toString(16).padStart(64, '0');
  const v2 = (v === 27 ? 28 : 27).toString(16).padStart(2, '0');
  return { id: receipt.id, payload: receipt.payload, signature: { ...receipt.signature, value: '0x' + r + s2 + v2 } };
}

function assertIsVariant(original: SignedReceipt<any>, variant: SignedReceipt<any>): void {
  expect(variant.signature.signer).toBe(original.signature.signer);
  expect(variant.signature.payloadHash).toBe(original.signature.payloadHash);
  expect(computeReceiptHash(variant)).not.toBe(computeReceiptHash(original));
  expect(verifyReceipt(variant, original.signature.signer)).toBe(true);
}

const codes = (v: EvidenceVerification): EvidenceFindingCode[] => v.findings.map((f) => f.code);
const failCodes = (v: EvidenceVerification): EvidenceFindingCode[] =>
  v.findings.filter((f) => f.status === 'FAIL').map((f) => f.code);

function verify(receipts: unknown[], approvers: string[], executors: string[]): EvidenceVerification {
  return verifyApprovalEvidence({ receipts, trustedApprovalSigners: approvers, trustedExecutionSigners: executors });
}

describe('selectApprovalEvidence', () => {
  const window = { from: '2026-12-01T10:00:00.000Z', to: '2026-12-01T11:00:00.000Z' };

  it('selects executions in the half-open window and the approvals they reference', async () => {
    const inside = await makePair({ op: 'op-in', dispatchedAtMs: T0 + 30_000 });
    const atFrom = await makePair({ op: 'op-from', decidedAtMs: T0 - 60_000, dispatchedAtMs: T0 });
    const atTo = await makePair({ op: 'op-to', dispatchedAtMs: T0 + 3_600_000 });
    const before = await makePair({ op: 'op-before', decidedAtMs: T0 - 120_000, dispatchedAtMs: T0 - 1 });
    const input = [inside.approval, inside.observation, atFrom.approval, atFrom.observation, atTo.approval, atTo.observation, before.approval, before.observation];

    const s = selectApprovalEvidence(input, window);

    expect(s.receipts).toEqual([inside.approval, inside.observation, atFrom.approval, atFrom.observation]);
    expect(s.executionsInWindow).toBe(2);
    expect(s.approvalsIncluded).toBe(2);
    // atFrom's approval was decided before the window opened.
    expect(s.approvalsOutsideWindow).toBe(1);
    expect(s.otherKinds).toEqual([]);
  });

  it('returns the same envelope objects, never rewritten', async () => {
    const p = await makePair({ op: 'op-same' });
    const s = selectApprovalEvidence([p.approval, p.observation], window);
    expect(s.receipts[0]).toBe(p.approval);
    expect(s.receipts[1]).toBe(p.observation);
  });

  it('selects an execution whose approval is absent', async () => {
    const p = await makePair({ op: 'op-orphan' });
    const s = selectApprovalEvidence([p.observation], window);
    expect(s.receipts).toEqual([p.observation]);
    expect(s.approvalsIncluded).toBe(0);
  });

  it('pulls in every approval entry with the referenced hash', async () => {
    const p = await makePair({ op: 'op-twice' });
    const copy = JSON.parse(JSON.stringify(p.approval));
    const s = selectApprovalEvidence([p.approval, copy, p.observation], window);
    expect(s.receipts).toHaveLength(3);
    expect(s.approvalsIncluded).toBe(2);
  });

  it('lists well-formed receipts of other kinds without selecting them', async () => {
    const p = await makePair({ op: 'op-other' });
    const other = { id: '0x0000000000000000', payload: { kind: 'bolyra.auth' }, signature: {} };
    const s = selectApprovalEvidence([other, p.approval, p.observation], window);
    expect(s.otherKinds).toEqual([{ index: 0, kind: 'bolyra.auth' }]);
    expect(s.receipts).toHaveLength(2);
  });

  it('throws on an invalid window', () => {
    expect(() => selectApprovalEvidence([], { from: 'yesterday', to: window.to })).toThrow(EvidenceInputError);
    expect(() => selectApprovalEvidence([], { from: window.to, to: window.from })).toThrow(EvidenceInputError);
    expect(() => selectApprovalEvidence([], { from: window.from, to: window.from })).toThrow(EvidenceInputError);
  });

  it('throws on a malformed recognized record, naming its index', async () => {
    const p = await makePair({ op: 'op-bad' });
    const broken = JSON.parse(JSON.stringify(p.observation));
    delete broken.payload.execution.attemptId;
    expect(() => selectApprovalEvidence([p.approval, broken], window)).toThrow(/entry 1/);
    expect(() => selectApprovalEvidence([p.approval, broken], window)).toThrow(EvidenceInputError);
  });

  it('throws on a non-object entry or one without a string payload.kind', () => {
    expect(() => selectApprovalEvidence(['nope'], window)).toThrow(/entry 0/);
    expect(() => selectApprovalEvidence([{ payload: {} }], window)).toThrow(/entry 0/);
    expect(() => selectApprovalEvidence([null], window)).toThrow(EvidenceInputError);
  });
});

describe('verifyApprovalEvidence — PASS', () => {
  it('links one pair', async () => {
    const p = await makePair({ op: 'op-1' });
    const v = verify([p.approval, p.observation], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(true);
    expect(codes(v)).toEqual(['linked']);
    expect(v.counts.linked).toBe(1);
    expect(v.findings[0].status).toBe('PASS');
  });

  it('links several pairs across two approval signers and two execution signers', async () => {
    const a = await makePair({ op: 'op-a', approver: APPROVER_A, executor: EXECUTOR_A });
    const b = await makePair({ op: 'op-b', approver: APPROVER_B, executor: EXECUTOR_B });
    const c = await makePair({ op: 'op-c', approver: APPROVER_A, executor: EXECUTOR_B });
    const v = verify(
      [a.approval, b.observation, c.approval, a.observation, b.approval, c.observation],
      [addr(a.approval), addr(b.approval)],
      [addr(a.observation), addr(b.observation)],
    );
    expect(v.ok).toBe(true);
    expect(v.counts.linked).toBe(3);
    // A valid pair gains no failure from other signers being in the allowlists.
    expect(failCodes(v)).toEqual([]);
  });

  it('accepts allowlist addresses in any letter case', async () => {
    const p = await makePair({ op: 'op-case' });
    const v = verify([p.approval, p.observation], [addr(p.approval).toUpperCase().replace('0X', '0x')], [addr(p.observation).toLowerCase()]);
    expect(v.ok).toBe(true);
  });

  it('carries the fixed statement', async () => {
    const p = await makePair({ op: 'op-stmt' });
    const v = verify([p.approval, p.observation], [addr(p.approval)], [addr(p.observation)]);
    expect(v.statement).toBe(EVIDENCE_VERIFICATION_STATEMENT);
    expect(EVIDENCE_VERIFICATION_STATEMENT.startsWith(LINK_VERIFICATION_STATEMENT)).toBe(true);
    expect(EVIDENCE_VERIFICATION_STATEMENT).toContain(
      'This check covers only the records supplied and only signers the caller listed as trusted. ' +
        'The records are signed assertions by those signers. They do not show that a tool was actually dispatched, ' +
        'that a human reviewed the request, that the action took effect, or that the record set is complete.',
    );
  });
});

describe('verifyApprovalEvidence — FAIL', () => {
  it('tampered approval payload: receipt_invalid, and its execution has no approval', async () => {
    const p = await makePair({ op: 'op-tamper' });
    const tampered = JSON.parse(JSON.stringify(p.approval));
    tampered.payload.binding.tool = 'drop_database';
    const v = verify([tampered, p.observation], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toEqual(expect.arrayContaining(['receipt_invalid', 'approval_missing']));
  });

  it('tampered observation signature: receipt_invalid', async () => {
    const p = await makePair({ op: 'op-sig' });
    const tampered = JSON.parse(JSON.stringify(p.observation));
    const value: string = tampered.signature.value;
    tampered.signature.value = value.slice(0, 10) + (value[10] === 'a' ? 'b' : 'a') + value.slice(11);
    const v = verify([p.approval, tampered], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toContain('receipt_invalid');
    expect(v.counts.linked).toBe(0);
  });

  it('approval removed: approval_missing', async () => {
    const p = await makePair({ op: 'op-missing' });
    const v = verify([p.observation], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toEqual(['approval_missing']);
  });

  it('execution signer not allowlisted: untrusted_signer', async () => {
    const p = await makePair({ op: 'op-exec-untrusted', executor: STRANGER });
    const trusted = await makePair({ op: 'op-ref' });
    const v = verify([p.approval, p.observation], [addr(p.approval)], [addr(trusted.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toContain('untrusted_signer');
    expect(v.counts.linked).toBe(0);
  });

  it('approval signer not allowlisted: untrusted_signer and no link', async () => {
    const p = await makePair({ op: 'op-appr-untrusted', approver: STRANGER });
    const trusted = await makePair({ op: 'op-ref2' });
    const v = verify([p.approval, p.observation], [addr(trusted.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toContain('untrusted_signer');
    expect(v.counts.linked).toBe(0);
  });

  it('record claiming an allowlisted signer but signed by another key: receipt_invalid', async () => {
    const real = await makePair({ op: 'op-real' });
    const forged = await makePair({ op: 'op-forged', approver: STRANGER });
    const lying = JSON.parse(JSON.stringify(forged.approval));
    lying.signature.signer = addr(real.approval);
    const v = verify([lying, forged.observation], [addr(real.approval)], [addr(forged.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toContain('receipt_invalid');
    expect(v.counts.linked).toBe(0);
  });

  it('execution referencing a denied approval: link_failed on A3', async () => {
    const approved = await makePair({ op: 'op-denied' });
    const denied = makeApproval({ op: 'op-denied', decision: 'denied' });
    const payload: ExecutionReceiptPayload = JSON.parse(JSON.stringify(approved.observation.payload));
    payload.execution.approvalReceiptHash = computeReceiptHash(denied);
    payload.execution.approvalReceiptId = denied.id;
    const observation = signReceipt(payload, EXECUTOR_A);
    const v = verify([denied, observation], [addr(denied)], [addr(observation)]);
    expect(v.ok).toBe(false);
    const finding = v.findings.find((f) => f.code === 'link_failed');
    expect(finding).toBeDefined();
    expect(finding!.checks!.find((c) => c.id === 'A3')!.status).toBe('FAIL');
    // A referenced denied approval is not also reported as an informational denial.
    expect(v.counts.approval_denied).toBe(0);
  });

  it('two distinct observations on one once approval: once_reused', async () => {
    const approval = makeApproval({ op: 'op-reuse' });
    const first = await observe(approval, { op: 'op-reuse', attempt: 'attempt-1', dispatchedAtMs: T0 + 10_000 });
    const second = await observe(approval, { op: 'op-reuse', attempt: 'attempt-2', dispatchedAtMs: T0 + 20_000 });
    const v = verify([approval, first, second], [addr(approval)], [addr(first)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toEqual(['once_reused']);
    expect(v.counts.linked).toBe(2);
  });

  it('distinct observations sharing an attemptId: duplicate_attempt', async () => {
    const approval = makeApproval({ op: 'op-dup', validity: { kind: 'until', notAfter: iso(T0 + 600_000) } });
    const first = await observe(approval, { op: 'op-dup', attempt: 'attempt-1', dispatchedAtMs: T0 + 10_000 });
    const second = await observe(approval, { op: 'op-dup', attempt: 'attempt-1', dispatchedAtMs: T0 + 20_000 });
    const v = verify([approval, first, second], [addr(approval)], [addr(first)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toEqual(['duplicate_attempt']);
  });

  it('an until approval used twice with different attempts is not a failure', async () => {
    const approval = makeApproval({ op: 'op-until', validity: { kind: 'until', notAfter: iso(T0 + 600_000) } });
    const first = await observe(approval, { op: 'op-until', attempt: 'attempt-1', dispatchedAtMs: T0 + 10_000 });
    const second = await observe(approval, { op: 'op-until', attempt: 'attempt-2', dispatchedAtMs: T0 + 20_000 });
    const v = verify([approval, first, second], [addr(approval)], [addr(first)]);
    expect(v.ok).toBe(true);
    expect(v.counts.linked).toBe(2);
  });

  it('empty set and approvals-only set: no_executions', async () => {
    const empty = verify([], ['0x' + '11'.repeat(20)], ['0x' + '22'.repeat(20)]);
    expect(empty.ok).toBe(false);
    expect(failCodes(empty)).toEqual(['no_executions']);

    const approval = makeApproval({ op: 'op-only' });
    const only = verify([approval], [addr(approval)], ['0x' + '22'.repeat(20)]);
    expect(only.ok).toBe(false);
    expect(failCodes(only)).toEqual(['no_executions']);
    expect(only.counts.approval_unused).toBe(1);
  });

  it('unrecognized entries fail', async () => {
    const p = await makePair({ op: 'op-unrec' });
    const v = verify([p.approval, p.observation, 'text', { payload: { kind: 'bolyra.auth' } }, null], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(v.counts.unrecognized).toBe(3);
    expect(v.counts.linked).toBe(1);
  });

  it('a malformed recognized record is receipt_invalid', async () => {
    const p = await makePair({ op: 'op-malformed' });
    const broken = JSON.parse(JSON.stringify(p.observation));
    broken.payload.execution.extra = true;
    const v = verify([p.approval, broken], [addr(p.approval)], [addr(p.observation)]);
    expect(failCodes(v)).toContain('receipt_invalid');
  });
});

describe('verifyApprovalEvidence — signature variants', () => {
  it('approval variant: one observation against each variant of a once approval is once_reused', async () => {
    const approval = makeApproval({ op: 'op-variant-approval' });
    const variant = signatureVariant(approval);
    assertIsVariant(approval, variant);

    const first = await observe(approval, { op: 'op-variant-approval', attempt: 'attempt-1', dispatchedAtMs: T0 + 10_000 });
    const second = await observe(variant, { op: 'op-variant-approval', attempt: 'attempt-2', dispatchedAtMs: T0 + 20_000 });
    expect(first.payload.execution.approvalReceiptHash).not.toBe(second.payload.execution.approvalReceiptHash);

    const v = verify([approval, variant, first, second], [addr(approval)], [addr(first)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v)).toEqual(['once_reused']);
    expect(v.counts.linked).toBe(2);
  });

  it('regression: one dispatch plus a signature variant of its observation is not a reuse', async () => {
    const p = await makePair({ op: 'op-variant-observation' });
    const variant = signatureVariant(p.observation);
    assertIsVariant(p.observation, variant);

    const v = verify([p.approval, p.observation, variant], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(true);
    expect(v.counts.linked).toBe(1);
    expect(v.counts.duplicate_record).toBe(1);
    expect(v.counts.once_reused).toBe(0);
    expect(v.counts.duplicate_attempt).toBe(0);
  });
});

describe('verifyApprovalEvidence — INFO', () => {
  it('byte-identical duplicates, denied and unused approvals do not flip ok', async () => {
    const p = await makePair({ op: 'op-info' });
    const denied = makeApproval({ op: 'op-info-denied', decision: 'denied' });
    const unused = makeApproval({ op: 'op-info-unused' });
    const v = verify(
      [p.approval, p.observation, JSON.parse(JSON.stringify(p.observation)), JSON.parse(JSON.stringify(p.approval)), denied, unused],
      [addr(p.approval)],
      [addr(p.observation)],
    );
    expect(v.ok).toBe(true);
    expect(v.counts.linked).toBe(1);
    expect(v.counts.duplicate_record).toBe(2);
    expect(v.counts.approval_denied).toBe(1);
    expect(v.counts.approval_unused).toBe(1);
    expect(v.findings.filter((f) => f.status === 'INFO')).toHaveLength(4);
  });

  it('an unused or denied approval with an untrusted signer or bad signature is FAIL, not INFO', async () => {
    const p = await makePair({ op: 'op-info-fail' });
    const untrusted = makeApproval({ op: 'op-info-untrusted', approver: STRANGER, decision: 'denied' });
    const bad = JSON.parse(JSON.stringify(makeApproval({ op: 'op-info-bad' })));
    bad.payload.approval.approver = 'Someone Else';
    const v = verify([p.approval, p.observation, untrusted, bad], [addr(p.approval)], [addr(p.observation)]);
    expect(v.ok).toBe(false);
    expect(failCodes(v).sort()).toEqual(['receipt_invalid', 'untrusted_signer']);
    expect(v.counts.approval_denied).toBe(0);
    expect(v.counts.approval_unused).toBe(0);
  });
});

describe('record content that makes hashing throw (code review P2)', () => {
  // JSON.parse yields negative zero for "-0". It passes the envelope's integer check, and hashing rejects it.
  const negativeZero = (receipt: unknown): unknown =>
    JSON.parse(JSON.stringify(receipt).replace(/"issuedAt":\d+/, '"issuedAt":-0'));

  it('verification reports receipt_invalid and does not throw', async () => {
    const p = await makePair({ op: 'op-negzero' });
    for (const hostile of [negativeZero(p.approval), negativeZero(p.observation)]) {
      expect(Object.is((hostile as { payload: { issuedAt: number } }).payload.issuedAt, -0)).toBe(true);
      const v = verify([p.approval, p.observation, hostile], [addr(p.approval)], [addr(p.observation)]);
      expect(v.ok).toBe(false);
      expect(failCodes(v)).toEqual(['receipt_invalid']);
      expect(v.counts.linked).toBe(1);
    }
  });

  it('selection throws EvidenceInputError naming the entry', async () => {
    const p = await makePair({ op: 'op-negzero-select' });
    const window = { from: '2026-12-01T10:00:00.000Z', to: '2026-12-01T11:00:00.000Z' };
    expect(() => selectApprovalEvidence([p.observation, negativeZero(p.approval)], window)).toThrow(EvidenceInputError);
    expect(() => selectApprovalEvidence([p.observation, negativeZero(p.approval)], window)).toThrow(/entry 1/);
    expect(() => selectApprovalEvidence([negativeZero(p.observation)], window)).toThrow(/entry 0/);
  });
});

describe('verifyApprovalEvidence — parameters', () => {
  it('throws on empty or malformed allowlists and on a non-array record set', () => {
    const a = '0x' + '11'.repeat(20);
    expect(() => verify([], [], [a])).toThrow(TypeError);
    expect(() => verify([], [a], [])).toThrow(TypeError);
    expect(() => verify([], ['not-an-address'], [a])).toThrow(TypeError);
    expect(() => verify([], [a], [42 as unknown as string])).toThrow(TypeError);
    expect(() => verify('x' as unknown as unknown[], [a], [a])).toThrow(TypeError);
  });

  it('never throws on hostile entries', () => {
    const a = '0x' + '11'.repeat(20);
    const hostile = new Proxy({}, { get: () => { throw new Error('trap'); } });
    const v = verify([hostile, Symbol('s'), 1n, () => 0], [a], [a]);
    expect(v.ok).toBe(false);
    expect(v.counts.unrecognized).toBe(4);
  });

  it('initializes every count', async () => {
    const v = verify([], ['0x' + '11'.repeat(20)], ['0x' + '22'.repeat(20)]);
    const all: EvidenceFindingCode[] = [
      'linked', 'link_failed', 'approval_missing', 'receipt_invalid', 'untrusted_signer', 'once_reused',
      'duplicate_attempt', 'no_executions', 'unrecognized', 'duplicate_record', 'approval_unused', 'approval_denied',
    ];
    for (const code of all) expect(typeof v.counts[code]).toBe('number');
  });
});
