import * as fs from 'fs';
import * as path from 'path';
import {
  createApprovalReceipt,
  verifyApprovalEvidence,
  type ApprovalContext,
  type ApprovalReceiptPayload,
  type JsonObject,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '../src';
import { createDemoConsumeStore, runWithApproval, type ReviewedCall } from '../examples/approvals/flow';
import { EXPECTED_DEMO_OUTPUT, runDemo } from '../examples/approvals/mcp-demo';

// SYNTHETIC keys only.
const APPROVER: ReceiptSignerConfig = { issuer: 'approvals.synthetic.example', keyId: 'approver', privateKey: '0x' + '01'.repeat(32) };
const EXECUTOR: ReceiptSignerConfig = { issuer: 'executor.synthetic.example', keyId: 'executor', privateKey: '0x' + '02'.repeat(32) };
const T0 = Date.parse('2026-12-01T10:00:00.000Z');

const CONTEXT: ApprovalContext = {
  requester: 'agent:ops',
  audience: 'mcp://records.synthetic.example',
  tool: 'delete_records',
  operationId: 'op-1',
};

function approvalFor(call: Readonly<ReviewedCall>, decision: 'approved' | 'denied' = 'approved'): SignedReceipt<ApprovalReceiptPayload> {
  return createApprovalReceipt(
    {
      issuedAt: Math.floor(T0 / 1000),
      binding: { ...call.context },
      approval: {
        approver: 'Synthetic Approver',
        source: 'synthetic:queue',
        decision,
        decidedAt: new Date(T0).toISOString(),
        validity: { kind: 'once' },
      },
      argumentsJson: call.argumentsJson,
    },
    APPROVER,
  );
}

const APPROVER_ADDRESS = approvalFor({ context: CONTEXT, argumentsJson: '{}' }).signature.signer;

interface Harness {
  dispatched: JsonObject[];
  log: SignedReceipt<unknown>[];
  params: Parameters<typeof runWithApproval<string>>[0];
}

function harness(args: JsonObject, requestApproval: (call: Readonly<ReviewedCall>) => Promise<SignedReceipt<ApprovalReceiptPayload>>): Harness {
  const dispatched: JsonObject[] = [];
  const log: SignedReceipt<unknown>[] = [];
  return {
    dispatched,
    log,
    params: {
      context: { ...CONTEXT },
      arguments: args,
      attemptId: 'attempt-1',
      requestApproval,
      expectedApprovalSigner: APPROVER_ADDRESS,
      observer: { ...EXECUTOR },
      consume: createDemoConsumeStore(),
      log: (r) => log.push(r),
      dispatch: (snapshot) => {
        dispatched.push(JSON.parse(JSON.stringify(snapshot)));
        return 'done';
      },
      clock: () => new Date(T0 + 5_000),
    },
  };
}

describe('runWithApproval', () => {
  it('approved: dispatches once and logs the approval and the observation', async () => {
    const h = harness({ table: 'orders', ids: ['o-1'] }, async (call) => approvalFor(call));
    const result = await runWithApproval(h.params);
    expect(result.outcome).toBe('returned');
    expect(h.dispatched).toEqual([{ table: 'orders', ids: ['o-1'] }]);
    expect(h.log.map((r) => (r.payload as { kind: string }).kind)).toEqual(['bolyra.approval', 'bolyra.execution']);
  });

  it('denied: zero dispatches, and the denial is logged', async () => {
    const h = harness({ table: 'orders', ids: ['o-1'] }, async (call) => approvalFor(call, 'denied'));
    const result = await runWithApproval(h.params);
    expect(result).toMatchObject({ outcome: 'blocked', code: 'decision_not_approved' });
    expect(h.dispatched).toEqual([]);
    expect(h.log).toHaveLength(1);
  });

  it('an approval for other arguments is blocked with zero dispatches', async () => {
    const h = harness({ table: 'orders', ids: ['o-1'] }, async (call) =>
      approvalFor({ context: call.context, argumentsJson: JSON.stringify({ table: 'orders', ids: ['o-1', 'o-2'] }) }),
    );
    const result = await runWithApproval(h.params);
    expect(result).toMatchObject({ outcome: 'blocked', code: 'arguments_mismatch' });
    expect(h.dispatched).toEqual([]);
  });

  it('dispatches the snapshot taken before approval, whatever changes while it is pending', async () => {
    const args: JsonObject = { table: 'orders', ids: ['o-1'] };
    let reviewed: Readonly<ReviewedCall> | undefined;
    const intruder: SignedReceipt<unknown>[] = [];
    const h = harness(args, async (call) => {
      reviewed = call;
      // Everything on the params object is changed while the approval is pending.
      (args.ids as string[]).push('o-2');
      args.table = 'customers';
      h.params.context.tool = 'drop_database';
      h.params.context.operationId = 'op-other';
      h.params.attemptId = 'attempt-other';
      h.params.expectedApprovalSigner = '0x' + '00'.repeat(20);
      h.params.observer.privateKey = '0x' + '07'.repeat(32);
      h.params.dispatch = () => {
        throw new Error('replaced dispatch must not run');
      };
      h.params.consume = () => false;
      h.params.log = (r) => intruder.push(r);
      h.params.clock = () => new Date(T0 + 999_000_000);
      return approvalFor(call);
    });
    const result = await runWithApproval(h.params);

    expect(result.outcome).toBe('returned');
    expect(h.dispatched).toEqual([{ table: 'orders', ids: ['o-1'] }]);
    expect(reviewed!.argumentsJson).toBe(JSON.stringify({ table: 'orders', ids: ['o-1'] }));
    expect(reviewed!.context.tool).toBe('delete_records');
    expect(intruder).toEqual([]);
    expect(h.log).toHaveLength(2);
    const observation = h.log[1] as SignedReceipt<{ execution: { attemptId: string; tool: string; dispatchedAt: string } }>;
    expect(observation.payload.execution.attemptId).toBe('attempt-1');
    expect(observation.payload.execution.tool).toBe('delete_records');
    expect(observation.payload.execution.dispatchedAt).toBe(new Date(T0 + 5_000).toISOString());
    // Signed by the executor key captured at the start, not the replaced one.
    const v = verifyApprovalEvidence({
      receipts: h.log,
      trustedApprovalSigners: [APPROVER_ADDRESS],
      trustedExecutionSigners: [observation.signature.signer],
    });
    expect(v.ok).toBe(true);
  });

  it('a single-use approval cannot be used twice through the same store', async () => {
    const consume = createDemoConsumeStore();
    let issued: SignedReceipt<ApprovalReceiptPayload> | undefined;
    const requestApproval = async (call: Readonly<ReviewedCall>) => (issued ??= approvalFor(call));
    const first = harness({ table: 'orders', ids: ['o-1'] }, requestApproval);
    first.params.consume = consume;
    const second = harness({ table: 'orders', ids: ['o-1'] }, requestApproval);
    second.params.consume = consume;
    second.params.attemptId = 'attempt-2';

    expect((await runWithApproval(first.params)).outcome).toBe('returned');
    expect(await runWithApproval(second.params)).toMatchObject({ outcome: 'blocked', code: 'consume_rejected' });
    expect(second.dispatched).toEqual([]);
  });

  it('rethrows a dispatch failure after logging its observation', async () => {
    const h = harness({ table: 'orders', ids: ['o-1'] }, async (call) => approvalFor(call));
    h.params.dispatch = () => {
      throw new Error('tool failed');
    };
    await expect(runWithApproval(h.params)).rejects.toThrow('approved dispatch threw');
    expect(h.log.map((r) => (r.payload as { kind: string }).kind)).toEqual(['bolyra.approval', 'bolyra.execution']);
  });
});

describe('MCP approvals demo', () => {
  it('prints the committed output and its exported records verify', async () => {
    const demo = await runDemo();
    expect(demo.output).toBe(EXPECTED_DEMO_OUTPUT);
    expect(demo.verification.ok).toBe(true);
    expect(demo.verification.counts.linked).toBe(2);
    expect(demo.remainingIds).toEqual(['o-4', 'o-5', 'o-6']);
    // No path, and no detail of the machine that ran it.
    expect(demo.output).not.toMatch(/\/tmp|\/var\/|\\\\|Users/);
    expect(demo.output).toContain('They do not show that a tool was actually dispatched');
  });

  it('the MCP SDK is a development dependency only and is never imported from src/', () => {
    const root = path.resolve(__dirname, '..');
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf-8'));
    expect(pkg.devDependencies['@modelcontextprotocol/sdk']).toBe('1.32.2');
    expect(pkg.dependencies['@modelcontextprotocol/sdk']).toBeUndefined();
    for (const file of fs.readdirSync(path.join(root, 'src'))) {
      const text = fs.readFileSync(path.join(root, 'src', file), 'utf-8');
      expect(text).not.toContain('@modelcontextprotocol');
    }
  });
});
