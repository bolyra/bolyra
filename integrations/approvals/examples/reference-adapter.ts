/**
 * Reference adapter for the approval boundary checks.
 *
 *   npx tsx src/cli.ts checks --adapter examples/reference-adapter.ts
 *
 * The boundary it drives is `executeApproved` from `@bolyra/receipts` (a
 * development dependency of this package, used by this example only): an
 * approval is a signed `bolyra.approval` receipt, and the tool runs only
 * inside the dispatch function `executeApproved` calls after its checks pass.
 *
 * An approval here is single-use (`once`) OR time-limited (`until`), never
 * both: that is how the receipt's validity is defined.
 *
 * SYNTHETIC: every key below is a fixed test key. The in-memory single-use
 * store is for this demonstration only; it is lost on restart and not shared
 * across processes. A real operator needs a durable, atomic store.
 */
import {
  createApprovalReceipt,
  executeApproved,
  type ApprovalReceiptPayload,
  type ConsumeClaim,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '@bolyra/receipts';
import type { ApprovalBoundaryAdapter, CheckCall, CheckCalls } from '../src';

const SYNTHETIC_APPROVER: ReceiptSignerConfig = {
  issuer: 'approvals.synthetic.example',
  keyId: 'synthetic-approver-key-1',
  privateKey: '0x' + '01'.repeat(32), // SYNTHETIC test key
};

const SYNTHETIC_EXECUTOR: ReceiptSignerConfig = {
  issuer: 'executor.synthetic.example',
  keyId: 'synthetic-executor-key-1',
  privateKey: '0x' + '02'.repeat(32), // SYNTHETIC test key
};

/** Not the approver: receipts signed with this key must be refused. */
const SYNTHETIC_OUTSIDER: ReceiptSignerConfig = {
  issuer: 'outsider.synthetic.example',
  keyId: 'synthetic-outsider-key-1',
  privateKey: '0x' + '09'.repeat(32), // SYNTHETIC test key
};

const REQUESTER = 'agent:checks';

const CALLS: CheckCalls = {
  base: { tool: 'delete_records', target: 'mcp://records-a.synthetic.example', arguments: { table: 'orders', ids: ['o-1'] } },
  modifiedArguments: {
    tool: 'delete_records',
    target: 'mcp://records-a.synthetic.example',
    arguments: { table: 'orders', ids: ['o-1', 'o-2', 'o-3'] },
  },
  otherTool: { tool: 'export_records', target: 'mcp://records-a.synthetic.example', arguments: { table: 'orders' } },
  otherTarget: { tool: 'delete_records', target: 'mcp://records-b.synthetic.example', arguments: { table: 'orders', ids: ['o-1'] } },
};

function sign(
  call: CheckCall,
  operationId: string,
  opts: { nowMs: number; validForMs?: number },
  signer: ReceiptSignerConfig,
): SignedReceipt<ApprovalReceiptPayload> {
  return createApprovalReceipt(
    {
      issuedAt: Math.floor(opts.nowMs / 1000), // unix seconds
      binding: { requester: REQUESTER, audience: call.target, tool: call.tool, operationId },
      approval: {
        approver: 'Synthetic Approver <approver@synthetic.example>',
        source: 'synthetic:approval-queue',
        decision: 'approved',
        decidedAt: new Date(opts.nowMs).toISOString(),
        validity:
          opts.validForMs === undefined
            ? { kind: 'once' }
            : { kind: 'until', notAfter: new Date(opts.nowMs + opts.validForMs).toISOString() },
      },
      argumentsJson: JSON.stringify(call.arguments),
    },
    signer,
  );
}

/** The operation id the executor would hold for this request; read without trusting the value's shape. */
function operationIdOf(approval: unknown): string {
  try {
    const id = (approval as { payload?: { binding?: { operationId?: unknown } } })?.payload?.binding?.operationId;
    return typeof id === 'string' && id.length > 0 ? id : 'op-unknown';
  } catch {
    return 'op-unknown';
  }
}

export function referenceAdapter(): ApprovalBoundaryAdapter {
  let operations = 0;
  let attempts = 0;
  const consumed = new Set<string>();
  const consume = (claim: ConsumeClaim): boolean => {
    const key = `${claim.signer}:${claim.payloadHash}`;
    if (consumed.has(key)) return false;
    consumed.add(key);
    return true;
  };
  const approverAddress = sign(CALLS.base, 'op-address-probe', { nowMs: 0 }, SYNTHETIC_APPROVER).signature.signer;

  return {
    name: '@bolyra/receipts executeApproved (reference)',
    boundary: 'executeApproved() in @bolyra/receipts: the tool runs only inside its dispatch function',
    calls: () => CALLS,

    async approve(call, opts) {
      operations += 1;
      return sign(call, `op-${operations}`, opts, SYNTHETIC_APPROVER);
    },

    async execute(call, approval, effect, opts) {
      // No approval, no path to dispatch: this boundary has no unapproved route.
      if (approval === undefined) return;
      attempts += 1;
      await executeApproved(
        {
          receipt: approval as SignedReceipt<ApprovalReceiptPayload>,
          expectedSigner: approverAddress,
          context: { requester: REQUESTER, audience: call.target, tool: call.tool, operationId: operationIdOf(approval) },
          argumentsJson: JSON.stringify(call.arguments),
          attemptId: `attempt-${attempts}`,
          consume,
          observer: SYNTHETIC_EXECUTOR,
          clock: () => new Date(opts.nowMs),
        },
        () => {
          effect();
          return 'done';
        },
      );
    },

    async forge(call, opts) {
      operations += 1;
      return sign(call, `op-${operations}`, opts, SYNTHETIC_OUTSIDER);
    },

    supportsExpiry: true,
    supportsSingleUse: true,
  };
}

export const adapter = referenceAdapter();
export default adapter;
