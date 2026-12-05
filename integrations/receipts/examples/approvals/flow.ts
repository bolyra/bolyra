/**
 * A minimal approval flow around `executeApproved`.
 *
 * `runWithApproval` captures the call, asks an integrator-supplied callback for
 * a decision, and hands whatever receipt comes back to `executeApproved`. It
 * adds no checks of its own: every allow/deny decision is the existing
 * guard's. How a person is asked (a chat message, a ticket, a web page) is the
 * integrator's business and is out of scope here.
 *
 * This is example code. It is not exported from @bolyra/receipts.
 */
import {
  ApprovedExecutionError,
  executeApproved,
  type ApprovalContext,
  type ApprovalReceiptPayload,
  type ApprovedExecution,
  type ConsumeClaim,
  type ConsumeFn,
  type DispatchFn,
  type JsonObject,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '../../src';

/** Exactly what the approver is asked to review. */
export interface ReviewedCall {
  context: ApprovalContext;
  /** The arguments as JSON text. Only their digest enters the approval receipt. */
  argumentsJson: string;
}

export type RequestApproval = (call: Readonly<ReviewedCall>) => Promise<SignedReceipt<ApprovalReceiptPayload>>;

export interface RunWithApprovalParams<R> {
  context: ApprovalContext;
  /** The live arguments object from the caller. It is snapshotted before anything is awaited. */
  arguments: JsonObject;
  attemptId: string;
  requestApproval: RequestApproval;
  /** The address approvals must be signed by. Passed to executeApproved as `expectedSigner`. */
  expectedApprovalSigner: string;
  /** Signs the execution observation. */
  observer: ReceiptSignerConfig;
  /** Synchronous single-use claim. Only the literal `true` permits dispatch. */
  consume: ConsumeFn;
  /** Receives every receipt the flow sees: the approval, then the observation when one is signed. */
  log: (receipt: SignedReceipt<unknown>) => void;
  dispatch: DispatchFn<R>;
  clock?: () => Date;
}

/**
 * DEMO ONLY. An in-memory single-use store: lost on restart and not shared
 * across processes. A real operator needs a durable store whose claim is
 * atomic across every executor.
 */
export function createDemoConsumeStore(): ConsumeFn {
  const seen = new Set<string>();
  return (claim: ConsumeClaim): boolean => {
    const key = `${claim.signer}:${claim.payloadHash}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  };
}

export async function runWithApproval<R>(p: RunWithApprovalParams<R>): Promise<ApprovedExecution<R>> {
  // Snapshot everything before the first await. Nothing is read from `p` after
  // this block, so changing or replacing any member of `p` while the approval
  // is pending has no effect on what is reviewed, checked or dispatched.
  const argumentsJson = JSON.stringify(structuredClone(p.arguments));
  const context: Readonly<ApprovalContext> = Object.freeze({
    requester: p.context.requester,
    audience: p.context.audience,
    tool: p.context.tool,
    operationId: p.context.operationId,
  });
  const attemptId = p.attemptId;
  const expectedSigner = p.expectedApprovalSigner;
  const observer: ReceiptSignerConfig = structuredClone(p.observer);
  const requestApproval = p.requestApproval;
  const consume = p.consume;
  const log = p.log;
  const dispatch = p.dispatch;
  const clock = p.clock;

  // The approver reviews the same string that is checked and dispatched below.
  const receipt = await requestApproval(Object.freeze({ context, argumentsJson }));
  log(receipt);

  try {
    const result = await executeApproved<R>(
      {
        receipt,
        expectedSigner,
        context: { ...context },
        argumentsJson,
        attemptId,
        consume,
        observer,
        ...(clock !== undefined ? { clock } : {}),
      },
      dispatch,
    );
    if (result.outcome === 'returned' && result.observation) log(result.observation);
    return result;
  } catch (e) {
    if (e instanceof ApprovedExecutionError && e.observation) log(e.observation);
    throw e;
  }
}
