import { randomUUID } from 'node:crypto';
import { FunctionTool } from '@google/adk';
import type { Context, ToolInputParameters } from '@google/adk';
import { ApprovedExecutionError, executeApproved } from '@bolyra/receipts';
import type {
  ApprovalContext,
  ApprovalReceiptPayload,
  BlockedExecutionCode,
  ConsumeFn,
  JsonObject,
  SignedReceipt,
} from '@bolyra/receipts';

/** Host-assigned identifiers of the call being executed. None of them comes from the receipt. */
export interface TrustedCall {
  /** The tool's registered name. */
  tool: string;
  /** `toolContext.userId`. */
  userId: string;
  /** `toolContext.sessionId`. */
  sessionId: string;
  /** `toolContext.functionCallId`: the id of the function call being executed. */
  functionCallId: string;
}

/** What the tool expects an approval to be bound to, derived at execution time. */
export interface ExpectedBinding {
  /** Who is asking for the action, in the operator's own naming (for example `user:<id>`). */
  requester: string;
  /** What the action acts on (for example a tenant, account or dataset). */
  audience: string;
  /** Identifies this one operation. Defaults to `operationIdFor(call)`. */
  operationId?: string;
}

/**
 * Derives the expected binding from the arguments actually being executed and from host context.
 * It must not read anything from the receipt. Throwing, or returning an empty identifier, blocks
 * the call.
 */
export type BindingFn = (input: { args: Readonly<JsonObject>; call: Readonly<TrustedCall> }) => ExpectedBinding;

/**
 * Which kind of approval the tool accepts. One kind per tool, never both.
 * - `single-use` (default): only `once` approvals; each is claimed atomically through `consume`
 *   before dispatch and cannot dispatch again.
 * - `time-limited`: only `until` approvals; reusable for the same arguments and operation until
 *   they expire. No single-use guarantee.
 */
export type ValidityPolicy = 'single-use' | 'time-limited';

/** Why a call did not reach `execute`. The last five are added by this package. */
export type BlockedCode =
  | BlockedExecutionCode
  | 'missing_context'
  | 'missing_confirmation'
  | 'missing_receipt'
  | 'validity_not_allowed'
  | 'binding_failed';

/**
 * What the tool returns to ADK when the call was not dispatched. The truthy `error` field is what
 * makes ADK treat the result as a failed tool call instead of ordinary output.
 */
export interface BlockedToolResult {
  status: 'blocked';
  code: BlockedCode;
  /** A fixed description of the refusal. Never contains text from a thrown exception. */
  detail: string;
  error: string;
}

/** Reported to `onDecision` for every call. Contains no arguments and no receipt. */
export interface ToolDecision {
  tool: string;
  outcome: 'dispatched' | 'blocked';
  code?: BlockedCode;
  attemptId: string;
  operationId?: string;
  /**
   * For the operator's own logs only: the message of an exception thrown by `binding`. It is not
   * returned to the model.
   */
  cause?: string;
}

export interface ApprovedToolOptions<TParameters extends ToolInputParameters = undefined> {
  name: string;
  description: string;
  /**
   * The tool's parameter schema. The arguments checked against the approval are the ones ADK
   * hands to the tool after validation. A schema that changes values (defaults, transforms,
   * stripped keys) makes them differ from the call the approver saw, and the call is then
   * blocked with `arguments_mismatch`.
   */
  parameters?: TParameters;
  /** Address of the only approval signer this tool trusts. Configure it; never read it from a receipt. */
  expectedSigner: string;
  binding: BindingFn;
  /** Required for `single-use`: an atomic, synchronous, durable claim. Not allowed for `time-limited`. */
  consume?: ConsumeFn;
  /** Defaults to `single-use`. */
  validityPolicy?: ValidityPolicy;
  /**
   * The side effect. Called only after the approval verified, with the verified argument
   * snapshot (use it, not the original arguments) and the checked context.
   */
  execute: (
    snapshot: Readonly<JsonObject>,
    checked: Readonly<ApprovalContext>,
    toolContext: Context,
  ) => unknown | Promise<unknown>;
  /** Source of the current time for expiry checks. Defaults to the system clock. */
  clock?: () => Date;
  /** Optional local hook for the operator's own logging. Nothing is sent anywhere by default. */
  onDecision?: (decision: ToolDecision) => void | Promise<void>;
}

/**
 * The default operation id: one per function call id in one session. Both sides must use the
 * same rule. Each part is percent-encoded, so the separating colon is unambiguous whatever the
 * identifiers contain.
 *
 * ADK keeps a function-call id that the model (or a caller) supplies. Two calls in one session
 * that carry the same id therefore share an operation id. If your host does not guarantee unique
 * call ids, return your own `operationId` from `binding`.
 */
export function operationIdFor(call: { sessionId: string; functionCallId: string }): string {
  if (!nonEmpty(call?.sessionId) || !nonEmpty(call?.functionCallId)) {
    throw new TypeError('operationIdFor needs a non-empty sessionId and functionCallId');
  }
  return `${encodeURIComponent(call.sessionId)}:${encodeURIComponent(call.functionCallId)}`;
}

const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const EXPECTED_KIND: Record<ValidityPolicy, 'once' | 'until'> = { 'single-use': 'once', 'time-limited': 'until' };

/**
 * An ADK `FunctionTool` whose side effect runs only for a signed approval of this exact call.
 *
 * The tool always requires ADK confirmation. The confirmation response must carry a Bolyra
 * approval receipt in `payload.receipt` (see `approveConfirmation`). At execution the receipt is
 * checked against the configured signer, the arguments actually being executed, and a binding
 * derived from host context; under the default policy it is then claimed once through `consume`.
 * Only after all of that does `execute` run. Anything else returns a `BlockedToolResult`, which ADK
 * reports to the model as a failed tool call.
 */
export function approvedTool<TParameters extends ToolInputParameters = undefined>(
  options: ApprovedToolOptions<TParameters>,
): FunctionTool<TParameters> {
  const { name, description, parameters, expectedSigner, binding, consume, execute, clock, onDecision } = options;
  const policy: ValidityPolicy = options.validityPolicy ?? 'single-use';

  if (!nonEmpty(name)) throw new TypeError('approvedTool: name is required');
  if (!nonEmpty(description)) throw new TypeError('approvedTool: description is required');
  if (!nonEmpty(expectedSigner)) throw new TypeError('approvedTool: expectedSigner is required');
  if (typeof binding !== 'function') throw new TypeError('approvedTool: binding must be a function');
  if (typeof execute !== 'function') throw new TypeError('approvedTool: execute must be a function');
  if (policy !== 'single-use' && policy !== 'time-limited') {
    throw new TypeError("approvedTool: validityPolicy must be 'single-use' or 'time-limited'");
  }
  if (policy === 'single-use' && typeof consume !== 'function') {
    throw new TypeError(
      "approvedTool: the 'single-use' policy needs a consume function (createInMemoryConsume() for development only)",
    );
  }
  if (policy === 'time-limited' && consume !== undefined) {
    throw new TypeError(
      "approvedTool: 'time-limited' approvals are reusable until they expire and are never consumed; remove consume or use 'single-use'",
    );
  }

  const guarded = async (input: unknown, toolContext?: Context): Promise<unknown> => {
    const attemptId = randomUUID();
    let operationId: string | undefined;
    const blocked = (code: BlockedCode, detail: string, cause?: string): BlockedToolResult => {
      report(onDecision, {
        tool: name,
        outcome: 'blocked',
        code,
        attemptId,
        ...(operationId !== undefined ? { operationId } : {}),
        ...(cause !== undefined ? { cause } : {}),
      });
      return { status: 'blocked', code, detail, error: `not dispatched: ${code}` };
    };

    if (!toolContext) return blocked('missing_context', 'no tool context was supplied');
    const call: TrustedCall = {
      tool: name,
      userId: toolContext.userId,
      sessionId: toolContext.sessionId,
      functionCallId: toolContext.functionCallId as string,
    };
    if (!nonEmpty(call.userId) || !nonEmpty(call.sessionId) || !nonEmpty(call.functionCallId)) {
      return blocked('missing_context', 'userId, sessionId and functionCallId are all required');
    }

    const confirmation = toolContext.toolConfirmation;
    if (!confirmation || confirmation.confirmed !== true) {
      return blocked('missing_confirmation', 'the call has no positive ADK confirmation');
    }
    const payload = confirmation.payload;
    if (!isPlainObject(payload) || payload.receipt === undefined || payload.receipt === null) {
      return blocked('missing_receipt', 'the confirmation carries no approval receipt in payload.receipt');
    }

    // One private copy: the validity check below and the verification both see the same bytes,
    // whatever the caller does to the original object afterwards.
    let receipt: unknown;
    try {
      receipt = JSON.parse(JSON.stringify(payload.receipt));
    } catch {
      return blocked('malformed_receipt', 'the approval receipt is not JSON');
    }
    const kind = isPlainObject(receipt) && isPlainObject(receipt.payload) && isPlainObject(receipt.payload.approval)
      && isPlainObject(receipt.payload.approval.validity)
      ? receipt.payload.approval.validity.kind
      : undefined;
    if (kind !== EXPECTED_KIND[policy]) {
      if (kind === 'once' || kind === 'until') {
        return blocked('validity_not_allowed', `this tool accepts only '${EXPECTED_KIND[policy]}' approvals (policy '${policy}')`);
      }
      return blocked('malformed_receipt', 'the approval receipt has no recognisable validity');
    }

    if (!isPlainObject(input)) return blocked('malformed_input', 'tool arguments must be a JSON object');
    let argumentsJson: string;
    let argsCopy: JsonObject;
    try {
      argumentsJson = JSON.stringify(input);
      argsCopy = JSON.parse(argumentsJson) as JsonObject;
    } catch {
      return blocked('malformed_input', 'tool arguments are not JSON');
    }

    let expected: ExpectedBinding;
    try {
      expected = binding({ args: deepFreeze(argsCopy), call: Object.freeze({ ...call }) });
    } catch (error) {
      // The exception text goes to the operator's hook only, never back to the model.
      return blocked('binding_failed', 'the binding function threw', error instanceof Error ? error.message : String(error));
    }
    if (!isPlainObject(expected) || !nonEmpty(expected.requester) || !nonEmpty(expected.audience)) {
      return blocked('binding_failed', 'binding must return a non-empty requester and audience');
    }
    if (expected.operationId !== undefined && !nonEmpty(expected.operationId)) {
      return blocked('binding_failed', 'binding returned an empty operationId');
    }
    operationId = expected.operationId ?? operationIdFor(call);

    let result;
    try {
      result = await executeApproved(
        {
          receipt: receipt as SignedReceipt<ApprovalReceiptPayload>,
          expectedSigner,
          context: { requester: expected.requester, audience: expected.audience, tool: name, operationId },
          argumentsJson,
          attemptId,
          ...(policy === 'single-use' ? { consume } : {}),
          ...(clock ? { clock } : {}),
        },
        (snapshot, checked) => {
          report(onDecision, { tool: name, outcome: 'dispatched', attemptId, operationId });
          return execute(snapshot, checked, toolContext);
        },
      );
    } catch (error) {
      // The approval verified and `execute` itself threw: surface the developer's own error.
      if (error instanceof ApprovedExecutionError) throw error.cause;
      throw error;
    }
    if (result.outcome === 'blocked') return blocked(result.code, result.detail);
    return result.value;
  };

  return new FunctionTool<TParameters>({
    name,
    description,
    ...(parameters !== undefined ? { parameters } : {}),
    requireConfirmation: true,
    execute: guarded as never,
  });
}

function report(
  hook: ((decision: ToolDecision) => void | Promise<void>) | undefined,
  decision: ToolDecision,
): void {
  if (!hook) return;
  // An operator's logging hook must never change whether a call is dispatched, whether it throws
  // or returns a promise that rejects.
  try {
    const result: unknown = hook(decision);
    if (result && typeof (result as PromiseLike<unknown>).then === 'function') {
      Promise.resolve(result).catch(() => undefined);
    }
  } catch {
    // ignored by design
  }
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}
