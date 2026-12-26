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
  /**
   * A fixed description chosen by refusal code. It never contains text from an exception, from the
   * receipt, or from the underlying library's diagnostics; those go to `onDecision` as `cause`.
   */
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
   * For the operator's own logs only: the underlying diagnostic (for example the message of an
   * exception thrown by `binding` or by the claim store). It can contain values taken from the
   * receipt. It is not returned to the model.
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

/** The longest operation id an approval can carry (a limit of the approval format). */
export const OPERATION_ID_MAX_LENGTH = 256;

/** What the model is told for each refusal code. Fixed text only. */
const PUBLIC_DETAIL: Record<BlockedCode, string> = {
  missing_context: 'the tool was called without the host context it needs',
  missing_confirmation: 'the call has no positive confirmation',
  missing_receipt: 'the confirmation carries no approval',
  validity_not_allowed: 'the approval is of a kind this tool does not accept',
  binding_failed: 'the expected binding for this call could not be derived',
  malformed_input: 'the tool arguments are not a JSON object',
  malformed_receipt: 'the approval is not well formed',
  wrong_kind: 'the approval is not an approval receipt',
  keyid_mismatch: 'the approval is not internally consistent',
  signature_invalid: 'the approval signature is not valid',
  untrusted_signer: 'the approval was not signed by the trusted approver',
  decision_not_approved: 'the approval does not record an approved decision',
  future_decision: 'the approval is dated in the future',
  expired: 'the approval has expired',
  context_mismatch: 'the approval is for a different requester, target, tool or operation',
  arguments_out_of_domain: 'the tool arguments cannot be checked against an approval',
  arguments_mismatch: 'the approval is for different arguments',
  consume_required: 'the approval is single-use and no claim store is configured',
  consume_rejected: 'the approval could not be claimed; it may already have been used',
  observer_invalid: 'the execution observer is misconfigured',
  invalid_clock: 'the clock is misconfigured',
};

/**
 * The default operation id: one per function call id in one session. Both sides must use the
 * same rule. Each part is percent-encoded, so the separating colon is unambiguous whatever the
 * identifiers contain.
 *
 * ADK keeps a function-call id that the model (or a caller) supplies. Two calls in one session
 * that carry the same id therefore share an operation id. If your host does not guarantee unique
 * call ids, return your own `operationId` from `binding`.
 *
 * Throws a RangeError if the encoded id is longer than `OPERATION_ID_MAX_LENGTH`. An id is never
 * truncated: supply a shorter one of your own through `binding` instead.
 */
export function operationIdFor(call: { sessionId: string; functionCallId: string }): string {
  if (!nonEmpty(call?.sessionId) || !nonEmpty(call?.functionCallId)) {
    throw new TypeError('operationIdFor needs a non-empty sessionId and functionCallId');
  }
  const id = `${encodeURIComponent(call.sessionId)}:${encodeURIComponent(call.functionCallId)}`;
  if (id.length > OPERATION_ID_MAX_LENGTH) {
    throw new RangeError(
      `operationIdFor: the encoded operation id is ${id.length} characters; the maximum is ${OPERATION_ID_MAX_LENGTH}`,
    );
  }
  return id;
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
    // `cause` is the internal diagnostic. Only the fixed text for `code` goes back to the model.
    const blocked = (code: BlockedCode, cause: string): BlockedToolResult => {
      report(onDecision, {
        tool: name,
        outcome: 'blocked',
        code,
        attemptId,
        ...(operationId !== undefined ? { operationId } : {}),
        cause,
      });
      return { status: 'blocked', code, detail: PUBLIC_DETAIL[code], error: `not dispatched: ${code}` };
    };

    if (!toolContext) return blocked('missing_context', 'no tool context was supplied');
    // Host context is read once, inside a protected block, like every other input below.
    let call: TrustedCall;
    let confirmed: unknown;
    let payload: unknown;
    try {
      call = {
        tool: name,
        userId: toolContext.userId,
        sessionId: toolContext.sessionId,
        functionCallId: toolContext.functionCallId as string,
      };
      const confirmation = toolContext.toolConfirmation;
      confirmed = confirmation ? confirmation.confirmed : undefined;
      payload = confirmation ? confirmation.payload : undefined;
    } catch (error) {
      return blocked('missing_context', describeError('reading the tool context failed', error));
    }
    if (!nonEmpty(call.userId) || !nonEmpty(call.sessionId) || !nonEmpty(call.functionCallId)) {
      return blocked('missing_context', 'userId, sessionId and functionCallId are all required');
    }
    if (confirmed !== true) {
      return blocked('missing_confirmation', 'the call has no positive ADK confirmation');
    }

    // One private copy, taken in a single read: the validity check below and the verification
    // both see the same bytes, whatever happens to the original object afterwards.
    let receipt: unknown;
    try {
      const raw: unknown = isPlainObject(payload) ? payload.receipt : undefined;
      if (raw === undefined || raw === null) {
        return blocked('missing_receipt', 'the confirmation carries no approval receipt in payload.receipt');
      }
      receipt = JSON.parse(JSON.stringify(raw));
    } catch (error) {
      return blocked('malformed_receipt', describeError('the approval receipt could not be copied as JSON', error));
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

    // Everything read from the developer's binding function is read inside this block, once, so
    // an exception from the function OR from a property getter is contained, and the values
    // checked here are the values used below.
    let requester: string;
    let audience: string;
    try {
      const expected: ExpectedBinding = binding({ args: deepFreeze(argsCopy), call: Object.freeze({ ...call }) });
      if (!isPlainObject(expected)) throw new TypeError('binding did not return an object');
      const readRequester: unknown = expected.requester;
      const readAudience: unknown = expected.audience;
      const readOperationId: unknown = expected.operationId;
      if (!nonEmpty(readRequester) || !nonEmpty(readAudience)) {
        throw new TypeError('binding must return a non-empty requester and audience');
      }
      if (readOperationId !== undefined && !nonEmpty(readOperationId)) {
        throw new TypeError('binding returned an empty or non-string operationId');
      }
      requester = readRequester;
      audience = readAudience;
      operationId = readOperationId ?? operationIdFor(call);
    } catch (error) {
      return blocked('binding_failed', describeError('binding failed', error));
    }

    let result;
    try {
      result = await executeApproved(
        {
          receipt: receipt as SignedReceipt<ApprovalReceiptPayload>,
          expectedSigner,
          context: { requester, audience, tool: name, operationId },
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
      // The approval verified and `execute` itself threw. That is the developer's own error and
      // is rethrown unchanged, so ADK reports it as it would for any tool. Unlike a refusal, its
      // text is NOT sanitized here: keep secrets out of the errors your tool body throws.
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

const DIAGNOSTIC_MAX_LENGTH = 500;

/**
 * Text for the operator's log: `prefix` followed by a bounded description of whatever was thrown.
 * Never throws. The whole construction, including the concatenation, is inside the try block.
 */
function describeError(prefix: string, error: unknown): string {
  try {
    const text = error instanceof Error ? String(error.message) : String(error);
    return `${prefix}: ${text.length > DIAGNOSTIC_MAX_LENGTH ? `${text.slice(0, DIAGNOSTIC_MAX_LENGTH)}...` : text}`;
  } catch {
    return `${prefix}: an exception that could not be described`;
  }
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}
