import { isDeepStrictEqual } from 'node:util';
import { createApprovalReceipt } from '@bolyra/receipts';
import type {
  ApprovalReceiptPayload,
  ApprovalValidity,
  JsonObject,
  ReceiptSignerConfig,
  SignedReceipt,
} from '@bolyra/receipts';

/** Name of the function call ADK emits when a tool needs confirmation. */
export const CONFIRMATION_FUNCTION_NAME = 'adk_request_confirmation';

/** The `adk_request_confirmation` function call, as it appears in an ADK event. */
export interface ConfirmationInterrupt {
  id?: string;
  name?: string;
  args?: Record<string, unknown>;
}

/** The call a person (or policy) actually reviewed. */
export interface ReviewedCall {
  name: string;
  args: JsonObject;
}

export interface ApproveConfirmationOptions {
  /** The `adk_request_confirmation` function call being answered. */
  interrupt: ConfirmationInterrupt;
  /**
   * What the approver was shown. It must equal the call inside the interrupt, or nothing is
   * signed: an approval is only ever issued for the call that was reviewed.
   */
  reviewed: ReviewedCall;
  /**
   * What the approval is bound to. The tool derives the same three values by itself at
   * execution; these must match them. `operationId` is normally
   * `operationIdFor({ sessionId, functionCallId: <the original call's id> })`.
   */
  binding: { requester: string; audience: string; operationId: string };
  /** The approver's signing key. Keep it on the approver's side; the agent never needs it. */
  signer: ReceiptSignerConfig;
  /** Who approved, in the operator's own naming. Recorded in the receipt; not verified by this package. */
  approver: string;
  /** Where the decision was made, as an identifier without spaces (for example `support-console:refund-review`). */
  source: string;
  /** Defaults to `{ kind: 'once' }`. `until` approvals need a tool with the `time-limited` policy. */
  validity?: { kind: 'once' } | { kind: 'until'; notAfter: string | Date };
  /** Decision time. Defaults to now. */
  now?: Date;
}

/** The function response that answers the interrupt. Send it as `{ functionResponse: <this> }`. */
export interface ConfirmationFunctionResponse {
  id: string;
  name: typeof CONFIRMATION_FUNCTION_NAME;
  response: {
    confirmed: true;
    payload: { receipt: SignedReceipt<ApprovalReceiptPayload> };
  };
}

const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Signs an approval for the call inside an ADK confirmation interrupt and returns the function
 * response that carries it back to the tool.
 *
 * Runs on the approver's side. It throws, and signs nothing, if the interrupt is not a
 * confirmation request, if the reviewed call differs from the call in the interrupt, or if any
 * binding value is missing.
 */
export function approveConfirmation(options: ApproveConfirmationOptions): ConfirmationFunctionResponse {
  const { interrupt, reviewed, binding, signer, approver, source } = options;

  if (!isPlainObject(interrupt) || interrupt.name !== CONFIRMATION_FUNCTION_NAME) {
    throw new TypeError(`approveConfirmation: interrupt is not an ${CONFIRMATION_FUNCTION_NAME} function call`);
  }
  if (!nonEmpty(interrupt.id)) throw new TypeError('approveConfirmation: interrupt has no id');
  const original = isPlainObject(interrupt.args) ? interrupt.args.originalFunctionCall : undefined;
  if (!isPlainObject(original) || !nonEmpty(original.id) || !nonEmpty(original.name) || !isPlainObject(original.args)) {
    throw new TypeError('approveConfirmation: interrupt has no originalFunctionCall with an id, a name and arguments');
  }

  if (!isPlainObject(reviewed) || !nonEmpty(reviewed.name) || !isPlainObject(reviewed.args)) {
    throw new TypeError('approveConfirmation: reviewed must be the { name, args } the approver was shown');
  }
  // Compare through JSON so only what would travel on the wire counts.
  const originalArgs = JSON.parse(JSON.stringify(original.args)) as JsonObject;
  const reviewedArgs = JSON.parse(JSON.stringify(reviewed.args)) as JsonObject;
  if (reviewed.name !== original.name || !isDeepStrictEqual(reviewedArgs, originalArgs)) {
    throw new Error('approveConfirmation: the reviewed call is not the call in the interrupt; nothing was signed');
  }

  if (!isPlainObject(binding) || !nonEmpty(binding.requester) || !nonEmpty(binding.audience) || !nonEmpty(binding.operationId)) {
    throw new TypeError('approveConfirmation: binding needs a non-empty requester, audience and operationId');
  }
  if (!nonEmpty(approver)) throw new TypeError('approveConfirmation: approver is required');
  if (!nonEmpty(source)) throw new TypeError('approveConfirmation: source is required');

  const now = options.now ?? new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('approveConfirmation: now is not a valid Date');

  let validity: ApprovalValidity = { kind: 'once' };
  if (options.validity !== undefined) {
    if (options.validity.kind === 'until') {
      const notAfter = options.validity.notAfter instanceof Date ? options.validity.notAfter : new Date(options.validity.notAfter);
      if (Number.isNaN(notAfter.getTime())) throw new TypeError('approveConfirmation: validity.notAfter is not a valid date');
      if (notAfter.getTime() <= now.getTime()) throw new TypeError('approveConfirmation: validity.notAfter must be after the decision time');
      validity = { kind: 'until', notAfter: notAfter.toISOString() };
    } else if (options.validity.kind !== 'once') {
      throw new TypeError("approveConfirmation: validity.kind must be 'once' or 'until'");
    }
  }

  const receipt = createApprovalReceipt(
    {
      issuedAt: Math.floor(now.getTime() / 1000),
      binding: {
        requester: binding.requester,
        audience: binding.audience,
        tool: original.name,
        operationId: binding.operationId,
      },
      approval: { approver, source, decision: 'approved', decidedAt: now.toISOString(), validity },
      argumentsJson: JSON.stringify(originalArgs),
    },
    signer,
  );

  return {
    id: interrupt.id,
    name: CONFIRMATION_FUNCTION_NAME,
    response: { confirmed: true, payload: { receipt } },
  };
}
