/**
 * @bolyra/adk: Bolyra signed approvals for ADK TypeScript FunctionTool.
 *
 * - `approvedTool` builds a FunctionTool whose side effect runs only for a signed approval of
 *   the exact call being executed.
 * - `approveConfirmation` runs on the approver's side and answers an ADK confirmation interrupt
 *   with a signed approval.
 * - `createInMemoryConsume` is a development-only single-use claim store.
 */
export { approvedTool, operationIdFor, OPERATION_ID_MAX_LENGTH } from './tool.js';
export type {
  ApprovedToolOptions,
  BindingFn,
  BlockedCode,
  BlockedToolResult,
  ExpectedBinding,
  ToolDecision,
  TrustedCall,
  ValidityPolicy,
} from './tool.js';
export { approveConfirmation, CONFIRMATION_FUNCTION_NAME } from './confirmation.js';
export type {
  ApproveConfirmationOptions,
  ConfirmationFunctionResponse,
  ConfirmationInterrupt,
  ReviewedCall,
} from './confirmation.js';
export { createInMemoryConsume } from './consume.js';
export type { ConsumeClaim, ConsumeFn } from '@bolyra/receipts';
