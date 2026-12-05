/**
 * @bolyra/approvals — approval boundary checks for AI agent tool calls.
 *
 * Seven scenarios run against an approval flow through an adapter its operator
 * writes. See README.md for what a passing report does and does not establish.
 */
export { APPROVAL_CHECKS_STATEMENT, APPROVAL_CHECK_IDS, ApprovalChecksInputError, runApprovalChecks } from './checks';
export type {
  ApprovalBoundaryAdapter,
  AttemptResult,
  CheckCall,
  CheckCalls,
  CheckId,
  CheckResult,
  ChecksReport,
  JsonObject,
  JsonPrimitive,
  JsonValue,
  RunApprovalChecksOptions,
} from './checks';
