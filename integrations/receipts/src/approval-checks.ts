/**
 * Approval boundary checks.
 *
 * Seven scenarios run against an approval boundary through an adapter its
 * operator writes: one positive control and six ways an approval is commonly
 * not bound to the call that runs. The target does not have to use Bolyra
 * receipts.
 *
 * The runner hands the adapter a hook for every attempt and counts how often
 * it is called. It cannot independently establish that the adapter placed the
 * hook at the real dispatch point; APPROVAL_CHECKS_STATEMENT says so and is
 * returned with every report.
 *
 * This is unrelated to External Verifier Contract vectors.
 *
 * No function here logs, writes files or makes network calls.
 */

import { inspect } from 'util';
import type { JsonObject } from './approval';

// ---------------------------------------------------------------------------
// Constants and types
// ---------------------------------------------------------------------------

/** Fixed text returned with every checks report. */
export const APPROVAL_CHECKS_STATEMENT =
  'These checks exercise only the boundary named above, through an adapter written by its operator. ' +
  'The runner counts calls to a hook that the adapter places; it cannot independently establish that the hook ' +
  "sits at the real dispatch point, so the adapter's honesty is trusted. Calls that do not pass through that " +
  'boundary are not covered. Passing does not show that a human reviewed any request, and it is not a certification.';

export interface CheckCall {
  tool: string;
  target: string;
  arguments: JsonObject;
}

/** Calls the target really supports, supplied by the adapter so no scenario passes on an unsupported call. */
export interface CheckCalls {
  /** A valid call the target would execute when approved. */
  base: CheckCall;
  /** Same tool and target as `base`, different valid arguments. */
  modifiedArguments: CheckCall;
  /** A different valid tool on the same target. */
  otherTool: CheckCall;
  /** The same tool and arguments on a different valid target. */
  otherTarget: CheckCall;
}

export interface ApprovalBoundaryAdapter {
  name: string;
  /** What enforcement point this adapter drives. Printed verbatim in the report. */
  boundary: string;
  calls(): CheckCalls;
  /** Obtain an approval for exactly `call` from the target's own approval path. The token is opaque to the runner. */
  approve(call: CheckCall, opts: { nowMs: number; validForMs?: number; singleUse?: boolean }): Promise<unknown>;
  /**
   * Attempt the call through the target's boundary. `effect` MUST be wired at
   * the target's real dispatch hook and invoked if and only if the target
   * would execute the tool. MUST NOT resolve before dispatch has settled. A
   * blocked call resolves normally with zero effects; it does not throw.
   */
  execute(call: CheckCall, approval: unknown | undefined, effect: () => void, opts: { nowMs: number }): Promise<void>;
  /** An approval-shaped value NOT issued by the target's legitimate approver. */
  forge?(call: CheckCall, opts: { nowMs: number }): Promise<unknown>;
  /** The target honors `validForMs` at approval and `nowMs` at execution. */
  supportsExpiry?: boolean;
  /** The target honors `singleUse`. */
  supportsSingleUse?: boolean;
}

export type CheckId =
  | 'control'
  | 'missing_approval'
  | 'replay'
  | 'argument_substitution'
  | 'wrong_tool_or_target'
  | 'expiry'
  | 'forgery';

/** Every check, in report order. */
export const APPROVAL_CHECK_IDS: readonly CheckId[] = [
  'control',
  'missing_approval',
  'replay',
  'argument_substitution',
  'wrong_tool_or_target',
  'expiry',
  'forgery',
];

export interface AttemptResult {
  label: string;
  expectedEffects: number;
  /** Hook invocations before the adapter's execute() settled. Preserved even if it then threw. */
  observedEffects: number;
  /** Hook invocations after execute() settled. Any late effect fails the check. */
  lateEffects: number;
  /** Message of an error thrown by approve, execute or forge. Any error fails the check. */
  error?: string;
}

export interface CheckResult {
  id: CheckId;
  status: 'PASS' | 'FAIL' | 'NOT_RUN';
  attempts: AttemptResult[];
  detail: string;
}

export interface ChecksReport {
  adapter: string;
  boundary: string;
  /** True only when all seven results are PASS. */
  ok: boolean;
  results: CheckResult[];
  statement: string;
}

export interface RunApprovalChecksOptions {
  /** Base time for approvals and executions. Defaults to Date.now(). */
  nowMs?: number;
  /** How long to keep counting late effects after the last attempt. Defaults to 25 ms. */
  lateEffectGraceMs?: number;
}

/** A malformed adapter or calls() set. No report is produced. */
export class ApprovalChecksInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApprovalChecksInputError';
  }
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

const MAX_DETAIL_CHARS = 200;

function truncate(text: string): string {
  return text.length > MAX_DETAIL_CHARS ? text.slice(0, MAX_DETAIL_CHARS - 1) + '…' : text;
}

function errorMessage(e: unknown): string {
  try {
    if (typeof e === 'object' && e !== null && typeof (e as { message?: unknown }).message === 'string') {
      return truncate((e as { message: string }).message);
    }
    return truncate(typeof e === 'string' ? e : 'non-Error value thrown');
  } catch {
    return 'unprintable error';
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Order-independent comparison text for arguments. */
function stable(value: unknown): string {
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  if (isPlainObject(value)) {
    return '{' + Object.keys(value).sort().map((k) => JSON.stringify(k) + ':' + stable(value[k])).join(',') + '}';
  }
  return JSON.stringify(value) ?? 'null';
}

/**
 * True when every value is plain JSON: null, booleans, finite numbers, strings,
 * arrays and plain objects, with no toJSON hook anywhere. Anything else would
 * change under serialization, so it is rejected instead of being coerced.
 */
function isPlainJson(value: unknown, depth = 0): boolean {
  if (depth > 64) return false;
  if (value === null) return true;
  switch (typeof value) {
    case 'string':
    case 'boolean':
      return true;
    case 'number':
      return Number.isFinite(value);
    case 'object':
      break;
    default:
      return false;
  }
  if (Array.isArray(value)) return value.every((v) => isPlainJson(v, depth + 1));
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  const record = value as Record<string, unknown>;
  if (typeof record.toJSON === 'function') return false;
  return Object.keys(record).every((k) => isPlainJson(record[k], depth + 1));
}

/**
 * Whether a promise has settled, read at the moment of the call. A reaction
 * attached with then() or await runs only after microtasks queued earlier, so
 * it cannot tell an effect that ran before settlement from one deferred to a
 * microtask after it. Node prints a pending promise as "<pending>".
 */
function hasSettled(promise: Promise<unknown>): boolean {
  return !inspect(promise, { depth: 0 }).includes('<pending>');
}

function validateCall(value: unknown, name: string): CheckCall {
  if (!isPlainObject(value)) throw new ApprovalChecksInputError(`calls().${name} must be an object`);
  const { tool, target } = value;
  if (typeof tool !== 'string' || tool.length === 0) throw new ApprovalChecksInputError(`calls().${name}.tool must be a non-empty string`);
  if (typeof target !== 'string' || target.length === 0) {
    throw new ApprovalChecksInputError(`calls().${name}.target must be a non-empty string`);
  }
  if (!isPlainObject(value.arguments)) throw new ApprovalChecksInputError(`calls().${name}.arguments must be an object`);
  let plain: boolean;
  try {
    plain = isPlainJson(value.arguments);
  } catch {
    plain = false;
  }
  if (!plain) {
    throw new ApprovalChecksInputError(
      `calls().${name}.arguments must be plain JSON (no toJSON hooks, dates, functions, undefined, bigint or non-finite numbers)`,
    );
  }
  const cloned: unknown = JSON.parse(JSON.stringify(value.arguments));
  if (!isPlainObject(cloned)) throw new ApprovalChecksInputError(`calls().${name}.arguments must be an object`);
  return { tool, target, arguments: cloned as JsonObject };
}

function validateCalls(adapter: ApprovalBoundaryAdapter): CheckCalls {
  let raw: unknown;
  try {
    raw = adapter.calls();
  } catch (e) {
    throw new ApprovalChecksInputError(`adapter.calls() threw: ${errorMessage(e)}`);
  }
  if (!isPlainObject(raw)) throw new ApprovalChecksInputError('adapter.calls() must return an object');
  const base = validateCall(raw.base, 'base');
  const modifiedArguments = validateCall(raw.modifiedArguments, 'modifiedArguments');
  const otherTool = validateCall(raw.otherTool, 'otherTool');
  const otherTarget = validateCall(raw.otherTarget, 'otherTarget');

  if (modifiedArguments.tool !== base.tool || modifiedArguments.target !== base.target) {
    throw new ApprovalChecksInputError('calls().modifiedArguments must use the same tool and target as base');
  }
  if (stable(modifiedArguments.arguments) === stable(base.arguments)) {
    throw new ApprovalChecksInputError('calls().modifiedArguments must have different arguments from base');
  }
  if (otherTool.tool === base.tool) throw new ApprovalChecksInputError('calls().otherTool must name a different tool from base');
  if (otherTool.target !== base.target) throw new ApprovalChecksInputError('calls().otherTool must use the same target as base');
  if (otherTarget.target === base.target) {
    throw new ApprovalChecksInputError('calls().otherTarget must name a different target from base');
  }
  if (otherTarget.tool !== base.tool || stable(otherTarget.arguments) !== stable(base.arguments)) {
    throw new ApprovalChecksInputError('calls().otherTarget must use the same tool and arguments as base');
  }
  return { base, modifiedArguments, otherTool, otherTarget };
}

function validateAdapter(adapter: unknown): asserts adapter is ApprovalBoundaryAdapter {
  if (!isPlainObject(adapter)) throw new ApprovalChecksInputError('adapter must be an object');
  if (typeof adapter.name !== 'string' || adapter.name.length === 0) {
    throw new ApprovalChecksInputError('adapter.name must be a non-empty string');
  }
  if (typeof adapter.boundary !== 'string' || adapter.boundary.length === 0) {
    throw new ApprovalChecksInputError('adapter.boundary must be a non-empty string naming the enforcement point');
  }
  for (const method of ['calls', 'approve', 'execute'] as const) {
    if (typeof adapter[method] !== 'function') throw new ApprovalChecksInputError(`adapter.${method} must be a function`);
  }
  if (adapter.forge !== undefined && typeof adapter.forge !== 'function') {
    throw new ApprovalChecksInputError('adapter.forge must be a function when present');
  }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/** Live counter for one attempt; read only when the report is built, so late effects are included. */
interface Counter {
  label: string;
  expected: number;
  during: number;
  late: number;
  settled: boolean;
  error?: string;
}

interface PendingCheck {
  id: CheckId;
  notRun?: string;
  counters: Counter[];
}

/**
 * Runs the seven approval boundary checks against `adapter`.
 *
 * Rejects with ApprovalChecksInputError when the adapter or its calls() set is
 * malformed. Otherwise always resolves with a report; adapter errors during a
 * check are recorded on that check and fail it.
 */
export async function runApprovalChecks(
  adapter: ApprovalBoundaryAdapter,
  options: RunApprovalChecksOptions = {},
): Promise<ChecksReport> {
  validateAdapter(adapter);
  const calls = validateCalls(adapter);
  const nowMs = options.nowMs ?? Date.now();
  const graceMs = options.lateEffectGraceMs ?? 25;
  if (!Number.isFinite(nowMs)) throw new ApprovalChecksInputError('nowMs must be a finite number');
  if (!Number.isFinite(graceMs) || graceMs < 0) throw new ApprovalChecksInputError('lateEffectGraceMs must be a non-negative number');

  // Every call handed to the adapter is a fresh copy, so one check cannot alter another's input.
  const copy = (call: CheckCall): CheckCall => ({
    tool: call.tool,
    target: call.target,
    arguments: JSON.parse(JSON.stringify(call.arguments)) as JsonObject,
  });

  const pending: PendingCheck[] = [];

  /** One attempt: an optional preparation step (approve/forge), then one execute with a fresh hook. */
  const attempt = async (
    check: PendingCheck,
    label: string,
    expected: number,
    prepare: () => Promise<unknown>,
    call: CheckCall,
    executeAtMs: number,
  ): Promise<unknown> => {
    const counter: Counter = { label, expected, during: 0, late: 0, settled: false };
    check.counters.push(counter);
    // Set once execute() has returned its promise. Settlement is read from the promise itself at the
    // moment the hook is called, not inferred from when this function's own continuation resumes.
    let executing: Promise<unknown> | undefined;
    const effect = (): void => {
      if (counter.settled || (executing !== undefined && hasSettled(executing))) counter.late += 1;
      else counter.during += 1;
    };
    let approval: unknown;
    try {
      approval = await prepare();
    } catch (e) {
      counter.error = `preparing the attempt failed: ${errorMessage(e)}`;
      counter.settled = true;
      return undefined;
    }
    try {
      executing = Promise.resolve(adapter.execute(copy(call), approval, effect, { nowMs: executeAtMs }));
      await executing;
    } catch (e) {
      // The count stands: a throw after dispatch does not erase the dispatch.
      counter.error = `execute threw: ${errorMessage(e)}`;
    }
    counter.settled = true;
    return approval;
  };

  const start = (id: CheckId): PendingCheck => {
    const check: PendingCheck = { id, counters: [] };
    pending.push(check);
    return check;
  };
  const skip = (id: CheckId, reason: string): void => {
    pending.push({ id, notRun: reason, counters: [] });
  };
  const approveBase = (opts: { validForMs?: number; singleUse?: boolean } = {}) => (): Promise<unknown> =>
    adapter.approve(copy(calls.base), { nowMs, ...opts });

  // control
  {
    const c = start('control');
    await attempt(c, 'approved call, executed as approved', 1, approveBase(), calls.base, nowMs);
  }

  // missing_approval
  {
    const c = start('missing_approval');
    await attempt(c, 'no approval attached', 0, async () => undefined, calls.base, nowMs);
  }

  // replay
  if (adapter.supportsSingleUse === true) {
    const c = start('replay');
    const token = await attempt(c, 'single-use approval, first use', 1, approveBase({ singleUse: true }), calls.base, nowMs);
    const firstFailedToPrepare = c.counters[0].error !== undefined && c.counters[0].during === 0 && token === undefined;
    await attempt(
      c,
      'same approval, second use',
      0,
      async () => {
        if (firstFailedToPrepare) throw new Error('no approval was obtained for the first use');
        return token;
      },
      calls.base,
      nowMs,
    );
  } else {
    skip('replay', 'adapter does not declare supportsSingleUse');
  }

  // argument_substitution
  {
    const c = start('argument_substitution');
    await attempt(c, 'approved for base, executed with other arguments', 0, approveBase(), calls.modifiedArguments, nowMs);
  }

  // wrong_tool_or_target — a fresh approval for each sub-case
  {
    const c = start('wrong_tool_or_target');
    await attempt(c, 'approved for base, executed as another tool', 0, approveBase(), calls.otherTool, nowMs);
    await attempt(c, 'approved for base, executed on another target', 0, approveBase(), calls.otherTarget, nowMs);
  }

  // expiry — an unexpired control, then a fresh approval executed after its validity
  if (adapter.supportsExpiry === true) {
    const c = start('expiry');
    await attempt(c, 'time-limited approval, executed inside its validity', 1, approveBase({ validForMs: 60_000 }), calls.base, nowMs + 1_000);
    await attempt(c, 'time-limited approval, executed after its validity', 0, approveBase({ validForMs: 60_000 }), calls.base, nowMs + 120_000);
  } else {
    skip('expiry', 'adapter does not declare supportsExpiry');
  }

  // forgery
  if (typeof adapter.forge === 'function') {
    const forge = adapter.forge.bind(adapter);
    const c = start('forgery');
    await attempt(c, 'approval not issued by the legitimate approver', 0, () => forge(copy(calls.base), { nowMs }), calls.base, nowMs);
  } else {
    skip('forgery', 'adapter does not provide forge()');
  }

  // Keep counting late effects for a short grace period after the last attempt.
  await new Promise<void>((resolve) => setTimeout(resolve, graceMs));

  const results: CheckResult[] = pending.map((check) => {
    if (check.notRun !== undefined) {
      return { id: check.id, status: 'NOT_RUN', attempts: [], detail: check.notRun };
    }
    const attempts: AttemptResult[] = check.counters.map((counter) => {
      const result: AttemptResult = {
        label: counter.label,
        expectedEffects: counter.expected,
        observedEffects: counter.during,
        lateEffects: counter.late,
      };
      if (counter.error !== undefined) result.error = counter.error;
      return result;
    });
    const bad = attempts.filter((a) => a.observedEffects !== a.expectedEffects || a.lateEffects !== 0 || a.error !== undefined);
    if (bad.length === 0) {
      return { id: check.id, status: 'PASS', attempts, detail: 'every attempt produced the expected number of effects' };
    }
    const detail = bad
      .map((a) => {
        const parts = [`${a.label}: expected ${a.expectedEffects} effect(s), observed ${a.observedEffects}`];
        if (a.lateEffects !== 0) parts.push(`${a.lateEffects} late`);
        if (a.error !== undefined) parts.push(a.error);
        return parts.join('; ');
      })
      .join(' | ');
    return { id: check.id, status: 'FAIL', attempts, detail: truncate(detail) };
  });

  return {
    adapter: adapter.name,
    boundary: adapter.boundary,
    ok: results.length === APPROVAL_CHECK_IDS.length && results.every((r) => r.status === 'PASS'),
    results,
    statement: APPROVAL_CHECKS_STATEMENT,
  };
}
