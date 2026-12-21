/**
 * What a tool call must return for a scenario to count it as correct.
 * No SDK imports here, so the checks can be tested on their own.
 */

export type Expected =
  | { kind: 'allowed' }
  | { kind: 'denied'; code: number; reason: string };

export const ALLOWED: Expected = { kind: 'allowed' };

/** Shield refuses a call that carries no proof bundle at all. */
export const MISSING_PROOF: Expected = {
  kind: 'denied',
  code: -32000,
  reason: 'missing proof bundle',
};

/** Shield refuses a proven call whose permission bits do not cover the tool. */
export function missingPermission(requiredBits: string, agentBits: string): Expected {
  return {
    kind: 'denied',
    code: -32001,
    reason: `requires permissions ${requiredBits}, agent has ${agentBits}`,
  };
}

interface RpcResponse {
  result?: unknown;
  error?: { code?: unknown; message?: unknown };
}

/**
 * Why a JSON-RPC `result` is not a successful tool call, or null if it is.
 * A defined result is not enough: an upstream can answer 200 with a result
 * that is null, that wraps an error, or that sets `isError`.
 */
function toolResultProblem(result: unknown): string | null {
  if (result === null || typeof result !== 'object') return `no tool result (${JSON.stringify(result)})`;
  const r = result as { error?: unknown; isError?: unknown; content?: unknown };
  if (r.error !== undefined) return `a result wrapping an error ${JSON.stringify(r.error)}`;
  if (r.isError === true) return 'a result flagged isError';
  const first: unknown = Array.isArray(r.content) ? r.content[0] : undefined;
  const item = (first ?? {}) as { type?: unknown; text?: unknown };
  if (item.type !== 'text' || typeof item.text !== 'string' || item.text.length === 0) {
    return 'a result with no text content';
  }
  return null;
}

/**
 * Returns null when the response matches, otherwise why it does not.
 *
 * "Denied" on its own is not enough: every auth failure shares code -32000
 * and every policy refusal shares -32001, so a denial only counts when its
 * code and stated reason are the ones the scenario is meant to demonstrate.
 */
export function checkCall(expected: Expected, res: unknown): string | null {
  const r = (res ?? {}) as RpcResponse;
  if (expected.kind === 'allowed') {
    if (r.error !== undefined) return `expected ALLOWED, got error ${JSON.stringify(r.error)}`;
    const problem = toolResultProblem(r.result);
    return problem === null ? null : `expected ALLOWED with the tool's output, got ${problem}`;
  }
  if (r.error === undefined) return `expected DENIED (${expected.reason}), but the call was allowed`;
  if (r.result !== undefined) return `expected DENIED (${expected.reason}), but the response carries a result`;
  if (r.error.code !== expected.code) {
    return `expected error ${expected.code}, got ${JSON.stringify(r.error.code)}`;
  }
  if (typeof r.error.message !== 'string' || !r.error.message.includes(expected.reason)) {
    return `expected the denial reason to include "${expected.reason}", got ${JSON.stringify(r.error.message)}`;
  }
  return null;
}
