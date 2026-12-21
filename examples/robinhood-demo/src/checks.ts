// examples/robinhood-demo/src/checks.ts
// What each scenario must return for the demo to count it as passed.

export interface ScenarioResult {
  status: number;
  body: unknown;
}

export interface Expectation {
  title: string;
  status: number;
  /** Present on denials: the JSON-RPC error code and the reason the gateway must give. */
  denial?: { code: number; reason: string };
}

export const EXPECTATIONS: Expectation[] = [
  { title: 'Verified agent reads portfolio', status: 200 },
  { title: 'Verified agent places stock order', status: 200 },
  {
    title: 'Read-only agent blocked from trading',
    status: 403,
    denial: { code: -32001, reason: 'requires permissions 100b, agent has 1b' },
  },
  {
    title: 'Replay attack blocked (reuse nonce from scenario 1)',
    status: 401,
    denial: { code: -32000, reason: 'Nonce already used' },
  },
];

interface RpcBody {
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
 * Returns null when the scenario matches, otherwise why it does not.
 *
 * The HTTP status alone is not enough: a 401 is also what a malformed bundle
 * gets, and a 403 is what any policy refusal gets. A denial only counts when
 * the JSON-RPC error code and the stated reason are the ones this scenario is
 * meant to demonstrate; an allow only counts when a result came back.
 */
export function checkScenario(expected: Expectation, actual: ScenarioResult): string | null {
  if (actual.status !== expected.status) {
    return `expected HTTP ${expected.status}, got ${actual.status}`;
  }
  const body = (actual.body ?? {}) as RpcBody;
  if (!expected.denial) {
    if (body.error !== undefined) return `expected a result, got error ${JSON.stringify(body.error)}`;
    const problem = toolResultProblem(body.result);
    return problem === null ? null : `expected the tool's output, got ${problem}`;
  }
  if (body.result !== undefined) return 'expected a denial, but the response carries a result';
  const { code, reason } = expected.denial;
  if (body.error?.code !== code) {
    return `expected JSON-RPC error ${code}, got ${JSON.stringify(body.error?.code)}`;
  }
  if (typeof body.error.message !== 'string' || !body.error.message.includes(reason)) {
    return `expected the denial reason to include "${reason}", got ${JSON.stringify(body.error.message)}`;
  }
  return null;
}
