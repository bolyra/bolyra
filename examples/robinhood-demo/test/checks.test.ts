import assert from 'node:assert/strict';
import { test } from 'node:test';

import { EXPECTATIONS, checkScenario, type ScenarioResult } from '../src/checks';

const [portfolio, order, unauthorized, replay] = EXPECTATIONS;

const allowed: ScenarioResult = {
  status: 200,
  body: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: '{}' }] } },
};
const policyDenied: ScenarioResult = {
  status: 403,
  body: {
    jsonrpc: '2.0',
    id: 1,
    error: {
      code: -32001,
      message:
        'Bolyra policy denied: Tool "robinhood_place_stock_order" requires permissions 100b, agent has 1b',
    },
  },
};
const replayDenied: ScenarioResult = {
  status: 401,
  body: {
    jsonrpc: '2.0',
    id: 1,
    error: { code: -32000, message: 'Bolyra auth failed: Nonce already used — proof replay rejected' },
  },
};

test('the documented outcomes pass', () => {
  assert.equal(checkScenario(portfolio, allowed), null);
  assert.equal(checkScenario(order, allowed), null);
  assert.equal(checkScenario(unauthorized, policyDenied), null);
  assert.equal(checkScenario(replay, replayDenied), null);
});

test('a 401 for a different auth failure is not a replay rejection', () => {
  const malformed: ScenarioResult = {
    status: 401,
    body: { jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'Bolyra auth failed: Malformed proof bundle' } },
  };
  assert.notEqual(checkScenario(replay, malformed), null);
});

test('a 403 for a different policy reason is not the missing-permission denial', () => {
  const otherPolicy: ScenarioResult = {
    status: 403,
    body: { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'Bolyra policy denied: Tool "x" is not configured' } },
  };
  assert.notEqual(checkScenario(unauthorized, otherPolicy), null);
});

test('a 200 that carries a JSON-RPC error is not an allow', () => {
  const errorIn200: ScenarioResult = {
    status: 200,
    body: { jsonrpc: '2.0', id: 1, error: { code: -32603, message: 'upstream unavailable' } },
  };
  assert.notEqual(checkScenario(portfolio, errorIn200), null);
});

test('a 200 whose result is not real tool output is not an allow', () => {
  const wrap = (result: unknown): ScenarioResult => ({ status: 200, body: { jsonrpc: '2.0', id: 1, result } });
  // The mock answers an unknown tool with a 200 whose result wraps an error.
  assert.notEqual(checkScenario(portfolio, wrap({ error: { code: -32601, message: 'Unknown tool: x' } })), null);
  assert.notEqual(checkScenario(portfolio, wrap(null)), null);
  assert.notEqual(checkScenario(portfolio, wrap({ isError: true, content: [{ type: 'text', text: 'boom' }] })), null);
  assert.notEqual(checkScenario(portfolio, wrap({ content: [] })), null);
});

test('a denial that also carries a result is not a denial', () => {
  const both: ScenarioResult = {
    status: 403,
    body: { ...(policyDenied.body as object), result: { content: [{ type: 'text', text: '{}' }] } },
  };
  assert.notEqual(checkScenario(unauthorized, both), null);
});
