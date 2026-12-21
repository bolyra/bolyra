/**
 * Shared dev identities and helpers for the X MCP demo.
 * Uses createDevIdentities() — no circuit artifacts needed.
 */
import * as path from 'path';

import { createDevIdentities } from '@bolyra/sdk';
import { attachBolyraProof, attachDelegatedBolyraProof } from '@bolyra/mcp';

import { checkCall, type Expected } from './checks';

/**
 * The published @bolyra/shield CLI, installed by `npm install` in this
 * directory. It sits beside the package entry point (dist/index.js → dist/cli.js).
 */
export const SHIELD_BIN = path.resolve(path.dirname(require.resolve('@bolyra/shield')), 'cli.js');

/** The demo directory; Shield is started here so the paths below stay relative. */
export const DEMO_DIR = path.resolve(__dirname, '..');

/**
 * Relative on purpose: Shield splits `--server` on whitespace, so an absolute
 * path would break in a checkout whose path contains a space.
 */
export const MOCK_SERVER = 'npx tsx src/mock-x-server.ts';
export const CONFIG = 'shield.yaml';

/** Full-permission agent (all 8 bits). */
export async function createFullAgent() {
  return createDevIdentities();
}

/** Read-only agent (READ_DATA only). */
export async function createReadOnlyAgent() {
  return createDevIdentities({ permissionBitmask: 0b00000001n });
}

export async function proveFullAccess() {
  const { human, agent } = await createFullAgent();
  return attachBolyraProof(human, agent, { devMode: true });
}

export async function proveReadOnly() {
  const full = await createFullAgent();
  const readOnly = await createReadOnlyAgent();
  return attachDelegatedBolyraProof(
    full.human,
    full.agent,
    [{
      delegator: full.agent,
      delegatorOperatorPrivateKey: full.operatorKey,
      delegateeCommitment: readOnly.agent.commitment,
      delegateeScope: 0b00000001n,
      delegateeExpiry: full.agent.expiryTimestamp,
    }],
    { devMode: true },
  );
}

export function jsonRpcCall(id: number, toolName: string, args: Record<string, any>, meta?: any) {
  return JSON.stringify({
    jsonrpc: '2.0',
    method: 'tools/call',
    id,
    params: {
      name: toolName,
      arguments: args,
      ...(meta ? { _meta: meta } : {}),
    },
  });
}

export function jsonRpcInit(id: number) {
  return JSON.stringify({
    jsonrpc: '2.0',
    method: 'initialize',
    id,
    params: {
      protocolVersion: '2025-03-26',
      clientInfo: { name: 'x-mcp-demo', version: '0.1.0' },
      capabilities: {},
    },
  });
}

export function printHeader(title: string) {
  const line = '='.repeat(60);
  console.log(`\n${line}`);
  console.log(`  ${title}`);
  console.log(`${line}\n`);
}

/** Wait to ensure unique nonce (dev mode uses second-level timestamps). */
export const tick = () => new Promise<void>(r => setTimeout(r, 1100));

export function printResult(label: string, res: any) {
  if (res.error) {
    console.log(`  [DENIED] ${label}`);
    console.log(`    Error ${res.error.code}: ${res.error.message}\n`);
  } else {
    console.log(`  [ALLOWED] ${label}`);
    const text = res.result?.content?.[0]?.text ?? JSON.stringify(res.result);
    console.log(`    Response: ${text.slice(0, 120)}\n`);
  }
}

const failures: string[] = [];

/** Prints the response and records a failure unless it matches `expected`. */
export function expectResult(label: string, res: any, expected: Expected) {
  printResult(label, res);
  const problem = checkCall(expected, res);
  if (problem !== null) {
    failures.push(`${label}: ${problem}`);
    console.log(`    UNEXPECTED: ${problem}\n`);
  }
}

/** Prints the scenario summary, or what went wrong; a failed scenario exits non-zero. */
export function finish(summary: string) {
  if (failures.length === 0) {
    console.log(`  Result: ${summary}\n`);
    return;
  }
  console.log(`  Result: FAILED — ${failures.length} call(s) did not behave as documented:`);
  for (const f of failures) console.log(`    - ${f}`);
  console.log('');
  process.exitCode = 1;
}
