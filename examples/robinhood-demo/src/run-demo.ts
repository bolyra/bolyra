// examples/robinhood-demo/src/run-demo.ts
// Demo orchestrator: starts mock Robinhood MCP + Bolyra gateway, runs 4 scenarios.

import { spawn, ChildProcess } from 'child_process';
import * as path from 'path';

import { EXPECTATIONS, checkScenario, type ScenarioResult } from './checks';

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const MOCK_PORT = 3100;
const GATEWAY_PORT = 4100;
const GATEWAY_URL = `http://localhost:${GATEWAY_PORT}`;

// The published @bolyra/gateway CLI, installed by `npm install` in this directory.
// Its CLI sits beside the package entry point (dist/index.js → dist/cli.js).
const GATEWAY_BIN = path.resolve(path.dirname(require.resolve('@bolyra/gateway')), 'cli.js');
const CONFIG_PATH = path.resolve(__dirname, '../gateway.yaml');
const MOCK_SERVER_PATH = path.resolve(__dirname, 'mock-robinhood-mcp.ts');

// ---------------------------------------------------------------------------
// Dev bundle helper
// ---------------------------------------------------------------------------

interface Proof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
  publicSignals: string[];
}

function makeDevBundle(permissionBitmask: number, commitmentSeed: number): string {
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const entropy = BigInt(Math.floor(Math.random() * 2 ** 32));
  const nonce = ((nowSec << 64n) | entropy).toString();

  const dummyProof: Proof = {
    pi_a: ['0', '0', '1'],
    pi_b: [['0', '0'], ['0', '0'], ['1', '0']],
    pi_c: ['0', '0', '1'],
    publicSignals: ['0', '0', '0', '0'],
  };

  const bundle = {
    v: 1,
    _dev: true,
    humanProof: { ...dummyProof },
    agentProof: {
      ...dummyProof,
      publicSignals: ['0', '0', '0', String(permissionBitmask)],
    },
    nonce,
    credentialCommitment: String(commitmentSeed),
  };

  return Buffer.from(JSON.stringify(bundle)).toString('base64');
}

// ---------------------------------------------------------------------------
// JSON-RPC helper
// ---------------------------------------------------------------------------

async function callGateway(
  toolName: string,
  toolArgs: Record<string, unknown>,
  authToken: string,
): Promise<ScenarioResult> {
  const rpcBody = {
    jsonrpc: '2.0',
    id: Date.now(),
    method: 'tools/call',
    params: { name: toolName, arguments: toolArgs },
  };

  const res = await fetch(GATEWAY_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bolyra ${authToken}`,
    },
    body: JSON.stringify(rpcBody),
  });

  const body = await res.json();
  return { status: res.status, body };
}

// ---------------------------------------------------------------------------
// Process management
// ---------------------------------------------------------------------------

const children: ChildProcess[] = [];

function startMockServer(): ChildProcess {
  // `node --import tsx`, not `npx tsx`: one process, so SIGTERM reaches the
  // server itself. Through npx the signal stops the wrapper and can leave the
  // server holding its port for the next run.
  const child = spawn(process.execPath, ['--import', 'tsx', MOCK_SERVER_PATH], {
    cwd: path.resolve(__dirname, '..'),
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, MOCK_PORT: String(MOCK_PORT) },
  });
  children.push(child);

  child.stdout?.on('data', (data: Buffer) => {
    const line = data.toString().trim();
    if (line) console.log(`  [mock] ${line}`);
  });
  child.stderr?.on('data', (data: Buffer) => {
    const line = data.toString().trim();
    if (line) console.log(`  [mock:err] ${line}`);
  });

  return child;
}

function startGateway(): ChildProcess {
  const child = spawn('node', [GATEWAY_BIN, '--config', CONFIG_PATH, '--dev'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(child);

  child.stdout?.on('data', (data: Buffer) => {
    const line = data.toString().trim();
    if (line) console.log(`  [gateway] ${line}`);
  });
  child.stderr?.on('data', (data: Buffer) => {
    const line = data.toString().trim();
    if (line) console.log(`  [gateway:err] ${line}`);
  });

  return child;
}

/** Stops both servers and waits until they are gone, so their ports are free again. */
async function killAll(): Promise<void> {
  await Promise.all(
    children.map(
      (child) =>
        new Promise<void>((resolve) => {
          if (child.exitCode !== null || child.signalCode !== null) return resolve();
          const force = setTimeout(() => child.kill('SIGKILL'), 3000);
          child.once('exit', () => {
            clearTimeout(force);
            resolve();
          });
          child.kill('SIGTERM');
        }),
    ),
  );
}

/**
 * Resolves once `child` prints `banner`, which both servers do from inside
 * their own `listen` callback. Probing the port instead would be satisfied by
 * any process already listening there, and the scenarios would then run
 * against something that is not this demo.
 */
function waitForBanner(
  child: ChildProcess,
  name: string,
  banner: string,
  timeoutMs = 20_000,
): Promise<void> {
  return new Promise((resolve, reject) => {
    let seen = '';
    const onData = (data: Buffer): void => {
      seen += data.toString();
      if (seen.includes(banner)) settle();
    };
    const settle = (err?: Error): void => {
      clearTimeout(timer);
      child.stdout?.off('data', onData);
      child.off('exit', onExit);
      child.off('error', onError);
      if (err) reject(err);
      else resolve();
    };
    const onExit = (code: number | null): void =>
      settle(new Error(`${name} exited before it started listening (exit code ${code})`));
    const onError = (err: Error): void => settle(new Error(`${name} failed to start: ${err.message}`));
    const timer = setTimeout(
      () => settle(new Error(`${name} did not start within ${timeoutMs / 1000}s`)),
      timeoutMs,
    );
    child.stdout?.on('data', onData);
    child.once('exit', onExit);
    child.once('error', onError);
  });
}

// ---------------------------------------------------------------------------
// Scenario runner
// ---------------------------------------------------------------------------

function banner(n: number, title: string): void {
  console.log(`\n${'='.repeat(70)}`);
  console.log(`  Scenario ${n}: ${title}`);
  console.log('='.repeat(70));
}

function report(n: number, r: ScenarioResult): boolean {
  const expected = EXPECTATIONS[n - 1];
  banner(n, expected.title);
  console.log(`  Status: ${r.status}`);
  console.log(`  Body:   ${JSON.stringify(r.body, null, 2)}`);
  const problem = checkScenario(expected, r);
  console.log(problem === null ? '  \u2705 PASS' : `  \u274c FAIL — ${problem}`);
  return problem === null;
}

/** Runs the four scenarios; returns how many passed. */
async function runScenarios(): Promise<number> {
  const order = { symbol: 'AAPL', side: 'buy', quantity: 10, type: 'market' };
  const outcomes: boolean[] = [];

  // 1. Trader (READ+WRITE+FINANCIAL_SMALL) reads the portfolio → allowed.
  const traderBundle1 = makeDevBundle(7, 1001);
  outcomes.push(report(1, await callGateway('robinhood_get_portfolio', {}, traderBundle1)));

  // 2. Same permissions, fresh bundle, places a stock order → allowed.
  const traderBundle2 = makeDevBundle(7, 1001);
  outcomes.push(report(2, await callGateway('robinhood_place_stock_order', order, traderBundle2)));

  // 3. Reader (READ_DATA only) tries the same order → 403, missing permission.
  const readerBundle = makeDevBundle(1, 2002);
  outcomes.push(report(3, await callGateway('robinhood_place_stock_order', order, readerBundle)));

  // 4. The EXACT bundle from scenario 1 again → 401, nonce replay.
  outcomes.push(report(4, await callGateway('robinhood_get_portfolio', {}, traderBundle1)));

  const passed = outcomes.filter(Boolean).length;
  console.log(`\n${'='.repeat(70)}`);
  console.log(`  Summary: ${passed}/${outcomes.length} scenarios passed`);
  console.log('='.repeat(70));
  return passed;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  console.log('Bolyra x Robinhood Gateway Demo');
  console.log('Starting servers...\n');

  // Non-zero unless every scenario returned the expected outcome for the expected reason.
  let exitCode = 1;
  try {
    await Promise.all([
      waitForBanner(startMockServer(), 'mock Robinhood MCP server', 'Mock Robinhood MCP server listening'),
      waitForBanner(startGateway(), 'Bolyra gateway', '@bolyra/gateway v'),
    ]);

    const passed = await runScenarios();
    if (passed === EXPECTATIONS.length) exitCode = 0;
  } catch (err) {
    console.error(err);
  } finally {
    console.log('\nShutting down servers...');
    await killAll();
    process.exit(exitCode);
  }
}

main();
