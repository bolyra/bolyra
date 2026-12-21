import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import * as http from 'node:http';
import * as path from 'node:path';
import { test } from 'node:test';

const DEMO_DIR = path.resolve(__dirname, '..');

function runDemo(): Promise<{ code: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn('npx', ['tsx', 'src/run-demo.ts'], { cwd: DEMO_DIR });
    let output = '';
    child.stdout.on('data', (d: Buffer) => (output += d.toString()));
    child.stderr.on('data', (d: Buffer) => (output += d.toString()));
    child.once('error', reject);
    child.once('exit', (code) => resolve({ code, output }));
  });
}

const ok = { content: [{ type: 'text', text: '{}' }] };

/** What the real gateway returns for the four scenarios, in order. */
const SCRIPTED_GATEWAY = [
  { status: 200, body: { result: ok } },
  { status: 200, body: { result: ok } },
  {
    status: 403,
    body: {
      error: {
        code: -32001,
        message: 'Bolyra policy denied: Tool "x" requires permissions 100b, agent has 1b',
      },
    },
  },
  {
    status: 401,
    body: { error: { code: -32000, message: 'Bolyra auth failed: Nonce already used — proof replay rejected' } },
  },
];

/**
 * A foreign process already holding one of the demo's ports and answering
 * plausibly: on the gateway port it replays the expected four responses, on
 * the mock port it returns a tool result for anything. A demo that only
 * checks "is the port open" would run its scenarios against this and report
 * 4/4 without the gateway under test ever handling a request.
 */
function occupy(port: number, scripted: boolean): Promise<http.Server> {
  let n = 0;
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        const next = scripted ? SCRIPTED_GATEWAY[n++ % SCRIPTED_GATEWAY.length] : { status: 200, body: { result: ok } };
        res.writeHead(next.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, ...next.body }));
      });
    });
    server.once('error', reject);
    server.listen(port, () => resolve(server));
  });
}

for (const [name, port, scripted] of [
  ['mock server', 3100, false],
  ['gateway', 4100, true],
] as const) {
  test(`the demo fails when the ${name} port (${port}) is already held by another process`, async () => {
    const squatter = await occupy(port, scripted);
    try {
      const { code, output } = await runDemo();
      assert.notEqual(code, 0, `demo exited 0 against a foreign listener:\n${output}`);
      assert.doesNotMatch(output, /4\/4 scenarios passed/);
    } finally {
      squatter.closeAllConnections();
      await new Promise((r) => squatter.close(r));
    }
  });
}
