/**
 * bolyra run — regression tests.
 *
 * `run()` is exercised in-process. It spawns a child, opens an HTTP listener
 * and calls process.exit on fatal errors, so the harness below captures the
 * listener and the child through spies and turns process.exit into a throw.
 */

import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { once } from 'events';
import type { AddressInfo } from 'net';
import type { ChildProcess } from 'child_process';
import { renderPolicySkeleton, OPERATOR_DECISION_REQUIRED } from '../src/commands/observe';

/** Minimal line-delimited JSON-RPC child: answers every request with its method name. */
const ECHO_CHILD = [
  "const rl = require('readline').createInterface({ input: process.stdin });",
  "rl.on('line', (l) => {",
  '  let m; try { m = JSON.parse(l); } catch { return; }',
  "  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { echoed: m.method, name: m.params && m.params.name } }) + '\\n');",
  '});',
].join('\n');

// child_process.spawn is a non-configurable export, so it cannot be spied on
// in place; wrap it instead (it still spawns for real).
jest.mock('child_process', () => {
  const actual = jest.requireActual('child_process');
  return { ...actual, spawn: jest.fn(actual.spawn) };
});

class ExitError extends Error {
  constructor(public readonly code: number | undefined) {
    super(`process.exit(${code})`);
  }
}

interface Harness {
  server: http.Server;
  child: ChildProcess;
  port: number;
  stdout: string[];
  stderr: string[];
  stop: () => Promise<void>;
}

let active: Harness | undefined;
let exitsAreFatal = true;
let stdout: string[] = [];
let stderr: string[] = [];

beforeEach(() => {
  exitsAreFatal = true;
  stdout = [];
  stderr = [];
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { stdout.push(a.join(' ')); });
  jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { stderr.push(a.join(' ')); });
  jest.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
    stderr.push(String(chunk));
    return true;
  }) as never);
  jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    if (exitsAreFatal) throw new ExitError(code);
    return undefined as never;
  }) as never);
});

afterEach(async () => {
  if (active) await active.stop();
  active = undefined;
  jest.restoreAllMocks();
  jest.resetModules();
});

/** Start `bolyra run <args> -- <echo child>` in-process and wait for the listener. */
async function startRun(args: string[]): Promise<Harness> {
  const listenSpy = jest.spyOn(http.Server.prototype, 'listen');
  // Required here (not imported at the top) so it is the same module instance
  // run.ts gets after jest.resetModules().
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const spawnSpy = require('child_process').spawn as jest.Mock;
  const signalListeners = {
    SIGTERM: process.listeners('SIGTERM'),
    SIGINT: process.listeners('SIGINT'),
  };

  const cleanup = async (server?: http.Server, child?: ChildProcess) => {
    exitsAreFatal = false;
    if (child && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill('SIGKILL');
      await exited;
    }
    if (server?.listening) {
      (server as http.Server & { closeAllConnections?: () => void }).closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    for (const sig of ['SIGTERM', 'SIGINT'] as const) {
      for (const l of process.listeners(sig)) {
        if (!signalListeners[sig].includes(l)) process.removeListener(sig, l);
      }
    }
  };

  const { run } = await import('../src/commands/run');
  try {
    await run([...args, '--', process.execPath, '-e', ECHO_CHILD]);
  } catch (err) {
    const child = spawnSpy.mock.results[0]?.value as ChildProcess | undefined;
    const server = listenSpy.mock.contexts[0] as http.Server | undefined;
    await cleanup(server, child);
    throw err;
  }

  const server = listenSpy.mock.contexts[0] as http.Server;
  const child = spawnSpy.mock.results[0].value as ChildProcess;
  if (!server.listening) await once(server, 'listening');
  // The banner is printed from the listen callback.
  await new Promise((r) => setImmediate(r));

  active = {
    server,
    child,
    port: (server.address() as AddressInfo).port,
    stdout,
    stderr,
    stop: () => cleanup(server, child),
  };
  return active;
}

interface HttpResult {
  status: number;
  body: any;
}

/** POST a JSON-RPC message; rejects if no response arrives within `timeoutMs`. */
function post(port: number, msg: unknown, timeoutMs = 3000): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method: 'POST', path: '/', headers: { 'content-type': 'application/json' } },
      (res) => {
        let data = '';
        res.on('data', (c) => { data += c; });
        res.on('end', () => {
          try {
            resolve({ status: res.statusCode ?? 0, body: JSON.parse(data) });
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`no HTTP response within ${timeoutMs}ms`)));
    req.on('error', reject);
    req.end(JSON.stringify(msg));
  });
}

let nonceCounter = 0n;

/** A dev-mode proof bundle carrying `permissions` as the claimed bitmask. */
function devBundle(permissions = 1): Record<string, unknown> {
  const nonce = (BigInt(Math.floor(Date.now() / 1000)) << 64n) | ++nonceCounter;
  return {
    v: 1,
    _dev: true,
    nonce: nonce.toString(),
    credentialCommitment: '12345',
    agentProof: { publicSignals: ['0', '0', '0', String(permissions)] },
  };
}

function toolCall(name: unknown, bundle: unknown, id = 1): Record<string, unknown> {
  return { jsonrpc: '2.0', id, method: 'tools/call', params: { name, _meta: { bolyra: bundle } } };
}

/** Decision lines (`{"decision":...}`) that run wrote to stderr. */
function decisions(h: Harness): Array<Record<string, any>> {
  const out: Array<Record<string, any>> = [];
  for (const chunk of h.stderr) {
    for (const line of chunk.split('\n')) {
      try {
        const o = JSON.parse(line);
        if (o && typeof o === 'object' && o.decision) out.push(o);
      } catch { /* not a decision line */ }
    }
  }
  return out;
}

describe('bolyra run — listener', () => {
  it('binds the HTTP listener to loopback (127.0.0.1) only', async () => {
    const h = await startRun(['--dev', '--port', '0']);

    const addr = h.server.address() as AddressInfo;
    expect(addr.address).toBe('127.0.0.1');
    expect(addr.family).toBe('IPv4');

    // The banner states the address that was actually bound.
    const banner = h.stdout.join('\n');
    expect(banner).toContain(`MCP endpoint: http://127.0.0.1:${h.port}`);
    expect(banner).toContain(`Health:       http://127.0.0.1:${h.port}/healthz`);
  });

  it('the banner identifies local mock verification and does not claim Shield', async () => {
    const h = await startRun(['--dev', '--port', '0']);
    const banner = h.stdout.join('\n');
    expect(banner).toContain('Verification: local mock verification (--dev); not for production');
    expect(banner).not.toContain('Shield');
  });

  it('--help states that --dev is required and uses run-policy.yaml in the example', async () => {
    const { run } = await import('../src/commands/run');
    await expect(run(['--help'])).rejects.toMatchObject({ code: 0 });
    const help = stdout.join('\n');
    expect(help).toContain('bolyra run — run a local stdio MCP server with mock verification (--dev required)');
    expect(help).toContain('bolyra run --dev [options] -- <server command>');
    expect(help).toContain('bolyra run --dev --policy run-policy.yaml -- npx some-mcp-server');
    expect(help).not.toMatch(/--policy shield\.yaml/);
    expect(help).toContain('full Shield configuration');
  });
});

describe('bolyra run — production mode fails closed', () => {
  it('refuses to start without --dev because run has no credential resolver', async () => {
    let exit: unknown;
    try {
      await startRun(['--port', '0']);
    } catch (err) {
      exit = err;
    }

    expect(exit).toBeInstanceOf(ExitError);
    expect((exit as ExitError).code).toBe(1);

    const err = stderr.join('\n');
    expect(err).toContain('credential resolver');
    expect(err).toContain('Refusing to start');

    // Nothing was spawned and nothing is listening.
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    expect((require('child_process').spawn as jest.Mock)).not.toHaveBeenCalled();
    expect(stdout.join('\n')).not.toContain('MCP endpoint');
  });

  it('turns a throwing verifier into a JSON-RPC deny, not an unhandled rejection or a hung request', async () => {
    jest.doMock('@bolyra/mcp', () => ({
      ...jest.requireActual('@bolyra/mcp'),
      verifyBundle: async () => {
        throw new Error('simulated verifier failure: secret-internal-detail');
      },
    }));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
    process.on('unhandledRejection', onUnhandled);

    try {
      const h = await startRun(['--dev', '--port', '0']);
      const res = await post(h.port, toolCall('read_file', devBundle(), 7));

      expect(res.status).toBe(500);
      expect(res.body.jsonrpc).toBe('2.0');
      expect(res.body.id).toBe(7);
      expect(res.body.error.code).toBe(-32603);
      expect(res.body.result).toBeUndefined();
      // The internal error text is not returned to the caller.
      expect(JSON.stringify(res.body)).not.toContain('secret-internal-detail');

      // The decision stream carries a stable reason. The exception text is
      // not written anywhere: decision lines are exported and copied into
      // other files (bolyra observe), and may contain caller-supplied input.
      const denies = decisions(h).filter((d) => d.decision === 'deny');
      expect(denies).toHaveLength(1);
      expect(denies[0].toolName).toBe('read_file');
      expect(denies[0].reason).toBe('verifier_error');
      expect(h.stderr.join('\n')).not.toContain('secret-internal-detail');
      expect(h.stdout.join('\n')).not.toContain('secret-internal-detail');
      // A plain (non-JSON) diagnostic line names the error class only.
      expect(h.stderr.join('\n')).toContain('bolyra run: verifier error (Error); detail withheld');
      expect(decisions(h).some((d) => d.decision === 'allow')).toBe(false);

      // The process is still serving requests.
      const again = await post(h.port, { jsonrpc: '2.0', id: 8, method: 'tools/list' });
      expect(again.status).toBe(200);

      await new Promise((r) => setImmediate(r));
      expect(unhandled).toEqual([]);
    } finally {
      process.removeListener('unhandledRejection', onUnhandled);
      jest.dontMock('@bolyra/mcp');
    }
  });
});

describe('bolyra run --policy', () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-run-policy-'));
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function policyFile(yaml: string): string {
    const p = path.join(dir, 'shield.yaml');
    fs.writeFileSync(p, yaml);
    return p;
  }

  const DEFAULT_DENY = [
    'defaultDeny: true',
    'tools:',
    '  read_file:',
    '    requireBitmask: 1',
    '  list_dir: {}',
    '',
  ].join('\n');

  it('defaultDeny: true denies a verified call to a tool that is not in the policy', async () => {
    const h = await startRun(['--dev', '--port', '0', '--policy', policyFile(DEFAULT_DENY)]);

    const res = await post(h.port, toolCall('delete_file', devBundle(0xff)));

    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe(-32001);
    expect(res.body.error.message).toContain('defaultDeny');
    expect(res.body.result).toBeUndefined();
    expect(decisions(h)).toEqual([
      expect.objectContaining({ decision: 'deny', toolName: 'delete_file', reason: 'defaultDeny: tool not in policy' }),
    ]);
  });

  it('defaultDeny: true still allows listed tools and still enforces their bitmask', async () => {
    const h = await startRun(['--dev', '--port', '0', '--policy', policyFile(DEFAULT_DENY)]);

    const listed = await post(h.port, toolCall('read_file', devBundle(1)));
    expect(listed.status).toBe(200);
    expect(listed.body.result).toEqual({ echoed: 'tools/call', name: 'read_file' });

    // Listed with no requireBitmask: membership alone is the decision.
    const membershipOnly = await post(h.port, toolCall('list_dir', devBundle(1)));
    expect(membershipOnly.status).toBe(200);

    const underPrivileged = await post(h.port, toolCall('read_file', devBundle(2)));
    expect(underPrivileged.status).toBe(403);
    expect(underPrivileged.body.error.message).toContain('requires permissions');
  });

  it.each(['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'])(
    'defaultDeny: true does not treat inherited property name %s as a listed tool',
    async (name) => {
      const h = await startRun(['--dev', '--port', '0', '--policy', policyFile(DEFAULT_DENY)]);
      const res = await post(h.port, toolCall(name, devBundle(0xff)));
      expect(res.status).toBe(403);
      expect(res.body.error.message).toContain('defaultDeny');
    },
  );

  it.each([[['read_file']], [123], [{ toString: 'read_file' }], [null]])(
    'defaultDeny: true denies a non-string tool name (%j)',
    async (name) => {
      const h = await startRun(['--dev', '--port', '0', '--policy', policyFile(DEFAULT_DENY)]);
      const res = await post(h.port, toolCall(name, devBundle(0xff)));
      expect(res.status).toBe(403);
      expect(res.body.result).toBeUndefined();
    },
  );

  // Membership is decided on the name the caller actually sent. A policy that lists the
  // empty-string key must not match a call whose name is missing or null.
  it.each([[undefined], [null]])(
    'defaultDeny: true does not match an empty-string policy key for a missing or null tool name (%j)',
    async (name) => {
      const withEmptyKey = ['defaultDeny: true', 'tools:', '  "": {}', '  read_file:', '    requireBitmask: 1', ''].join('\n');
      const h = await startRun(['--dev', '--port', '0', '--policy', policyFile(withEmptyKey)]);
      const res = await post(h.port, toolCall(name as unknown as string, devBundle(0xff)));
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe(-32001);
      expect(res.body.error.message).toContain('defaultDeny');
      expect(res.body.result).toBeUndefined();
      // A call that really names the empty string is a listed tool and is still allowed.
      const named = await post(h.port, toolCall('', devBundle(0xff)));
      expect(named.status).toBe(200);
    },
  );

  // An explicitly supplied empty path must not fall back to "no policy",
  // which is the permissive default.
  it.each([
    ['--policy ""', ['--policy', '']],
    ['--policy=', ['--policy=']],
  ])('refuses to start on an empty policy path (%s)', async (_label, policyArgs) => {
    let exit: unknown;
    try {
      await startRun(['--dev', '--port', '0', ...policyArgs]);
    } catch (err) {
      exit = err;
    }

    expect(exit).toBeInstanceOf(ExitError);
    expect((exit as ExitError).code).toBe(1);
    expect(stderr.join('\n')).toContain('Error: --policy requires a file path');
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    expect((require('child_process').spawn as jest.Mock)).not.toHaveBeenCalled();
    expect(stdout.join('\n')).not.toContain('MCP endpoint');
  });

  it('without defaultDeny, unlisted tools are still allowed for verified callers', async () => {
    const h = await startRun([
      '--dev', '--port', '0', '--policy', policyFile('tools:\n  read_file:\n    requireBitmask: 1\n'),
    ]);
    const res = await post(h.port, toolCall('anything_else', devBundle(1)));
    expect(res.status).toBe(200);

    const explicitFalse = await post(h.port, toolCall('constructor', devBundle(1)));
    expect(explicitFalse.status).toBe(200);
  });

  it.each([
    ['tools.<name>.minScore', 'tools:\n  read_file:\n    requireBitmask: 1\n    minScore: 80\n', 'minScore'],
    ['tools.<name>.maxChainDepth', 'tools:\n  read_file:\n    maxChainDepth: 0\n', 'maxChainDepth'],
    ['an unknown tool field', 'tools:\n  read_file:\n    requireBitmsk: 1\n', 'requireBitmsk'],
    ['top-level devMode', 'devMode: true\ntools: {}\n', 'devMode'],
    ['top-level nonce', 'nonce:\n  maxProofAge: 60\ntools: {}\n', 'nonce'],
    ['a misspelled defaultDeny', 'default_deny: true\ntools: {}\n', 'default_deny'],
    ['a non-boolean defaultDeny', 'defaultDeny: "true"\ntools: {}\n', 'defaultDeny'],
    ['tools given as a list', 'tools:\n  - read_file\n', 'tools'],
    ['a tool with no decision', 'tools:\n  read_file:\n', 'read_file'],
    ['a placeholder requireBitmask', 'tools:\n  read_file:\n    requireBitmask: OPERATOR_DECISION_REQUIRED\n', 'requireBitmask'],
    ['a negative requireBitmask', 'tools:\n  read_file:\n    requireBitmask: -1\n', 'requireBitmask'],
    ['a fractional requireBitmask', 'tools:\n  read_file:\n    requireBitmask: 1.5\n', 'requireBitmask'],
    ['a boolean requireBitmask', 'tools:\n  read_file:\n    requireBitmask: true\n', 'requireBitmask'],
    ['an empty policy file', '', 'mapping'],
    ['a policy that is not a mapping', '- defaultDeny\n', 'mapping'],
  ])('refuses to start on %s', async (_label, yaml, expectedInMessage) => {
    const file = policyFile(yaml);
    let exit: unknown;
    try {
      await startRun(['--dev', '--port', '0', '--policy', file]);
    } catch (err) {
      exit = err;
    }

    expect(exit).toBeInstanceOf(ExitError);
    expect((exit as ExitError).code).toBe(1);
    const err = stderr.join('\n');
    expect(err).toContain(`Error loading policy ${file}`);
    expect(err).toContain(expectedInMessage);
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    expect((require('child_process').spawn as jest.Mock)).not.toHaveBeenCalled();
  });

  it('accepts the bitmask spellings BigInt accepts (decimal, 0x, 0b strings)', async () => {
    const h = await startRun([
      '--dev', '--port', '0', '--policy',
      policyFile('tools:\n  a:\n    requireBitmask: 3\n  b:\n    requireBitmask: "0x3"\n  c:\n    requireBitmask: "0b11"\n'),
    ]);
    for (const name of ['a', 'b', 'c']) {
      expect((await post(h.port, toolCall(name, devBundle(1)))).status).toBe(403);
      expect((await post(h.port, toolCall(name, devBundle(3)))).status).toBe(200);
    }
  });
});

// bolyra observe promises that its skeleton denies by default. That promise
// is only true if bolyra run enforces it, so it is checked against a real
// listener and a verified (dev) caller, not against the parser alone.
describe('bolyra run with a policy skeleton generated by bolyra observe', () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-run-skeleton-'));
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('the empty-inventory skeleton, used as written, denies a verified tool call', async () => {
    const file = path.join(dir, 'run-policy.yaml');
    fs.writeFileSync(file, renderPolicySkeleton(new Map()));

    const h = await startRun(['--dev', '--port', '0', '--policy', file]);
    expect(h.stdout.join('\n')).toContain('unlisted tools denied (defaultDeny)');

    const res = await post(h.port, toolCall('read_file', devBundle(0xff)));
    expect(res.status).toBe(403);
    expect(res.body.error.message).toContain('defaultDeny');
    expect(res.body.result).toBeUndefined();
    expect(decisions(h)).toEqual([
      expect.objectContaining({ decision: 'deny', toolName: 'read_file', reason: 'defaultDeny: tool not in policy' }),
    ]);
  });

  it('an edited skeleton allows the listed tool at the chosen bitmask and denies every unlisted tool', async () => {
    const stats = new Map([['read_file', { allowed: 1, denied: 0, denyReasons: new Map<string, number>() }]]);
    const file = path.join(dir, 'run-policy.yaml');
    fs.writeFileSync(file, renderPolicySkeleton(stats).replace(new RegExp(`${OPERATOR_DECISION_REQUIRED}$`, 'm'), '1'));

    const h = await startRun(['--dev', '--port', '0', '--policy', file]);

    expect((await post(h.port, toolCall('read_file', devBundle(1)))).status).toBe(200);
    const unlisted = await post(h.port, toolCall('write_file', devBundle(0xff)));
    expect(unlisted.status).toBe(403);
    expect(unlisted.body.error.message).toContain('defaultDeny');
  });
});
