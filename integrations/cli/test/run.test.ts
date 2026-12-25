/**
 * bolyra run — regression tests.
 *
 * `run()` is exercised in-process. It spawns a child, opens an HTTP listener
 * and calls process.exit on fatal errors, so the harness below captures the
 * listener and the child through spies and turns process.exit into a throw.
 */

import * as http from 'http';
import { once } from 'events';
import type { AddressInfo } from 'net';
import type { ChildProcess } from 'child_process';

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
});
