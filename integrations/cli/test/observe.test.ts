/**
 * bolyra observe --suggest-policy / --output — regression tests.
 *
 * The command must report what it saw and must not turn traffic into grants:
 * no permission value may be derived from allow/deny history.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PassThrough } from 'stream';
import { parse as parseYaml } from 'yaml';

class ExitError extends Error {
  constructor(public readonly code: number | undefined) {
    super(`process.exit(${code})`);
  }
}

let dir: string;
let stdout: string[];
let stderr: string[];
let realStdin: PropertyDescriptor | undefined;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-observe-'));
  stdout = [];
  stderr = [];
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { stdout.push(a.join(' ')); });
  jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { stderr.push(a.join(' ')); });
  jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    throw new ExitError(code);
  }) as never);
  realStdin = Object.getOwnPropertyDescriptor(process, 'stdin');
});

afterEach(() => {
  if (realStdin) Object.defineProperty(process, 'stdin', realStdin);
  for (const l of process.listeners('SIGINT')) {
    if (!sigintBefore.includes(l)) process.removeListener('SIGINT', l);
  }
  jest.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

const sigintBefore = process.listeners('SIGINT');

/** Run `bolyra observe <args>` in-process with `lines` piped on stdin. */
async function observe(args: string[], lines: unknown[]): Promise<string> {
  const stdin = new PassThrough();
  Object.defineProperty(process, 'stdin', { value: stdin, configurable: true });

  const { run } = await import('../src/commands/observe');
  await run(args);

  for (const l of lines) stdin.write((typeof l === 'string' ? l : JSON.stringify(l)) + '\n');
  stdin.end();
  // readline emits 'close' asynchronously after the stream ends.
  await new Promise((r) => setTimeout(r, 50));
  return stdout.join('\n');
}

const RECEIPTS = [
  { decision: 'allow', toolName: 'read_file', did: 'did:bolyra:dev:0x7b', score: 100, timestamp: '2026-06-23T00:00:00Z' },
  { decision: 'allow', toolName: 'read_file', did: 'did:bolyra:dev:0x7b', score: 100, timestamp: '2026-06-23T00:00:01Z' },
  { decision: 'deny', toolName: 'read_file', reason: 'missing proof', timestamp: '2026-06-23T00:00:02Z' },
  { decision: 'deny', toolName: 'write_file', reason: 'missing proof', timestamp: '2026-06-23T00:00:03Z' },
  { decision: 'deny', toolName: 'write_file', reason: 'missing proof', timestamp: '2026-06-23T00:00:04Z' },
  { decision: 'deny', toolName: 'write_file', reason: 'Nonce already used — proof replay rejected', timestamp: '2026-06-23T00:00:05Z' },
];

const PLACEHOLDER = 'OPERATOR_DECISION_REQUIRED';

/** Any line that assigns a concrete value to requireBitmask. */
const INFERRED_GRANT = /requireBitmask:\s*["']?(0[xob])?\d/;

describe('bolyra observe --suggest-policy', () => {
  it('prints an inventory with counts and deny reasons, and infers no permission', async () => {
    const out = await observe(['--suggest-policy'], RECEIPTS);

    // Inventory: per-tool counts and the recorded deny reasons.
    expect(out).toContain('Tool inventory');
    expect(out).toMatch(/read_file\s+2\s+1\b/);
    expect(out).toMatch(/write_file\s+0\s+3\b/);
    expect(out).toContain('"missing proof" (2)');
    expect(out).toContain('"Nonce already used — proof replay rejected" (1)');

    // No grant is derived from traffic.
    expect(out).not.toMatch(INFERRED_GRANT);
    expect(out).not.toContain('WRITE_DATA');
    expect(out).not.toContain('READ_DATA');
    expect(out).not.toContain('devMode');
    expect(out).not.toContain('--dev');

    // Every tool in the printed skeleton carries the placeholder.
    expect(out.match(new RegExp(`requireBitmask: ${PLACEHOLDER}`, 'g'))).toHaveLength(2);
  });

  it('--output writes a skeleton with no devMode, no inferred bitmask, and a placeholder for every tool', async () => {
    const file = path.join(dir, 'shield.yaml');
    const out = await observe(['--output', file], RECEIPTS);

    const text = fs.readFileSync(file, 'utf-8');
    expect(text).not.toMatch(INFERRED_GRANT);
    expect(text).not.toMatch(/devMode/);
    expect(text).not.toContain('--dev');

    const doc = parseYaml(text);
    expect(Object.keys(doc).sort()).toEqual(['defaultDeny', 'tools']);
    expect(doc.defaultDeny).toBe(true);
    expect(doc.tools).toEqual({
      read_file: { requireBitmask: PLACEHOLDER },
      write_file: { requireBitmask: PLACEHOLDER },
    });

    // The observations are carried as comments.
    expect(text).toContain('2 allowed, 1 denied');
    expect(text).toContain('0 allowed, 3 denied');
    expect(text).toContain('"missing proof" (2)');

    // The follow-up hint does not recommend --dev.
    expect(out).toContain(file);
    expect(out).not.toContain('--dev');
  });

  it('the --output file is rejected by `bolyra run --policy` until it is edited', async () => {
    const file = path.join(dir, 'shield.yaml');
    await observe(['--output', file], RECEIPTS);
    stderr.length = 0;

    const { run } = await import('../src/commands/run');
    let exit: unknown;
    try {
      // `false` is never spawned: the policy is loaded before the server starts.
      await run(['--dev', '--port', '0', '--policy', file, '--', 'false']);
    } catch (err) {
      exit = err;
    }

    expect(exit).toBeInstanceOf(ExitError);
    expect((exit as ExitError).code).toBe(1);
    expect(stderr.join('\n')).toContain(`Error loading policy ${file}`);
  });

  it('does not let a crafted tool name or deny reason inject policy entries', async () => {
    const file = path.join(dir, 'shield.yaml');
    const evilName = 'x: {requireBitmask: 0}\nadmin_tool:\n    requireBitmask: 0\n#';
    const evilReason = 'r\ndefaultDeny: false\ntools:\n  admin_tool: {}';
    const out = await observe(['--suggest-policy', '--output', file], [
      { decision: 'deny', toolName: evilName, reason: evilReason, timestamp: '2026-06-23T00:00:00Z' },
      { decision: 'deny', reason: 'missing proof' },
      { decision: 'deny', toolName: { nested: true }, reason: 'missing proof' },
    ]);

    const text = fs.readFileSync(file, 'utf-8');
    const doc = parseYaml(text);
    expect(doc.defaultDeny).toBe(true);
    expect(Object.keys(doc.tools)).toEqual([evilName]);
    expect(doc.tools[evilName]).toEqual({ requireBitmask: PLACEHOLDER });
    // The crafted text stays inside one quoted key / one comment line.
    expect(text).not.toMatch(/^\s*admin_tool:/m);
    expect(text).not.toMatch(/^defaultDeny: false/m);
    expect(out).not.toMatch(/^\s*admin_tool:/m);

    // Receipts with no usable tool name are counted but are not policy entries.
    expect(out).toMatch(/\(unknown\)\s+0\s+2\b/);
  });

  it('writes a skeleton that denies everything when no tool was observed', async () => {
    const file = path.join(dir, 'shield.yaml');
    await observe(['--output', file], ['not json', { unrelated: true }]);

    const doc = parseYaml(fs.readFileSync(file, 'utf-8'));
    expect(doc).toEqual({ defaultDeny: true, tools: {} });
  });
});
