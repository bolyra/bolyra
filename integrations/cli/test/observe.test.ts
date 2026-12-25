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
import { parseRunPolicy } from '../src/commands/run';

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

    // Exact closing guidance: no executable command, no --dev.
    const closing = out.slice(out.indexOf('Policy skeleton written to'));
    expect(closing).toBe(
      `Policy skeleton written to ${file}\n` +
      'Every tool is set to OPERATOR_DECISION_REQUIRED, so the file is not usable as written.\n' +
      'Review each permission or remove the tool. See `bolyra run --help` for local testing requirements.',
    );
    expect(out).not.toContain('--dev');
    expect(out).not.toMatch(/bolyra run --policy/);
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
    // Rejected because of the placeholder, not for some other field.
    const diagnostic = stderr.join('\n');
    expect(diagnostic).toContain(`Error loading policy ${file}`);
    expect(diagnostic).toContain('OPERATOR_DECISION_REQUIRED');
    expect(diagnostic).toContain('tools.read_file.requireBitmask');
  });

  it('strict run: names the placeholder field, and accepts the file once every placeholder is replaced', async () => {
    const file = path.join(dir, 'shield.yaml');
    await observe(['--output', file], RECEIPTS);
    const text = fs.readFileSync(file, 'utf-8');

    expect(() => parseRunPolicy(parseYaml(text))).toThrow(
      /tools\.read_file\.requireBitmask must be a non-negative integer, got "OPERATOR_DECISION_REQUIRED"/,
    );

    const edited = text.replace(/OPERATOR_DECISION_REQUIRED$/gm, '1');
    expect(parseRunPolicy(parseYaml(edited))).toEqual({
      defaultDeny: true,
      tools: { read_file: { requireBitmask: 1n }, write_file: { requireBitmask: 1n } },
    });
  });

  it('strict run: removing every tool needs `tools: {}` or no tools mapping, not a bare `tools:`', () => {
    expect(() => parseRunPolicy(parseYaml('defaultDeny: true\ntools:\n'))).toThrow(/tools must be a mapping/);
    expect(parseRunPolicy(parseYaml('defaultDeny: true\ntools: {}\n'))).toEqual({ defaultDeny: true, tools: {} });
    expect(parseRunPolicy(parseYaml('defaultDeny: true\n'))).toEqual({ defaultDeny: true, tools: {} });
  });

  it('explains how to remove every tool without leaving a bare `tools:`', async () => {
    const file = path.join(dir, 'shield.yaml');
    await observe(['--output', file], RECEIPTS);
    const text = fs.readFileSync(file, 'utf-8');
    expect(text).toContain('# If you remove every tool, write `tools: {}` or delete the tools mapping.');
    expect(text).toContain('# A bare `tools:` with nothing under it is rejected.');
  });

  it('counts only literal allow and deny decisions', async () => {
    const out = await observe(['--suggest-policy'], [
      { decision: 'allow', toolName: 'read_file' },
      { decision: 'deny', toolName: 'read_file', reason: 'missing proof' },
      { decision: 'ALLOW', toolName: 'read_file' },
      { decision: 'error', toolName: 'read_file' },
      { decision: 'denied', toolName: 'other_tool' },
      { decision: true, toolName: 'other_tool' },
      { decision: ['deny'], toolName: 'other_tool' },
    ]);
    expect(out).toContain('Total: 2 requests (1 allowed, 1 denied)');
    expect(out).toMatch(/read_file\s+1\s+1\b/);
    expect(out).not.toContain('other_tool');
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

  // "(unknown)" is only a display label for requests with no usable tool
  // name. A tool that is literally named "(unknown)" is a tool like any other.
  it('keeps a tool literally named "(unknown)" in the skeleton, separate from unnamed requests', async () => {
    const file = path.join(dir, 'shield.yaml');
    const out = await observe(['--suggest-policy', '--output', file], [
      { decision: 'allow', toolName: '(unknown)', did: 'did:bolyra:dev:0x7b', score: 100 },
      { decision: 'deny', toolName: '(unknown)', reason: 'missing proof' },
      { decision: 'deny', reason: 'missing proof' },
      { decision: 'deny', toolName: 42, reason: 'missing proof' },
      { decision: 'deny', toolName: { nested: true }, reason: 'missing proof' },
    ]);

    const text = fs.readFileSync(file, 'utf-8');
    expect(parseYaml(text)).toEqual({
      defaultDeny: true,
      tools: { '(unknown)': { requireBitmask: PLACEHOLDER } },
    });
    expect(text).toContain('  "(unknown)":');
    expect(text).toContain('# observed: 1 allowed, 1 denied');
    // The three unnamed requests are counted on their own and are not a policy entry.
    expect(text).toContain('# 3 observed request(s) carried no usable tool name and are not listed.');
    expect(text).toContain('NOT usable as written');

    // Both rows appear in the tables with their own counts.
    expect(out).toContain('Total: 5 requests (1 allowed, 4 denied)');
    // The literal tool name is quoted, so the two rows cannot be confused.
    expect(out).toMatch(/^"\(unknown\)"\s+1\s+1\b/m);
    expect(out).toMatch(/^\(unknown\)\s+0\s+3\b/m);
    expect(out).toContain('Review each permission or remove the tool');
  });

  // bolyra run logs a missing name as "", so an empty name cannot be told
  // apart from no name. All three are unnamed and never become policy entries.
  it('counts empty, missing and non-string tool names together as unnamed', async () => {
    const file = path.join(dir, 'shield.yaml');
    const out = await observe(['--suggest-policy', '--output', file], [
      { decision: 'allow', toolName: '', did: 'did:bolyra:dev:0x7b', score: 100 },
      { decision: 'deny', reason: 'missing proof' },
      { decision: 'deny', toolName: 7, reason: 'missing proof' },
    ]);

    const text = fs.readFileSync(file, 'utf-8');
    expect(parseYaml(text)).toEqual({ defaultDeny: true, tools: {} });
    expect(text).toContain('# 3 observed request(s) carried no usable tool name and are not listed.');
    expect(out).toMatch(/^\(unknown\)\s+1\s+2\b/m);
    expect(out).toContain('No named tool was observed.');
  });

  it('keeps a separator between a long tool name and its counts', async () => {
    const name30 = 'retrieve_customer_accounts_202';
    const name31 = 'retrieve_customer_accounts_2026';
    expect(name30).toHaveLength(30);
    const out = await observe(['--suggest-policy'], [
      { decision: 'allow', toolName: name30, did: 'did:bolyra:dev:0x7b', score: 100 },
      { decision: 'allow', toolName: name31, did: 'did:bolyra:dev:0x7b', score: 100 },
      { decision: 'deny', toolName: name31, reason: 'missing proof' },
    ]);

    // Summary and inventory rows: name, space, counts.
    expect(out.match(new RegExp(`^${name30} +1 +0\\b`, 'gm'))).toHaveLength(2);
    expect(out.match(new RegExp(`^${name31} +1 +1\\b`, 'gm'))).toHaveLength(2);
    expect(out).not.toContain(`${name30}1`);
    expect(out).not.toContain(`${name31}1`);
    // Live rows: the name does not run into the next column either.
    expect(out).toContain(`${name31} yra:dev:0x7b`);
    expect(out).toMatch(new RegExp(`${name31} +missing proof`));
  });

  it('keeps the overflow and no-reason counts apart from literal reasons at the 20-reason limit', async () => {
    const lines: unknown[] = [];
    // 18 distinct reasons, then the two literals: exactly 20 recorded reasons.
    for (let i = 1; i <= 18; i++) lines.push({ decision: 'deny', toolName: 't', reason: `reason-${i}` });
    lines.push({ decision: 'deny', toolName: 't', reason: '(other reasons)' });
    lines.push({ decision: 'deny', toolName: 't', reason: 'unknown' });
    // Past the limit: three new reasons overflow. Recorded reasons still count.
    lines.push({ decision: 'deny', toolName: 't', reason: 'reason-19' });
    lines.push({ decision: 'deny', toolName: 't', reason: 'reason-20' });
    lines.push({ decision: 'deny', toolName: 't', reason: 'reason-19' });
    lines.push({ decision: 'deny', toolName: 't', reason: 'reason-1' });
    // No reason at all: missing, empty and non-string.
    lines.push({ decision: 'deny', toolName: 't' });
    lines.push({ decision: 'deny', toolName: 't', reason: '' });
    lines.push({ decision: 'deny', toolName: 't', reason: 5 });

    const file = path.join(dir, 'shield.yaml');
    const out = await observe(['--suggest-policy', '--output', file], lines);
    const text = fs.readFileSync(file, 'utf-8');

    for (const where of [out, text]) {
      // Literal reasons keep their own counts.
      expect(where).toContain('"(other reasons)" (1)');
      expect(where).toContain('"unknown" (1)');
      expect(where).toContain('"reason-1" (2)');
      expect(where).toContain('"reason-18" (1)');
      // Aggregates are unquoted and counted separately.
      expect(where).toContain('other reasons not listed (3)');
      expect(where).toContain('no reason recorded (3)');
      expect(where).not.toContain('"reason-19"');
      expect(where).not.toContain('"reason-20"');
    }
    expect(out).toMatch(/^t\s+0\s+27\b/m);
    expect(parseYaml(text).tools).toEqual({ t: { requireBitmask: PLACEHOLDER } });
  });

  // eslint-disable-next-line no-control-regex
  const stripAnsi = (line: string) => line.replace(/\x1b\[[0-9;]*m/g, '');

  it('aligns the live table header with its data rows', async () => {
    const out = await observe([], [
      { decision: 'allow', toolName: 'read_file', did: 'did:bolyra:dev:0x7b', score: 100, timestamp: '2026-06-23T00:00:00Z' },
      { decision: 'deny', toolName: 'write_file', reason: 'missing proof' },
    ]);
    const lines = out.split('\n').map(stripAnsi);
    const header = lines.find((l) => l.startsWith('TIME'))!;
    const allowRow = lines.find((l) => l.includes('ALLOW') && l.includes('read_file'))!;
    const denyRow = lines.find((l) => l.includes('DENY') && l.includes('write_file'))!;

    expect(allowRow.indexOf('read_file')).toBe(header.indexOf('TOOL'));
    expect(denyRow.indexOf('write_file')).toBe(header.indexOf('TOOL'));
    expect(allowRow.indexOf('ALLOW') - 2).toBe(header.indexOf('DECISION'));
    expect(allowRow.indexOf('yra:dev:0x7b')).toBe(header.indexOf('AGENT'));
    expect(allowRow.indexOf('score 100')).toBe(header.indexOf('DETAIL'));
    expect(denyRow.indexOf('missing proof')).toBe(header.indexOf('DETAIL'));
  });

  it('renders a tool named (unknown) differently from a tool named "(unknown)" with literal quotes', async () => {
    const out = await observe(['--suggest-policy'], [
      { decision: 'allow', toolName: '(unknown)', score: 100 },
      { decision: 'allow', toolName: '"(unknown)"', score: 100 },
      { decision: 'allow', toolName: '"(unknown)"', score: 100 },
      { decision: 'deny', reason: 'missing proof' },
    ]);
    // Three distinct rows in the summary: plain label quoted once, the
    // quoted name quoted again, and the unnamed row bare.
    expect(out).toMatch(/^"\(unknown\)"\s+1\s+0\b/m);
    expect(out).toMatch(/^"\\"\(unknown\)\\""\s+2\s+0\b/m);
    expect(out).toMatch(/^\(unknown\)\s+0\s+1\b/m);
    // Both are separate policy entries.
    expect(out).toContain('  "(unknown)":');
    expect(out).toContain('  "\\"(unknown)\\"":');
  });

  it('renders a missing deny reason differently from a literal reason "no reason recorded" in the live feed', async () => {
    const out = await observe([], [
      { decision: 'deny', toolName: 'tool_missing' },
      { decision: 'deny', toolName: 'tool_literal', reason: 'no reason recorded' },
      { decision: 'deny', toolName: 'tool_plain', reason: 'missing proof' },
    ]);
    const rows = out.split('\n').map(stripAnsi);
    const detail = (tool: string) => rows.find((l) => l.includes(tool))!.split(/\s{2,}/).pop();

    expect(detail('tool_missing')).toBe('no reason recorded');
    expect(detail('tool_literal')).toBe('"no reason recorded"');
    expect(detail('tool_plain')).toBe('missing proof');
  });

  it('writes a skeleton that denies everything when no tool was observed', async () => {
    const file = path.join(dir, 'shield.yaml');
    await observe(['--output', file], ['not json', { unrelated: true }]);

    const text = fs.readFileSync(file, 'utf-8');
    expect(parseYaml(text)).toEqual({ defaultDeny: true, tools: {} });

    // An empty inventory is a valid deny-all policy, and the output says so
    // instead of telling the operator to replace placeholders that are not there.
    expect(text).toContain('# No named tool was observed. As written, this file is a valid deny-all policy:');
    expect(text).not.toContain('NOT usable as written');
    const out = stdout.join('\n');
    expect(out).toContain('No named tool was observed. The file is a deny-all policy: every tool call is denied.');
    expect(out).not.toContain('Review each permission or remove the tool');
  });

  it('documents the --file tailing limitation and labels the run --dev pipeline local-only', async () => {
    const { run } = await import('../src/commands/observe');
    await expect(run(['--help'])).rejects.toMatchObject({ code: 0 });
    const help = stdout.join('\n');
    expect(help).toContain('Local testing only (mock verification):');
    expect(help).toContain('bolyra run --dev -- <server command> 2>&1 | bolyra observe --suggest-policy');
    expect(help).toContain('--file is not a reliable live tail');
    expect(help).toContain(
      'The inventory and policy skeleton are produced on stdin EOF or Ctrl+C. With\n' +
      '--file, polling continues after EOF. Press Ctrl+C to finish, or redirect a\n' +
      'saved file through stdin for a one-shot inventory.',
    );
    expect(help).not.toContain('After input ends');
    expect(help).toContain('Empty, missing and non-string tool names are counted together as unnamed');
    expect(help).toContain('lines appended between polling attempts');
    expect(help).toContain('pipe stdin');
  });
});
