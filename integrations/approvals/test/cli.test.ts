import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

// These tests run the BUILT entry point, the file the package's bin field ships (built once in test/global-setup.js).
const PACKAGE_ROOT = path.resolve(__dirname, '..');
const CLI = path.join(PACKAGE_ROOT, 'dist', 'cli.js');
const FIXTURES = path.join(__dirname, 'fixtures');
const EXAMPLES = path.join(PACKAGE_ROOT, 'examples');
// The shipped example adapters are TypeScript; tsx's CommonJS hook lets the built CLI require them.
const TSX_CJS = require.resolve('tsx/cjs');

function run(args: string[], opts: { ts?: boolean } = {}): { status: number | null; stdout: string; stderr: string } {
  const nodeArgs = opts.ts ? ['--require', TSX_CJS, CLI, ...args] : [CLI, ...args];
  const r = spawnSync(process.execPath, nodeArgs, { encoding: 'utf-8', cwd: PACKAGE_ROOT });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe('bolyra-approvals checks (built entry)', () => {
  it('ships with a node shebang and is declared in package.json bin', () => {
    expect(fs.readFileSync(CLI, 'utf-8').startsWith('#!/usr/bin/env node')).toBe(true);
    const pkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf-8'));
    expect(pkg.bin).toEqual({ 'bolyra-approvals': 'dist/cli.js' });
    expect(pkg.dependencies).toBeUndefined();
  });

  it('exits 0 for the reference adapter and prints the boundary and the statement', () => {
    const r = run(['checks', '--adapter', path.join(EXAMPLES, 'reference-adapter.ts')], { ts: true });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('RESULT: ALL 7 CHECKS PASSED');
    expect(r.stdout).toContain('Boundary: executeApproved() in @bolyra/receipts');
    expect(r.stdout).toContain('it is not a certification');
    expect(r.stdout.toLowerCase()).not.toContain('conformance');
  });

  it('exits 1 for the bypassing adapter and names the failures', () => {
    const r = run(['checks', '--adapter', path.join(EXAMPLES, 'bypassing-adapter.ts'), '--json'], { ts: true });
    expect(r.status).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(out.ok).toBe(false);
    expect(out.accepted).toBe(false);
    expect(out.results.filter((x: { status: string }) => x.status === 'FAIL').map((x: { id: string }) => x.id)).toEqual([
      'replay', 'argument_substitution', 'wrong_tool_or_target', 'expiry', 'forgery',
    ]);
  });

  it('a waiver never rescues a FAIL', () => {
    const r = run(['checks', '--adapter', path.join(EXAMPLES, 'bypassing-adapter.ts'), '--allow-not-run', 'forgery,replay,expiry', '--json'], { ts: true });
    expect(r.status).toBe(1);
    expect(JSON.parse(r.stdout).accepted).toBe(false);
  });

  it('an adapter without forge is not ok, and exits 1 unless the gap is allowed', () => {
    const adapter = path.join(FIXTURES, 'no-forge-adapter.js');
    const strict = run(['checks', '--adapter', adapter, '--json']);
    expect(strict.status).toBe(1);
    const strictOut = JSON.parse(strict.stdout);
    expect(strictOut.ok).toBe(false);
    expect(strictOut.accepted).toBe(false);
    expect(strictOut.results.find((x: { id: string }) => x.id === 'forgery').status).toBe('NOT_RUN');

    const waived = run(['checks', '--adapter', adapter, '--allow-not-run', 'forgery', '--json']);
    expect(waived.status).toBe(0);
    const waivedOut = JSON.parse(waived.stdout);
    expect(waivedOut.ok).toBe(false);
    expect(waivedOut.accepted).toBe(true);
    expect(waivedOut.allowedNotRun).toEqual(['forgery']);

    const text = run(['checks', '--adapter', adapter, '--allow-not-run', 'forgery']);
    expect(text.status).toBe(0);
    expect(text.stdout).toContain('RESULT: ACCEPTED WITH GAPS');
    expect(text.stdout).toContain('allowed by --allow-not-run');
  });

  it('exits 2 on unknown or unwaivable ids, a malformed calls() set, a missing module and bad usage', () => {
    const adapter = path.join(FIXTURES, 'no-forge-adapter.js');
    expect(run(['checks', '--adapter', adapter, '--allow-not-run', 'nonsense']).status).toBe(2);
    const control = run(['checks', '--adapter', adapter, '--allow-not-run', 'control']);
    expect(control.status).toBe(2);
    expect(control.stderr).toContain('cannot be waived');
    expect(run(['checks', '--adapter', adapter, '--allow-not-run', 'missing_approval']).status).toBe(2);

    const malformed = run(['checks', '--adapter', path.join(FIXTURES, 'malformed-calls-adapter.js')]);
    expect(malformed.status).toBe(2);
    expect(malformed.stderr).toContain('modifiedArguments');

    expect(run(['checks', '--adapter', path.join(FIXTURES, 'does-not-exist.js')]).status).toBe(2);
    expect(run(['checks', '--json']).status).toBe(2);
    expect(run(['checks', '--frobnicate']).status).toBe(2);
    expect(run([]).status).toBe(2);
    expect(run(['--help']).status).toBe(0);
    expect(run(['checks', '--help']).status).toBe(0);
  });

  it('requires the checks command', () => {
    const adapter = path.join(FIXTURES, 'no-forge-adapter.js');
    const missing = run(['--adapter', adapter]);
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain('a command is required');
    const unknown = run(['evidence', '--adapter', adapter]);
    expect(unknown.status).toBe(2);
    expect(unknown.stderr).toContain('unknown command: evidence');
  });
});
