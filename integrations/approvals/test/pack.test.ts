import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

// The packed tarball, installed into an empty project outside this checkout, run through its bin.
// dist/ is built once in test/global-setup.js. Packing runs in a private copy of the package, never in
// the checkout: npm 10 runs the `prepare` script (tsc) on `npm pack` of a directory even with
// --ignore-scripts, and a rebuild in the checkout would truncate dist/ under the suites that run the
// built CLI in parallel workers. npm 11 skips `prepare`; the copy makes the result the same on both.
const PACKAGE_ROOT = path.resolve(__dirname, '..');
const FIXTURES = path.join(__dirname, 'fixtures');
const SUBPROCESS_TIMEOUT_MS = 120_000;
const NPM = process.platform === 'win32' ? 'npm.cmd' : 'npm';

function run(command: string, args: string[], cwd: string): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(command, args, { cwd, encoding: 'utf-8', timeout: SUBPROCESS_TIMEOUT_MS });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/**
 * Copy the whole package except node_modules into `stage`, so the manifest's `files` whitelist is
 * exercised against everything the checkout holds (examples/, test/, configs). node_modules is
 * linked, not copied, only so that a `prepare` run under npm 10 can rebuild the copy; it is not in
 * `files`, and the suite asserts it is not packed.
 */
function stagePackage(stage: string): string {
  fs.cpSync(PACKAGE_ROOT, stage, {
    recursive: true,
    filter: (source) => path.relative(PACKAGE_ROOT, source).split(path.sep)[0] !== 'node_modules',
  });
  fs.symlinkSync(path.join(PACKAGE_ROOT, 'node_modules'), path.join(stage, 'node_modules'), 'junction');
  return stage;
}

let tmp: string;
let consumer: string;
let tarball: string;
let packedFiles: string[];
let distBeforePack: string;

/** Identity of every built file in the checkout: a rewrite changes its mtime, and a replacement its inode, even when the bytes match. */
function distFingerprint(): string {
  const dist = path.join(PACKAGE_ROOT, 'dist');
  return fs
    .readdirSync(dist)
    .sort()
    .map((f) => {
      const st = fs.statSync(path.join(dist, f));
      return `${f} ${st.ino} ${st.size} ${st.mtimeMs}`;
    })
    .join('\n');
}

beforeAll(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-approvals-pack-'));
  const cache = path.join(tmp, 'cache');
  const packDir = path.join(tmp, 'pack');
  consumer = path.join(tmp, 'consumer');
  fs.mkdirSync(packDir);
  fs.mkdirSync(consumer);

  distBeforePack = distFingerprint();
  const stage = stagePackage(path.join(tmp, 'stage'));
  const packed = run(NPM, ['pack', '--ignore-scripts', '--json', '--pack-destination', packDir, '--cache', cache], stage);
  if (packed.status !== 0) throw new Error(`npm pack failed: ${packed.stderr}`);
  const info = JSON.parse(packed.stdout)[0] as { filename: string; files: { path: string }[] };
  packedFiles = info.files.map((f) => f.path).sort();
  tarball = path.join(packDir, info.filename);

  fs.writeFileSync(path.join(consumer, 'package.json'), JSON.stringify({ name: 'approvals-consumer', version: '0.0.0', private: true }));
  for (const fixture of ['correct-adapter.js', 'bypassing-adapter.js']) {
    fs.copyFileSync(path.join(FIXTURES, fixture), path.join(consumer, fixture));
  }
  // Zero runtime dependencies, so an offline install from an empty cache must succeed.
  const installed = run(NPM, ['install', tarball, '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--cache', cache], consumer);
  if (installed.status !== 0) throw new Error(`npm install of the tarball failed: ${installed.stderr}`);
}, 300_000);

afterAll(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('@bolyra/approvals packed tarball', () => {
  it('does not rewrite the checkout\'s dist/ while packing', () => {
    // Other suites run the built CLI from dist/ in parallel workers. A rebuild during packing
    // truncates those files under them (npm 10 runs `prepare` on `npm pack` even with --ignore-scripts).
    expect(distFingerprint()).toBe(distBeforePack);
  });

  it('packs the built entry points, declarations and notices, and nothing else of the checkout', () => {
    for (const required of ['dist/cli.js', 'dist/index.js', 'dist/index.d.ts', 'dist/checks.js', 'dist/checks.d.ts', 'README.md', 'LICENSE', 'NOTICE', 'package.json']) {
      expect(packedFiles).toContain(required);
    }
    const stray = packedFiles.filter(
      (f) => f.startsWith('examples/') || f.startsWith('test/') || f.startsWith('node_modules/') || f.includes('package-lock') || f.includes('tsconfig') || f.includes('jest.config'),
    );
    expect(stray).toEqual([]);
  });

  it('declares no runtime dependencies and installs nothing else', () => {
    const installedRoot = path.join(consumer, 'node_modules', '@bolyra', 'approvals');
    const pkg = JSON.parse(fs.readFileSync(path.join(installedRoot, 'package.json'), 'utf-8'));
    expect(pkg.name).toBe('@bolyra/approvals');
    expect(pkg.version).toBe('0.1.0');
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.bin).toEqual({ 'bolyra-approvals': 'dist/cli.js' });
    expect(fs.readdirSync(path.join(consumer, 'node_modules')).sort()).toEqual(['.bin', '.package-lock.json', '@bolyra']);
    expect(fs.readdirSync(path.join(consumer, 'node_modules', '@bolyra'))).toEqual(['approvals']);
  });

  it('runs through its single bin: a correct boundary passes, a bypassing one fails', () => {
    const bin = path.join(consumer, 'node_modules', '.bin', 'bolyra-approvals');
    const ok = run(bin, ['checks', '--adapter', './correct-adapter.js'], consumer);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('RESULT: ALL 7 CHECKS PASSED');
    expect(ok.stdout).toContain('it is not a certification');

    const bad = run(bin, ['checks', '--adapter', './bypassing-adapter.js', '--json'], consumer);
    expect(bad.status).toBe(1);
    const report = JSON.parse(bad.stdout);
    expect(report.ok).toBe(false);
    expect(report.results.filter((r: { status: string }) => r.status === 'FAIL').map((r: { id: string }) => r.id)).toEqual([
      'replay', 'argument_substitution', 'wrong_tool_or_target', 'expiry', 'forgery',
    ]);
  });

  it('is requireable from the consumer and exposes the runner', () => {
    const probe = run(
      process.execPath,
      ['-e', "const a = require('@bolyra/approvals'); process.stdout.write([typeof a.runApprovalChecks, a.APPROVAL_CHECK_IDS.length, typeof a.APPROVAL_CHECKS_STATEMENT].join(','))"],
      consumer,
    );
    expect(probe.status).toBe(0);
    expect(probe.stdout).toBe('function,7,string');
  });
});
