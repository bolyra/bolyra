import { spawnSync } from 'child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'fs';
import { join } from 'path';

// This package ships CommonJS. A dependency that is ES-module-only can then be loaded only where
// Node allows require() of an ES module. The AWS Lambda Node.js 22 runtime starts Node with that
// switched off, and there the package failed at load with ERR_REQUIRE_ESM. So the built package,
// and every runtime dependency the source imports, must load with require(esm) disabled.
const root = join(__dirname, '..');
const dependencies = Object.keys(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).dependencies ?? {});

function importedSpecifiers(): string[] {
  const found = new Set<string>();
  for (const file of readdirSync(join(root, 'src')).filter((name) => name.endsWith('.ts'))) {
    const text = readFileSync(join(root, 'src', file), 'utf8');
    for (const match of text.matchAll(/from\s+'([^']+)'/g)) {
      const specifier = match[1];
      if (dependencies.some((name) => specifier === name || specifier.startsWith(name + '/'))) found.add(specifier);
    }
  }
  return [...found].sort();
}

// Where this Node accepts the flag, it switches require(esm) off. A Node that does not know the
// flag is run as it is.
const flag = '--no-experimental-require-module';
const flags = process.allowedNodeEnvironmentFlags.has(flag) ? [flag] : [];
const requireIn = (cwd: string, specifier: string) =>
  spawnSync(process.execPath, [...flags, '-e', `require(${JSON.stringify(specifier)})`], { cwd, encoding: 'utf8' });

describe('the package loads as CommonJS', () => {
  const specifiers = importedSpecifiers();

  it('finds the dependencies the source imports', () => {
    expect(dependencies.length).toBeGreaterThan(0);
    expect(specifiers.length).toBeGreaterThanOrEqual(dependencies.length);
  });

  it.each(specifiers)('require(%s) works with require(esm) disabled', (specifier) => {
    const result = requireIn(root, specifier);
    expect(result.stderr).not.toContain('ERR_REQUIRE_ESM');
    expect(result.status).toBe(0);
  });

  // The build itself, compiled into a scratch directory inside the package so that its
  // dependencies resolve the way they do for dist/.
  it('the built package loads with require(esm) disabled', () => {
    const out = mkdtempSync(join(root, '.cjs-load-'));
    try {
      const build = spawnSync(process.execPath, [require.resolve('typescript/bin/tsc'), '--outDir', out, '--declaration', 'false'], {
        cwd: root,
        encoding: 'utf8',
      });
      expect(build.stdout + build.stderr).toBe('');
      expect(build.status).toBe(0);

      const result = requireIn(root, join(out, 'index.js'));
      expect(result.stderr).not.toContain('ERR_REQUIRE_ESM');
      expect(result.status).toBe(0);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, 60_000);
});
