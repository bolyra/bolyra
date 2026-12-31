// Bundles src/core/engine.js with the page's own esbuild settings and imports the result,
// so the unit tests exercise the same resolved code the page ships.
import { build } from 'esbuild';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { APP, esbuildOptions, assertCleanBundle } from '../../tools/bundle-config.mjs';

const pkg = JSON.parse(fs.readFileSync(path.join(APP, 'package.json'), 'utf8'));
let loaded;

export async function loadEngine(probe = false) {
  if (loaded && !probe) return loaded;
  const options = esbuildOptions(pkg);
  if (probe) options.plugins.unshift(observeCalls);

  const result = await build({ ...options, minify: false, format: 'esm',
    ...(probe ? { stdin: { resolveDir: APP, contents: `
      export * from './src/core/engine.js';
      export { calls, knobs } from 'test-probe';
      export { bindingDigest } from '../../integrations/hosted-verify/src/verify/binding';
      export { canonicalize } from '@bolyra/receipts';
    ` } } : { entryPoints: [path.join(APP, 'src/core/engine.js')] }) });
  assertCleanBundle(result.metafile, result.outputFiles[0].text);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proposal-approval-engine-'));
  const file = path.join(dir, 'engine.mjs');
  fs.writeFileSync(file, result.outputFiles[0].text);
  const mod = await import(pathToFileURL(file).href);
  if (!probe) loaded = mod;
  return mod;
}

// Only the instrumented test build routes the engine's calls through this observer.
// Both checks still run their original implementations.
const observeCalls = {
  name: 'observe-calls',
  setup(build) {
    build.onResolve({ filter: /^(test-probe|@bolyra\/receipts)$|\/verify\/core$/ }, ({ path: id, importer }) => {
      if (id === 'test-probe' || importer.endsWith('/src/core/engine.js')) {
        return { path: 'calls', namespace: 'observer' };
      }
    });
    build.onLoad({ filter: /.*/, namespace: 'observer' }, () => ({
      resolveDir: APP,
      contents: `
        import { verifyClassical as verify } from '../../integrations/hosted-verify/src/verify/core';
        import { createApprovalReceipt as sign, executeApproved as run } from '@bolyra/receipts';
        export const calls = { presentations: [], approvals: 0 };
        export const knobs = { until: false, repeat: false, nonces: null, gate: null };
        export function verifyClassical(request, ...args) {
          if (knobs.repeat) request = calls.presentations.at(-1);
          calls.presentations.push(structuredClone(request));
          const result = verify(request, ...args);
          if (!knobs.nonces) return result;
          return { ...result, verdict: { ...result.verdict, consume_nonces: knobs.nonces.value } };
        }
        export function createApprovalReceipt(input, key) {
          if (knobs.until) input.approval.validity = {
            kind: 'until', notAfter: new Date(Date.now() + 60000).toISOString()
          };
          return sign(input, key);
        }
        export function executeApproved(...args) {
          calls.approvals++;
          // knobs.gate holds the approval check back, the way a slower implementation could.
          return knobs.gate ? knobs.gate.then(() => run(...args)) : run(...args);
        }
      `,
    }));
  },
};
