/**
 * Shared esbuild settings for the page build and the unit tests, so both run the same code.
 *
 * The authorization check is the Hosted Verify source itself
 * (integrations/hosted-verify/src/verify), not a port. Two resolution rules make it bundle
 * for a browser without changing it:
 *   - its bare imports resolve from THIS app's node_modules (pinned in package.json), never
 *     from a stray install under integrations/hosted-verify;
 *   - its `@bolyra/sdk/dist/*.js` imports resolve to the same modules' TypeScript source
 *     shipped in the SDK tarball. That source reaches the prover library only through a
 *     dynamic `import('circomlibjs')` inside functions the verifier never calls, so
 *     `circomlibjs` is declared external and `assertCleanBundle` then proves the import was
 *     removed as dead code: the string must not appear in the output at all.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const ROOT = path.resolve(APP, '../..');
const HOSTED_VERIFY = path.join(ROOT, 'integrations/hosted-verify') + path.sep;
const SDK_SOURCE = /^@bolyra\/sdk\/dist\/([a-z-]+)\.js$/;

const pinResolution = {
  name: 'pin-resolution',
  setup(b) {
    b.onResolve({ filter: /^[^./]/ }, (args) => {
      if (args.pluginData?.pinned || !args.importer.startsWith(HOSTED_VERIFY)) return undefined;
      const sdk = SDK_SOURCE.exec(args.path);
      if (sdk) return { path: path.join(APP, 'node_modules/@bolyra/sdk/src', `${sdk[1]}.ts`) };
      return b.resolve(args.path, { resolveDir: APP, kind: args.kind, pluginData: { pinned: true } });
    });
  },
};

const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

/** The repository's public Hosted Verify fixture: one operator-signed authorization and a presentation of it. */
export function fixture() {
  const request = JSON.parse(read('integrations/hosted-verify/examples/request.allow.json'));
  const registration = JSON.parse(read('integrations/hosted-verify/examples/registration.allow.json'));
  const { x, y } = registration.operator_pubkey;
  return { bundle: request.bundle, request: request.request, trustedOperators: [`${x}:${y}`] };
}

export function esbuildOptions(pkg) {
  return {
    bundle: true, write: false, minify: true, target: 'es2020', platform: 'browser',
    legalComments: 'none', charset: 'utf8', metafile: true, absWorkingDir: APP,
    plugins: [pinResolution],
    external: ['circomlibjs'],
    define: {
      'process.env.NODE_ENV': '"production"',
      __RECEIPTS_VERSION__: JSON.stringify(pkg.config.receiptsVersion),
      __FIXTURE__: JSON.stringify(fixture()),
    },
  };
}

/** Reject extra imports, prover libraries, selected Node dependencies and duplicate receipts. */
export function assertCleanBundle(metafile, text) {
  if (/circomlibjs|snarkjs/.test(text)) throw new Error('the bundle still references a prover library');
  if (/\brequire\(|\bimport\(/.test(text)) throw new Error('the bundle contains a runtime require() or import()');
  for (const output of Object.values(metafile.outputs)) {
    if (output.imports.length) throw new Error('expected a self-contained output');
  }
  const receipts = new Set();
  for (const input of Object.keys(metafile.inputs)) {
    if (/node_modules\/(circomlibjs|snarkjs|ffjavascript|ethers|readable-stream|events|assert|web-worker)\//.test(input)) {
      throw new Error(`must not be bundled: ${input}`);
    }
    if (input.includes('node_modules/') && !input.startsWith('node_modules/')) throw new Error(`resolved outside this app: ${input}`);
    const m = /^(.*node_modules\/@bolyra\/receipts)\//.exec(input);
    if (m) receipts.add(m[1]);
  }
  if (receipts.size !== 1) throw new Error(`expected exactly one @bolyra/receipts copy, found ${receipts.size}`);
}
