#!/usr/bin/env node
/**
 * Builds landing/proposal-approval.html: one static page with the demonstration bundled
 * inline. Deterministic: no timestamps, no absolute paths, LF only.
 *
 *   node build.mjs                 write ../../landing/proposal-approval.html
 *   node build.mjs --out <path>    write elsewhere
 *   node build.mjs --check [path]  build to memory and byte-compare (default: the committed page); writes nothing
 */
import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { APP, ROOT, esbuildOptions, assertCleanBundle } from './tools/bundle-config.mjs';

const pkg = JSON.parse(fs.readFileSync(path.join(APP, 'package.json'), 'utf8'));
const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i === -1 ? undefined : (args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : true); };
const CHECK = flag('--check');
const OUT = typeof flag('--out') === 'string' ? path.resolve(flag('--out')) : path.join(ROOT, 'landing/proposal-approval.html');

const version = (name) => JSON.parse(fs.readFileSync(path.join(APP, 'node_modules', name, 'package.json'), 'utf8')).version;
if (version('@bolyra/receipts') !== pkg.config.receiptsVersion) throw new Error(`config.receiptsVersion ${pkg.config.receiptsVersion} != installed @bolyra/receipts ${version('@bolyra/receipts')}`);
if (version('@bolyra/sdk') !== pkg.config.sdkVersion) throw new Error(`config.sdkVersion ${pkg.config.sdkVersion} != installed @bolyra/sdk ${version('@bolyra/sdk')}`);

const result = await build({ ...esbuildOptions(pkg), format: 'iife', entryPoints: [path.join(APP, 'src/main.js')], supported: { 'inline-script': true } });
// esbuild escapes `</script` in string literals; it does not escape `<!--` or `<script` (see apps/playground/build.mjs).
const bundle = result.outputFiles[0].text.replace(/\r\n/g, '\n').replace(/<(!--|script)/gi, '\\x3C$1');
if (/<\/script|<script|<!--/i.test(bundle)) throw new Error('bundle contains an unescaped inline-script terminator');
assertCleanBundle(result.metafile, bundle);

// ---- licenses: every npm package that reached the bundle, from the metafile ----
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const bundled = new Set();
for (const input of Object.keys(result.metafile.inputs)) {
  const m = /^node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
  if (m) bundled.add(m[1]);
  else if (input.includes('node_modules/')) throw new Error(`nested dependency reached the bundle; list its license explicitly: ${input}`);
}
const licenseText = (name) => {
  const dir = path.join(APP, 'node_modules', name);
  const file = fs.readdirSync(dir).find((f) => /^licen[cs]e(\.md|\.txt)?$/i.test(f));
  if (file) return fs.readFileSync(path.join(dir, file), 'utf8');
  // No copyright line accompanies this release. Preserve that fact and include the MIT terms.
  if (name === 'poseidon-lite' && version(name) === '0.3.0') {
    return 'The npm package and README identify this release as MIT. The tarball has no license file or copyright notice.\n\n' +
      fs.readFileSync(path.join(APP, 'tools/mit-terms.txt'), 'utf8');
  }
  throw new Error(`${name} is bundled but ships no license file`);
};
const notice = (dir) => {
  const text = fs.readFileSync(path.join(dir, 'NOTICE'), 'utf8').replace(/\r\n/g, '\n');
  const attribution = text.split(/^={10,}$/m)[0].trim();
  if (!attribution.includes('Copyright')) throw new Error(`review NOTICE in ${dir}`);
  return attribution;
};
const section = (title, text) =>
  `<details><summary>${esc(title)}</summary><pre>${esc(text.replace(/\r\n/g, '\n').trim())}</pre></details>`;
const licenses = [
  section('Bolyra proposal demonstration and Hosted Verify (Apache-2.0)',
    notice(ROOT) + '\n\n' + fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8')),
  ...[...bundled].sort().map((name) => {
    const dir = path.join(APP, 'node_modules', name);
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    if (typeof meta.license !== 'string') throw new Error(`${name} declares no license`);
    const prefix = fs.existsSync(path.join(dir, 'NOTICE')) || name.startsWith('@bolyra/')
      ? notice(dir) + '\n\n' : '';
    const credit = name === '@zk-kit/eddsa-poseidon'
      ? '\n\nThe package credits blake-hash (MIT) for its Blake implementation and cites Iden3 js-crypto as a reference.' : '';
    return section(`${name}@${meta.version} (${meta.license})`, prefix + licenseText(name) + credit);
  }),
].join('\n');

const template = fs.readFileSync(path.join(APP, 'template.html'), 'utf8').replace(/\r\n/g, '\n');
const count = (k) => template.split(`{{${k}}}`).length - 1;
if (count('BUNDLE') !== 1 || count('LICENSES') !== 1 || count('RECEIPTS_VERSION') < 1) throw new Error('template must contain one {{BUNDLE}}, one {{LICENSES}} and {{RECEIPTS_VERSION}}');
// Function replacements: `$` sequences in the bundle must not be read as replacement patterns.
const html = template
  .split('{{RECEIPTS_VERSION}}').join(esc(pkg.config.receiptsVersion))
  .replace('{{LICENSES}}', () => licenses)
  .replace('{{BUNDLE}}', () => bundle);
if (!html.endsWith('\n')) throw new Error('template must end with a newline');

if (CHECK !== undefined) {
  const target = typeof CHECK === 'string' ? path.resolve(CHECK) : OUT;
  const committed = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
  if (committed !== html) { console.error(`proposal-approval: ${path.relative(ROOT, target)} is out of date; run \`npm run build\` in apps/proposal-approval`); process.exit(1); }
  console.log(`proposal-approval: ${path.relative(ROOT, target)} matches the build (${html.length} chars)`);
} else {
  fs.writeFileSync(OUT, html);
  console.log(`proposal-approval: wrote ${path.relative(ROOT, OUT)} (${html.length} chars, bundle ${bundle.length})`);
}
