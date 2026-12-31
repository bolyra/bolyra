import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { APP, ROOT } from '../tools/bundle-config.mjs';

const page = () => fs.readFileSync(path.join(ROOT, 'landing/proposal-approval.html'), 'utf8');

test('the committed page matches a fresh build, and two builds are byte-identical', () => {
  execFileSync('node', ['build.mjs', '--check'], { cwd: APP, stdio: 'pipe' });
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'proposal-approval-build-')), 'page.html');
  execFileSync('node', ['build.mjs', '--out', out], { cwd: APP, stdio: 'pipe' });
  assert.equal(fs.readFileSync(out, 'utf8'), page());
});

test('the limits are stated above the controls, in full', () => {
  const html = page();
  const limits = html.indexOf('id="limits"');
  assert.ok(limits > 0 && limits < html.indexOf('id="app"'), 'limits come before the app');
  const block = html.slice(limits, html.indexOf('</div>', limits));
  const paragraphs = Array.from(block.matchAll(/<p>(.*?)<\/p>/g), (m) => m[1].replace(/<\/?strong>/g, ''));
  assert.deepEqual(paragraphs, [
    'Interactive demonstration using fictional data.',
    'Your browser verifies a signed test authorization and a separate approval for the exact proposal. The authorization registry and revocation state are simulated in this page. Hosted Verify is not contacted.',
    'You play the manager using a temporary signing key. The example authorization uses a test signing key whose private key is publicly available. It demonstrates signature verification without establishing who issued the authorization. No human identity, live agent or zero-knowledge proof is verified.',
    'Sending is simulated. No email is sent. Reloading clears the demonstration state. This example provides no production enforcement or delivery guarantee.',
  ]);
});

test('one inline script, no external script, no network or storage API in our own code', () => {
  const html = page();
  assert.equal((html.match(/<script/g) || []).length, 1);
  assert.ok(!/<script[^>]+src=/.test(html));
  for (const file of ['src/main.js', 'src/core/engine.js']) {
    const src = fs.readFileSync(path.join(APP, file), 'utf8');
    assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|indexedDB|document\.cookie|innerHTML)\b/.test(src), file);
  }
  assert.ok(!/\/Users\/|\/home\//.test(html), 'no absolute build paths');
});

test('the example uses fictional addresses and plain punctuation', () => {
  const engine = fs.readFileSync(path.join(APP, 'src/core/engine.js'), 'utf8');
  assert.match(engine, /to: 'dana\.okafor@northwind-fixtures\.example'/);
  for (const file of ['template.html', 'src/main.js', 'src/core/engine.js', 'README.md']) {
    assert.doesNotMatch(fs.readFileSync(path.join(APP, file), 'utf8'), /\u2014/, file);
  }
});

test('the artifact carries the relevant attributions and MIT terms', () => {
  const html = page();
  for (const dir of [ROOT, ...['sdk', 'receipts'].map(n => path.join(APP, 'node_modules/@bolyra', n))]) {
    const line = fs.readFileSync(path.join(dir, 'NOTICE'), 'utf8').split('\n').find(l => l.startsWith('Copyright'));
    assert.ok(line && html.includes(line));
  }
  const poseidon = html.split('<summary>poseidon-lite@0.3.0 (MIT)</summary>')[1].split('</details>')[0];
  assert.match(poseidon, /Permission is hereby granted/);
  assert.match(poseidon, /no license file or copyright notice/);
});
