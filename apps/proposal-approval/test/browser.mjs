/**
 * Browser gate: serves the COMMITTED page from localhost under the CSP snapshot
 * (test/fixtures/csp.txt), allows only the document request, and
 * drives every control in Chromium.
 *
 *   npx playwright install chromium   # once
 *   node test/browser.mjs
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { APP, ROOT } from '../tools/bundle-config.mjs';

const html = fs.readFileSync(path.join(ROOT, 'landing/proposal-approval.html'));
const CSP = fs.readFileSync(path.join(APP, 'test/fixtures/csp.txt'), 'utf8').trim();
const failures = [];
const check = (cond, msg) => { if (!cond) failures.push(msg); return cond; };

const server = http.createServer((req, res) => {
  if (req.url.split('?')[0] === '/proposal-approval') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': CSP, 'cache-control': 'no-store' });
    res.end(html);
  } else { res.writeHead(404); res.end('not found'); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${server.address().port}`;

const browser = await chromium.launch();
const context = await browser.newContext({ serviceWorkers: 'block' });
const errors = [];
await context.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', e => console.error('CSP ' + e.effectiveDirective));
});
await context.routeWebSocket('**/*', socket => {
  errors.push('unexpected WebSocket');
  socket.close();
});
const requests = [];
await context.route('**/*', async (route) => {
  const url = route.request().url();
  const req = route.request();
  requests.push([req.method(), req.resourceType(), url]);
  if (url === `${origin}/proposal-approval` && req.method() === 'GET' &&
      req.isNavigationRequest() && req.frame() === page.mainFrame()) return route.continue();
  errors.push(`unexpected request: ${req.method()} ${url}`);
  return route.abort();
});
const page = await context.newPage();
page.setDefaultTimeout(5000);
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));

const text = (sel) => page.locator(sel).innerText();
const state = async () => ({
  outcome: await page.locator('#outcome').count() ? await text('#outcome') : null,
  auth: await text('#auth-status'),
  authCode: await page.locator('#auth-code').count() ? await text('#auth-code') : null,
  appr: await text('#appr-status'),
  apprCode: await page.locator('#appr-code').count() ? await text('#appr-code') : null,
  outbox: await page.locator('#outbox li').count(),
});
const expect = async (label, want) => {
  const got = await state();
  check(JSON.stringify(got) === JSON.stringify(want), `${label}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
};
const click = (id) => page.click(`#${id}`);
// Announcements are written a moment after the action, so wait for the exact text.
const said = async (want, label) => {
  try { await page.waitForFunction((w) => document.getElementById('announcement').textContent === w, want, { timeout: 2000 }); }
  catch { check(false, `${label}: announcement was ${JSON.stringify(await page.locator('#announcement').textContent())}`); }
};

try {
  const response = await page.goto(`${origin}/proposal-approval`);
  check(response.status() === 200 && response.headers()['content-security-policy'] === CSP, 'CSP response header');
  const receipt = async () => JSON.parse(await page.locator('#decision pre').textContent());
  const focused = () => page.evaluate(() => document.activeElement.id);
  const clean = () => page.evaluate(async () =>
    !localStorage.length && !sessionStorage.length && !document.cookie &&
    !(await indexedDB.databases()).length && !(await caches.keys()).length);
  await page.waitForSelector('#send');
  check(await page.locator('#limits').isVisible(), 'limits notice is visible on load');
  const onlyElements = () => page.evaluate(() => [...document.getElementById('app').childNodes].every((n) => n.nodeType === 1) && !/\bnull\b|\bundefined\b/.test(document.querySelector('main').innerText));
  check(await onlyElements(), 'no stray text such as "null" on first load');
  check(await page.evaluate(() => { const l = document.getElementById('announcement'); return l.getAttribute('role') === 'status' && l.getAttribute('aria-atomic') === 'true'; }), 'announcements use a status region read as a whole');
  await page.evaluate(() => { window.__invalidEvents = 0; document.addEventListener('invalid', () => { window.__invalidEvents += 1; }, true); });
  const PRICE_ERROR = 'Enter a whole dollar amount from 0 to 1000000, using only the digits 0 to 9 and no leading zeros.';
  const field = () => page.evaluate(() => { const p = document.getElementById('price'); const e = document.getElementById('price-error');
    return { mode: p.getAttribute('inputmode'), type: p.type, invalid: p.getAttribute('aria-invalid'), native: p.validity.valid, message: p.validationMessage,
      describedby: p.getAttribute('aria-describedby'), role: e.getAttribute('role'), error: e.textContent }; });
  check(JSON.stringify(await field()) === JSON.stringify({ mode: 'numeric', type: 'text', invalid: 'false', native: true, message: '', describedby: 'price-hint price-error', role: 'alert', error: '' }),
    `price field starts valid and labelled: ${JSON.stringify(await field())}`);
  check((await text('#auth')).includes('Does the signed authorization allow this agent to send messages? This demo treats sending a proposal as a message.'), 'authorization card says what is checked');
  check((await text('#registry-status')) === 'ACTIVE', 'registry starts ACTIVE');
  check(await page.locator('#reuse').isDisabled(), 'Reuse approval is disabled before any send');

  await click('send');
  await expect('no decision', { outcome: 'Blocked', auth: 'Passed', authCode: null, appr: 'Blocked', apprCode: 'no_approval', outbox: 0 });

  await click('approve');
  check(await page.locator('#reuse').isDisabled() && await text('#used') === 'no', 'Reuse approval stays disabled until the approval is used');
  await click('send');
  await expect('approved', { outcome: 'Simulated send', auth: 'Passed', authCode: null, appr: 'Passed', apprCode: null, outbox: 1 });
  check((await text('#used')) === 'yes', 'approval shows as used');
  const shownSubject = await text('#proposal-subject');
  const shownTo = await text('#proposal-to');
  check(shownSubject.startsWith('Proposal: ') && shownTo.endsWith('.example'), 'proposal subject and recipient are shown');
  check((await text('#outbox li')) === `op-1001: "${shownSubject}" to ${shownTo} at $4,800`, 'the outbox entry is the proposal shown on the page');

  await click('reuse');
  await expect('reuse', { outcome: 'Blocked', auth: 'Passed', authCode: null, appr: 'Blocked', apprCode: 'consume_rejected', outbox: 1 });
  check((await text('#appr')).includes('This approval was already used once.'), 'reuse is explained as reuse');

  await click('approve');
  const beforeEdit = await receipt();
  await page.fill('#price', '7351');
  check(await page.locator('#changed').isVisible(), 'edit warning appears while typing');
  await click('send');
  await expect('edited', { outcome: 'Blocked', auth: 'Passed', authCode: null, appr: 'Blocked', apprCode: 'arguments_mismatch', outbox: 1 });
  check((await text('#used')) === 'no', 'a mismatched approval is not used up');

  check(JSON.stringify(await receipt()) === JSON.stringify(beforeEdit), 'price edit keeps original decision');
  check((await text('#outbox')).includes('$4,800'), 'outbox still shows the checked price');
  check(await page.inputValue('#price') === '7351', 'exact edited price retained');
  await click('deny'); await click('send');
  await expect('denied', { outcome: 'Blocked', auth: 'Passed', authCode: null, appr: 'Blocked', apprCode: 'decision_not_approved', outbox: 1 });

  await click('approve');
  const fresh = await receipt();
  check(fresh.payload.approval.decision === 'approved' && await text('#used') === 'no', 'fresh approval');
  await click('revoke');
  check((await text('#registry-status')) === 'REVOKED', 'registry shows REVOKED');
  await click('send');
  await expect('revoked', { outcome: 'Blocked', auth: 'Blocked', authCode: 'untrusted_root (credential_not_active)', appr: 'Not checked', apprCode: null, outbox: 1 });
  check((await text('#used')) === 'no', 'the approval is untouched when authorization stops the request');

  check(JSON.stringify(await receipt()) === JSON.stringify(fresh), 'revocation preserved the exact decision');
  check((await text('#appr')).includes('Authorization stopped this attempt'), 'accurate skipped check');
  check(await page.locator('#log tbody tr').count() === 6, 'one history row per attempt');
  const attemptColumn = () => page.locator('#log tbody tr td:first-child').allInnerTexts();
  check((await attemptColumn()).join() === '6,5,4,3,2,1', 'history lists the newest attempt first');
  check((await text('#log tbody tr:last-child')).includes('no_approval') && (await text('#log tbody tr:first-child')).includes('untrusted_root'), 'history rows keep their own results');
  check(await clean(), 'no persisted demo state before reset');

  await click('reset');
  check((await text('#registry-status')) === 'ACTIVE' && (await page.locator('#outbox li').count()) === 0 && (await page.locator('#outcome').count()) === 0, 'reset clears everything');
  check(await page.locator('#log').count() === 0 && await page.inputValue('#price') === '4800', 'reset clears the history and restores the price');

  await click('send');
  check(await page.locator('#log tbody tr').count() === 1, 'one attempt, one history row');
  await click('reset');
  check(await page.locator('#log').count() === 0 && await page.locator('#outcome').count() === 0, 'reset after a single attempt clears it');

  await page.fill('#price', '7351');
  await click('reset');
  check(await page.inputValue('#price') === '4800' && (await text('#price-error')) === '', 'reset from an edited price restores the original');

  await click('deny'); await click('approve'); await click('send');
  await expect('deny then approve', { outcome: 'Simulated send', auth: 'Passed', authCode: null, appr: 'Passed', apprCode: null, outbox: 1 });
  await click('reset');

  // Text that is not plain whole dollars is refused as typed. It must never be read as some other amount.
  const invalid = ['', '1.5', '-1', '1000001', '4800.0000000000001', '4799.99999999999999', '1e-999', '2e3',
    '1/2', '12abc34', '1,5', '1 2 3', '0x10', ' 4800', '04800', '+5'];
  for (const value of invalid) {
    for (const button of ['approve', 'deny', 'send']) {
      await page.fill('#price', value);
      await click(button);
      check(await page.locator('#decision pre, #outcome, #log').count() === 0 && await focused() === 'price', `invalid price ${JSON.stringify(value)} stops ${button}`);
      const f = await field();
      check(f.error === PRICE_ERROR && f.message === PRICE_ERROR && f.invalid === 'true' && f.native === false && await page.inputValue('#price') === value,
        `invalid price ${JSON.stringify(value)} is shown as typed, marked invalid, with the exact error`);
    }
  }
  // The error is written once, not again on every keystroke.
  await page.fill('#price', ' ');
  await page.evaluate(() => { window.__errorWrites = 0;
    new MutationObserver((m) => { window.__errorWrites += m.length; }).observe(document.getElementById('price-error'), { childList: true, characterData: true, subtree: true }); });
  await page.locator('#price').pressSequentially('0042');
  check(await page.evaluate(() => window.__errorWrites) === 0 && (await field()).error === PRICE_ERROR, 'an unchanged error is not rewritten while typing');
  check(await page.evaluate(() => window.__invalidEvents) === 0, 'no browser validation popup is requested');
  await page.fill('#price', '42');
  check(JSON.stringify([(await field()).error, (await field()).invalid, (await field()).native]) === '["","false",true]', 'a corrected price clears the error');
  // The same holds with a signed approval for $4,800 in place: nothing near 4800 can use it.
  await page.fill('#price', '4800');
  await click('approve');
  for (const value of ['4800.0000000000001', '4799.99999999999999', '4800.0', '4.8e3']) {
    await page.fill('#price', value);
    await click('send');
    check(await page.locator('#outcome').count() === 0 && await text('#used') === 'no' && await page.locator('#outbox li').count() === 0,
      `${value} cannot use the approval for 4800`);
  }
  // Reuse with an invalid price does nothing either.
  await page.fill('#price', '4800');
  await click('send');
  check(await text('#used') === 'yes' && await page.locator('#log tbody tr').count() === 1, 'approval used once');
  await page.fill('#price', '1/2');
  await click('reuse');
  check(await page.locator('#log tbody tr').count() === 1 && await focused() === 'price', 'invalid price stops reuse');
  await click('reset');
  // Revoking does not need a valid price and must not rewrite what was typed.
  for (const value of ['', '0001', '1/2']) {
    await page.fill('#price', value);
    await click('revoke');
    check((await text('#registry-status')) === 'REVOKED' && await page.inputValue('#price') === value && (await text('#price-error')) === PRICE_ERROR,
      `revoking keeps ${JSON.stringify(value)} as typed and keeps its error`);
    await said('Authorization revoked in the simulated registry.', 'revocation is announced');
    await click('reset');
    check((await text('#announcement')) === 'Demonstration reset.', 'reset replaces the previous announcement');
    check(await onlyElements(), 'no stray text after reset');
  }

  await page.fill('#price', '1000000');
  await click('approve'); await click('send');
  check((await text('#outcome')) === 'Simulated send' && (await text('#outbox')).includes('at $1,000,000'), 'the top of the price range sends at that price');
  await click('reset');

  // Two clicks in one task: the results must not be shown out of order, or survive a reset.
  await click('approve');
  await page.evaluate(() => { for (let i = 0; i < 20; i++) document.getElementById('send').click(); });
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 20);
  check((await attemptColumn()).join() === Array.from({ length: 20 }, (_, i) => 20 - i).join(), 'overlapping attempts are listed in order');
  check((await text('#last-title')) === 'Last attempt (20)' && (await text('#outcome')) === 'Blocked' && await page.locator('#outbox li').count() === 1,
    'the last attempt shown is the newest one');
  await click('reset');
  // Each overlapping attempt is announced with its own result, in order.
  await click('approve'); await said('Decision approved for op-1001 at $4,800.', 'decision is announced');
  await page.evaluate(() => { document.getElementById('send').click(); document.getElementById('send').click(); });
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 2);
  await said('Attempt 1: Simulated send. Authorization passed. Approval passed. Attempt 2: Blocked. Authorization passed. Approval blocked. This approval was already used once.',
    'both overlapping attempts are announced');
  await click('reset');

  // Announcements follow the order of the actions, even when a quick action finishes before a slower one.
  const record = () => page.evaluate(() => { window.__said = [];
    window.__saidObserver?.disconnect();
    // One entry per write, not per callback: the browser hands several writes made in one task to a single callback.
    window.__saidObserver = new MutationObserver((records) => { for (const r of records) {
      if (r.type === 'characterData') window.__said.push(r.target.textContent);
      else if (r.addedNodes.length) window.__said.push([...r.addedNodes].map((n) => n.textContent).join(''));
    } });
    window.__saidObserver.observe(document.getElementById('announcement'), { childList: true, characterData: true, subtree: true }); });
  const heard = async () => { await page.waitForTimeout(250); return page.evaluate(() => window.__said); };
  const SENT1 = 'Attempt 1: Simulated send. Authorization passed. Approval passed.';
  for (const [second, tail] of [['deny', 'Decision denied for op-1002 at $4,800.'], ['approve', 'Decision approved for op-1002 at $4,800.'], ['revoke', 'Authorization revoked in the simulated registry.']]) {
    // (a) both clicks in one task
    await click('approve'); await said('Decision approved for op-1001 at $4,800.', 'decision is announced');
    await record();
    await page.evaluate((id) => { document.getElementById('send').click(); document.getElementById(id).click(); }, second);
    let got = await heard();
    check(got.join('|') === `${SENT1} ${tail}`, `send then ${second} in one task is announced once, in action order: ${JSON.stringify(got)}`);
    await click('reset');
    // (b) the second click lands after the send is drawn but before it is announced
    await click('approve'); await said('Decision approved for op-1001 at $4,800.', 'decision is announced');
    await record();
    await page.evaluate((id) => { new MutationObserver((_, o) => { if (document.getElementById('log')) { o.disconnect(); document.getElementById(id).click(); } })
      .observe(document.getElementById('app'), { childList: true }); document.getElementById('send').click(); }, second);
    got = await heard();
    check(got.join('|') === `${SENT1} ${tail}`, `${second} right after the send is drawn is announced after it: ${JSON.stringify(got)}`);
    await click('reset');
    // (c) the announcement timer fires at once, before the slower send has finished: the quick action must still wait its turn
    await click('approve'); await said('Decision approved for op-1001 at $4,800.', 'decision is announced');
    await record();
    await page.evaluate((id) => { const real = window.setTimeout;
      window.setTimeout = (fn, ms, ...rest) => (ms === 0 ? (queueMicrotask(fn), 0) : real(fn, ms, ...rest));
      document.getElementById('send').click(); document.getElementById(id).click();
      real(() => { window.setTimeout = real; }, 100); }, second);
    got = await heard();
    check(got.join('|') === `${SENT1} ${tail}`, `${second} waits for the send started before it, even with an immediate timer: ${JSON.stringify(got)}`);
    await click('reset');
  }
  // Three messages, with the timer firing early: the one held back for its turn is not lost.
  const immediate = `const real = window.setTimeout; window.setTimeout = (fn, ms, ...rest) => (ms === 0 ? (queueMicrotask(fn), 0) : real(fn, ms, ...rest)); real(() => { window.setTimeout = real; }, 100);`;
  await record();
  await page.evaluate((patch) => { Function(patch)(); for (const id of ['approve', 'send', 'deny']) document.getElementById(id).click(); }, immediate).catch((e) => check(false, `immediate timer patch: ${e.message}`));
  check((await heard()).join(' ') === `Decision approved for op-1001 at $4,800. ${SENT1} Decision denied for op-1002 at $4,800.`,
    `approve, send, deny are all announced in order: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  await click('reset');
  // Three overlapping reuse attempts: each announced once, in order.
  await click('approve'); await click('send');
  await page.waitForFunction(() => document.getElementById('announcement').textContent.includes('Attempt 1:'));
  await record();
  await page.evaluate(() => { for (let i = 0; i < 3; i++) document.getElementById('reuse').click(); });
  const USED = (n) => `Attempt ${n}: Blocked. Authorization passed. Approval blocked. This approval was already used once.`;
  check((await heard()).join('|') === [2, 3, 4].map(USED).join(' '), `three reuse attempts are announced once each, in order: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  await click('reset');
  // Reset drops a finished action's message that was still waiting; a later action is announced normally.
  await record();
  await page.evaluate(async () => { document.getElementById('approve').click(); for (let i = 0; i < 20; i++) await Promise.resolve();
    document.getElementById('reset').click(); document.getElementById('deny').click(); });
  check((await heard()).join('|') === 'Demonstration reset.|Decision denied for op-1001 at $4,800.', `a waiting message does not survive reset: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  await click('reset');
  // Reset also cancels the pending timer, so it cannot announce a later action early.
  await record();
  await page.evaluate(async () => { document.getElementById('approve').click(); for (let i = 0; i < 20; i++) await Promise.resolve();
    document.getElementById('reset').click(); setTimeout(() => document.getElementById('reset').click(), 0); document.getElementById('deny').click(); });
  check((await heard()).join('|') === 'Demonstration reset.|Demonstration reset.', `a cancelled timer does not announce a later action: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  await click('reset');
  // Reuse after a revocation still runs: it is a real attempt, stopped by the authorization check.
  await click('approve'); await click('send'); await click('revoke');
  check(await page.locator('#reuse').isEnabled(), 'Reuse stays available after a revocation');
  await click('reuse');
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 2).catch(() => {});
  await expect('reuse after revocation', { outcome: 'Blocked', auth: 'Blocked', authCode: 'untrusted_root (credential_not_active)', appr: 'Not checked', apprCode: null, outbox: 1 });
  check((await attemptColumn()).join() === '2,1' && (await text('#last-title')) === 'Last attempt (2)', 'reuse after revocation is recorded as attempt 2');
  await said('Attempt 2: Blocked. Authorization blocked. The authorization is inactive in the simulated registry. Approval not checked.', 'reuse after revocation is announced');
  await click('reset');
  // A second Revoke click that lands before the button is redrawn as disabled does nothing.
  await record();
  await page.evaluate(() => { document.getElementById('revoke').click(); document.getElementById('revoke').click(); });
  check((await heard()).join('|') === 'Authorization revoked in the simulated registry.', `revocation is announced once: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  await click('reset');
  // Reuse retries the decision it was drawn for. If a new decision was signed in the same instant, it does nothing.
  await click('approve'); await click('send');
  await page.fill('#price', '5000');
  await page.evaluate(() => { document.getElementById('approve').click(); document.getElementById('reuse').click(); });
  await page.waitForTimeout(200);
  check(await page.locator('#outbox li').count() === 1 && await text('#used') === 'no' && (await text('#decision')).includes('op-1002 at $5,000') && await page.locator('#log tbody tr').count() === 1,
    'a stale Reuse click cannot spend a newly signed approval');
  check(await page.locator('#reuse').isDisabled(), 'Reuse is disabled for the new unused approval');
  await click('reset');
  // The same when the new decision has itself been used in that instant: the stale click does not retry it.
  await click('approve'); await click('send');
  await page.evaluate(() => { for (const id of ['approve', 'send', 'reuse']) document.getElementById(id).click(); });
  await page.waitForTimeout(200);
  check((await attemptColumn()).join() === '2,1' && await page.locator('#outbox li').count() === 2, `a stale Reuse click is ignored even if the new approval is already used: ${await attemptColumn()}`);
  await click('reuse');
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 3);
  check((await text('#appr-code')) === 'consume_rejected', 'Reuse works again once the page shows the new decision');
  await click('reset');
  // A single attempt is announced exactly once.
  await click('approve'); await said('Decision approved for op-1001 at $4,800.', 'decision is announced'); await record(); await click('send');
  check((await heard()).join('|') === SENT1, 'one attempt, one announcement');
  // Reset right after a send is drawn: the pending announcement is dropped.
  await click('approve'); await said('Decision approved for op-1002 at $4,800.', 'second decision announced');
  await record();
  await page.evaluate(() => { const rows = document.querySelectorAll('#log tbody tr').length;
    new MutationObserver((_, o) => { if (document.querySelectorAll('#log tbody tr').length > rows) { o.disconnect(); document.getElementById('reset').click(); } })
      .observe(document.getElementById('app'), { childList: true }); document.getElementById('send').click(); });
  check((await heard()).join('|') === 'Demonstration reset.', `reset drops an attempt announcement that was still waiting: ${JSON.stringify(await page.evaluate(() => window.__said))}`);
  // A send stopped by the authorization check says so, and says the approval was not checked.
  await click('approve'); await click('revoke'); await said('Authorization revoked in the simulated registry.', 'revocation announced');
  await click('send');
  await said('Attempt 1: Blocked. Authorization blocked. The authorization is inactive in the simulated registry. Approval not checked.', 'a revoked send is announced as stopped by authorization');
  await click('reset');
  // The price warning is written once, not again when the action re-checks the price.
  await click('approve');
  await page.evaluate(() => { window.__changedWrites = 0; });
  await page.fill('#price', '5000');
  await page.evaluate(() => new MutationObserver((m) => { window.__changedWrites += m.length; }).observe(document.getElementById('changed'), { childList: true, characterData: true, subtree: true }));
  await page.evaluate(() => { const b = document.getElementById('send'); b.dispatchEvent(new MouseEvent('mousedown')); });
  check((await text('#changed')) === 'The proposal now says $5,000. The signed decision still covers $4,800.', 'price warning text');
  await page.evaluate(() => { window.__w0 = window.__changedWrites; document.getElementById('price').dispatchEvent(new Event('input', { bubbles: true })); });
  check(await page.evaluate(() => window.__changedWrites === window.__w0), 'an unchanged price warning is not rewritten');
  await click('reset');
  // Two resets while a send is still running: nothing from it may appear.
  await click('approve');
  await page.evaluate(() => { document.getElementById('send').click(); document.getElementById('reset').click(); document.getElementById('reset').click(); });
  await page.waitForTimeout(300);
  check(await page.locator('#outcome, #log, #outbox li, #decision pre').count() === 0 && (await text('#announcement')) === 'Demonstration reset.',
    'a send overtaken by two resets shows and announces nothing');
  await click('approve');
  await page.evaluate(() => { document.getElementById('send').click(); document.getElementById('reset').click(); });
  await page.waitForTimeout(300);
  check(await page.locator('#outcome, #log, #outbox li, #decision pre').count() === 0 && (await text('#last-title')) === 'No attempt yet',
    'a send overtaken by reset shows nothing afterwards');
  await click('send');
  check((await attemptColumn()).join() === '1' && (await text('#appr-code')) === 'no_approval', 'the first attempt after that reset is attempt 1');
  await click('reset');

  // Narrow screen: every control visible, nothing wider than the screen, history readable without sideways scrolling.
  await page.setViewportSize({ width: 360, height: 740 });
  await click('approve'); await click('send'); await click('revoke'); await click('send');
  for (const id of ['price', 'approve', 'deny', 'revoke', 'send', 'reuse', 'reset']) {
    const box = await page.locator(`#${id}`).boundingBox();
    check(await page.locator(`#${id}`).isVisible() && box && box.x >= 0 && box.x + box.width <= 360, `${id} fits a 360px screen`);
  }
  check(await page.evaluate(() => document.documentElement.scrollWidth <= 360), 'no sideways page scroll at 360px');
  check(await page.evaluate(() => { const w = document.querySelector('.table-wrap'); return w.scrollWidth <= w.clientWidth; }), 'history fits at 360px');
  await click('reset');
  // 320px with two-digit attempt numbers: still no sideways scroll, and the numbers stay on one line.
  await page.setViewportSize({ width: 320, height: 740 });
  await click('approve');
  await page.evaluate(() => { for (let i = 0; i < 12; i++) document.getElementById('send').click(); });
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 12);
  await click('revoke'); await click('send'); // a longer row: stopped by the simulated registry
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 13);
  check(await page.evaluate(() => { const w = document.querySelector('.table-wrap'); return w.scrollWidth <= w.clientWidth && document.documentElement.scrollWidth <= 320; }), 'history fits at 320px');
  check(await page.evaluate(() => [...document.querySelectorAll('#log th')].every((th) => { const r = document.createRange(); r.selectNodeContents(th); return r.getClientRects().length === 1; })), 'history headings stay on one line at 320px');
  check(await page.evaluate(() => getComputedStyle(document.querySelector('#log td')).paddingLeft) === '3px', 'narrow history uses tighter cells');
  check(await page.evaluate(() => { const c = getComputedStyle(document.querySelector('#log th')); return c.textTransform + ',' + c.letterSpacing; }) === 'none,normal', 'narrow history headings use plain lettering');
  check(await page.evaluate(() => { const cells = [...document.querySelectorAll('#log tbody tr td:first-child')];
    const one = cells.at(-1).getClientRects()[0].height; const r = document.createRange(); r.selectNodeContents(cells[0]);
    return r.getClientRects().length === 1 && cells[0].textContent === '13' && one > 0; }), 'two-digit attempt numbers stay on one line');
  await click('reset');
  // Small screen, keyboard only: the focused control must stay visible below the fixed navigation, and an open record stays open.
  await page.setViewportSize({ width: 360, height: 480 });
  await page.focus('#approve'); await page.keyboard.press('Enter');
  await page.focus('#decision summary'); await page.keyboard.press('Enter');
  check(await page.locator('#decision details').evaluate((d) => d.open), 'decision record opens from the keyboard');
  await page.focus('#send'); await page.keyboard.press('Enter');
  await page.waitForSelector('#outcome');
  const seen = await page.evaluate(() => { const el = document.activeElement; const r = el.getBoundingClientRect();
    const nav = document.querySelector('nav').getBoundingClientRect().bottom;
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    return { id: el.id, clear: r.top >= nav && r.bottom <= innerHeight, hit: hit === el, open: document.querySelector('#decision details').open }; });
  check(seen.id === 'send' && seen.clear && seen.hit, `focused Try send stays visible after the page redraws: ${JSON.stringify(seen)}`);
  check(seen.open, 'the open decision record stays open after an action');
  // The record keeps the reader's place, and stays open through a revocation.
  await page.evaluate(() => { const pre = document.querySelector('#record pre'); pre.scrollTop = 120; pre.scrollLeft = 40; });
  const place = () => page.evaluate(() => { const pre = document.querySelector('#record pre'); return [document.getElementById('record').open, pre.scrollTop, pre.scrollLeft].join(); });
  await page.focus('#send'); await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 2);
  check(await place() === 'true,120,40', `the open record keeps its scroll position: ${await place()}`);
  // A control that is already fully visible does not move when the page redraws.
  await page.evaluate(() => window.scrollBy({ top: document.getElementById('send').getBoundingClientRect().top - 110, behavior: 'instant' }));
  const y0 = await page.evaluate(() => scrollY);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelectorAll('#log tbody tr').length === 3);
  check(await page.evaluate(() => scrollY) === y0, 'a visible focused control is not scrolled');
  // A control partly under the navigation, or with its focus outline cut off at the bottom edge, is moved clear.
  for (const [edge, offset] of [['top', 'r.top - nav + 12'], ['bottom', 'r.bottom - innerHeight + 2']]) {
    await page.evaluate((expr) => { const r = document.getElementById('send').getBoundingClientRect(); const nav = document.querySelector('nav').getBoundingClientRect().bottom;
      window.scrollBy({ top: Function('r', 'nav', `return ${expr}`)(r, nav), behavior: 'instant' }); }, offset).catch(() => {});
    const rows = await page.locator('#log tbody tr').count();
    await page.keyboard.press('Enter');
    await page.waitForFunction((n) => document.querySelectorAll('#log tbody tr').length === n + 1, rows);
    const at = await page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(); return { id: document.activeElement.id, top: r.top, bottom: r.bottom, nav: document.querySelector('nav').getBoundingClientRect().bottom, h: innerHeight }; });
    check(at.id === 'send' && at.top >= at.nav + 5 && at.bottom <= at.h - 5, `focused control at the ${edge} edge is moved clear with room for its outline: ${JSON.stringify(at)}`);
  }
  await page.focus('#revoke'); await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.getElementById('registry-status').textContent === 'REVOKED');
  check(await focused() === 'send', 'focus moves to Try send when Revoke becomes disabled');
  check(await place() === 'true,120,40', 'the record stays open, in place, through a revocation');
  await click('approve');
  check(!(await page.locator('#decision details').evaluate((d) => d.open)), 'a new decision starts with its record closed');
  // When a redraw does move the focused control (Reset removes the open record above it), it is brought back into view.
  await page.focus('#decision summary'); await page.keyboard.press('Enter');
  await page.focus('#reset');
  await page.evaluate(() => window.scrollBy({ top: document.getElementById('reset').getBoundingClientRect().top - 70, behavior: 'instant' }));
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => !document.getElementById('record'));
  const after = await page.evaluate(() => { const el = document.activeElement; const r = el.getBoundingClientRect();
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    return { id: el.id, top: r.top, clear: r.top >= document.querySelector('nav').getBoundingClientRect().bottom && r.bottom <= innerHeight, hit: hit === el }; });
  check(after.id === 'reset' && after.clear && after.hit, `a focused control moved by a redraw is scrolled back into view: ${JSON.stringify(after)}`);
  await page.setViewportSize({ width: 1280, height: 720 });
  await click('reset');
  await page.fill('#price', '5111');
  await click('approve');
  check((await text('#decision')).includes('$5,111'), 'one click approves edited price');
  await click('send');
  check((await text('#outbox li')).endsWith('at $5,111'), 'the outbox shows the price that was approved and sent');
  await click('approve');
  await page.fill('#price', '');
  await click('send');
  check(await page.locator('#log tbody tr').count() === 1 && await text('#used') === 'no', 'blank price cannot send an earlier approval');
  await page.fill('#price', '0');
  await page.keyboard.press('Tab');
  check(await focused() === 'approve', 'Tab from edited price reaches Approve');
  await page.keyboard.press('Enter');
  check(await focused() === 'approve' && (await text('#decision')).includes('at $0'), 'explicit zero, keyboard focus');
  await said('Decision approved for op-1003 at $0.', 'keyboard decision is announced');
  await page.focus('#send');
  await page.keyboard.press('Space');
  check((await text('#outcome')) === 'Simulated send' && await focused() === 'send', 'keyboard send retains focus');
  check(await page.locator('#outbox li').count() === 2 && (await text('#outbox li:last-child')).endsWith('at $0'), 'keyboard send recorded the zero price');
  await said('Attempt 2: Simulated send. Authorization passed. Approval passed.', 'result available to the live region');
  check(await clean(), 'no persisted demo state after send');
  for (const reducedMotion of ['reduce', 'no-preference']) {
    await page.emulateMedia({ reducedMotion });
    check(await page.evaluate(() => getComputedStyle(document.documentElement).scrollBehavior) === 'auto', `the page does not animate scrolling (motion preference: ${reducedMotion})`);
  }
  await page.reload();
  await page.waitForSelector('#send');
  check(await page.inputValue('#price') === '4800' && await page.locator('#decision pre, #outcome, #outbox li, #log').count() === 0,
    'reload clears state');
  // Fast keyboard use from a fresh load: Tab to a button and press Enter at once. The focused button must be
  // clear of the navigation straight away and still be there after any scrolling has settled.
  for (const [width, height, id] of [[1280, 720, 'approve'], [320, 480, 'approve'], [320, 480, 'reset']]) {
    await page.setViewportSize({ width, height });
    await page.reload();
    await page.waitForSelector('#send');
    // A reload can keep the previous scroll position; the failure this guards against starts from the top.
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
    check(await page.evaluate(() => scrollY === 0), 'keyboard test starts at the top');
    if (id === 'reset') { await page.focus('#approve'); await page.keyboard.press('Enter'); await page.focus('#record summary'); await page.keyboard.press('Enter'); await page.focus('#send'); await page.keyboard.press('Enter'); await page.waitForSelector('#outcome'); }
    for (let i = 0; i < 40 && await focused() !== id; i++) await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    const where = () => page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(); const nav = document.querySelector('nav').getBoundingClientRect().bottom;
      return { id: document.activeElement.id, top: Math.round(r.top), clear: r.top - 5 >= nav && r.bottom + 5 <= innerHeight }; });
    const now = await where();
    await page.waitForTimeout(900);
    const later = await where();
    check(now.id === id && now.clear && later.id === id && later.clear && now.top === later.top, `fast keyboard ${id} at ${width}px stays visible and still: ${JSON.stringify([now, later])}`);
  }
  check(requests.length === 5, `only the document and its reloads expected: ${JSON.stringify(requests)}`);
  check(errors.length === 0, `console errors: ${errors.join(' | ')}`);
} finally {
  await browser.close();
  server.close();
}
if (failures.length) { console.error(failures.map((f) => `FAIL ${f}`).join('\n')); process.exit(1); }
console.log(`proposal-approval browser gate: all checks passed under the CSP snapshot (${requests.length} requests)`);
