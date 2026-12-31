// The engine owns the proposal and decisions. The page draws them with DOM nodes and keeps the attempt history.
import { createDemo, parsePrice } from './core/engine.js';

const demo = createDemo();
const log = []; // newest attempt first
let draft = null; // the price text as typed; null means "show the engine's price"
let generation = 0; // goes up on reset, so a result from before the reset is dropped
// Announcements for screen readers. Every action takes a number when it starts; its message is
// spoken in that order, so a quick action cannot be announced ahead of a slower one started before it.
let actionSeq = 0;
let running = new Set(); // numbers of actions that have started and not finished
let waiting = []; // { seq, text } of finished actions not yet announced
let announceTimer = null;

const PRICE_ERROR = 'Enter a whole dollar amount from 0 to 1000000, using only the digits 0 to 9 and no leading zeros.';

const WHY = {
  no_approval: 'No decision has been signed for this proposal yet.',
  decision_not_approved: 'The signed decision says "denied".',
  arguments_mismatch: 'The proposal is not the one that was approved. Something changed after the approval was signed.',
  consume_rejected: 'This approval was already used once.',
  untrusted_signer: 'The approval was not signed by the manager this page trusts.',
  context_mismatch: 'The approval was given for a different agent, action or operation.',
  untrusted_root: 'The verifier did not recognize the operator key.',
  presentation_replayed: 'This exact authorization presentation was already seen.',
};

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') el.className = v;
    else if (k === 'on') for (const [evt, fn] of Object.entries(v)) el.addEventListener(evt, fn);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, String(v));
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}
const NOT_USED = 'The authorization was revoked while this attempt was running. This attempt did not use the manager decision.';
const authWhy = (s) => s.stoppedBy === 'simulated registry' ? 'The authorization is inactive in the simulated registry.' : WHY[s.code] ?? 'The check refused this request.';

// One sentence group per attempt, built from that attempt's own result.
function describe(r) {
  const auth = r.authorization.status === 'pass' ? 'Authorization passed.' : `Authorization blocked. ${authWhy(r.authorization)}`;
  const appr = r.approval.status === 'pass' ? 'Approval passed.'
    : r.approval.status === 'not_checked' ? 'Approval not checked.'
    : r.approval.status === 'not_used' ? 'This attempt did not use the approval.'
    : `Approval blocked. ${WHY[r.approval.code] ?? 'The check refused this request.'}`;
  return `Attempt ${r.attempt}: ${r.outcome === 'sent' ? 'Simulated send' : 'Blocked'}. ${auth} ${appr}`;
}
function beginAction() {
  actionSeq += 1;
  running.add(actionSeq);
  return actionSeq;
}
// Messages that are ready together are announced together in one update, so none replaces another unheard.
// A message waits while an action that started before it is still running.
function endAction(seq, text) {
  running.delete(seq);
  if (text) waiting.push({ seq, text });
  if (announceTimer === null) announceTimer = setTimeout(flushAnnouncements, 0);
}
function flushAnnouncements() {
  announceTimer = null;
  const firstRunning = Math.min(...running); // Infinity when nothing is running
  const ready = waiting.filter((m) => m.seq < firstRunning).sort((x, y) => x.seq - y.seq);
  if (!ready.length) return;
  waiting = waiting.filter((m) => m.seq >= firstRunning);
  live.textContent = ready.map((m) => m.text).join(' ');
}
function clearAnnouncements() {
  if (announceTimer !== null) clearTimeout(announceTimer);
  announceTimer = null;
  running = new Set();
  waiting = [];
}
const usd = (n) => `$${n.toLocaleString('en-US')}`;
const pill = (kind, text, id) => h('span', { class: `status status-${kind}`, id }, text);

function checkCard(n, title, what, state, id) {
  const kinds = { pass: ['ok', 'Passed'], fail: ['bad', 'Blocked'], not_checked: ['neutral', 'Not checked'], not_used: ['neutral', 'Not used'], missing: ['bad', 'Blocked'], idle: ['neutral', 'Not run yet'] };
  const [kind, label] = kinds[state.status];
  return h('div', { class: 'check-card', id },
    h('div', { class: 'row' }, h('strong', {}, `${n}. ${title}`), pill(kind, label, `${id}-status`)),
    h('p', { class: 'muted small' }, what),
    state.code ? h('p', { class: 'small' }, authWhy(state), ' ', h('code', { id: `${id}-code` }, state.reason ? `${state.code} (${state.reason})` : state.code)) : null,
    state.status === 'not_checked' ? h('p', { class: 'small muted' }, 'Authorization stopped this attempt before it could check or use a manager decision.') : null,
    state.status === 'not_used' ? h('p', { class: 'small muted' }, NOT_USED) : null,
  );
}

const live = document.getElementById('announcement');
function render() {
  const focusId = document.activeElement?.id;
  const v = demo.view();
  const a = v.approval;
  const root = document.getElementById('app');
  // If the visitor opened the decision record, keep it open while the same decision is shown.
  const shown = document.getElementById('record');
  const openRecord = shown?.open ? shown.getAttribute('data-decision') : null;
  const place = shown?.open ? [shown.lastElementChild.scrollTop, shown.lastElementChild.scrollLeft] : null;
  const last = log[0] ?? null;
  // A text field, not a number field: a number field rewrites what was typed or pasted
  // ("1/2" becomes 12) before this page can check it.
  const price = h('input', { class: 'input', id: 'price', type: 'text', inputmode: 'numeric', autocomplete: 'off', spellcheck: 'false',
    required: true, value: draft ?? String(v.proposal.terms.priceUsd), 'aria-describedby': 'price-hint price-error' });
  const error = h('span', { class: 'warn small', id: 'price-error', role: 'alert' });
  const changed = h('div', { class: 'warn', id: 'changed', 'aria-live': 'polite', hidden: true });
  function updatePrice() {
    const amount = parsePrice(price.value);
    const ok = amount !== null && demo.setPrice(amount);
    const message = ok ? '' : PRICE_ERROR;
    price.setAttribute('aria-invalid', String(!ok));
    price.setCustomValidity(message); // keeps the browser's own validity in step with this check
    if (error.textContent !== message) error.textContent = message; // an alert: do not repeat it on every keystroke
    changed.hidden = !ok || !a || a.approvedProposal.terms.priceUsd === amount;
    const warning = changed.hidden ? '' :
      `The proposal now says ${usd(amount)}. The signed decision still covers ${usd(a.approvedProposal.terms.priceUsd)}.`;
    if (changed.textContent !== warning) changed.textContent = warning; // a live region: do not repeat it
    return ok;
  }
  // Keep the input and the clicked button in the DOM throughout the edit.
  price.addEventListener('input', () => { draft = price.value; updatePrice(); });
  updatePrice();
  // stillValid: a button is drawn for one state. A second click can land before the page is redrawn for
  // the next state, so the click is checked against the engine's state now and ignored if it no longer applies.
  const act = (fn, needsPrice = true, stillValid = () => true) => async () => {
    if (!stillValid()) return;
    if (needsPrice && !updatePrice()) {
      price.focus(); // the inline error is already shown; no second browser popup
      return;
    }
    const started = generation;
    const seq = beginAction();
    let message = null;
    try {
      const r = await fn();
      if (started !== generation) return; // the demo was reset while this ran
      if (r?.outcome) { log.push(r); log.sort((x, y) => y.attempt - x.attempt); }
      render();
      message = r?.outcome ? describe(r)
        : r?.decision ? `Decision ${r.decision} for ${r.operationId} at ${usd(r.approvedProposal.terms.priceUsd)}.`
        : 'Authorization revoked in the simulated registry.';
    } finally {
      if (started === generation) endAction(seq, message); // reset already cleared everything from before it
    }
  };

  root.replaceChildren(
    h('div', { class: 'grid-2' },
      h('section', { class: 'results' },
        h('h3', {}, 'The proposal the agent wants to send'),
        h('div', { class: 'kv small' },
          h('div', {}, h('span', { class: 'muted' }, 'To: '), h('span', { id: 'proposal-to' }, v.proposal.to)),
          h('div', {}, h('span', { class: 'muted' }, 'Subject: '), h('span', { id: 'proposal-subject' }, v.proposal.subject)),
        ),
        h('pre', { class: 'code proposal-body' }, v.proposal.body),
        h('div', { class: 'field' },
          h('label', { class: 'field-label', for: 'price' }, 'Edit price (USD)'), price, error,
          h('span', { class: 'field-hint', id: 'price-hint' }, 'Change the price after approving to see the mismatch. Editing keeps the original signed decision.'),
        ),
        h('p', { class: 'small' }, `Payment in ${v.proposal.terms.paymentDays} days. Valid through ${v.proposal.terms.validUntil}. The demo does not enforce this proposal date.`),
        h('p', { class: 'small muted' }, `Agent: ${v.agent}. Fictional prospect and content.`),
      ),
      h('section', { class: 'results' },
        h('h3', {}, 'You are the manager'),
        h('div', { class: 'actions' },
          h('button', { class: 'btn btn-primary', id: 'approve', on: { click: act(() => demo.decide('approved')) } }, 'Approve'),
          h('button', { class: 'btn', id: 'deny', on: { click: act(() => demo.decide('denied')) } }, 'Deny'),
        ),
        a
          ? h('div', { class: 'small', id: 'decision' },
              h('div', {}, 'Signed decision: ', pill(a.decision === 'approved' ? 'ok' : 'bad', a.decision), ` for ${a.operationId} at ${usd(a.approvedProposal.terms.priceUsd)}`),
              h('div', {}, 'Used: ', h('strong', { id: 'used' }, a.used ? 'yes' : 'no')),
              changed,
              h('details', { id: 'record', 'data-decision': a.payloadHash, open: openRecord === a.payloadHash }, h('summary', {}, 'Signed decision record'), h('pre', { class: 'code code-tall' }, JSON.stringify(a.receipt, null, 2))),
            )
          : h('p', { class: 'small muted', id: 'decision' }, 'No decision signed yet.'),
        h('h3', {}, 'The agent’s authorization'),
        h('div', { class: 'small' }, 'Registry (simulated in this page): ', pill(v.registry.status === 'ACTIVE' ? 'ok' : 'bad', v.registry.status, 'registry-status')),
        h('p', { class: 'small muted' }, 'To test revocation, start with an active authorization. Select Approve, Revoke authorization, then Try send. The new approval stays unused.'),
        h('div', { class: 'actions' },
          h('button', { class: 'btn', id: 'revoke', disabled: v.registry.status !== 'ACTIVE', on: { click: act(() => demo.revoke(), false, () => demo.view().registry.status === 'ACTIVE') } }, 'Revoke authorization'),
        ),
      ),
    ),
    h('div', { class: 'actions' },
      h('button', { class: 'btn btn-primary', id: 'send', on: { click: act(() => demo.trySend()) } }, 'Try send'),
      h('button', { class: 'btn', id: 'reuse', disabled: !(a && a.used), on: { click: act(() => demo.trySend(), true, () => { const now = demo.view().approval; return Boolean(now?.used) && now.payloadHash === a?.payloadHash; }) } }, 'Reuse approval'),
      h('button', { class: 'btn btn-ghost', id: 'reset', on: { click: () => { generation += 1; demo.reset(); log.length = 0; draft = null; clearAnnouncements(); render(); live.textContent = 'Demonstration reset.'; } } }, 'Reset'),
      h('span', { class: 'small muted' }, 'Reuse approval tries the same signed decision again. Each attempt makes a fresh authorization presentation.'),
    ),
    h('section', { class: 'results', id: 'result' },
      h('div', { class: 'results-head' },
        h('strong', { id: 'last-title' }, last ? `Last attempt (${last.attempt})` : 'No attempt yet'),
        last ? pill(last.outcome === 'sent' ? 'ok' : 'bad', last.outcome === 'sent' ? 'Simulated send' : 'Blocked', 'outcome') : null,
      ),
      h('div', { class: 'grid-2' },
        checkCard(1, 'Authorization', 'Does the signed authorization allow this agent to send messages? This demo treats sending a proposal as a message. The browser runs the classical verifier and checks the simulated registry.', last ? last.authorization : { status: 'idle' }, 'auth'),
        checkCard(2, 'Approval', 'Did the manager approve the exact proposal for this attempt? The approval must match the manager key and be unused.', last ? last.approval : { status: 'idle' }, 'appr'),
      ),
    ),
    h('section', { class: 'results' },
      h('h3', {}, `Simulated outbox (${v.outbox.length})`),
      v.outbox.length
        ? h('ul', { class: 'outbox', id: 'outbox' }, v.outbox.map((o) => h('li', {}, `${o.operationId}: "${o.proposal.subject}" to ${o.proposal.to} at ${usd(o.proposal.terms.priceUsd)}`)))
        : h('p', { class: 'small muted', id: 'outbox' }, 'No simulated sends yet. This list never sends email.'),
    ),
    log.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 'rows', id: 'log' },
          h('thead', {}, h('tr', {}, ['#', 'Outcome', 'Authorization', 'Approval'].map((t) => h('th', {}, t)))),
          h('tbody', {}, log.map((r) => h('tr', {},
            h('td', {}, r.attempt), h('td', {}, r.outcome === 'sent' ? 'simulated send' : 'blocked'),
            h('td', {}, r.authorization.status === 'pass' ? 'passed' : `${r.authorization.code} (${r.authorization.stoppedBy})`),
            h('td', {}, r.approval.status === 'pass' ? 'passed' : r.approval.status === 'not_checked' ? 'not checked' : r.approval.status === 'not_used' ? 'not used' : r.approval.code),
          ))),
        ))
      : document.createDocumentFragment(), // nothing; a bare null here would be drawn as the word "null"
  );
  const record = document.getElementById('record');
  if (place && record?.open) { record.lastElementChild.scrollTop = place[0]; record.lastElementChild.scrollLeft = place[1]; }
  if (focusId) {
    const target = document.getElementById(focusId);
    const el = target?.disabled ? document.getElementById('send') : target;
    el?.focus({ preventScroll: true });
    // The redraw can move the focused control under the fixed navigation or off screen. Bring it back
    // only then; the page's scroll padding keeps it clear of the navigation and leaves room for the
    // focus outline (2px, 3px away from the control).
    const box = el?.getBoundingClientRect();
    const navBottom = document.querySelector('nav')?.getBoundingClientRect().bottom ?? 0;
    const outline = 5;
    if (box && (box.top - outline < navBottom || box.bottom + outline > window.innerHeight)) el.scrollIntoView({ block: 'nearest', behavior: 'instant' });
  }
}

render();
