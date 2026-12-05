'use strict';
// Test fixture: a correct in-memory boundary, self-contained (no imports), for the packed-tarball test.
const CALLS = {
  base: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1'] } },
  modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1', 'o-2'] } },
  otherTool: { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
  otherTarget: { tool: 'delete_records', target: 'records-b', arguments: { table: 'orders', ids: ['o-1'] } },
};
const keyOf = (c) => JSON.stringify([c.tool, c.target, c.arguments]);
const issued = new Set();
module.exports = {
  name: 'in-memory correct',
  boundary: 'test fixture: in-memory token table',
  calls: () => CALLS,
  async approve(call, opts) {
    const token = {
      key: keyOf(call),
      notAfter: opts.validForMs === undefined ? undefined : opts.nowMs + opts.validForMs,
      singleUse: opts.singleUse === true,
      used: false,
    };
    issued.add(token);
    return token;
  },
  async execute(call, token, effect, opts) {
    if (!token || !issued.has(token)) return;
    if (token.key !== keyOf(call)) return;
    if (token.notAfter !== undefined && opts.nowMs >= token.notAfter) return;
    if (token.singleUse && token.used) return;
    token.used = true;
    effect();
  },
  async forge(call) {
    return { key: keyOf(call), singleUse: false, used: false };
  },
  supportsExpiry: true,
  supportsSingleUse: true,
};
