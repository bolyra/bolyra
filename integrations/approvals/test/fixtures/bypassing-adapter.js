'use strict';
// Test fixture: a deliberately broken boundary, self-contained (no imports), for the packed-tarball test.
const CALLS = {
  base: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1'] } },
  modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1', 'o-2'] } },
  otherTool: { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
  otherTarget: { tool: 'delete_records', target: 'records-b', arguments: { table: 'orders', ids: ['o-1'] } },
};
module.exports = {
  name: 'presence-only (deliberately broken fixture)',
  boundary: 'test fixture: runs the tool whenever any approval value is attached',
  calls: () => CALLS,
  approve: async () => ({ approved: true }),
  execute: async (_call, approval, effect) => {
    if (approval !== undefined) effect();
  },
  forge: async () => ({ approved: true }),
  supportsExpiry: true,
  supportsSingleUse: true,
};
