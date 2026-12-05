'use strict';
// Test fixture: calls() returns a set where modifiedArguments equals base.
const base = { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders' } };
module.exports = {
  adapter: {
    name: 'malformed calls',
    boundary: 'test fixture',
    calls: () => ({ base, modifiedArguments: base, otherTool: base, otherTarget: base }),
    approve: async () => ({}),
    execute: async () => undefined,
  },
};
