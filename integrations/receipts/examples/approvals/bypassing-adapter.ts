/**
 * A DELIBERATELY BROKEN boundary, kept as the negative fixture for the
 * approval boundary checks. Do not copy it.
 *
 *   npx tsx src/approval-checks-cli.ts --adapter examples/approvals/bypassing-adapter.ts
 *
 * It only checks that some approval value is present. It does not check which
 * call was approved, whether the approval was already used, whether it has
 * expired, or who issued it. The checks are expected to report five failures.
 */
import type { ApprovalBoundaryAdapter, CheckCalls } from '../../src';

const CALLS: CheckCalls = {
  base: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1'] } },
  modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1', 'o-2', 'o-3'] } },
  otherTool: { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
  otherTarget: { tool: 'delete_records', target: 'records-b', arguments: { table: 'orders', ids: ['o-1'] } },
};

export function bypassingAdapter(): ApprovalBoundaryAdapter {
  return {
    name: 'presence-only (deliberately broken fixture)',
    boundary: 'a handler that runs the tool whenever any approval value is attached',
    calls: () => CALLS,
    async approve() {
      return { approved: true };
    },
    async execute(_call, approval, effect) {
      if (approval !== undefined) effect();
    },
    async forge() {
      return { approved: true };
    },
    supportsExpiry: true,
    supportsSingleUse: true,
  };
}

export const adapter = bypassingAdapter();
export default adapter;
