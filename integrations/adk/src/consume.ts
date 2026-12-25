import type { ConsumeClaim, ConsumeFn } from '@bolyra/receipts';

/**
 * A single-use claim store that lives in this process's memory.
 *
 * DEVELOPMENT ONLY. It forgets every claim when the process exits and is not shared between
 * processes, so a restarted or second instance would accept an approval that was already used.
 * A deployment must supply its own `ConsumeFn` backed by storage that is durable and shared by
 * every instance that can run the tool, and that claims atomically (insert-if-absent).
 *
 * The returned function is synchronous and returns true exactly once per (signer, payloadHash).
 */
export function createInMemoryConsume(): ConsumeFn {
  const claimed = new Set<string>();
  return (claim: ConsumeClaim): boolean => {
    const key = `${claim.signer}:${claim.payloadHash}`;
    if (claimed.has(key)) return false;
    claimed.add(key);
    return true;
  };
}
