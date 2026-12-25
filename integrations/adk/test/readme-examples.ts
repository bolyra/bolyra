// Compile-only: the code blocks in README.md, kept here so `npm run typecheck` fails if the
// README's examples stop compiling. Nothing in this file is executed.
import { InMemoryRunner } from '@google/adk';
import type { ConsumeFn, ReceiptSignerConfig } from '@bolyra/receipts';
import { z } from 'zod';
import { approveConfirmation, approvedTool, operationIdFor } from '../src/index.js';
import type { ConfirmationInterrupt } from '../src/index.js';

declare const claimApprovalOnce: ConsumeFn;
declare const payments: { refund(order: unknown, cents: unknown): Promise<unknown> };
declare const approverKey: ReceiptSignerConfig;
declare const runner: InMemoryRunner;
declare const interrupt: ConfirmationInterrupt & {
  args: { originalFunctionCall: { id: string; name: string; args: { order: string; cents: number } } };
};
declare const userId: string;
declare const sessionId: string;

// --- README: "The tool" ---
export const refund = approvedTool({
  name: 'refund_order',
  description: 'Refund an amount in cents on one order.',
  parameters: z.object({ order: z.string(), cents: z.number().int().positive() }),
  // The address of the approver key you trust. Configuration, never taken from a receipt.
  expectedSigner: process.env.APPROVER_ADDRESS!,
  // Derived from host context and the arguments being executed.
  binding: ({ args, call }) => ({
    requester: `user:${call.userId}`,
    audience: `order:${args.order}`,
  }),
  // Your durable, shared, atomic claim store. See "Single use" below.
  consume: claimApprovalOnce,
  // Runs only for a verified approval.
  execute: async (snapshot) => payments.refund(snapshot.order, snapshot.cents),
});

// --- README: "The approver" ---
export async function approveAndResume(): Promise<void> {
  // Take a detached copy at the moment the call is shown. That copy is what gets approved.
  const shown = structuredClone(interrupt.args.originalFunctionCall);

  const functionResponse = approveConfirmation({
    interrupt,
    reviewed: { name: shown.name, args: shown.args },
    binding: {
      requester: `user:${userId}`,
      audience: `order:${shown.args.order}`,
      operationId: operationIdFor({ sessionId, functionCallId: shown.id }),
    },
    signer: approverKey, // stays with the approval service
    approver: 'dana@example.com',
    source: 'support-console:refund-review',
  });

  // Resume the agent with the answer. The run only proceeds as its events are consumed.
  const resumed = runner.runAsync({
    userId,
    sessionId,
    newMessage: { role: 'user', parts: [{ functionResponse }] },
  });
  for await (const event of resumed) {
    void event; // handle events as usual
  }
}
