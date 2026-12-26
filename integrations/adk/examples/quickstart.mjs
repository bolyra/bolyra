// @bolyra/adk quickstart. Runs offline: a scripted model stands in for an LLM, so there is no model
// key, no account and no network call. Everything here is synthetic, including the signing key.
//
//   from a checkout:   cd integrations/adk && npm install && npm run quickstart
//
// What it shows, on one refund tool:
//   1. an approved call is dispatched once, with the approved arguments;
//   2. the same approval, presented for a larger amount, is refused;
//   3. the same approval, presented a second time for the same call, is refused.
import { BaseLlm, InMemoryRunner, LlmAgent } from '@google/adk';
import {
  approveConfirmation,
  approvedTool,
  CONFIRMATION_FUNCTION_NAME,
  createInMemoryConsume,
  operationIdFor,
} from '@bolyra/adk';

const APP = 'quickstart';
const USER = 'agent-operator-1';

// SYNTHETIC key, for this demo only. In a deployment the approver's key lives with the approval
// service, never with the agent, and the tool is configured with only the matching address.
const APPROVER_KEY = { issuer: 'approvals.example', keyId: 'demo-key-1', privateKey: `0x${'11'.repeat(32)}` };
const TRUSTED_SIGNER = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a'; // the address of APPROVER_KEY

// Development-only claim store. A deployment needs a durable, shared, atomic one.
const consume = createInMemoryConsume();
const refunds = [];

const refundTool = () =>
  approvedTool({
    name: 'refund_order',
    description: 'Refund an amount in cents on one order.',
    parameters: {
      type: 'object',
      properties: { order: { type: 'string' }, cents: { type: 'integer' } },
      required: ['order', 'cents'],
    },
    expectedSigner: TRUSTED_SIGNER,
    // Derived from host context and the arguments being executed, never from the approval.
    binding: ({ args, call }) => ({ requester: `user:${call.userId}`, audience: `order:${args.order}` }),
    consume,
    // Runs only for a verified approval. Use the snapshot: it is what was approved.
    execute: (snapshot) => {
      refunds.push({ order: snapshot.order, cents: snapshot.cents });
      return { refunded: snapshot.cents, order: snapshot.order };
    },
  });

// A model that proposes one fixed tool call, then says "done".
class ScriptedModel extends BaseLlm {
  constructor(parts) { super({ model: 'scripted' }); this.turns = [parts]; }
  async *generateContentAsync() {
    yield { content: { role: 'model', parts: this.turns.shift() ?? [{ text: 'done' }] } };
  }
  async connect() { throw new Error('not used'); }
}

// Starts an agent run that proposes `args` and stops at ADK's confirmation request.
async function proposeRefund(args, sessionId) {
  const agent = new LlmAgent({
    name: 'support_agent',
    model: new ScriptedModel([{ functionCall: { id: 'call-1', name: 'refund_order', args } }]),
    instruction: 'demo',
    tools: [refundTool()],
  });
  const runner = new InMemoryRunner({ agent, appName: APP });
  const session = await runner.sessionService.createSession({ appName: APP, userId: USER, ...(sessionId ? { sessionId } : {}) });
  const send = async (parts) => {
    const events = [];
    for await (const event of runner.runAsync({ userId: USER, sessionId: session.id, newMessage: { role: 'user', parts } })) events.push(event);
    return events.flatMap((event) => event.content?.parts ?? []);
  };
  const parts = await send([{ text: 'Please refund the customer.' }]);
  const interrupt = parts.find((part) => part.functionCall?.name === CONFIRMATION_FUNCTION_NAME)?.functionCall;
  if (!interrupt) throw new Error('expected ADK to pause for confirmation');
  return { send, sessionId: session.id, interrupt };
}

const toolResult = (parts) => parts.find((part) => part.functionResponse?.name === 'refund_order')?.functionResponse.response;
const check = (condition, message) => { if (!condition) { console.error(`FAILED: ${message}`); process.exit(1); } };

// 1. An approved call ---------------------------------------------------------------------------
const first = await proposeRefund({ order: 'A', cents: 2500 });
const shown = first.interrupt.args.originalFunctionCall;
console.log('1. The agent asks to run:', shown.name, JSON.stringify(shown.args));

// The approver's side: a person reviews `shown`, and the approval service signs exactly that call.
const approval = approveConfirmation({
  interrupt: first.interrupt,
  reviewed: { name: shown.name, args: shown.args },
  binding: {
    requester: `user:${USER}`,
    audience: `order:${shown.args.order}`,
    operationId: operationIdFor({ sessionId: first.sessionId, functionCallId: shown.id }),
  },
  signer: APPROVER_KEY,
  approver: 'Dana (support lead)',
  source: 'demo:review-screen',
});
check(approval.response.payload.receipt.signature.signer === TRUSTED_SIGNER, 'demo key and trusted address must match');

const approved = toolResult(await first.send([{ functionResponse: approval }]));
console.log('   Approved and dispatched:', JSON.stringify(approved));
check(refunds.length === 1 && refunds[0].cents === 2500, 'the approved refund should have run once');

// 2. The same approval, for different arguments ---------------------------------------------------
const larger = await proposeRefund({ order: 'A', cents: 25000 }, first.sessionId);
console.log('2. The agent now asks for:', JSON.stringify(larger.interrupt.args.originalFunctionCall.args));
const altered = toolResult(await larger.send([
  { functionResponse: { id: larger.interrupt.id, name: CONFIRMATION_FUNCTION_NAME, response: approval.response } },
]));
console.log('   Old approval presented:', JSON.stringify(altered));
check(altered?.status === 'blocked' && altered.code === 'arguments_mismatch', 'altered arguments should be refused');

// 3. The same approval, a second time -------------------------------------------------------------
const again = await proposeRefund({ order: 'A', cents: 2500 }, first.sessionId);
console.log('3. The agent asks for the original refund again.');
const replayed = toolResult(await again.send([
  { functionResponse: { id: again.interrupt.id, name: CONFIRMATION_FUNCTION_NAME, response: approval.response } },
]));
console.log('   Old approval presented:', JSON.stringify(replayed));
check(replayed?.status === 'blocked' && replayed.code === 'consume_rejected', 'a used approval should be refused');

check(refunds.length === 1, 'exactly one refund should have been dispatched in total');
console.log(`\nRefunds actually dispatched: ${JSON.stringify(refunds)}`);
console.log('QUICKSTART OK');
