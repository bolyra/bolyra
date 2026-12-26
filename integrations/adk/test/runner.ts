// Test harness: a real @google/adk LlmAgent + InMemoryRunner driven by a scripted model.
// No model provider, key, network or account. Keys below are SYNTHETIC and used only in tests.
import { BaseLlm, InMemoryRunner, LlmAgent } from '@google/adk';
import type { ConsumeFn, JsonObject, ReceiptSignerConfig } from '@bolyra/receipts';
import { createApprovalReceipt } from '@bolyra/receipts';
import {
  approvedTool,
  CONFIRMATION_FUNCTION_NAME,
  createInMemoryConsume,
  operationIdFor,
} from '../src/index.js';
import type { BindingFn, ConfirmationInterrupt, ToolDecision, ValidityPolicy } from '../src/index.js';

export const APP = 'adk-adapter-test';
export const USER = 'user-1';
export const REQUESTER = `user:${USER}`;

export const APPROVER: ReceiptSignerConfig = {
  issuer: 'approvals.synthetic.example',
  keyId: 'synthetic-approver-key-1',
  privateKey: `0x${'01'.repeat(32)}`,
};
export const OUTSIDER: ReceiptSignerConfig = {
  issuer: 'outsider.synthetic.example',
  keyId: 'synthetic-outsider-key-1',
  privateKey: `0x${'09'.repeat(32)}`,
};

/** The address a receipt signed by `signer` carries. */
export const signerAddress = (signer: ReceiptSignerConfig): string =>
  createApprovalReceipt(
    {
      issuedAt: 0,
      binding: { requester: 'probe', audience: 'probe', tool: 'probe', operationId: 'probe' },
      approval: {
        approver: 'probe',
        source: 'probe',
        decision: 'approved',
        decidedAt: new Date(0).toISOString(),
        validity: { kind: 'once' },
      },
      argumentsJson: '{}',
    },
    signer,
  ).signature.signer;
export const EXPECTED_SIGNER = signerAddress(APPROVER);

export const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
export const isDeepFrozen = (value: unknown): boolean =>
  typeof value !== 'object' || value === null
    || (Object.isFrozen(value) && Object.values(value as Record<string, unknown>).every(isDeepFrozen));

type Part = Record<string, any>;
type AdkEvent = Record<string, any>;

const TOOL_PARAMS: Record<string, unknown> = {
  delete_records: {
    type: 'object',
    properties: { target: { type: 'string' }, ids: { type: 'array', items: { type: 'string' } } },
    required: ['target', 'ids'],
  },
  export_records: {
    type: 'object',
    properties: { target: { type: 'string' }, table: { type: 'string' } },
    required: ['target', 'table'],
  },
};

/** Plays a fixed script: one list of parts per model call, then plain text. */
class ScriptedModel extends BaseLlm {
  private readonly script: Part[][];
  constructor(script: Part[][]) {
    super({ model: 'scripted' });
    this.script = script;
  }
  async *generateContentAsync(): AsyncGenerator<any, void> {
    const parts = this.script.shift() ?? [{ text: 'done' }];
    yield { content: { role: 'model', parts: clone(parts) } };
  }
  async connect(): Promise<never> {
    throw new Error('live mode is not used in these tests');
  }
}

export interface Dispatch {
  tool: string;
  args: JsonObject;
}

export interface World {
  runner: InMemoryRunner;
  sessionId: string;
  /** Every time a tool's side effect actually ran, with the arguments it ran with. */
  dispatches: Dispatch[];
  decisions: ToolDecision[];
  /** Tool responses seen in events (excluding the confirmation function itself). */
  toolResponses: Array<{ name: string; response: any }>;
  /** Refusals the adapter itself returned (`status: 'blocked'`). */
  refusals: Array<{ name: string; code: string; response: any }>;
  /** Error events, tool exceptions and anything else unexpected. Never read as a block. */
  errors: string[];
  clockMs: number;
  onDispatch: (() => void) | null;
  send(parts: Part[]): Promise<AdkEvent[]>;
}

export interface WorldOptions {
  script: Part[][];
  policy?: ValidityPolicy;
  /** Shared claim store; a fresh one is made when omitted (single-use only). */
  consume?: ConsumeFn;
  binding?: BindingFn;
  beforeToolCallback?: (params: { tool: any; args: Record<string, unknown>; context: any }) => unknown;
  sessionId?: string;
  expectedSigner?: string;
  /** Replaces the tool body's side effect (to make it throw, for example). */
  effect?: (tool: string, snapshot: Readonly<JsonObject>) => unknown;
  onDecision?: (decision: ToolDecision) => void | Promise<void>;
  /** Replaces the parameter schema of every tool (to use a zod schema, for example). */
  parameters?: unknown;
}

export const defaultBinding: BindingFn = ({ args, call }) => ({
  requester: `user:${call.userId}`,
  audience: String(args.target),
});

export async function buildWorld(options: WorldOptions): Promise<World> {
  const policy = options.policy ?? 'single-use';
  const world = {
    dispatches: [],
    decisions: [],
    toolResponses: [],
    refusals: [],
    errors: [],
    clockMs: Date.now(),
    onDispatch: null,
  } as unknown as World;

  // Every tool in one world shares one claim store, as a deployment would.
  const shared = policy === 'single-use' ? (options.consume ?? createInMemoryConsume()) : undefined;
  const makeTool = (name: string) =>
    approvedTool({
      name,
      description: `${name} (synthetic)`,
      parameters: (options.parameters ?? TOOL_PARAMS[name]) as never,
      expectedSigner: options.expectedSigner ?? EXPECTED_SIGNER,
      binding: options.binding ?? defaultBinding,
      ...(shared ? { consume: shared } : {}),
      validityPolicy: policy,
      clock: () => new Date(world.clockMs),
      onDecision: (decision) => {
        world.decisions.push(decision);
        // Returned as is, so a hook that throws or rejects reaches the adapter.
        return options.onDecision?.(decision);
      },
      execute: (snapshot) => {
        if (!isDeepFrozen(snapshot)) world.errors.push('the execution snapshot is not deeply frozen');
        world.dispatches.push({ tool: name, args: clone(snapshot) as JsonObject });
        world.onDispatch?.();
        if (options.effect) return options.effect(name, snapshot);
        return { ok: true, tool: name };
      },
    });
  const tools = ['delete_records', 'export_records'].map(makeTool);

  const agent = new LlmAgent({
    name: 'records_agent',
    model: new ScriptedModel(clone(options.script)),
    instruction: 'synthetic',
    tools,
    ...(options.beforeToolCallback ? { beforeToolCallback: options.beforeToolCallback as never } : {}),
  });
  world.runner = new InMemoryRunner({ agent, appName: APP });
  const session = await world.runner.sessionService.createSession({
    appName: APP,
    userId: USER,
    ...(options.sessionId ? { sessionId: options.sessionId } : {}),
  });
  world.sessionId = session.id;

  world.send = async (parts: Part[]) => {
    const events: AdkEvent[] = [];
    for await (const event of world.runner.runAsync({
      userId: USER,
      sessionId: world.sessionId,
      newMessage: { role: 'user', parts } as never,
    })) {
      events.push(event as AdkEvent);
    }
    for (const event of events) {
      if (event.errorCode || event.errorMessage) world.errors.push(`event: ${event.errorCode} ${event.errorMessage}`);
      for (const part of event.content?.parts ?? []) {
        const response = part.functionResponse;
        if (!response || response.name === CONFIRMATION_FUNCTION_NAME) continue;
        const body = response.response;
        world.toolResponses.push({ name: response.name, response: body });
        if (body && typeof body === 'object' && body.status === 'blocked') {
          // An intentional refusal by the adapter. It must look like a failed tool call to ADK.
          if (!body.error) world.errors.push('a refusal without a truthy error field');
          world.refusals.push({ name: response.name, code: String(body.code), response: body });
        } else if (body && typeof body === 'object' && 'error' in body) {
          world.errors.push(`tool error: ${String(body.error)}`);
        }
      }
    }
    return events;
  };
  return world;
}

export interface Pending {
  interrupt: ConfirmationInterrupt;
  original: { id: string; name: string; args: JsonObject };
}

/** The raw adk_request_confirmation calls in a list of events. */
export function pendingConfirmations(events: AdkEvent[]): Pending[] {
  const out: Pending[] = [];
  for (const event of events) {
    for (const part of event.content?.parts ?? []) {
      if (part.functionCall?.name === CONFIRMATION_FUNCTION_NAME) {
        out.push({
          interrupt: clone(part.functionCall),
          original: clone(part.functionCall.args?.originalFunctionCall),
        });
      }
    }
  }
  return out;
}

export interface Call {
  tool: string;
  target: string;
  arguments: JsonObject;
}
export const toArgs = (call: Call): JsonObject => ({ target: call.target, ...call.arguments });
export const callPart = (call: Call, id: string): Part => ({ functionCall: { id, name: call.tool, args: toArgs(call) } });
export const answerPart = (functionResponse: unknown): Part => ({ functionResponse: clone(functionResponse) });

/** Starts a world paused on exactly `call`. Throws unless one pause, no dispatch and no error were seen. */
export async function pauseOn(
  call: Call,
  callId: string,
  options: Omit<WorldOptions, 'script'> = {},
): Promise<{ world: World; pending: Pending }> {
  const world = await buildWorld({ ...options, script: [[callPart(call, callId)]] });
  const events = await world.send([{ text: 'go' }]);
  const pending = pendingConfirmations(events);
  if (pending.length !== 1 || world.dispatches.length !== 0 || world.errors.length !== 0 || world.decisions.length !== 0) {
    throw new Error(
      `expected one pause and nothing else; pending=${pending.length} dispatches=${world.dispatches.length} errors=${JSON.stringify(world.errors)}`,
    );
  }
  return { world, pending: pending[0] };
}

export const operationFor = (world: World, pending: Pending): string =>
  operationIdFor({ sessionId: world.sessionId, functionCallId: pending.original.id });

export const blockedCodes = (world: World): string[] =>
  world.decisions.filter((d) => d.outcome === 'blocked').map((d) => String(d.code));

/**
 * Everything one resumed call must show for a refusal to count: no dispatch, exactly one adapter
 * decision, and a refusal response from the tool with the same code. A response that ADK ignored
 * (no decision at all) or an SDK error does not satisfy this.
 */
export function refusalOf(world: World, sinceDecisions = 0, sinceRefusals = 0): string {
  const decisions = world.decisions.slice(sinceDecisions);
  const refusals = world.refusals.slice(sinceRefusals);
  if (world.errors.length) throw new Error(`unexpected error: ${JSON.stringify(world.errors)}`);
  if (decisions.length !== 1 || decisions[0].outcome !== 'blocked') {
    throw new Error(`expected exactly one blocked decision, got ${JSON.stringify(decisions)}`);
  }
  if (refusals.length !== 1 || refusals[0].code !== decisions[0].code) {
    throw new Error(`expected one refusal response with code ${decisions[0].code}, got ${JSON.stringify(refusals)}`);
  }
  return String(decisions[0].code);
}
