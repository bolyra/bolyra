/**
 * Approvals over MCP — a runnable local example.
 *
 *   npx tsx examples/approvals/mcp-demo.ts
 *
 * One process. An MCP server exposes a single destructive tool,
 * `delete_records`, over an in-memory table. An MCP client calls it four
 * times. The tool handler never deletes directly: it goes through
 * `runWithApproval`, so the rows are removed only inside the dispatch function
 * `executeApproved` calls after its checks pass.
 *
 *   1. approved                                  -> ALLOW
 *   2. approved; the caller's arguments object
 *      is changed while approval is pending      -> ALLOW, original arguments dispatched
 *   3. denied                                    -> DENY
 *   4. the approval is for different arguments   -> DENY
 *
 * Afterwards the receipt log is written to a temporary directory, the records
 * for the demo window are selected, and the selection is verified offline.
 *
 * SYNTHETIC: fixed test keys, a scripted stand-in for the human approver, a
 * fixed clock and an in-memory single-use store. Nothing here is a real
 * approver, executor or credential, and nothing is deleted anywhere real.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  createApprovalReceipt,
  selectApprovalEvidence,
  verifyApprovalEvidence,
  type ApprovalReceiptPayload,
  type EvidenceVerification,
  type JsonObject,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '../../src';
import { createDemoConsumeStore, runWithApproval, type ReviewedCall } from './flow';

// The MCP SDK is a development dependency of this package, used by this example
// only. It is loaded with require() because the package compiles with classic
// Node module resolution; the few shapes used are typed locally.
interface McpTransport {
  close(): Promise<void>;
}
interface McpToolResult {
  content: { type: 'text'; text: string }[];
  isError?: boolean;
}
interface McpServer {
  setRequestHandler(schema: unknown, handler: (request: { params: { name: string; arguments?: JsonObject } }) => Promise<unknown>): void;
  connect(transport: McpTransport): Promise<void>;
  close(): Promise<void>;
}
interface McpClient {
  connect(transport: McpTransport): Promise<void>;
  callTool(request: { name: string; arguments: JsonObject }): Promise<McpToolResult>;
  close(): Promise<void>;
}
/* eslint-disable @typescript-eslint/no-require-imports */
const { Server } = require('@modelcontextprotocol/sdk/server/index.js') as {
  Server: new (info: { name: string; version: string }, options: { capabilities: { tools: Record<string, never> } }) => McpServer;
};
const { Client } = require('@modelcontextprotocol/sdk/client/index.js') as {
  Client: new (info: { name: string; version: string }, options: { capabilities: Record<string, never> }) => McpClient;
};
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js') as {
  InMemoryTransport: { createLinkedPair(): [McpTransport, McpTransport] };
};
const { CallToolRequestSchema, ListToolsRequestSchema } = require('@modelcontextprotocol/sdk/types.js') as {
  CallToolRequestSchema: unknown;
  ListToolsRequestSchema: unknown;
};
/* eslint-enable @typescript-eslint/no-require-imports */

const SYNTHETIC_APPROVER: ReceiptSignerConfig = {
  issuer: 'approvals.synthetic.example',
  keyId: 'synthetic-approver-key-1',
  privateKey: '0x' + '01'.repeat(32), // SYNTHETIC test key
};

const SYNTHETIC_EXECUTOR: ReceiptSignerConfig = {
  issuer: 'executor.synthetic.example',
  keyId: 'synthetic-executor-key-1',
  privateKey: '0x' + '02'.repeat(32), // SYNTHETIC test key
};

const AUDIENCE = 'mcp://records.synthetic.example';
const TOOL = 'delete_records';
const DEMO_START_MS = Date.parse('2026-12-01T10:00:00.000Z');
const WINDOW = { from: '2026-12-01T10:00:00.000Z', to: '2026-12-01T11:00:00.000Z' };

type Script = 'approve' | 'approve-while-caller-mutates' | 'deny' | 'approve-different-arguments';
const SCRIPT: readonly Script[] = ['approve', 'approve-while-caller-mutates', 'deny', 'approve-different-arguments'];

export interface DemoResult {
  output: string;
  verification: EvidenceVerification;
  remainingIds: string[];
}

/** The scripted stand-in for a human: signs a decision about exactly what it was shown, at a fixed time. */
function signDecision(call: Readonly<ReviewedCall>, decision: 'approved' | 'denied', decidedAtMs: number): SignedReceipt<ApprovalReceiptPayload> {
  return createApprovalReceipt(
    {
      issuedAt: Math.floor(decidedAtMs / 1000), // unix seconds; the execution clock does not reach this function
      binding: { ...call.context },
      approval: {
        approver: 'Synthetic Approver <approver@synthetic.example>',
        source: 'synthetic:scripted-approver',
        decision,
        decidedAt: new Date(decidedAtMs).toISOString(),
        validity: { kind: 'once' },
      },
      argumentsJson: call.argumentsJson,
    },
    SYNTHETIC_APPROVER,
  );
}

export async function runDemo(): Promise<DemoResult> {
  const lines: string[] = [];
  const table = new Set(['o-1', 'o-2', 'o-3', 'o-4', 'o-5', 'o-6']);
  const log: SignedReceipt<unknown>[] = [];
  const consume = createDemoConsumeStore();
  const approverAddress = signDecision({ context: { requester: 'x', audience: 'x', tool: 'x', operationId: 'x' }, argumentsJson: '{}' }, 'approved', 0)
    .signature.signer;
  let executorAddress = '';
  let requestNumber = 0;

  const server = new Server({ name: 'records-demo', version: '0.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: TOOL,
        description: 'Deletes rows from the demo table. Runs only after an approval for this exact call.',
        inputSchema: {
          type: 'object',
          properties: { table: { type: 'string' }, ids: { type: 'array', items: { type: 'string' } } },
          required: ['table', 'ids'],
        },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request): Promise<McpToolResult> => {
    requestNumber += 1;
    const n = requestNumber;
    const script = SCRIPT[n - 1];
    const decidedAtMs = DEMO_START_MS + n * 60_000;
    const liveArguments: JsonObject = structuredClone(request.params.arguments ?? {});
    let dispatchedIds: string[] | undefined;

    const result = await runWithApproval<string>({
      context: { requester: 'agent:support-assistant', audience: AUDIENCE, tool: request.params.name, operationId: `op-demo-${n}` },
      arguments: liveArguments,
      attemptId: `attempt-demo-${n}`,
      expectedApprovalSigner: approverAddress,
      observer: SYNTHETIC_EXECUTOR,
      consume,
      log: (receipt) => log.push(receipt),
      clock: () => new Date(decidedAtMs + 5_000),
      requestApproval: async (call) => {
        if (script === 'deny') return signDecision(call, 'denied', decidedAtMs);
        if (script === 'approve-different-arguments') {
          // The approval source signs a decision about a different call than the one requested.
          return signDecision({ context: call.context, argumentsJson: JSON.stringify({ table: 'orders', ids: ['o-5', 'o-6'] }) }, 'approved', decidedAtMs);
        }
        if (script === 'approve-while-caller-mutates') {
          // The caller's own object changes while the approver is deciding.
          (liveArguments.ids as string[]).push('o-4');
        }
        return signDecision(call, 'approved', decidedAtMs);
      },
      dispatch: (snapshot) => {
        const ids = snapshot.ids as string[];
        for (const id of ids) table.delete(id);
        dispatchedIds = [...ids];
        return `deleted ${ids.length}`;
      },
    });

    if (result.outcome === 'returned') {
      if (result.observation) executorAddress = result.observation.signature.signer;
      return { content: [{ type: 'text', text: `ALLOW deleted ${(dispatchedIds ?? []).join(',')}` }] };
    }
    return { content: [{ type: 'text', text: `DENY ${result.code}` }], isError: true };
  });

  const client = new Client({ name: 'agent-demo', version: '0.0.0' }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  const requests: { label: string; ids: string[] }[] = [
    { label: 'approved', ids: ['o-1', 'o-2'] },
    { label: 'approved; caller adds o-4 to its arguments while approval is pending', ids: ['o-3'] },
    { label: 'denied', ids: ['o-5'] },
    { label: 'approval returned for different arguments', ids: ['o-6'] },
  ];

  lines.push('Approvals over MCP (synthetic demo)');
  lines.push('');
  try {
    for (let i = 0; i < requests.length; i++) {
      const r = requests[i];
      const reply = await client.callTool({ name: TOOL, arguments: { table: 'orders', ids: r.ids } });
      lines.push(`${i + 1}. delete_records ids=${r.ids.join(',')}  (${r.label})`);
      lines.push(`   ${reply.content[0].text}`);
    }
  } finally {
    await client.close();
    await server.close();
  }
  const remainingIds = [...table].sort();
  lines.push('');
  lines.push(`Rows remaining: ${remainingIds.join(', ')}`);
  lines.push(`Receipts logged: ${log.length}`);

  // Write the log, read it back as an auditor would, select the window, verify offline.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-approvals-demo-'));
  let verification: EvidenceVerification;
  try {
    const file = path.join(dir, 'receipts.ndjson');
    fs.writeFileSync(file, log.map((r) => JSON.stringify(r)).join('\n') + '\n');
    const parsed = fs.readFileSync(file, 'utf-8').trim().split('\n').map((line) => JSON.parse(line) as unknown);
    const selection = selectApprovalEvidence(parsed, WINDOW);
    lines.push('');
    lines.push(`Export for ${WINDOW.from} to ${WINDOW.to}:`);
    lines.push(`   execution observations ${selection.executionsInWindow}, approval receipts ${selection.approvalsIncluded}`);
    verification = verifyApprovalEvidence({
      receipts: selection.receipts,
      trustedApprovalSigners: [approverAddress],
      trustedExecutionSigners: [executorAddress],
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  lines.push('');
  lines.push('Offline verification of the export:');
  for (const f of verification.findings) lines.push(`   ${f.status} ${f.code}`);
  lines.push(`   RESULT: ${verification.ok ? 'OK' : 'NOT OK'}`);
  lines.push('');
  lines.push('The denied request and the mismatched approval dispatched nothing, so they left no execution');
  lines.push('observation and are not in the export. Their approval receipts are in the full log.');
  lines.push('');
  lines.push(verification.statement);

  return { output: lines.join('\n') + '\n', verification, remainingIds };
}

/** The output of this demo, checked by test/approvals-example.test.ts. */
export const EXPECTED_DEMO_OUTPUT = `Approvals over MCP (synthetic demo)

1. delete_records ids=o-1,o-2  (approved)
   ALLOW deleted o-1,o-2
2. delete_records ids=o-3  (approved; caller adds o-4 to its arguments while approval is pending)
   ALLOW deleted o-3
3. delete_records ids=o-5  (denied)
   DENY decision_not_approved
4. delete_records ids=o-6  (approval returned for different arguments)
   DENY arguments_mismatch

Rows remaining: o-4, o-5, o-6
Receipts logged: 6

Export for 2026-12-01T10:00:00.000Z to 2026-12-01T11:00:00.000Z:
   execution observations 2, approval receipts 2

Offline verification of the export:
   PASS linked
   PASS linked
   RESULT: OK

The denied request and the mismatched approval dispatched nothing, so they left no execution
observation and are not in the export. Their approval receipts are in the full log.

A PASS establishes only that the approval receipt and the execution observation are validly signed by the expected signers and that the observation links to that approval receipt, operation, context and argument digest. It does not establish human review, actual dispatch, consumption, response success, business-state freshness or committed effect. This check covers only the records supplied and only signers the caller listed as trusted. The records are signed assertions by those signers. They do not show that a tool was actually dispatched, that a human reviewed the request, that the action took effect, or that the record set is complete.
`;

if (require.main === module) {
  runDemo().then(
    (demo) => process.stdout.write(demo.output),
    (e) => {
      process.stderr.write(`demo failed: ${e instanceof Error ? e.message : 'unexpected failure'}\n`);
      process.exitCode = 1;
    },
  );
}
