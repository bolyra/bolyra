/**
 * bolyra observe — live activity viewer for bolyra run.
 *
 * Tails decision NDJSON from stdin or a file and displays formatted
 * allow/deny decisions in real time. With --suggest-policy / --output it
 * reports a tool inventory and a policy skeleton. It never derives a
 * permission from traffic: every tool in the skeleton carries a placeholder
 * the operator must replace.
 *
 * Usage (local testing only; bolyra run is mock verification):
 *   bolyra run --dev -- npx some-server 2>&1 | bolyra observe
 *   bolyra observe --file /tmp/receipts.ndjson
 *
 * Known limitation: --file is not a reliable live tail. After each read it
 * re-opens the file at its current size (see startTailing), so lines appended
 * between polling attempts, or while a read is in progress, can be skipped. Pipe
 * stdin for a live inventory.
 */

import * as fs from 'fs';
import * as readline from 'readline';
import { parseArgs } from 'node:util';

/**
 * Placeholder written for every tool in the policy skeleton. It is not a
 * valid bitmask, so `bolyra run --policy` refuses the file until an operator
 * replaces each occurrence with a value they chose.
 */
export const OPERATOR_DECISION_REQUIRED = 'OPERATOR_DECISION_REQUIRED';

/** Distinct deny reasons kept per tool; further ones are counted together. */
const MAX_REASONS_PER_TOOL = 20;
/**
 * Display label for requests that carried no usable tool name. Display only:
 * it is never a key in the tool map, so a tool literally named "(unknown)"
 * stays a tool of its own.
 */
const UNNAMED_LABEL = '(unknown)';

const HELP = `
bolyra observe — live activity viewer for bolyra run

Usage:
  bolyra observe [options]                       read decision lines from stdin
  bolyra observe --file /tmp/receipts.ndjson     read a saved file

Local testing only (mock verification):
  bolyra run --dev -- <server command> 2>&1 | bolyra observe --suggest-policy

Options:
  --file <path>       Read receipts from a file (instead of stdin)
  --suggest-policy    Print a tool inventory (allow/deny counts, recorded
                      deny reasons) and a policy skeleton
  --output <path>     Write the policy skeleton to a file
  --help              Show this help

The inventory and policy skeleton are produced on stdin EOF or Ctrl+C. With
--file, polling continues after EOF. Press Ctrl+C to finish, or redirect a
saved file through stdin for a one-shot inventory.

Only lines whose decision is exactly "allow" or "deny" are counted.
Empty, missing and non-string tool names are counted together as unnamed
requests. They are shown as ${UNNAMED_LABEL} and are never policy entries. A tool
literally named ${UNNAMED_LABEL} is shown in quotes and is listed as a tool.

The inventory reports what was observed. It does not recommend permissions:
no requireBitmask value is inferred from allow/deny history. In the skeleton
every tool is set to ${OPERATOR_DECISION_REQUIRED}, which bolyra run --policy
rejects, so the file cannot be used until you replace each placeholder with a
value you chose, or remove the tool. If you remove every tool, write
"tools: {}" or delete the tools mapping. When no named tool was observed the
skeleton is a valid deny-all policy. Tool names come from request traffic,
including denied and unauthenticated requests. The skeleton never sets dev
mode: that is the --dev flag of bolyra run.

Limitation: --file is not a reliable live tail. After each read it re-opens
the file at its current size, so lines appended between polling attempts, or
while a read is in progress, can be skipped and a live inventory can undercount.
For a live inventory, pipe stdin. A file that is no longer being written is
read in full.
`.trim();

/** One decision line. Parsed from untrusted input, so no field type is assumed. */
interface Receipt {
  decision?: unknown;
  toolName?: unknown;
  did?: unknown;
  score?: unknown;
  reason?: unknown;
  timestamp?: unknown;
}

interface ToolStats {
  allowed: number;
  denied: number;
  /** Recorded deny reason -> count. Keys are reason strings exactly as received. */
  denyReasons: Map<string, number>;
  /**
   * Denials whose reason was not recorded because the tool already had
   * MAX_REASONS_PER_TOOL distinct reasons. Kept out of `denyReasons` so no
   * reason string is reserved.
   */
  otherReasons?: number;
  /** Denials that carried no reason (missing, empty or not a string). */
  noReason?: number;
}

export async function run(argv: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      options: {
        file: { type: 'string' },
        'suggest-policy': { type: 'boolean', default: false },
        output: { type: 'string' },
        help: { type: 'boolean', default: false },
      },
      strict: true,
    });
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    process.exit(1);
  }

  if (parsed.values.help) {
    console.log(HELP);
    process.exit(0);
  }

  const filePath = parsed.values.file as string | undefined;
  const suggestPolicy = parsed.values['suggest-policy'] as boolean;
  const outputPath = parsed.values.output as string | undefined;

  // Named tools, keyed by the exact name sent. Requests with no usable name
  // are counted in `unnamed`, never under a key of this map.
  const toolStats = new Map<string, ToolStats>();
  const unnamed: ToolStats = { allowed: 0, denied: 0, denyReasons: new Map() };
  let totalAllow = 0;
  let totalDeny = 0;

  console.log('Bolyra observe — live activity viewer');
  console.log('Waiting for receipts...\n');
  console.log(
    pad('TIME', 9) +
    pad('DECISION', 10) +
    pad('TOOL', 30) +
    pad('AGENT', 20) +
    'DETAIL'
  );
  console.log('-'.repeat(90));

  // Choose input source
  let input: NodeJS.ReadableStream;
  if (filePath) {
    // Tail the file (wait for it to exist, then stream)
    await waitForFile(filePath);
    input = fs.createReadStream(filePath, { encoding: 'utf-8' });
    // For tailing a growing file, re-open on end
    const startTailing = () => {
      const stream = fs.createReadStream(filePath, {
        encoding: 'utf-8',
        start: fs.statSync(filePath).size,
      });
      const rl = readline.createInterface({ input: stream });
      rl.on('line', (line) => processLine(line, toolStats));
      stream.on('end', () => {
        setTimeout(startTailing, 500);
      });
    };
    // Read existing content first
    const rl = readline.createInterface({ input });
    rl.on('line', (line) => processLine(line, toolStats));
    rl.on('close', startTailing);
  } else {
    // Read from stdin
    if (process.stdin.isTTY) {
      console.log('(reading from stdin — pipe bolyra run stderr here)');
    }
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', (line) => processLine(line, toolStats));
    rl.on('close', () => {
      printSummary(toolStats, unnamed, totalAllow, totalDeny);
      if (suggestPolicy) printInventory(toolStats, unnamed);
      if (outputPath) writePolicyFile(outputPath, toolStats, unnamed);
    });
  }

  function processLine(line: string, stats: Map<string, ToolStats>) {
    let receipt: Receipt;
    try {
      receipt = JSON.parse(line.trim());
    } catch {
      return; // skip non-JSON lines (banner, etc.)
    }

    // Only literal allow / deny lines are decisions. Anything else is not
    // counted: treating an unknown value as a denial would misstate the input.
    if (receipt === null || typeof receipt !== 'object') return;
    if (receipt.decision !== 'allow' && receipt.decision !== 'deny') return;

    // Receipt lines are untrusted input: the tool name is whatever a caller sent.
    // An empty name is treated as no name: bolyra run logs a missing name as "",
    // so the two cannot be told apart, and an unnamed request is never a policy
    // entry (it stays denied under the generated defaultDeny).
    const tool = typeof receipt.toolName === 'string' && receipt.toolName !== ''
      ? receipt.toolName
      : undefined;
    const shown = tool === undefined ? UNNAMED_LABEL : displayName(tool);
    const ts = typeof receipt.timestamp === 'string' || typeof receipt.timestamp === 'number'
      ? oneLine(new Date(receipt.timestamp).toLocaleTimeString('en-US', { hour12: false }))
      : '--:--:--';

    // Update stats
    let st: ToolStats;
    if (tool === undefined) {
      st = unnamed;
    } else {
      const existing = stats.get(tool);
      st = existing ?? { allowed: 0, denied: 0, denyReasons: new Map() };
      if (!existing) stats.set(tool, st);
    }

    if (receipt.decision === 'allow') {
      totalAllow++;
      st.allowed++;
      const icon = '\x1b[32m✓ ALLOW\x1b[0m';
      const did = typeof receipt.did === 'string' ? oneLine(receipt.did.slice(-12)) : '';
      const detail = `score ${oneLine(String(receipt.score ?? '?'))}`;
      console.log(pad(ts, 9) + pad(icon, 19) + pad(shown, 30) + pad(did, 20) + detail);
    } else {
      totalDeny++;
      st.denied++;
      const reason = typeof receipt.reason === 'string' && receipt.reason !== '' ? receipt.reason : undefined;
      if (reason === undefined) {
        st.noReason = (st.noReason ?? 0) + 1;
      } else if (st.denyReasons.has(reason) || st.denyReasons.size < MAX_REASONS_PER_TOOL) {
        st.denyReasons.set(reason, (st.denyReasons.get(reason) ?? 0) + 1);
      } else {
        st.otherReasons = (st.otherReasons ?? 0) + 1;
      }
      const icon = '\x1b[31m✗ DENY \x1b[0m';
      console.log(pad(ts, 9) + pad(icon, 19) + pad(shown, 30) + pad('', 20) + (reason === undefined ? NO_REASON_LABEL : displayLiteral(reason, NO_REASON_LABEL)));
    }
  }

  // Handle Ctrl+C gracefully
  process.on('SIGINT', () => {
    console.log('\n');
    printSummary(toolStats, unnamed, totalAllow, totalDeny);
    if (suggestPolicy) printInventory(toolStats, unnamed);
    if (outputPath) writePolicyFile(outputPath, toolStats, unnamed);
    process.exit(0);
  });
}

/** Label for a denial that carried no reason. Never quoted, unlike a real reason. */
const NO_REASON_LABEL = 'no reason recorded';

/**
 * Pad a table cell. A value that fills or overflows its column still gets one
 * separating space, so it cannot run into the next column.
 */
function pad(s: string, width: number): string {
  return s.length < width ? s.padEnd(width) : `${s} `;
}

/**
 * Untrusted text as shown in the tables. A value that reads like `label`, or
 * that already starts with a quotation mark, is JSON-quoted so it cannot be
 * mistaken for the unquoted label or for another value's quoted form.
 */
function displayLiteral(value: string, label: string): string {
  const text = oneLine(value);
  return text.trim() === label || text.trimStart().startsWith('"')
    ? oneLine(JSON.stringify(value))
    : text;
}

/** Tool name as shown in the tables. */
function displayName(tool: string): string {
  return displayLiteral(tool, UNNAMED_LABEL);
}

function hasRequests(st: ToolStats | undefined): st is ToolStats {
  return st !== undefined && st.allowed + st.denied > 0;
}

function printSummary(stats: Map<string, ToolStats>, unnamed: ToolStats, allow: number, deny: number) {
  console.log('Summary');
  console.log(`  Total: ${allow + deny} requests (${allow} allowed, ${deny} denied)`);
  console.log('');
  console.log(pad('TOOL', 30) + pad('ALLOWED', 10) + pad('DENIED', 10));
  console.log('-'.repeat(50));
  for (const [tool, st] of stats) {
    console.log(pad(displayName(tool), 30) + pad(String(st.allowed), 10) + pad(String(st.denied), 10));
  }
  if (hasRequests(unnamed)) {
    console.log(pad(UNNAMED_LABEL, 30) + pad(String(unnamed.allowed), 10) + pad(String(unnamed.denied), 10));
  }
}

/** Collapse control characters so untrusted text stays on one terminal line. */
function oneLine(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
}

/**
 * `"reason" (count)` pairs, most frequent first. Recorded reasons are
 * JSON-quoted, so each is one line and a literal reason can never be mistaken
 * for the two unquoted aggregates that follow them.
 */
function formatReasons(st: ToolStats): string[] {
  const out = [...st.denyReasons.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([reason, n]) => `${JSON.stringify(reason)} (${n})`);
  if (st.noReason) out.push(`${NO_REASON_LABEL} (${st.noReason})`);
  if (st.otherReasons) out.push(`other reasons not listed (${st.otherReasons})`);
  return out;
}

/**
 * Policy skeleton for `bolyra run --policy`. Every observed tool is listed
 * with the OPERATOR_DECISION_REQUIRED placeholder; nothing is derived from
 * allow/deny history. Tool names and reasons are untrusted, so names are
 * emitted as JSON-quoted keys (valid YAML double-quoted scalars) and
 * observations only as single-line comments.
 */
export function renderPolicySkeleton(stats: Map<string, ToolStats>, unnamed?: ToolStats): string {
  const named = [...stats.entries()];
  const unknownNote = hasRequests(unnamed)
    ? [`# ${unnamed.allowed + unnamed.denied} observed request(s) carried no usable tool name and are not listed.`, '']
    : [];

  if (named.length === 0) {
    return [
      '# Policy skeleton generated by bolyra observe.',
      '#',
      '# No named tool was observed. As written, this file is a valid deny-all policy:',
      '# defaultDeny: true with no tools denies every tool call.',
      '#',
      '# To permit a tool, add it under tools with a requireBitmask you chose.',
      '',
      'defaultDeny: true',
      '',
      ...unknownNote,
      'tools: {}',
    ].join('\n') + '\n';
  }

  const lines: string[] = [
    '# Policy skeleton generated by bolyra observe. NOT usable as written.',
    '#',
    '# This is an inventory of the tools seen in traffic, not a recommendation.',
    '# No permission was inferred: a tool that was allowed or denied tells you',
    '# what callers tried, not what they should be permitted to do.',
    '#',
    `# Every tool below is set to ${OPERATOR_DECISION_REQUIRED}. bolyra run --policy`,
    '# refuses this file until you replace each placeholder with a requireBitmask',
    '# you chose, or remove the tool. Tool names come from request traffic,',
    '# including denied and unauthenticated requests: remove any you do not',
    '# recognise.',
    '#',
    '# If you remove every tool, write `tools: {}` or delete the tools mapping.',
    '# A bare `tools:` with nothing under it is rejected.',
    '#',
    '# defaultDeny: true denies every tool that is not listed under tools.',
    '',
    'defaultDeny: true',
    '',
    ...unknownNote,
    'tools:',
  ];
  for (const [tool, st] of named) {
    lines.push(`  # observed: ${st.allowed} allowed, ${st.denied} denied`);
    for (const r of formatReasons(st)) lines.push(`  #   deny reason: ${r}`);
    lines.push(`  ${JSON.stringify(tool)}:`);
    lines.push(`    requireBitmask: ${OPERATOR_DECISION_REQUIRED}`);
  }

  return lines.join('\n') + '\n';
}

function printInventory(stats: Map<string, ToolStats>, unnamed: ToolStats) {
  console.log('\nTool inventory (observed traffic; not a recommendation)\n');
  console.log(pad('TOOL', 30) + pad('ALLOWED', 10) + pad('DENIED', 10) + 'DENY REASONS');
  console.log('-'.repeat(90));
  for (const [tool, st] of stats) {
    const reasons = formatReasons(st);
    console.log(
      pad(displayName(tool), 30) + pad(String(st.allowed), 10) + pad(String(st.denied), 10) +
      (reasons.length > 0 ? reasons.join(', ') : '-'),
    );
  }
  if (hasRequests(unnamed)) {
    const reasons = formatReasons(unnamed);
    console.log(
      pad(UNNAMED_LABEL, 30) + pad(String(unnamed.allowed), 10) + pad(String(unnamed.denied), 10) +
      (reasons.length > 0 ? reasons.join(', ') : '-'),
    );
  }
  console.log(
    stats.size === 0
      ? '\nPolicy skeleton (no named tool was observed; this is a deny-all policy):\n'
      : '\nPolicy skeleton (every tool needs your decision before bolyra run accepts it):\n',
  );
  console.log(renderPolicySkeleton(stats, unnamed));
}

function writePolicyFile(outPath: string, stats: Map<string, ToolStats>, unnamed: ToolStats) {
  fs.writeFileSync(outPath, renderPolicySkeleton(stats, unnamed));
  console.log(`\nPolicy skeleton written to ${outPath}`);
  if (stats.size === 0) {
    console.log('No named tool was observed. The file is a deny-all policy: every tool call is denied.');
    return;
  }
  console.log(`Every tool is set to ${OPERATOR_DECISION_REQUIRED}, so the file is not usable as written.`);
  console.log('Review each permission or remove the tool. See `bolyra run --help` for local testing requirements.');
}

async function waitForFile(path: string, maxWait = 10000): Promise<void> {
  const start = Date.now();
  while (!fs.existsSync(path)) {
    if (Date.now() - start > maxWait) {
      console.error(`File ${path} not found after ${maxWait}ms`);
      process.exit(1);
    }
    await new Promise(r => setTimeout(r, 200));
  }
}
