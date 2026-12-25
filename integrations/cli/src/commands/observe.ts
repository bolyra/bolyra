/**
 * bolyra observe — live activity viewer for bolyra run.
 *
 * Tails decision NDJSON from stdin or a file and displays formatted
 * allow/deny decisions in real time. With --suggest-policy / --output it
 * reports a tool inventory and a policy skeleton. It never derives a
 * permission from traffic: every tool in the skeleton carries a placeholder
 * the operator must replace.
 *
 * Usage:
 *   bolyra run [options] -- npx some-server 2>&1 | bolyra observe
 *   bolyra observe --file /tmp/receipts.ndjson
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
const OTHER_REASONS = '(other reasons)';
const UNKNOWN_TOOL = '(unknown)';

const HELP = `
bolyra observe — live activity viewer for bolyra run

Usage:
  bolyra run [options] -- npx server 2>&1 | bolyra observe
  bolyra observe --file /tmp/receipts.ndjson
  bolyra observe --file /tmp/receipts.ndjson --suggest-policy

Options:
  --file <path>       Tail receipts from a file (instead of stdin)
  --suggest-policy    After input ends or Ctrl+C, print a tool inventory
                      (allow/deny counts, recorded deny reasons) and a policy
                      skeleton
  --output <path>     Write the policy skeleton to a file (e.g. shield.yaml)
  --help              Show this help

The inventory reports what was observed. It does not recommend permissions:
no requireBitmask value is inferred from allow/deny history. In the skeleton
every tool is set to ${OPERATOR_DECISION_REQUIRED}, which bolyra run --policy
rejects, so the file cannot be used until you replace each placeholder with a
value you chose (or delete the tool). Tool names come from request traffic,
including denied and unauthenticated requests.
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
  /** Recorded deny reason -> count. */
  denyReasons: Map<string, number>;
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

  const toolStats = new Map<string, ToolStats>();
  let totalAllow = 0;
  let totalDeny = 0;

  console.log('Bolyra observe — live activity viewer');
  console.log('Waiting for receipts...\n');
  console.log(
    pad('TIME', 8) +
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
      printSummary(toolStats, totalAllow, totalDeny);
      if (suggestPolicy) printInventory(toolStats);
      if (outputPath) writePolicyFile(outputPath, toolStats);
    });
  }

  function processLine(line: string, stats: Map<string, ToolStats>) {
    let receipt: Receipt;
    try {
      receipt = JSON.parse(line.trim());
    } catch {
      return; // skip non-JSON lines (banner, etc.)
    }

    if (receipt === null || typeof receipt !== 'object' || !receipt.decision) return;

    // Receipt lines are untrusted input: the tool name is whatever a caller sent.
    const tool = typeof receipt.toolName === 'string' && receipt.toolName !== ''
      ? receipt.toolName
      : UNKNOWN_TOOL;
    const shown = oneLine(tool);
    const ts = typeof receipt.timestamp === 'string' || typeof receipt.timestamp === 'number'
      ? oneLine(new Date(receipt.timestamp).toLocaleTimeString('en-US', { hour12: false }))
      : '--:--:--';

    // Update stats
    let st = stats.get(tool);
    if (!st) {
      st = { allowed: 0, denied: 0, denyReasons: new Map() };
      stats.set(tool, st);
    }

    if (receipt.decision === 'allow') {
      totalAllow++;
      st.allowed++;
      const icon = '\x1b[32m✓ ALLOW\x1b[0m';
      const did = typeof receipt.did === 'string' ? oneLine(receipt.did.slice(-12)) : '';
      const detail = `score ${oneLine(String(receipt.score ?? '?'))}`;
      console.log(pad(ts, 8) + pad(icon, 19) + pad(shown, 30) + pad(did, 20) + detail);
    } else {
      totalDeny++;
      st.denied++;
      const reason = typeof receipt.reason === 'string' && receipt.reason !== '' ? receipt.reason : 'unknown';
      const key = st.denyReasons.has(reason) || st.denyReasons.size < MAX_REASONS_PER_TOOL ? reason : OTHER_REASONS;
      st.denyReasons.set(key, (st.denyReasons.get(key) ?? 0) + 1);
      const icon = '\x1b[31m✗ DENY \x1b[0m';
      console.log(pad(ts, 8) + pad(icon, 19) + pad(shown, 30) + pad('', 20) + oneLine(reason));
    }
  }

  // Handle Ctrl+C gracefully
  process.on('SIGINT', () => {
    console.log('\n');
    printSummary(toolStats, totalAllow, totalDeny);
    if (suggestPolicy) printInventory(toolStats);
    if (outputPath) writePolicyFile(outputPath, toolStats);
    process.exit(0);
  });
}

function pad(s: string, width: number): string {
  return s.padEnd(width);
}

function printSummary(stats: Map<string, ToolStats>, allow: number, deny: number) {
  console.log('Summary');
  console.log(`  Total: ${allow + deny} requests (${allow} allowed, ${deny} denied)`);
  console.log('');
  console.log(pad('TOOL', 30) + pad('ALLOWED', 10) + pad('DENIED', 10));
  console.log('-'.repeat(50));
  for (const [tool, st] of stats) {
    console.log(pad(oneLine(tool), 30) + pad(String(st.allowed), 10) + pad(String(st.denied), 10));
  }
}

/** Collapse control characters so untrusted text stays on one terminal line. */
function oneLine(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
}

/** `"reason" (count)` pairs, most frequent first. JSON-quoted, so always one line. */
function formatReasons(st: ToolStats): string[] {
  return [...st.denyReasons.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([reason, n]) => `${JSON.stringify(reason)} (${n})`);
}

/**
 * Policy skeleton for `bolyra run --policy`. Every observed tool is listed
 * with the OPERATOR_DECISION_REQUIRED placeholder; nothing is derived from
 * allow/deny history. Tool names and reasons are untrusted, so names are
 * emitted as JSON-quoted keys (valid YAML double-quoted scalars) and
 * observations only as single-line comments.
 */
export function renderPolicySkeleton(stats: Map<string, ToolStats>): string {
  const lines: string[] = [
    '# Policy skeleton generated by bolyra observe. NOT usable as written.',
    '#',
    '# This is an inventory of the tools seen in traffic, not a recommendation.',
    '# No permission was inferred: a tool that was allowed or denied tells you',
    '# what callers tried, not what they should be permitted to do.',
    '#',
    `# Every tool below is set to ${OPERATOR_DECISION_REQUIRED}. bolyra run --policy`,
    '# refuses this file until you replace each placeholder with a requireBitmask',
    '# you chose, or delete the tool. Tool names come from request traffic,',
    '# including denied and unauthenticated requests: delete any you do not',
    '# recognise.',
    '#',
    '# defaultDeny: true denies every tool that is not listed under tools.',
    '',
    'defaultDeny: true',
    '',
  ];

  const named = [...stats.entries()].filter(([tool]) => tool !== UNKNOWN_TOOL);
  const unknown = stats.get(UNKNOWN_TOOL);
  if (unknown) {
    lines.push(
      `# ${unknown.allowed + unknown.denied} observed request(s) carried no usable tool name and are not listed.`,
      '',
    );
  }

  if (named.length === 0) {
    lines.push('tools: {}');
  } else {
    lines.push('tools:');
    for (const [tool, st] of named) {
      lines.push(`  # observed: ${st.allowed} allowed, ${st.denied} denied`);
      for (const r of formatReasons(st)) lines.push(`  #   deny reason: ${r}`);
      lines.push(`  ${JSON.stringify(tool)}:`);
      lines.push(`    requireBitmask: ${OPERATOR_DECISION_REQUIRED}`);
    }
  }

  return lines.join('\n') + '\n';
}

function printInventory(stats: Map<string, ToolStats>) {
  console.log('\nTool inventory (observed traffic; not a recommendation)\n');
  console.log(pad('TOOL', 30) + pad('ALLOWED', 10) + pad('DENIED', 10) + 'DENY REASONS');
  console.log('-'.repeat(90));
  for (const [tool, st] of stats) {
    const reasons = formatReasons(st);
    console.log(
      pad(oneLine(tool), 30) + pad(String(st.allowed), 10) + pad(String(st.denied), 10) +
      (reasons.length > 0 ? reasons.join(', ') : '-'),
    );
  }
  console.log('\nPolicy skeleton (every tool needs your decision before bolyra run accepts it):\n');
  console.log(renderPolicySkeleton(stats));
}

function writePolicyFile(outPath: string, stats: Map<string, ToolStats>) {
  fs.writeFileSync(outPath, renderPolicySkeleton(stats));
  console.log(`\nPolicy skeleton written to ${outPath}`);
  console.log(`It is not usable yet: replace every ${OPERATOR_DECISION_REQUIRED} with a value you chose,`);
  console.log(`then pass it to: bolyra run --policy ${outPath} -- <your server command>`);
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
