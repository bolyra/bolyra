#!/usr/bin/env node

/**
 * bolyra-approval-evidence — export and verify approval/execution records.
 *
 *   bolyra-approval-evidence export --in <receipts.ndjson> --from <ts> --to <ts> --out <dir>
 *   bolyra-approval-evidence verify <receipts.ndjson> --approval-signer <addr> --execution-signer <addr> [--json]
 *
 * Exit codes: 0 ok, 1 verification not ok, 2 usage or unreadable input.
 * All file I/O for approval evidence lives here; approval-evidence.ts is pure.
 */

import * as fs from 'fs';
import * as path from 'path';
import {
  EVIDENCE_VERIFICATION_STATEMENT,
  EvidenceInputError,
  selectApprovalEvidence,
  verifyApprovalEvidence,
} from './approval-evidence';
import type { EvidenceVerification } from './approval-evidence';

const MAX_INPUT_BYTES = 50 * 1024 * 1024;
const MAX_INPUT_LINES = 100_000;

class UsageError extends Error {}

function usage(): string {
  return `Usage:
  bolyra-approval-evidence export --in <receipts.ndjson> --from <ts> --to <ts> --out <dir>
  bolyra-approval-evidence verify <receipts.ndjson> --approval-signer <addr> [...] --execution-signer <addr> [...] [--json]

export  Selects execution observations dispatched in the half-open window [from, to)
        and the approval receipts they reference. Writes <dir>/receipts.ndjson and
        <dir>/SUMMARY.md. Timestamps are RFC 3339 UTC with milliseconds and a Z suffix
        (2026-12-01T00:00:00.000Z). Refuses a non-empty output directory.

verify  Checks a record set offline. Trusted signer addresses come only from the
        --approval-signer and --execution-signer flags (repeatable), never from the file.

Input limits: ${MAX_INPUT_BYTES / (1024 * 1024)} MB and ${MAX_INPUT_LINES} lines.
Exit codes: 0 ok, 1 verification not ok, 2 usage or unreadable input.

${EVIDENCE_VERIFICATION_STATEMENT}`;
}

/** Short, stack-free description of a filesystem failure. */
function fsFailure(e: unknown): string {
  const code = typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined;
  return typeof code === 'string' ? code : 'unexpected filesystem error';
}

/**
 * Reads an NDJSON file into parsed values. Blank lines are skipped when
 * parsing but count toward the line limit. The limits are enforced on the
 * bytes actually read, in bounded chunks, before anything is split or parsed.
 * Throws UsageError on any problem, including any filesystem failure.
 */
function readNdjson(file: string): unknown[] {
  const chunks: Buffer[] = [];
  let total = 0;
  let newlines = 0;
  let lastByte = -1;
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, 'r');
    if (!fs.fstatSync(fd).isFile()) throw new UsageError(`input is not a file: ${file}`);
    const chunk = Buffer.allocUnsafe(64 * 1024);
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      total += read;
      if (total > MAX_INPUT_BYTES) {
        throw new UsageError(`input exceeds the ${MAX_INPUT_BYTES / (1024 * 1024)} MB limit; split it and run again`);
      }
      for (let i = 0; i < read; i++) {
        if (chunk[i] === 0x0a) newlines += 1;
      }
      // Physical lines so far: every newline ends one; a final unterminated line is counted below.
      if (newlines > MAX_INPUT_LINES) {
        throw new UsageError(`input exceeds the ${MAX_INPUT_LINES} line limit; split it and run again`);
      }
      lastByte = chunk[read - 1];
      chunks.push(Buffer.from(chunk.subarray(0, read)));
    }
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw new UsageError(`cannot read input file ${file}: ${fsFailure(e)}`);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // nothing useful to do
      }
    }
  }
  const physicalLines = newlines + (total > 0 && lastByte !== 0x0a ? 1 : 0);
  if (physicalLines > MAX_INPUT_LINES) {
    throw new UsageError(`input exceeds the ${MAX_INPUT_LINES} line limit; split it and run again`);
  }

  const out: unknown[] = [];
  let lineNumber = 0;
  for (const line of Buffer.concat(chunks, total).toString('utf-8').split('\n')) {
    lineNumber += 1;
    if (line.trim() === '') continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      throw new UsageError(`line ${lineNumber} is not valid JSON`);
    }
  }
  return out;
}

function takeValue(args: string[], i: number, flag: string): string {
  const value = args[i + 1];
  if (value === undefined || value.startsWith('--')) throw new UsageError(`${flag} requires a value`);
  return value;
}

function runExport(args: string[]): number {
  let input: string | undefined;
  let from: string | undefined;
  let to: string | undefined;
  let out: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--in') input = takeValue(args, i++, arg);
    else if (arg === '--from') from = takeValue(args, i++, arg);
    else if (arg === '--to') to = takeValue(args, i++, arg);
    else if (arg === '--out') out = takeValue(args, i++, arg);
    else throw new UsageError(`unknown argument for export: ${arg}`);
  }
  if (!input || !from || !to || !out) throw new UsageError('export requires --in, --from, --to and --out');

  const receipts = readNdjson(input);
  let selection;
  try {
    selection = selectApprovalEvidence(receipts, { from, to });
  } catch (e) {
    if (e instanceof EvidenceInputError) throw new UsageError(e.message);
    throw e;
  }

  const ndjson = selection.receipts.map((r) => JSON.stringify(r)).join('\n');

  const summary = [
    '# Approval evidence export',
    '',
    'This summary is unsigned and informational. Verification reads `receipts.ndjson` only and never this file.',
    '',
    `- Window: \`${from}\` (inclusive) to \`${to}\` (exclusive), by execution \`dispatchedAt\``,
    `- Execution observations in the window: ${selection.executionsInWindow}`,
    `- Approval receipts included: ${selection.approvalsIncluded}`,
    `- Included approvals decided outside the window: ${selection.approvalsOutsideWindow}`,
    `- Input records of another kind, not exported: ${selection.otherKinds.length}`,
    `- Records written: ${selection.receipts.length}`,
    '',
    'Each line of `receipts.ndjson` is a parsed input envelope written back unchanged (reserialized JSON).',
    'Nothing was verified during export. To verify, supply the signer addresses you trust:',
    '',
    '```',
    'bolyra-approval-evidence verify receipts.ndjson --approval-signer <address> --execution-signer <address>',
    '```',
    '',
    '## What verification does and does not establish',
    '',
    EVIDENCE_VERIFICATION_STATEMENT,
    '',
  ].join('\n');

  // Both files are created exclusively ("wx"): an existing file, or a link planted at either name, is
  // never opened or truncated. If the second write fails, only the file this run created is removed.
  const receiptsPath = path.join(out, 'receipts.ndjson');
  const summaryPath = path.join(out, 'SUMMARY.md');
  const created: string[] = [];
  try {
    if (fs.existsSync(out)) {
      if (!fs.statSync(out).isDirectory()) throw new UsageError(`--out exists and is not a directory: ${out}`);
      if (fs.readdirSync(out).length > 0) throw new UsageError(`--out directory is not empty: ${out}`);
    } else {
      fs.mkdirSync(out, { recursive: true });
    }
    fs.writeFileSync(receiptsPath, ndjson === '' ? '' : ndjson + '\n', { flag: 'wx' });
    created.push(receiptsPath);
    fs.writeFileSync(summaryPath, summary, { flag: 'wx' });
    created.push(summaryPath);
  } catch (e) {
    for (const file of created) {
      try {
        fs.unlinkSync(file);
      } catch {
        // leave it; the error below is what the caller needs
      }
    }
    if (e instanceof UsageError) throw e;
    throw new UsageError(`cannot write to --out ${out}: ${fsFailure(e)}`);
  }

  process.stdout.write(
    `Exported ${selection.executionsInWindow} execution observation(s) and ${selection.approvalsIncluded} approval receipt(s).\n` +
      'Nothing was verified. Run "bolyra-approval-evidence verify" with the signer addresses you trust.\n',
  );
  return 0;
}

function printVerification(v: EvidenceVerification): void {
  const lines: string[] = [];
  for (const f of v.findings) {
    lines.push(`${f.status.padEnd(4)} ${f.code.padEnd(17)} ${f.subject}`);
    lines.push(`     ${f.detail}`);
    if (f.status === 'FAIL' && f.checks) {
      for (const c of f.checks) {
        if (c.status === 'FAIL') lines.push(`       ${c.id} FAIL ${c.detail}`);
      }
    }
  }
  lines.push('');
  lines.push(
    `linked ${v.counts.linked} · failed ${v.findings.filter((f) => f.status === 'FAIL').length} · informational ${
      v.findings.filter((f) => f.status === 'INFO').length
    }`,
  );
  lines.push(v.ok ? 'RESULT: OK' : 'RESULT: NOT OK');
  lines.push('');
  lines.push(v.statement);
  process.stdout.write(lines.join('\n') + '\n');
}

function runVerify(args: string[]): number {
  let file: string | undefined;
  let json = false;
  const approvalSigners: string[] = [];
  const executionSigners: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--approval-signer') approvalSigners.push(takeValue(args, i++, arg));
    else if (arg === '--execution-signer') executionSigners.push(takeValue(args, i++, arg));
    else if (arg === '--json') json = true;
    else if (arg.startsWith('--')) throw new UsageError(`unknown option for verify: ${arg}`);
    else if (file === undefined) file = arg;
    else throw new UsageError(`unexpected argument: ${arg}`);
  }
  if (!file) throw new UsageError('verify requires a receipts file');
  if (approvalSigners.length === 0) throw new UsageError('verify requires at least one --approval-signer');
  if (executionSigners.length === 0) throw new UsageError('verify requires at least one --execution-signer');

  const receipts = readNdjson(file);
  let verification: EvidenceVerification;
  try {
    verification = verifyApprovalEvidence({
      receipts,
      trustedApprovalSigners: approvalSigners,
      trustedExecutionSigners: executionSigners,
    });
  } catch (e) {
    if (e instanceof TypeError) throw new UsageError(e.message);
    throw e;
  }

  if (json) process.stdout.write(JSON.stringify(verification, null, 2) + '\n');
  else printVerification(verification);
  return verification.ok ? 0 : 1;
}

function main(argv: string[]): number {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(usage() + '\n');
    return argv.length === 0 ? 2 : 0;
  }
  const [command, ...rest] = argv;
  try {
    if (command === 'export') return runExport(rest);
    if (command === 'verify') return runVerify(rest);
    throw new UsageError(`unknown command: ${command}`);
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`error: ${e.message}\n\n${usage()}\n`);
      return 2;
    }
    throw e;
  }
}

process.exitCode = main(process.argv.slice(2));
