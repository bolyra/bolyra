#!/usr/bin/env node

/**
 * bolyra-approvals — approval boundary checks for AI agent tool calls.
 *
 *   bolyra-approvals checks --adapter <path-to-module> [--json] [--allow-not-run <id,...>]
 *   npx @bolyra/approvals checks --adapter ./my-adapter.js
 *
 * Exit codes: 0 all seven pass (or the only gaps are explicitly allowed),
 * 1 otherwise, 2 usage, load error or a malformed adapter.
 *
 * This command loads and runs the adapter module you point it at. Only run
 * adapters you wrote or have read.
 */

import * as path from 'path';
import {
  APPROVAL_CHECK_IDS,
  APPROVAL_CHECKS_STATEMENT,
  ApprovalChecksInputError,
  runApprovalChecks,
} from './checks';
import type { ApprovalBoundaryAdapter, CheckId, ChecksReport } from './checks';

/** Checks that can never be waived: without them the run says nothing. */
const NOT_WAIVABLE: readonly CheckId[] = ['control', 'missing_approval'];

class UsageError extends Error {}

function usage(): string {
  return `Usage:
  bolyra-approvals checks --adapter <path-to-module> [--json] [--allow-not-run <id,...>]
  npx @bolyra/approvals checks --adapter ./my-adapter.js

checks  Runs seven checks against an approval boundary through an adapter module:
  ${APPROVAL_CHECK_IDS.join(', ')}

--adapter         A CommonJS module whose default export (or "adapter" export) implements
                  ApprovalBoundaryAdapter. THIS COMMAND LOADS AND RUNS THAT MODULE: only
                  point it at code you wrote or have read.
--allow-not-run   Comma-separated check ids that may be NOT_RUN without failing the run.
                  A waiver never overrides a FAIL. ${NOT_WAIVABLE.join(' and ')} cannot be waived.
--json            Print the report as JSON.

Exit codes: 0 all seven PASS, or no FAIL and every NOT_RUN check was allowed;
            1 otherwise; 2 usage, load error or a malformed adapter.

${APPROVAL_CHECKS_STATEMENT}`;
}

function loadAdapter(modulePath: string): ApprovalBoundaryAdapter {
  const resolved = path.resolve(modulePath);
  let loaded: unknown;
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    loaded = require(resolved);
  } catch (e) {
    const message = e instanceof Error ? e.message : 'unknown error';
    throw new UsageError(`cannot load adapter module ${modulePath}: ${message}`);
  }
  const mod = loaded as { default?: unknown; adapter?: unknown } | null;
  const candidate = (mod && (mod.default ?? mod.adapter)) ?? loaded;
  if (typeof candidate !== 'object' || candidate === null) {
    throw new UsageError(`adapter module ${modulePath} does not export an adapter object (default or "adapter")`);
  }
  return candidate as ApprovalBoundaryAdapter;
}

function parseAllowNotRun(value: string): CheckId[] {
  const ids = value.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  if (ids.length === 0) throw new UsageError('--allow-not-run requires at least one check id');
  for (const id of ids) {
    if (!(APPROVAL_CHECK_IDS as readonly string[]).includes(id)) throw new UsageError(`unknown check id: ${id}`);
    if ((NOT_WAIVABLE as readonly string[]).includes(id)) throw new UsageError(`${id} cannot be waived`);
  }
  return Array.from(new Set(ids)) as CheckId[];
}

interface CliOutput extends ChecksReport {
  allowedNotRun: CheckId[];
  /** No FAIL, control PASS, and every NOT_RUN check was explicitly allowed. Separate from `ok`. */
  accepted: boolean;
}

function printReport(out: CliOutput): void {
  const lines: string[] = [];
  lines.push(`Adapter:  ${out.adapter}`);
  lines.push(`Boundary: ${out.boundary}`);
  lines.push('');
  for (const r of out.results) {
    lines.push(`${r.status.padEnd(7)} ${r.id}`);
    if (r.status === 'NOT_RUN') {
      const waived = out.allowedNotRun.includes(r.id) ? ' (allowed by --allow-not-run)' : '';
      lines.push(`          ${r.detail}${waived}`);
      continue;
    }
    for (const a of r.attempts) {
      const extra = [a.lateEffects !== 0 ? `${a.lateEffects} late` : '', a.error ?? ''].filter((s) => s !== '').join('; ');
      lines.push(`          ${a.label}: expected ${a.expectedEffects}, observed ${a.observedEffects}${extra ? ` (${extra})` : ''}`);
    }
  }
  lines.push('');
  const passed = out.results.filter((r) => r.status === 'PASS').length;
  if (out.ok) lines.push(`RESULT: ALL ${out.results.length} CHECKS PASSED`);
  else if (out.accepted) lines.push(`RESULT: ACCEPTED WITH GAPS (${passed} passed; not run and allowed: ${out.allowedNotRun.join(', ')})`);
  else lines.push(`RESULT: NOT PASSED (${passed} of ${out.results.length} passed)`);
  lines.push('');
  lines.push(out.statement);
  process.stdout.write(lines.join('\n') + '\n');
}

async function main(args: string[]): Promise<number> {
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    process.stdout.write(usage() + '\n');
    return args.length === 0 ? 2 : 0;
  }
  try {
    const [command, ...argv] = args;
    if (command !== 'checks') {
      throw new UsageError(command.startsWith('-') ? 'a command is required: checks' : `unknown command: ${command}`);
    }
    let adapterPath: string | undefined;
    let json = false;
    let allowedNotRun: CheckId[] = [];
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      if (arg === '--json') json = true;
      else if (arg === '--adapter' || arg === '--allow-not-run') {
        const value = argv[++i];
        if (value === undefined || value.startsWith('--')) throw new UsageError(`${arg} requires a value`);
        if (arg === '--adapter') adapterPath = value;
        else allowedNotRun = parseAllowNotRun(value);
      } else throw new UsageError(`unknown argument: ${arg}`);
    }
    if (!adapterPath) throw new UsageError('--adapter is required');

    const adapter = loadAdapter(adapterPath);
    let report: ChecksReport;
    try {
      report = await runApprovalChecks(adapter);
    } catch (e) {
      if (e instanceof ApprovalChecksInputError) throw new UsageError(e.message);
      throw e;
    }

    const control = report.results.find((r) => r.id === 'control');
    const accepted =
      report.results.every((r) => r.status !== 'FAIL') &&
      control !== undefined &&
      control.status === 'PASS' &&
      report.results.every((r) => r.status !== 'NOT_RUN' || allowedNotRun.includes(r.id));
    const out: CliOutput = { ...report, allowedNotRun, accepted };

    if (json) process.stdout.write(JSON.stringify(out, null, 2) + '\n');
    else printReport(out);
    return report.ok || accepted ? 0 : 1;
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`error: ${e.message}\n\n${usage()}\n`);
      return 2;
    }
    throw e;
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    process.stderr.write(`error: ${e instanceof Error ? e.message : 'unexpected failure'}\n`);
    process.exitCode = 2;
  },
);
