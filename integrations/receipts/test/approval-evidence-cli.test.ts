import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  createApprovalReceipt,
  executeApproved,
  type ApprovalReceiptPayload,
  type ExecutionReceiptPayload,
  type ReceiptSignerConfig,
  type SignedReceipt,
} from '../src';

// These tests run the BUILT entry point, the file the package's bin field ships (built once in test/global-setup.js).
const PACKAGE_ROOT = path.resolve(__dirname, '..');
const CLI = path.join(PACKAGE_ROOT, 'dist', 'approval-evidence-cli.js');

// SYNTHETIC keys only.
const APPROVER: ReceiptSignerConfig = { issuer: 'approvals.synthetic.example', keyId: 'approver', privateKey: '0x' + '01'.repeat(32) };
const EXECUTOR: ReceiptSignerConfig = { issuer: 'executor.synthetic.example', keyId: 'executor', privateKey: '0x' + '02'.repeat(32) };
const ARGS = JSON.stringify({ table: 'orders', ids: ['o-1'] });
const T0 = Date.parse('2026-12-01T10:00:00.000Z');
const FROM = '2026-12-01T10:00:00.000Z';
const TO = '2026-12-01T11:00:00.000Z';

interface Pair {
  approval: SignedReceipt<ApprovalReceiptPayload>;
  observation: SignedReceipt<ExecutionReceiptPayload>;
}

async function makePair(op: string, dispatchedAtMs: number): Promise<Pair> {
  const context = { requester: 'agent:ops', audience: 'mcp://records.synthetic.example', tool: 'delete_records', operationId: op };
  const approval = createApprovalReceipt(
    {
      issuedAt: Math.floor(T0 / 1000),
      binding: context,
      approval: {
        approver: 'Synthetic Approver',
        source: 'synthetic:queue',
        decision: 'approved',
        decidedAt: new Date(T0).toISOString(),
        validity: { kind: 'once' },
      },
      argumentsJson: ARGS,
    },
    APPROVER,
  );
  const result = await executeApproved(
    {
      receipt: approval,
      expectedSigner: approval.signature.signer,
      context,
      argumentsJson: ARGS,
      attemptId: 'attempt-1',
      consume: () => true,
      observer: EXECUTOR,
      clock: () => new Date(dispatchedAtMs),
    },
    () => 'done',
  );
  if (result.outcome !== 'returned' || !result.observation) throw new Error('fixture: expected an observation');
  return { approval, observation: result.observation };
}

let tmp: string;
let inside: Pair;
let later: Pair;

function write(name: string, values: unknown[]): string {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, values.map((v) => JSON.stringify(v)).join('\n') + '\n');
  return file;
}

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf-8' });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-approval-evidence-'));
  inside = await makePair('op-inside', T0 + 30_000);
  later = await makePair('op-later', T0 + 7_200_000);
}, 120_000);

afterAll(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('bolyra-approval-evidence (built entry)', () => {
  it('ships with a node shebang and is declared in package.json bin', () => {
    expect(fs.readFileSync(CLI, 'utf-8').startsWith('#!/usr/bin/env node')).toBe(true);
    const pkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf-8'));
    expect(pkg.bin['bolyra-approval-evidence']).toBe('dist/approval-evidence-cli.js');
    expect(pkg.bin['bolyra-receipt-verify']).toBe('dist/verify-cli.js');
  });

  it('export writes the selected receipts and a summary', () => {
    const input = write('all.ndjson', [inside.approval, inside.observation, later.approval, later.observation]);
    const out = path.join(tmp, 'export-ok');
    const r = run(['export', '--in', input, '--from', FROM, '--to', TO, '--out', out]);
    expect(r.status).toBe(0);
    const lines = fs.readFileSync(path.join(out, 'receipts.ndjson'), 'utf-8').trim().split('\n').map((l) => JSON.parse(l));
    expect(lines).toEqual([inside.approval, inside.observation]);
    const summary = fs.readFileSync(path.join(out, 'SUMMARY.md'), 'utf-8');
    expect(summary).toContain('unsigned and informational');
    expect(summary).toContain('Execution observations in the window: 1');
    expect(summary).toContain('do not show that a tool was actually dispatched');
    expect(r.stdout).toContain('Nothing was verified');
  });

  it('export refuses a non-empty output directory', () => {
    const input = write('refuse.ndjson', [inside.approval, inside.observation]);
    const out = path.join(tmp, 'export-nonempty');
    fs.mkdirSync(out);
    fs.writeFileSync(path.join(out, 'keep.txt'), 'x');
    const r = run(['export', '--in', input, '--from', FROM, '--to', TO, '--out', out]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('not empty');
    expect(fs.readdirSync(out)).toEqual(['keep.txt']);
  });

  it('export exits 2 on an invalid window, a malformed record, bad JSON and missing flags', () => {
    const input = write('window.ndjson', [inside.approval, inside.observation]);
    expect(run(['export', '--in', input, '--from', 'yesterday', '--to', TO, '--out', path.join(tmp, 'w1')]).status).toBe(2);
    expect(run(['export', '--in', input, '--from', TO, '--to', FROM, '--out', path.join(tmp, 'w2')]).status).toBe(2);

    const broken = JSON.parse(JSON.stringify(inside.observation));
    delete broken.payload.execution.attemptId;
    const bad = write('malformed.ndjson', [inside.approval, broken]);
    const r = run(['export', '--in', bad, '--from', FROM, '--to', TO, '--out', path.join(tmp, 'w3')]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('entry 1');
    expect(fs.existsSync(path.join(tmp, 'w3'))).toBe(false);

    const notJson = path.join(tmp, 'notjson.ndjson');
    fs.writeFileSync(notJson, '{"a":1}\n{oops\n');
    const j = run(['export', '--in', notJson, '--from', FROM, '--to', TO, '--out', path.join(tmp, 'w4')]);
    expect(j.status).toBe(2);
    expect(j.stderr).toContain('line 2');

    expect(run(['export', '--in', input]).status).toBe(2);
    expect(run(['export', '--in', path.join(tmp, 'missing.ndjson'), '--from', FROM, '--to', TO, '--out', path.join(tmp, 'w5')]).status).toBe(2);
  });

  it('verify exits 0 for a linked set and prints the statement', () => {
    const input = write('verify-ok.ndjson', [inside.approval, inside.observation]);
    const r = run(['verify', input, '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('RESULT: OK');
    expect(r.stdout).toContain('or that the record set is complete');
  });

  it('verify exits 1 when tampering, a missing link or a wrong signer is present', () => {
    const tampered = JSON.parse(JSON.stringify(inside.approval));
    tampered.payload.binding.tool = 'drop_database';
    const a = run(['verify', write('t1.ndjson', [tampered, inside.observation]), '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(a.status).toBe(1);
    expect(a.stdout).toContain('receipt_invalid');
    expect(a.stdout).toContain('RESULT: NOT OK');

    const b = run(['verify', write('t2.ndjson', [inside.observation]), '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(b.status).toBe(1);
    expect(b.stdout).toContain('approval_missing');

    const c = run(['verify', write('t3.ndjson', [inside.approval, inside.observation]), '--approval-signer', '0x' + '11'.repeat(20), '--execution-signer', inside.observation.signature.signer]);
    expect(c.status).toBe(1);
    expect(c.stdout).toContain('untrusted_signer');
  });

  it('verify --json prints the verification object', () => {
    const input = write('verify-json.ndjson', [inside.approval, inside.observation]);
    const r = run(['verify', input, '--json', '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout);
    expect(parsed.ok).toBe(true);
    expect(parsed.counts.linked).toBe(1);
    expect(typeof parsed.statement).toBe('string');
    expect(Array.isArray(parsed.findings)).toBe(true);
  });

  it('takes trusted signers only from flags, never from the file', () => {
    const input = write('flags-only.ndjson', [inside.approval, inside.observation]);
    expect(run(['verify', input]).status).toBe(2);
    expect(run(['verify', input, '--approval-signer', inside.approval.signature.signer]).status).toBe(2);
    expect(run(['verify', input, '--approval-signer', 'not-an-address', '--execution-signer', inside.observation.signature.signer]).status).toBe(2);
  });

  // Regressions from code review.
  it('counts blank lines toward the line limit', () => {
    const file = path.join(tmp, 'blank-lines.ndjson');
    fs.writeFileSync(file, JSON.stringify(inside.approval) + '\n' + JSON.stringify(inside.observation) + '\n' + '\n'.repeat(100_001));
    const r = run(['verify', file, '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('line limit');
  });

  it('accepts a file with no trailing newline and one with a few blank lines', () => {
    const noNewline = path.join(tmp, 'no-newline.ndjson');
    fs.writeFileSync(noNewline, JSON.stringify(inside.approval) + '\n\n' + JSON.stringify(inside.observation));
    const r = run(['verify', noNewline, '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
    expect(r.status).toBe(0);
  });

  it('exits 2, with no stack trace, when the input cannot be read or the output cannot be written', () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return; // permission bits do not bind here
    const unreadable = write('unreadable.ndjson', [inside.approval, inside.observation]);
    fs.chmodSync(unreadable, 0o000);
    try {
      const r = run(['verify', unreadable, '--approval-signer', inside.approval.signature.signer, '--execution-signer', inside.observation.signature.signer]);
      expect(r.status).toBe(2);
      expect(r.stderr).not.toContain('    at ');
    } finally {
      fs.chmodSync(unreadable, 0o600);
    }

    const input = write('readonly-out.ndjson', [inside.approval, inside.observation]);
    const locked = path.join(tmp, 'locked');
    fs.mkdirSync(locked);
    fs.chmodSync(locked, 0o500);
    try {
      // The parent of --out is read-only, so the staging directory cannot be created.
      const w = run(['export', '--in', input, '--from', FROM, '--to', TO, '--out', path.join(locked, 'evidence')]);
      expect(w.status).toBe(2);
      expect(w.stderr).not.toContain('    at ');
    } finally {
      fs.chmodSync(locked, 0o700);
    }
    const asFile = run(['export', '--in', input, '--from', FROM, '--to', TO, '--out', input]);
    expect(asFile.status).toBe(2);
  });

  it('export writes into an existing empty directory and never follows a planted link', () => {
    const input = write('excl.ndjson', [inside.approval, inside.observation]);
    const out = path.join(tmp, 'export-empty-existing');
    fs.mkdirSync(out);
    expect(run(['export', '--in', input, '--from', FROM, '--to', TO, '--out', out]).status).toBe(0);
    expect(fs.readdirSync(out).sort()).toEqual(['SUMMARY.md', 'receipts.ndjson']);
  });

  it('exits 2 on input over the line limit, an unknown command and no arguments', () => {
    const big = path.join(tmp, 'big.ndjson');
    fs.writeFileSync(big, '{}\n'.repeat(100_001));
    const r = run(['verify', big, '--approval-signer', '0x' + '11'.repeat(20), '--execution-signer', '0x' + '22'.repeat(20)]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('line limit');
    expect(run(['frobnicate']).status).toBe(2);
    expect(run([]).status).toBe(2);
    expect(run(['--help']).status).toBe(0);
  });
});
