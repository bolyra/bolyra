/**
 * bolyra dev from-receipt — the generated instructions must not send the
 * operator to `bolyra run` with a file `bolyra run` rejects.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parse as parseYaml } from 'yaml';
import { parseRunPolicy } from '../src/commands/run';
import { run as fromReceipt } from '../src/commands/from-receipt';

let dir: string;
let stdout: string[];

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-from-receipt-'));
  stdout = [];
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { stdout.push(a.join(' ')); });
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    throw new Error(`process.exit(${code})`);
  }) as never);
});

afterEach(() => {
  jest.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

async function generate(): Promise<{ out: string; script: string; shieldYaml: string }> {
  const receipts = path.join(dir, 'receipts.ndjson');
  fs.writeFileSync(receipts, [
    { decision: 'allow', toolName: 'read_file', did: 'did:bolyra:dev:0x7b', score: 100 },
    { decision: 'deny', toolName: 'write_file', reason: 'missing proof' },
  ].map((r) => JSON.stringify(r)).join('\n') + '\n');
  const outDir = path.join(dir, 'fixtures');
  await fromReceipt([receipts, '--output-dir', outDir]);
  return {
    out: stdout.join('\n'),
    script: fs.readFileSync(path.join(outDir, 'replay-test.sh'), 'utf-8'),
    shieldYaml: fs.readFileSync(path.join(outDir, 'shield.yaml'), 'utf-8'),
  };
}

describe('bolyra dev from-receipt — generated instructions', () => {
  it('the generated shield.yaml is a Shield configuration that bolyra run rejects', async () => {
    const { shieldYaml } = await generate();
    expect(() => parseRunPolicy(parseYaml(shieldYaml))).toThrow(/unsupported policy field "devMode"/);
  });

  it('replay-test.sh points bolyra run at a separately reviewed run-policy.yaml, not at shield.yaml', async () => {
    const { script } = await generate();

    expect(script).toContain('bolyra run --dev --policy ./run-policy.yaml -- <your server command>');
    expect(script).not.toMatch(/bolyra run[^\n]*shield\.yaml/);
    // Says what run-policy.yaml may contain and that it is not generated.
    expect(script).toContain('run-policy.yaml is NOT generated');
    expect(script).toContain('defaultDeny');
    expect(script).toContain('tools.<name>.requireBitmask');
    expect(script).toContain('@bolyra/shield');
    // bolyra run listens on IPv4 loopback.
    expect(script).toContain('ENDPOINT="${BOLYRA_ENDPOINT:-http://127.0.0.1:4100}"');
  });

  // The summary prints `bash <output-dir>/replay-test.sh`, i.e. it is run from
  // outside the fixture directory. The script must find dev-bundles.json next
  // to itself, not in the caller's working directory.
  it('replay-test.sh sends a dev bundle when invoked from outside the fixture directory', async () => {
    await generate();
    const scriptPath = path.join(dir, 'fixtures', 'replay-test.sh');

    // Stub curl: record its arguments instead of making a request.
    const bin = path.join(dir, 'bin');
    const record = path.join(dir, 'curl-args.txt');
    fs.mkdirSync(bin);
    fs.writeFileSync(
      path.join(bin, 'curl'),
      `#!/bin/sh\nfor a in "$@"; do printf '%s\\0' "$a" >> "${record}"; done\n`,
      { mode: 0o755 },
    );

    const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-elsewhere-'));
    try {
      const res = spawnSync('bash', [scriptPath], {
        cwd: elsewhere,
        env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` },
        encoding: 'utf-8',
      });
      expect(res.status).toBe(0);
      expect(res.stderr).not.toContain('No such file');

      const args = fs.readFileSync(record, 'utf-8').split('\0');
      const auth = args.find((a) => a.startsWith('Authorization: Bolyra '));
      expect(auth).toBeDefined();
      const encoded = auth!.slice('Authorization: Bolyra '.length);
      // A header value cannot contain a line break.
      expect(encoded).not.toMatch(/\s/);
      const bundle = JSON.parse(Buffer.from(encoded, 'base64').toString('utf-8'));
      expect(bundle._dev).toBe(true);
      expect(bundle.agentProof.publicSignals).toHaveLength(4);
    } finally {
      fs.rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it('the summary and help say shield.yaml is for Shield and is not a bolyra run policy', async () => {
    const { out } = await generate();
    expect(out).toMatch(/shield\.yaml\s+— Shield configuration from observed traffic \(for @bolyra\/shield; bolyra run rejects it\)/);
    expect(out).toContain('bolyra run needs a separate run-policy.yaml that you write and review');

    stdout.length = 0;
    await expect(fromReceipt(['--help'])).rejects.toThrow('process.exit(0)');
    const help = stdout.join('\n');
    expect(help).toContain('Shield configuration');
    expect(help).toContain('bolyra run rejects it');
  });
});
