/**
 * Strict bundle parsing for `bolyra verify`: canonical decimal field elements,
 * exact integer expiries, and strict UTF-8 for the base64url transport form.
 * The field-element and expiry readers are the ones `@bolyra/mpp` 0.8.1
 * introduced; the last test in this file pins the three copies together. Each
 * package applies them at its own boundaries.
 */
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { BN254_FIELD_ORDER } from '@bolyra/sdk';

import { parseBundle } from '../../src/verify/bundle';
import { isVerifyDenial } from '../../src/verify/verdict';

const EXPIRY = 4102444800;

function makeEnvelope(circuitName: string): Record<string, unknown> {
  return {
    version: '1.0.0',
    circuit: { name: circuitName, version: '0.4.0' },
    proofType: 'groth16',
    publicSignals: ['1', '2', '3'],
    proof: { pi_a: ['1', '2'], pi_b: [['3', '4'], ['5', '6']], pi_c: ['7', '8'] },
  };
}

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function makeBundle(): Json {
  return {
    bvp: 1,
    agent: {
      envelope: makeEnvelope('AgentPolicy'),
      credential: {
        model_hash: '12345',
        operator_pubkey: { x: '11', y: '22' },
        permission_bitmask: '3',
        expiry: EXPIRY,
      },
    },
    binding: {
      agent_name: 'agent-1',
      project_key: 'proj-1',
      program: 'claude-code',
      model: 'claude-opus-4',
      capabilities: ['read', 'write'],
      expiry: EXPIRY,
    },
    sig: { R8: { x: '33', y: '44' }, S: '55' },
  };
}

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    if (isVerifyDenial(err)) return err.code;
    throw err;
  }
  return 'accepted';
}

const b64url = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString('base64url');

/** Each of the seven field elements a bundle reveals, as a setter. */
const FIELDS: Array<[string, (b: Json, v: unknown) => void]> = [
  ['agent.credential.model_hash', (b, v) => { b.agent.credential.model_hash = v; }],
  ['agent.credential.operator_pubkey.x', (b, v) => { b.agent.credential.operator_pubkey.x = v; }],
  ['agent.credential.operator_pubkey.y', (b, v) => { b.agent.credential.operator_pubkey.y = v; }],
  ['agent.credential.permission_bitmask', (b, v) => { b.agent.credential.permission_bitmask = v; }],
  ['sig.R8.x', (b, v) => { b.sig.R8.x = v; }],
  ['sig.R8.y', (b, v) => { b.sig.R8.y = v; }],
  ['sig.S', (b, v) => { b.sig.S = v; }],
];

/** Spellings `BigInt()` accepts (or the old non-empty check let through) that are not canonical decimal. */
const NON_CANONICAL: Array<[string, string]> = [
  ['hexadecimal', '0x10'],
  ['octal', '0o17'],
  ['binary', '0b11'],
  ['leading whitespace', ' 5'],
  ['trailing newline', '5\n'],
  ['leading zero', '05'],
  ['plus sign', '+5'],
  ['minus sign', '-5'],
  ['exponent', '1e3'],
  ['fraction', '5.0'],
  ['the field order itself', BN254_FIELD_ORDER.toString()],
  ['78 digits', '1'.repeat(78)],
];

describe('field elements must be canonical decimal strings', () => {
  for (const [field, set] of FIELDS) {
    for (const [label, value] of NON_CANONICAL) {
      it(`${field}: ${label} → invalid_bundle`, () => {
        const b = makeBundle();
        set(b, value);
        expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('invalid_bundle');
      });
    }
    it(`${field}: "0" and the largest field element are accepted`, () => {
      for (const value of ['0', (BN254_FIELD_ORDER - 1n).toString()]) {
        const b = makeBundle();
        set(b, value);
        expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('accepted');
      }
    });
  }
});

describe('delegation leaf fields', () => {
  function withLeaf(leaf: Json): string {
    const b = makeBundle();
    b.delegation = [{ envelope: makeEnvelope('Delegation'), leaf }];
    return JSON.stringify(b);
  }
  const LEAF = { delegatee_scope: '1', delegatee_commitment: '999', delegatee_expiry: EXPIRY };

  it('accepts a canonical leaf', () => {
    expect(codeOf(() => parseBundle(withLeaf(LEAF)))).toBe('accepted');
  });
  for (const key of ['delegatee_scope', 'delegatee_commitment'] as const) {
    for (const [label, value] of NON_CANONICAL) {
      it(`${key}: ${label} → delegation_invalid`, () => {
        expect(codeOf(() => parseBundle(withLeaf({ ...LEAF, [key]: value })))).toBe('delegation_invalid');
      });
    }
  }
  for (const [label, value] of [['a fraction', 1.5], ['zero', 0], ['negative', -1], ['above 2^53', 2 ** 60]] as const) {
    it(`delegatee_expiry: ${label} → delegation_invalid`, () => {
      expect(codeOf(() => parseBundle(withLeaf({ ...LEAF, delegatee_expiry: value })))).toBe('delegation_invalid');
    });
  }
});

describe('expiry must be an exact integer in the bundle text', () => {
  const text = JSON.stringify(makeBundle());
  /** Rewrite the n-th `"expiry":4102444800` (0 = credential, 1 = binding). */
  function rewrite(which: 0 | 1 | 'both', token: string): string {
    let n = 0;
    return text.replace(/"expiry":4102444800/g, (m) => {
      const hit = which === 'both' || which === n;
      n += 1;
      return hit ? `"expiry":${token}` : m;
    });
  }

  it('fixture sanity: two expiry members, and rewrite() hits the one it names', () => {
    expect(text.match(/"expiry":4102444800/g)).toHaveLength(2);
    const credentialOnly = JSON.parse(rewrite(0, '7'));
    expect([credentialOnly.agent.credential.expiry, credentialOnly.binding.expiry]).toEqual([7, EXPIRY]);
    const bindingOnly = JSON.parse(rewrite(1, '7'));
    expect([bindingOnly.agent.credential.expiry, bindingOnly.binding.expiry]).toEqual([EXPIRY, 7]);
  });

  for (const [label, which] of [['agent.credential.expiry', 0], ['binding.expiry', 1], ['both', 'both']] as const) {
    it(`${label}: a fraction that JSON.parse rounds away → invalid_bundle`, () => {
      const t = rewrite(which, `${EXPIRY}.0000000001`);
      // JSON.parse rounds the rewritten member(s) back to the integer: that
      // rounded value is what the lenient reader saw.
      expect(t.split('.0000000001')).toHaveLength(which === 'both' ? 3 : 2);
      const rounded = JSON.parse(t);
      expect(rounded.agent.credential.expiry).toBe(EXPIRY);
      expect(rounded.binding.expiry).toBe(EXPIRY);
      expect(codeOf(() => parseBundle(t))).toBe('invalid_bundle');
    });
    it(`${label}: same in the base64url form`, () => {
      expect(codeOf(() => parseBundle(b64url(rewrite(which, `${EXPIRY}.0000000001`))))).toBe('invalid_bundle');
    });
  }

  it('other spellings of the same integer are accepted', () => {
    for (const token of [`${EXPIRY}.0`, '41024448e2', '41024448000e-1']) {
      expect(codeOf(() => parseBundle(rewrite('both', token)))).toBe('accepted');
    }
  });

  it('a repeated expiry member whose FIRST occurrence is fractional → invalid_bundle', () => {
    const t = text.replace(/"capabilities":/, `"expiry":${EXPIRY}.5,"capabilities":`);
    expect(JSON.parse(t).binding.expiry).toBe(EXPIRY); // last occurrence wins in JSON.parse
    expect(codeOf(() => parseBundle(t))).toBe('invalid_bundle');
  });

  it('a fractional number elsewhere in the bundle does not cause a denial', () => {
    const b = makeBundle();
    b.metadata = { score: 0.25, nested: { expiry: 1.5 } };
    expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('accepted');
  });

  it('an unsupported bvp version still reports unsupported_version', () => {
    const t = rewrite('both', `${EXPIRY}.5`).replace('"bvp":1', '"bvp":2');
    expect(codeOf(() => parseBundle(t))).toBe('unsupported_version');
  });
});

describe('the base64url form must be strict UTF-8', () => {
  it('fixture sanity: a clean base64url bundle is accepted', () => {
    expect(codeOf(() => parseBundle(b64url(JSON.stringify(makeBundle()))))).toBe('accepted');
  });

  it('an invalid byte inside a string value → invalid_bundle', () => {
    const bytes = Buffer.from(JSON.stringify(makeBundle()), 'utf8');
    const at = bytes.indexOf(Buffer.from('agent-1'));
    bytes[at] = 0xff;
    // A lossy decode turns the byte into U+FFFD and the result still parses.
    expect(() => JSON.parse(bytes.toString('utf8'))).not.toThrow();
    expect(codeOf(() => parseBundle(b64url(bytes)))).toBe('invalid_bundle');
  });

  it('a byte order mark → invalid_bundle', () => {
    const bytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(makeBundle()))]);
    expect(codeOf(() => parseBundle(b64url(bytes)))).toBe('invalid_bundle');
  });
});

describe('worker mode reads stdin as strict UTF-8 (spawns the built CLI)', () => {
  const CLI = path.resolve(__dirname, '../../dist/main.js');
  /** Run the internal worker directly and return what it wrote to fd 1 and fd 3. */
  function runWorker(input: Buffer): { stdout: string; fd3: string; status: number | null } {
    const res = spawnSync(process.execPath, [CLI, 'verify', '--__verify-worker', '--nonce-mode', 'host'], {
      input,
      stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
      timeout: 60_000,
    });
    return {
      stdout: (res.output[1] as Buffer).toString('utf8'),
      fd3: (res.output[3] as Buffer).toString('utf8'),
      status: res.status,
    };
  }

  it('invalid UTF-8 → malformed_input on fd 3, nothing on stdout', () => {
    const input = Buffer.concat([Buffer.from('{"version":1,"hello":"'), Buffer.from([0xff]), Buffer.from('"}')]);
    expect(() => JSON.parse(input.toString('utf8'))).not.toThrow(); // the lossy decode parses
    const { stdout, fd3, status } = runWorker(input);
    expect(status).toBe(0);
    expect(stdout).toBe('');
    expect(JSON.parse(fd3)).toMatchObject({ verdict: 'deny', code: 'malformed_input' });
    expect(JSON.parse(fd3).message).toBe('worker: request stdin is not valid JSON');
  });

  it('control: the same request with a valid byte gets past the stdin check', () => {
    const { fd3 } = runWorker(Buffer.from('{"version":1,"hello":"x"}'));
    const verdict = JSON.parse(fd3);
    expect(verdict.verdict).toBe('deny');
    expect(verdict.message).not.toBe('worker: request stdin is not valid JSON');
  });
});

describe('the strict readers are one implementation in three packages', () => {
  const root = path.resolve(__dirname, '../../../..');
  const read = (rel: string): string =>
    fs.readFileSync(path.join(root, rel), 'utf8').replace(/^import \{ BN254_FIELD_ORDER \} from '[^']+';$/m, 'IMPORT');

  it('cli and hosted-verify copies match @bolyra/mpp apart from the import line', () => {
    const reference = read('integrations/mpp-payments/src/strict.ts');
    expect(reference).toContain('IMPORT');
    expect(read('integrations/cli/src/verify/strict.ts')).toBe(reference);
    expect(read('integrations/hosted-verify/src/verify/strict.ts')).toBe(reference);
  });
});
