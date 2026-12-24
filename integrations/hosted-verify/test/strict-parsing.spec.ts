/**
 * Strict parsing for the hosted verifier: canonical decimal field elements,
 * exact integer expiries, and strict UTF-8 for the bundle's base64url form and
 * for request bodies. The field-element and expiry readers are the ones
 * `@bolyra/mpp` 0.8.1 introduced; `integrations/cli/test/verify/strict-parsing.test.ts`
 * pins the three copies together. Each package applies them at its own boundaries.
 */
import { describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';

import { BN254_FIELD_ORDER } from '@bolyra/sdk/dist/identity.js';
import { parseRegistration } from '../src/routes/credentials';
import { parseBundle } from '../src/verify/bundle';
import { isVerifyDenial } from '../src/verify/verdict';
import { BASE, CREDENTIALS, TOKENS, fixtureRegistration } from './helpers';

import allowAgentOnly from '../../cli/test/fixtures/verify/allow-agent-only/request.json';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = Record<string, any>;

const FIXTURE_TEXT = allowAgentOnly.bundle;
const fixtureBundle = (): Json => JSON.parse(FIXTURE_TEXT) as Json;
const EXPIRY: number = fixtureBundle().binding.expiry;

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    if (isVerifyDenial(err)) return err.code;
    throw err;
  }
  return 'accepted';
}

function b64url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

const FIELDS: Array<[string, (b: Json, v: unknown) => void]> = [
  ['agent.credential.model_hash', (b, v) => { b.agent.credential.model_hash = v; }],
  ['agent.credential.operator_pubkey.x', (b, v) => { b.agent.credential.operator_pubkey.x = v; }],
  ['agent.credential.operator_pubkey.y', (b, v) => { b.agent.credential.operator_pubkey.y = v; }],
  ['agent.credential.permission_bitmask', (b, v) => { b.agent.credential.permission_bitmask = v; }],
  ['sig.R8.x', (b, v) => { b.sig.R8.x = v; }],
  ['sig.R8.y', (b, v) => { b.sig.R8.y = v; }],
  ['sig.S', (b, v) => { b.sig.S = v; }],
];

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

describe('fixture sanity', () => {
  it('the unmodified conformance bundle parses, raw and base64url', () => {
    expect(codeOf(() => parseBundle(FIXTURE_TEXT))).toBe('accepted');
    expect(codeOf(() => parseBundle(b64url(utf8(FIXTURE_TEXT))))).toBe('accepted');
  });
});

describe('field elements must be canonical decimal strings', () => {
  for (const [field, set] of FIELDS) {
    for (const [label, value] of NON_CANONICAL) {
      it(`${field}: ${label} → invalid_bundle`, () => {
        const b = fixtureBundle();
        set(b, value);
        expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('invalid_bundle');
      });
    }
    it(`${field}: "0" and the largest field element are accepted`, () => {
      for (const value of ['0', (BN254_FIELD_ORDER - 1n).toString()]) {
        const b = fixtureBundle();
        set(b, value);
        expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('accepted');
      }
    });
  }
});

describe('expiry must be an exact integer in the bundle text', () => {
  const text = JSON.stringify(fixtureBundle());
  const member = `"expiry":${EXPIRY}`;
  function rewrite(which: 0 | 1 | 'both', token: string): string {
    let n = 0;
    return text.split(member).reduce((acc, part, i) => {
      if (i === 0) return part;
      const hit = which === 'both' || which === n;
      n += 1;
      return `${acc}"expiry":${hit ? token : EXPIRY}${part}`;
    }, '');
  }

  it('fixture sanity: two expiry members, credential first', () => {
    expect(text.split(member)).toHaveLength(3);
    expect(text.indexOf('"credential"')).toBeLessThan(text.indexOf('"binding"'));
    const credentialOnly = JSON.parse(rewrite(0, '7')) as Json;
    expect([credentialOnly.agent.credential.expiry, credentialOnly.binding.expiry]).toEqual([7, EXPIRY]);
    const bindingOnly = JSON.parse(rewrite(1, '7')) as Json;
    expect([bindingOnly.agent.credential.expiry, bindingOnly.binding.expiry]).toEqual([EXPIRY, 7]);
  });

  for (const [label, which] of [['agent.credential.expiry', 0], ['binding.expiry', 1], ['both', 'both']] as const) {
    it(`${label}: a fraction that JSON.parse rounds away → invalid_bundle`, () => {
      const t = rewrite(which, `${EXPIRY}.0000000001`);
      // JSON.parse rounds the rewritten member(s) back to the integer.
      expect(t.split('.0000000001')).toHaveLength(which === 'both' ? 3 : 2);
      const rounded = JSON.parse(t) as Json;
      expect(rounded.agent.credential.expiry).toBe(EXPIRY);
      expect(rounded.binding.expiry).toBe(EXPIRY);
      expect(codeOf(() => parseBundle(t))).toBe('invalid_bundle');
    });
    it(`${label}: same in the base64url form`, () => {
      expect(codeOf(() => parseBundle(b64url(utf8(rewrite(which, `${EXPIRY}.0000000001`)))))).toBe('invalid_bundle');
    });
  }

  it('other spellings of the same integer are accepted', () => {
    for (const token of [`${EXPIRY}.0`, `${EXPIRY}0e-1`]) {
      expect(codeOf(() => parseBundle(rewrite('both', token)))).toBe('accepted');
    }
  });

  it('a repeated expiry member whose FIRST occurrence is fractional → invalid_bundle', () => {
    const t = text.replace('"capabilities":', `"expiry":${EXPIRY}.5,"capabilities":`);
    expect(t).not.toBe(text);
    expect((JSON.parse(t) as Json).binding.expiry).toBe(EXPIRY);
    expect(codeOf(() => parseBundle(t))).toBe('invalid_bundle');
  });

  it('a fractional number elsewhere in the bundle does not cause a denial', () => {
    const b = fixtureBundle();
    b.metadata = { score: 0.25, nested: { expiry: 1.5 } };
    expect(codeOf(() => parseBundle(JSON.stringify(b)))).toBe('accepted');
  });

  it('an unsupported bvp version still reports unsupported_version', () => {
    const t = rewrite('both', `${EXPIRY}.5`).replace('"bvp":1', '"bvp":2');
    expect(t).toContain('"bvp":2');
    expect(codeOf(() => parseBundle(t))).toBe('unsupported_version');
  });
});

describe('the base64url form must be strict UTF-8', () => {
  it('an invalid byte inside a string value → invalid_bundle', () => {
    const b = fixtureBundle();
    b.binding.agent_name = 'Zagent';
    const bytes = utf8(JSON.stringify(b));
    const at = new TextDecoder().decode(bytes).indexOf('Zagent');
    bytes[at] = 0xff;
    expect(() => JSON.parse(new TextDecoder().decode(bytes))).not.toThrow(); // the lossy decode still parses
    expect(codeOf(() => parseBundle(b64url(bytes)))).toBe('invalid_bundle');
  });

  it('a byte order mark → invalid_bundle', () => {
    const body = utf8(FIXTURE_TEXT);
    const bytes = new Uint8Array(body.length + 3);
    bytes.set([0xef, 0xbb, 0xbf]);
    bytes.set(body, 3);
    expect(codeOf(() => parseBundle(b64url(bytes)))).toBe('invalid_bundle');
  });
});

describe('request bodies must be strict UTF-8', () => {
  /** A syntactically valid JSON body with one invalid byte inside a string. */
  function bodyWithBadByte(value: unknown): Uint8Array {
    const bytes = utf8(JSON.stringify({ ...(value as object), zz_pad: 'Zpad' }));
    const at = new TextDecoder().decode(bytes).indexOf('Zpad');
    bytes[at] = 0xff;
    return bytes;
  }

  it('/v1/verify: invalid UTF-8 → deny malformed_input', async () => {
    const res = await SELF.fetch(`${BASE}/v1/verify`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.A.verifier}`, 'content-type': 'application/json' },
      body: bodyWithBadByte(allowAgentOnly),
    });
    const v = (await res.json()) as { verdict: string; code: string; message: string };
    expect(v.verdict).toBe('deny');
    expect(v.code).toBe('malformed_input');
    expect(v.message).toBe('request body is not valid UTF-8');
  });

  it('/v1/verify: a byte order mark → deny malformed_input', async () => {
    const body = utf8(JSON.stringify(allowAgentOnly));
    const bytes = new Uint8Array(body.length + 3);
    bytes.set([0xef, 0xbb, 0xbf]);
    bytes.set(body, 3);
    const res = await SELF.fetch(`${BASE}/v1/verify`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.A.verifier}`, 'content-type': 'application/json' },
      body: bytes,
    });
    const v = (await res.json()) as { verdict: string; code: string };
    expect(v).toMatchObject({ verdict: 'deny', code: 'malformed_input' });
  });

  it('/v1/credentials: invalid UTF-8 → 400 malformed_input', async () => {
    const res = await SELF.fetch(CREDENTIALS, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.A.admin}`, 'content-type': 'application/json' },
      body: bodyWithBadByte(fixtureRegistration(allowAgentOnly)),
    });
    expect(res.status).toBe(400);
    const e = (await res.json()) as { error: string; message: string };
    expect(e.error).toBe('malformed_input');
    expect(e.message).toBe('request body is not valid UTF-8');
  });
});

describe('registration judges binding.expiry on the body text', () => {
  const text = JSON.stringify(fixtureRegistration(allowAgentOnly));
  const post = (body: string): Promise<Response> =>
    SELF.fetch(CREDENTIALS, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.A.admin}`, 'content-type': 'application/json' },
      body,
    });

  it('a fraction that JSON.parse rounds away → 400 malformed_input', async () => {
    const t = text.replace(`"expiry":${EXPIRY}`, `"expiry":${EXPIRY}.0000000001`);
    expect(t).not.toBe(text);
    expect((JSON.parse(t) as Json).binding.expiry).toBe(EXPIRY);
    const res = await post(t);
    expect(res.status).toBe(400);
    const e = (await res.json()) as { error: string; message: string };
    expect(e.error).toBe('malformed_input');
    expect(e.message).toBe('binding: expiry must be an exact integer');
  });

  it('another spelling of the same integer is not refused for its expiry', async () => {
    const t = text.replace(`"expiry":${EXPIRY}`, `"expiry":${EXPIRY}.0`);
    const res = await post(t);
    const e = (await res.clone().json()) as { message?: string };
    expect(e.message).not.toBe('binding: expiry must be an exact integer');
    expect([200, 201]).toContain(res.status);
  });
});

describe('delegation leaf fields', () => {
  const envelope = (): Json => ({ ...fixtureBundle().agent.envelope, circuit: { ...fixtureBundle().agent.envelope.circuit, name: 'Delegation' } });
  const LEAF = { delegatee_scope: '1', delegatee_commitment: '999', delegatee_expiry: EXPIRY };
  function withLeaf(leaf: Json): string {
    const b = fixtureBundle();
    b.delegation = [{ envelope: envelope(), leaf }];
    return JSON.stringify(b);
  }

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

describe('registration takes canonical field elements only', () => {
  const REG_FIELDS: Array<[string, (r: Json, v: unknown) => void]> = [
    ['signature.R8.x', (r, v) => { r.signature.R8.x = v; }],
    ['signature.R8.y', (r, v) => { r.signature.R8.y = v; }],
    ['signature.S', (r, v) => { r.signature.S = v; }],
    ['operator_pubkey.x', (r, v) => { r.operator_pubkey.x = v; }],
    ['operator_pubkey.y', (r, v) => { r.operator_pubkey.y = v; }],
  ];

  it('fixture sanity: the unmodified registration parses', () => {
    expect(parseRegistration(fixtureRegistration(allowAgentOnly)).ok).toBe(true);
  });

  for (const [field, set] of REG_FIELDS) {
    for (const [label, value] of NON_CANONICAL) {
      it(`${field}: ${label} is refused`, () => {
        const r = structuredClone(fixtureRegistration(allowAgentOnly)) as unknown as Json;
        set(r, value);
        expect(parseRegistration(r).ok).toBe(false);
      });
    }
  }
});
