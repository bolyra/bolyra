/**
 * Strict reading of three inputs (EVC v1 §4.1, §4.4, §5.2):
 *   1. a command verifier's stdout: strict UTF-8, exactly one JSON object,
 *      nothing around it but one optional trailing newline;
 *   2. the two bundle expiry numbers: written as exact integers, never rounded;
 *   3. field elements: canonical decimal strings below the field order.
 */

import { BN254_FIELD_ORDER } from '@bolyra/sdk';
import { parseBundle, peekBundle } from '../src/bundle';
import { forEachShallowNumberToken, isExactSafeIntegerToken } from '../src/strict';
import { verifyClassical } from '../src/classical';
import { callUrlVerifier, runCommandVerifier } from '../src/evc';
import type { VerifierRequest } from '../src/types';
import { EXPIRY, NOW_UNIX, fixtureRequestContext, makeBundle, operatorKey } from './helpers';

const HOST_REQUEST: VerifierRequest = {
  version: 1,
  bundle: 'e30',
  request: {
    agent_name: 'a',
    project_key: 'p',
    program: 'mpp',
    model: 'm',
    granted_capabilities: ['mpp:financial:small'],
  },
  now_unix: NOW_UNIX,
};

/** Run a verifier that writes exactly these bytes (given as hex) to stdout. */
function verifierWriting(bytes: Buffer) {
  return runCommandVerifier(
    {
      command: process.execPath,
      args: ['-e', `process.stdout.write(Buffer.from('${bytes.toString('hex')}','hex'));`],
    },
    HOST_REQUEST,
  );
}

const ALLOW = Buffer.from('{"verdict":"allow"}', 'utf8');
const INTERNAL = { verdict: 'deny', code: 'internal_error' };

describe('runCommandVerifier reads stdout strictly (§5.2)', () => {
  test('accepts the object alone', async () => {
    expect(await verifierWriting(ALLOW)).toEqual({ verdict: 'allow' });
  });

  test('accepts one trailing newline', async () => {
    expect(await verifierWriting(Buffer.concat([ALLOW, Buffer.from('\n')]))).toEqual({
      verdict: 'allow',
    });
  });

  test.each([
    ['two trailing newlines', Buffer.concat([ALLOW, Buffer.from('\n\n')])],
    ['a trailing space', Buffer.concat([ALLOW, Buffer.from(' ')])],
    ['a trailing CRLF', Buffer.concat([ALLOW, Buffer.from('\r\n')])],
    ['a leading newline', Buffer.concat([Buffer.from('\n'), ALLOW])],
    ['a leading space', Buffer.concat([Buffer.from(' '), ALLOW])],
    ['a trailing no-break space', Buffer.concat([ALLOW, Buffer.from(' ', 'utf8')])],
    ['a trailing line separator', Buffer.concat([ALLOW, Buffer.from(' ', 'utf8')])],
    ['a leading byte order mark', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), ALLOW])],
    ['a trailing byte order mark', Buffer.concat([ALLOW, Buffer.from([0xef, 0xbb, 0xbf])])],
    ['a trailing invalid byte', Buffer.concat([ALLOW, Buffer.from([0xff])])],
    [
      'invalid UTF-8 inside a string',
      Buffer.concat([
        Buffer.from('{"verdict":"deny","code":"expired","message":"', 'utf8'),
        Buffer.from([0xc3, 0x28]),
        Buffer.from('"}', 'utf8'),
      ]),
    ],
    ['a second object', Buffer.concat([ALLOW, ALLOW])],
    ['only a newline', Buffer.from('\n')],
    ['nothing', Buffer.alloc(0)],
  ])('fails closed on %s', async (_name, bytes) => {
    expect(await verifierWriting(bytes)).toMatchObject(INTERNAL);
  });
});

describe('callUrlVerifier decodes the body strictly', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function respondWith(bytes: Buffer) {
    globalThis.fetch = (async () => new Response(new Uint8Array(bytes), { status: 200 })) as typeof fetch;
    return callUrlVerifier({ url: 'https://verifier.example' }, HOST_REQUEST);
  }

  test('accepts a valid body', async () => {
    expect(await respondWith(ALLOW)).toEqual({ verdict: 'allow' });
  });

  test('fails closed on invalid UTF-8 in the body', async () => {
    const body = Buffer.concat([
      Buffer.from('{"verdict":"deny","code":"expired","message":"', 'utf8'),
      Buffer.from([0xc3, 0x28]),
      Buffer.from('"}', 'utf8'),
    ]);
    expect(await respondWith(body)).toMatchObject(INTERNAL);
  });

  test('still accepts JSON whitespace around the body', async () => {
    const body = Buffer.concat([Buffer.from(' \r\n\t'), ALLOW, Buffer.from('\r\n\n ')]);
    expect(await respondWith(body)).toEqual({ verdict: 'allow' });
  });

  test('fails closed on a byte order mark', async () => {
    expect(await respondWith(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), ALLOW]))).toMatchObject(
      INTERNAL,
    );
  });
});

function classicalRequest(bundle: string): VerifierRequest {
  return {
    version: 1,
    bundle,
    request: fixtureRequestContext() as VerifierRequest['request'],
    now_unix: NOW_UNIX,
  };
}

/** Rewrite the two expiry numbers in a minted bundle's JSON text. */
function withExpiryText(bundle: string, where: 'binding' | 'credential' | 'both', text: string) {
  const token = String(EXPIRY);
  const parts = bundle.split(`"expiry":${token}`);
  if (parts.length !== 3) throw new Error('fixture does not carry exactly two expiry numbers');
  // JSON.stringify keeps insertion order: agent.credential comes before binding.
  const credential = where === 'binding' ? token : text;
  const binding = where === 'credential' ? token : text;
  return `${parts[0]}"expiry":${credential}${parts[1]}"expiry":${binding}${parts[2]}`;
}

describe('bundle expiry is read exactly (§4.1)', () => {
  test('the fixture rewrite leaves an untouched bundle valid', async () => {
    const bundle = withExpiryText(await makeBundle(), 'both', String(EXPIRY));
    expect((await verifyClassical(classicalRequest(bundle), [await operatorKey()])).verdict).toBe('allow');
  });

  test.each([
    ['a fraction that rounds to the signed value', `${EXPIRY}.000000001`],
    ['a fraction below the next integer', `${EXPIRY - 1}.9999999999`],
    ['a long fraction', `${EXPIRY}.${'0'.repeat(400)}1`],
    ['a huge mantissa with a negative exponent', `${EXPIRY}${'0'.repeat(30)}1e-31`],
  ])('denies invalid_bundle for %s', async (_name, text) => {
    for (const where of ['binding', 'credential', 'both'] as const) {
      const bundle = withExpiryText(await makeBundle(), where, text);
      // Precondition: the lenient reader rounds this spelling to the signed
      // value in every place it was written, so only the source text differs.
      const lenient = JSON.parse(bundle);
      expect(lenient.binding.expiry).toBe(EXPIRY);
      expect(lenient.agent.credential.expiry).toBe(EXPIRY);
      expect(bundle).toContain(`"expiry":${text}`);
      const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
      expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
    }
  });

  test('the base64url form is checked the same way', async () => {
    const json = withExpiryText(await makeBundle(), 'both', `${EXPIRY}.000000001`);
    const bundle = Buffer.from(json, 'utf8').toString('base64url');
    const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
  });

  test.each([
    ['a zero fraction', `${EXPIRY}.0`],
    ['an exponent', `${EXPIRY / 100}e2`],
  ])('still accepts an exact integer written with %s', async (_name, text) => {
    const bundle = withExpiryText(await makeBundle(), 'both', text);
    const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test('a repeated expiry key cannot hide an inexact number', async () => {
    const bundle = (await makeBundle()).replace(
      `"expiry":${EXPIRY}}`,
      `"expiry":${EXPIRY}.000000001,"expiry":${EXPIRY}}`,
    );
    expect(bundle).toContain('.000000001');
    const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
  });

  test('a fractional number elsewhere in the bundle is not a reason to deny', async () => {
    const raw = JSON.parse(await makeBundle());
    raw.agent.envelope.metadata = { ...(raw.agent.envelope.metadata ?? {}), took_ms: 12.5 };
    const verdict = await verifyClassical(classicalRequest(JSON.stringify(raw)), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test('a string that looks like an inexact expiry is left alone', async () => {
    const raw = JSON.parse(await makeBundle());
    raw.agent.envelope.metadata = { note: `"expiry":${EXPIRY}.5 {"binding":{"expiry":1.5}}` };
    const verdict = await verifyClassical(classicalRequest(JSON.stringify(raw)), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test('deeply nested metadata does not crash the expiry check', async () => {
    const bundle = (await makeBundle()).replace(
      '"binding":',
      `"x":${'[{"a":'.repeat(2000)}1.5${'}]'.repeat(2000)},"binding":`,
    );
    expect(parseBundle(bundle).binding.expiry).toBe(EXPIRY);
    const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test('an exact integer with a very long exponent form is accepted', async () => {
    // Seven-digit exponents: an earlier draft refused any exponent that long.
    const text = `${EXPIRY}${'0'.repeat(1_000_000)}e-1000000`;
    expect(isExactSafeIntegerToken(text)).toBe(true);
    expect(isExactSafeIntegerToken(`0.${'0'.repeat(999_990)}${EXPIRY}e1000000`)).toBe(true);
    // One zero short: the last mantissa digit lands after the decimal point.
    expect(isExactSafeIntegerToken(`${EXPIRY}1${'0'.repeat(999_999)}e-1000000`)).toBe(false);
    // One place only, so the bundle stays under the 1 MiB request bound.
    const bundle = withExpiryText(await makeBundle(), 'binding', text);
    expect(Buffer.byteLength(bundle)).toBeLessThan(1024 * 1024);
    const verdict = await verifyClassical(classicalRequest(bundle), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test.each([
    ['1', true], ['0', true], ['-0', true], ['0.000', true], ['0e999999999999999999999', true],
    ['1.0', true], ['10e-1', true], ['1.5e1', true], ['9007199254740991', true],
    ['9007199254740991.0e0', true], ['-9007199254740991', true], ['900719925474099.1e1', true],
    ['9007199254740992', false], ['1e16', false], ['1e999999999999999999999', false],
    ['1.5', false], ['1e-1', false], ['1e-999999999999999999999', false], ['15e-1', false],
    ['0.1', false], ['1e-0000000000000000000001', false], ['1e+0000000000000000000002', true],
  ])('isExactSafeIntegerToken(%s) is %s', (token, expected) => {
    expect(isExactSafeIntegerToken(token)).toBe(expected);
    // Cross-check against the double wherever the double is itself exact.
    if (expected) expect(Number.isSafeInteger(Number(token))).toBe(true);
  });

  test('another bundle version is reported as unsupported, not judged by v1 expiry rules', async () => {
    const v1 = withExpiryText(await makeBundle(), 'both', `${EXPIRY}.000000001`);
    const v2 = v1.replace('"bvp":1', '"bvp":2');
    expect(JSON.parse(v2).bvp).toBe(2);
    const verdict = await verifyClassical(classicalRequest(v2), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'unsupported_version' });
    // The peek used to build the verifier request still works for it.
    expect(peekBundle(v2).agent_name).toBeDefined();
  });

  test('the scanner reports only shallow, array-free numbers, with their paths', () => {
    const text = JSON.stringify({
      a: 1,
      'k"\\': { expiry: 2, '': 3, deep: { n: 4, deeper: { n: 5 } } },
      list: [6, { n: 7 }],
      s: '8 {"n":9}',
      b: { list: [{ n: 10 }], n: -1.5e3 },
      a2: { n: 11 },
    }).replace('"a2":{"n":11}', '"a2":{"n":11,"n":12}');
    const seen: Array<[string[], string]> = [];
    forEachShallowNumberToken(text, 3, (path, token) => seen.push([[...path], token]));
    expect(seen).toEqual([
      [['a'], '1'],
      [['k"\\', 'expiry'], '2'],
      [['k"\\', ''], '3'],
      [['k"\\', 'deep', 'n'], '4'],
      [['b', 'n'], '-1500'],
      [['a2', 'n'], '11'],
      [['a2', 'n'], '12'],
    ]);
  });

  test('numbers under deep or array metadata cause no callbacks', () => {
    const nested = `${'{"k":'.repeat(400)}[${'1.5,'.repeat(40000)}1.5]${'}'.repeat(400)}`;
    const wide = `{${Array.from({ length: 40000 }, (_, n) => `"n${n}":1.5`).join(',')}}`;
    let calls = 0;
    forEachShallowNumberToken(`{"x":${nested},"y":{"z":{"w":${wide}}},"e":1}`, 3, () => { calls += 1; });
    expect(calls).toBe(1);
  });

  test('a long run of zeros before a non-zero digit is judged in linear time', async () => {
    const text = `${EXPIRY}.${'0'.repeat(1_000_000)}1`;
    const bundle = withExpiryText(await makeBundle(), 'both', text);
    const started = process.hrtime.bigint();
    expect(() => peekBundle(bundle)).toThrow(expect.objectContaining({ name: 'VerifyDenial' }));
    // The earlier quadratic form needed minutes for this input.
    expect(Number(process.hrtime.bigint() - started) / 1e6).toBeLessThan(2000);
  });

  test('many numbers under deep metadata are walked in linear time', async () => {
    const depth = 400;
    const nested = `${'{"k":'.repeat(depth)}[${'1.5,'.repeat(40000)}1.5]${'}'.repeat(depth)}`;
    const wide = `{${Array.from({ length: 40000 }, (_, n) => `"n${n}":1.5`).join(',')}}`;
    const bundle = (await makeBundle()).replace('"binding":', `"x":${nested},"y":{"z":{"w":${wide}}},"binding":`);
    const started = process.hrtime.bigint();
    expect(peekBundle(bundle).agent_name).toBeDefined();
    expect(Number(process.hrtime.bigint() - started) / 1e6).toBeLessThan(2000);
  });
});

type Mutable = {
  agent: {
    credential: { model_hash: string; permission_bitmask: string; operator_pubkey: { x: string; y: string } };
  };
  sig: { R8: { x: string; y: string }; S: string };
};

const FIELDS: Array<[string, (b: Mutable) => string, (b: Mutable, v: string) => void]> = [
  ['sig.S', (b) => b.sig.S, (b, v) => { b.sig.S = v; }],
  ['sig.R8.x', (b) => b.sig.R8.x, (b, v) => { b.sig.R8.x = v; }],
  ['sig.R8.y', (b) => b.sig.R8.y, (b, v) => { b.sig.R8.y = v; }],
  ['operator_pubkey.x', (b) => b.agent.credential.operator_pubkey.x, (b, v) => { b.agent.credential.operator_pubkey.x = v; }],
  ['operator_pubkey.y', (b) => b.agent.credential.operator_pubkey.y, (b, v) => { b.agent.credential.operator_pubkey.y = v; }],
  ['model_hash', (b) => b.agent.credential.model_hash, (b, v) => { b.agent.credential.model_hash = v; }],
  ['permission_bitmask', (b) => b.agent.credential.permission_bitmask, (b, v) => { b.agent.credential.permission_bitmask = v; }],
];

const SPELLINGS: Array<[string, (v: bigint) => string]> = [
  ['hexadecimal', (v) => '0x' + v.toString(16)],
  ['upper-case hexadecimal', (v) => '0X' + v.toString(16).toUpperCase()],
  ['octal', (v) => '0o' + v.toString(8)],
  ['binary', (v) => '0b' + v.toString(2)],
  ['a leading zero', (v) => '0' + v.toString()],
  ['a leading space', (v) => ' ' + v.toString()],
  ['a trailing newline', (v) => v.toString() + '\n'],
  ['a plus sign', (v) => '+' + v.toString()],
  ['the value plus the field order', (v) => (v + BN254_FIELD_ORDER).toString()],
];

describe('field elements are canonical decimal strings (§4.4)', () => {
  describe.each(FIELDS)('%s', (_field, get, set) => {
    test.each(SPELLINGS)('denies invalid_bundle for %s', async (_name, spell) => {
      const raw = JSON.parse(await makeBundle()) as Mutable;
      set(raw, spell(BigInt(get(raw))));
      const verdict = await verifyClassical(classicalRequest(JSON.stringify(raw)), [await operatorKey()]);
      expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
    });
  });

  test('an over-long digit string is refused', async () => {
    const raw = JSON.parse(await makeBundle()) as Mutable;
    raw.sig.S = '9'.repeat(100000);
    const verdict = await verifyClassical(classicalRequest(JSON.stringify(raw)), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
  });
});

describe('the base64url bundle form must be strict UTF-8', () => {
  const b64url = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString('base64url');

  /** The fixture bundle with one extra member whose string value is a single byte `7f`. */
  async function bundleBytesWithMarker(): Promise<{ bytes: Buffer; at: number }> {
    const raw = JSON.parse(await makeBundle()) as Record<string, unknown>;
    raw.note = '\u007f';
    const bytes = Buffer.from(JSON.stringify(raw), 'utf8');
    const at = bytes.indexOf(0x7f);
    expect(at).toBeGreaterThan(0);
    expect(bytes.indexOf(0x7f, at + 1)).toBe(-1);
    return { bytes, at };
  }

  test('fixture sanity: the clean base64url bundle is allowed', async () => {
    const { bytes } = await bundleBytesWithMarker();
    const verdict = await verifyClassical(classicalRequest(b64url(bytes)), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });

  test.each([
    ['a lone continuation byte', [0x80]],
    ['an invalid byte', [0xff]],
    ['a truncated two-byte sequence', [0xc3]],
    ['an overlong encoding', [0xc0, 0xaf]],
    ['an encoded surrogate', [0xed, 0xa0, 0x80]],
  ])('denies invalid_bundle for %s inside a string value', async (_name, bad) => {
    const { bytes, at } = await bundleBytesWithMarker();
    const corrupted = Buffer.concat([bytes.subarray(0, at), Buffer.from(bad), bytes.subarray(at + 1)]);
    // Precondition: a lossy decode replaces the bytes with U+FFFD and the
    // result is still a parseable bundle, so only a strict decode can refuse it.
    expect(() => JSON.parse(corrupted.toString('utf8'))).not.toThrow();
    expect(corrupted.toString('utf8')).toContain('�');
    const verdict = await verifyClassical(classicalRequest(b64url(corrupted)), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
    expect(() => peekBundle(b64url(corrupted))).toThrow(expect.objectContaining({ code: 'invalid_bundle' }));
  });

  test('a byte order mark is not stripped', async () => {
    const { bytes } = await bundleBytesWithMarker();
    const withBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), bytes]);
    const verdict = await verifyClassical(classicalRequest(b64url(withBom)), [await operatorKey()]);
    expect(verdict).toMatchObject({ verdict: 'deny', code: 'invalid_bundle' });
  });

  test('valid multi-byte text is still accepted', async () => {
    const raw = JSON.parse(await makeBundle()) as Record<string, unknown>;
    raw.note = 'é 漢 😀';
    const verdict = await verifyClassical(classicalRequest(b64url(JSON.stringify(raw))), [await operatorKey()]);
    expect(verdict.verdict).toBe('allow');
  });
});
