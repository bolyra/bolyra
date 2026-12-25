import { signReceipt, verifyReceipt, hashPayload } from '../src/sign';
import { createAuthReceipt } from '../src/receipt';
import type { AuthReceiptInput, ReceiptPayload, ReceiptSignerConfig } from '../src/types';

const TEST_PRIVATE_KEY = '0x' + '01'.repeat(32); // 0x0101...01

const TEST_CONFIG: ReceiptSignerConfig = {
  issuer: 'test-server',
  keyId: 'key-1',
  privateKey: TEST_PRIVATE_KEY,
};

function makeInput(): AuthReceiptInput {
  return {
    rootDid: 'did:bolyra:root123',
    actingDid: 'did:bolyra:agent456',
    credentialCommitment: '0xabc',
    effectiveCommitment: '0xdef',
    allowed: true,
    score: 95,
    permissionBitmask: '255',
    chainDepth: 0,
    humanProof: { proof: { pi_a: [1, 2], pi_b: [[3, 4], [5, 6]], pi_c: [7, 8] } },
    agentProof: { proof: { pi_a: [9, 10], pi_b: [[11, 12], [13, 14]], pi_c: [15, 16] } },
    humanPublicSignals: ['111', '222'],
    agentPublicSignals: ['333', '444'],
    bundleVersion: 1,
    nonce: '12345',
  };
}

function makePayload(): ReceiptPayload {
  return createAuthReceipt(makeInput(), { issuer: TEST_CONFIG.issuer, keyId: TEST_CONFIG.keyId });
}

// Signatures are deterministic (RFC 6979, low-S). These were produced by 0.12.1 and must not change:
// a different secp256k1 implementation has to give the same bytes, signer address and recovery id.
describe('signature bytes are stable across releases', () => {
  const payload = {
    v: 1,
    kind: 'golden',
    n: 1,
    text: 'byte-identical signatures across the secp256k1 dependency swap',
  } as unknown as ReceiptPayload;
  const payloadHash = '0x24dc61af687c721c8c2df86155e87f689dd84366cb8af790c8486e709f150adf';

  it.each([
    [
      '01',
      '0x6f9ef2f8deaf0740d380b79a0e5a14b1a3f3b7994548dcd01b53ef87917e9ac5253566aa3931af0fe7f88876e7ba55aef134908e3ebc18893fca315d82fba47a1b',
      '0x1a642f0e3c3af545e7acbd38b07251b3990914f1',
    ],
    [
      '7f',
      '0x5616cb61ca8bad3180777889b8c9c89b214acc5ff3ffd997dd924fc31da3fcf552f0ec86b55e8ec0fc8ace1c6f1d2e40a622bbefaeed85418c51184a6c3def401c',
      '0xa1d79dfa76e98d5e8a776114d9524c4b6e888daa',
    ],
    [
      'a3',
      '0x5d19160a366d9eba9c0e49829232bb745be67199782e2aa1669744bfddc712693c26685223ed1fb108a96a7e4c147ba4980e62587b6acccc1e2b8693cc3760681b',
      '0x9ff94f0c8ab9727cdf75b9781bb3c822dd51b4bd',
    ],
  ])('key byte %s', (byte, signature, signer) => {
    const receipt = signReceipt(payload, { issuer: 'golden.invalid', keyId: 'k', privateKey: '0x' + byte.repeat(32) });

    expect(receipt.signature.value).toBe(signature);
    expect(receipt.signature.signer).toBe(signer);
    expect(receipt.signature.payloadHash).toBe(payloadHash);
    expect(verifyReceipt(receipt, signer)).toBe(true);
  });
});

describe('signReceipt + verifyReceipt', () => {
  it('sign + verify round-trip passes', () => {
    const payload = makePayload();
    const receipt = signReceipt(payload, TEST_CONFIG);

    expect(receipt.id).toBeDefined();
    expect(receipt.signature.alg).toBe('ES256K');
    expect(receipt.signature.signer).toMatch(/^0x[0-9a-f]{40}$/);
    expect(receipt.signature.payloadHash).toMatch(/^0x[0-9a-f]{64}$/);
    // 65 bytes = 130 hex chars + 0x prefix
    expect(receipt.signature.value).toMatch(/^0x[0-9a-f]{130}$/);

    expect(verifyReceipt(receipt)).toBe(true);
    expect(verifyReceipt(receipt, receipt.signature.signer)).toBe(true);
  });

  it('verify with wrong expectedSigner returns false', () => {
    const payload = makePayload();
    const receipt = signReceipt(payload, TEST_CONFIG);
    const wrongSigner = '0x' + '00'.repeat(20);

    expect(verifyReceipt(receipt, wrongSigner)).toBe(false);
  });

  it('verify with tampered payload returns false', () => {
    const payload = makePayload();
    const receipt = signReceipt(payload, TEST_CONFIG);

    // Tamper with the payload
    receipt.payload.decision.score = 0;

    expect(verifyReceipt(receipt)).toBe(false);
  });

  it('receipt ID is first 16 hex chars of payload hash', () => {
    const payload = makePayload();
    const receipt = signReceipt(payload, TEST_CONFIG);

    // id = '0x' + payloadHash.slice(2, 18)
    expect(receipt.id).toBe('0x' + receipt.signature.payloadHash.slice(2, 18));
    // 0x + 16 hex chars = 18 chars total
    expect(receipt.id).toHaveLength(18);
  });

  it('receipt ID is deterministic (same input -> same ID)', () => {
    const payload = makePayload();
    const receipt1 = signReceipt(payload, TEST_CONFIG);
    const receipt2 = signReceipt(payload, TEST_CONFIG);

    expect(receipt1.id).toBe(receipt2.id);
    expect(receipt1.signature.payloadHash).toBe(receipt2.signature.payloadHash);
  });
});

describe('hashPayload', () => {
  it('returns keccak256 hex of canonical JSON payload', () => {
    const payload = makePayload();
    const hash = hashPayload(payload);

    expect(hash).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it('matches payloadHash from signReceipt', () => {
    const payload = makePayload();
    const hash = hashPayload(payload);
    const receipt = signReceipt(payload, TEST_CONFIG);

    expect(hash).toBe(receipt.signature.payloadHash);
  });
});
