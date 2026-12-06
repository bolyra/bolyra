/**
 * Lazy-initialized crypto primitives.
 * circomlibjs requires async factory calls; we cache them on first use.
 */

let _poseidon: any = null;
let _eddsa: any = null;
let _babyJub: any = null;
let _F: any = null;

let _init: Promise<void> | null = null;

/**
 * Every caller awaits the same initialization. The primitives are assigned
 * together once all of them are built, so a call that arrives part-way
 * through cannot observe some of them set and others still null. A failed
 * initialization clears the shared promise, so the next call starts again.
 */
function ensureCrypto(): Promise<void> {
  if (_init === null) {
    const attempt: Promise<void> = (async () => {
      const circomlibjs = await import('circomlibjs');
      const poseidon = await circomlibjs.buildPoseidon();
      const eddsa = await circomlibjs.buildEddsa();
      const babyJub = await circomlibjs.buildBabyjub();
      _poseidon = poseidon;
      _eddsa = eddsa;
      _babyJub = babyJub;
      _F = poseidon.F;
    })().catch((err) => {
      if (_init === attempt) _init = null;
      throw err;
    });
    _init = attempt;
  }
  return _init;
}

/** Poseidon hash with 2 inputs. Returns a bigint. */
export async function poseidon2(a: bigint, b: bigint): Promise<bigint> {
  await ensureCrypto();
  const hash = _poseidon([a, b]);
  return _F.toObject(hash);
}

/** Poseidon hash with 3 inputs. Returns a bigint. */
export async function poseidon3(
  a: bigint,
  b: bigint,
  c: bigint,
): Promise<bigint> {
  await ensureCrypto();
  const hash = _poseidon([a, b, c]);
  return _F.toObject(hash);
}

/** Poseidon hash with 4 inputs. Returns a bigint. */
export async function poseidon4(
  a: bigint,
  b: bigint,
  c: bigint,
  d: bigint,
): Promise<bigint> {
  await ensureCrypto();
  const hash = _poseidon([a, b, c, d]);
  return _F.toObject(hash);
}

/** Poseidon hash with 5 inputs. Returns a bigint. */
export async function poseidon5(
  a: bigint,
  b: bigint,
  c: bigint,
  d: bigint,
  e: bigint,
): Promise<bigint> {
  await ensureCrypto();
  const hash = _poseidon([a, b, c, d, e]);
  return _F.toObject(hash);
}

/**
 * Derive EdDSA public key from a private key buffer (Baby Jubjub).
 * Uses eddsa.prv2pub which matches what EdDSAPoseidonVerifier expects:
 * hash the key, clamp bits per RFC 8032, then multiply base point.
 *
 * IMPORTANT: This is NOT the same as babyJub.mulPointEscalar(Base8, scalar).
 * The HumanUniqueness circuit uses BabyPbk (direct scalar multiply) for
 * the human identity. The AgentPolicy circuit uses EdDSAPoseidonVerifier
 * which expects prv2pub-derived keys. Use the right function for each.
 */
export async function derivePublicKey(
  secret: bigint | Buffer,
): Promise<{ x: bigint; y: bigint }> {
  await ensureCrypto();
  const key =
    typeof secret === 'bigint'
      ? Buffer.from(secret.toString(16).padStart(64, '0'), 'hex')
      : secret;
  // Use eddsa.prv2pub which matches EdDSAPoseidonVerifier's key derivation
  const pubKey = _eddsa.prv2pub(key);
  return {
    x: _F.toObject(pubKey[0]),
    y: _F.toObject(pubKey[1]),
  };
}

/**
 * Derive public key via direct scalar multiplication (Baby Jubjub).
 * Used by HumanUniqueness circuit's BabyPbk component.
 */
export async function derivePublicKeyScalar(
  secret: bigint,
): Promise<{ x: bigint; y: bigint }> {
  await ensureCrypto();
  const pubKey = _babyJub.mulPointEscalar(_babyJub.Base8, secret);
  return {
    x: _F.toObject(pubKey[0]),
    y: _F.toObject(pubKey[1]),
  };
}

/** Sign a message (field element) with EdDSA. */
export async function eddsaSign(
  privateKey: bigint | Buffer,
  message: bigint,
): Promise<{ R8: { x: bigint; y: bigint }; S: bigint }> {
  await ensureCrypto();
  const key =
    typeof privateKey === 'bigint'
      ? Buffer.from(privateKey.toString(16).padStart(64, '0'), 'hex')
      : privateKey;
  const msgFe = _F.e(message);
  const sig = _eddsa.signPoseidon(key, msgFe);
  return {
    R8: { x: _F.toObject(sig.R8[0]), y: _F.toObject(sig.R8[1]) },
    S: sig.S,
  };
}

/**
 * Verify an EdDSA-Poseidon signature (Baby Jubjub).
 *
 * Inverse of {@link eddsaSign}: reconstructs the circomlibjs signature object
 * `{ R8: [F.e(x), F.e(y)], S }` and public-key point `A = [F.e(x), F.e(y)]`
 * from their bigint field-element components, then calls
 * `eddsa.verifyPoseidon(msg, sig, A)` — matching circomlibjs's argument order
 * (message field element, signature, public-key point).
 *
 * Returns false (rather than throwing) for malformed or invalid signatures,
 * mirroring circomlibjs's own parameter-validation behaviour.
 */
export async function eddsaVerify(
  pubkey: { x: bigint; y: bigint },
  message: bigint,
  sig: { R8: { x: bigint; y: bigint }; S: bigint },
): Promise<boolean> {
  await ensureCrypto();
  const msgFe = _F.e(message);
  const sigObj = {
    R8: [_F.e(sig.R8.x), _F.e(sig.R8.y)],
    S: sig.S,
  };
  const A = [_F.e(pubkey.x), _F.e(pubkey.y)];
  return Boolean(_eddsa.verifyPoseidon(msgFe, sigObj, A));
}
