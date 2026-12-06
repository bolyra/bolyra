/**
 * Lazy crypto initialization in src/utils.ts.
 *
 * circomlibjs builds its primitives asynchronously, one after another. A call
 * that arrives while that is still in flight must wait for all of it, and a
 * failed initialization must not leave the module half-initialized.
 *
 * circomlibjs is replaced with stand-in primitives so each test controls
 * when a builder finishes and none of them pays for a real WASM build. What
 * is under test is the order of initialization, not the cryptography.
 */

type Utils = typeof import('../src/utils');

interface Gate {
  promise: Promise<void>;
  open: () => void;
}

function gate(): Gate {
  let open!: () => void;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

/** Let pending promise continuations run. */
const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

interface Harness {
  utils: Utils;
  calls: { poseidon: number; eddsa: number; babyJub: number };
  poseidonBuilt: Promise<void>;
}

/** Stand-ins with the shape utils.ts uses: a field with toObject, a hash, prv2pub. */
const F = { toObject: (value: bigint) => value };
const fakePoseidon = Object.assign(
  (inputs: bigint[]) => inputs.reduce((sum, value) => sum + value, 0n),
  { F },
);
const fakeEddsa = { prv2pub: (key: Buffer) => [BigInt(key.length), 7n] };
const fakeBabyJub = { Base8: [1n, 1n], mulPointEscalar: () => [1n, 1n] };

/** Load a fresh copy of utils against the stand-in circomlibjs. */
function load(opts: { eddsa?: () => Promise<void> } = {}): Harness {
  const calls = { poseidon: 0, eddsa: 0, babyJub: 0 };
  const built = gate();
  jest.doMock('circomlibjs', () => ({
    buildPoseidon: async () => {
      calls.poseidon += 1;
      await tick();
      built.open();
      return fakePoseidon;
    },
    buildEddsa: async () => {
      calls.eddsa += 1;
      if (opts.eddsa) await opts.eddsa();
      return fakeEddsa;
    },
    buildBabyjub: async () => {
      calls.babyJub += 1;
      await tick();
      return fakeBabyJub;
    },
  }));
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const utils = require('../src/utils') as Utils;
  return { utils, calls, poseidonBuilt: built.promise };
}

afterEach(() => {
  jest.dontMock('circomlibjs');
  jest.resetModules();
});

describe('crypto initialization', () => {
  it('a call that starts while initialization is in flight waits for all of it', async () => {
    const eddsaGate = gate();
    const { utils, poseidonBuilt } = load({ eddsa: () => eddsaGate.promise });

    const first = utils.derivePublicKey(42n);
    // Poseidon is built and assigned; the EdDSA builder has not finished.
    await poseidonBuilt;
    await tick();
    const second = utils.derivePublicKey(42n);
    const hash = utils.poseidon2(1n, 2n);

    const settled = Promise.allSettled([first, second, hash]);
    await tick();
    eddsaGate.open();
    const [a, b, c] = await settled;

    expect(a).toEqual({ status: 'fulfilled', value: { x: 32n, y: 7n } });
    expect(b).toEqual(a);
    expect(c).toEqual({ status: 'fulfilled', value: 3n });
  });

  it('concurrent first calls build each primitive once', async () => {
    const { utils, calls } = load();

    const [a, b, c] = await Promise.all([
      utils.derivePublicKey(42n),
      utils.derivePublicKey(42n),
      utils.poseidon2(1n, 2n),
    ]);

    expect(a).toEqual({ x: 32n, y: 7n });
    expect(b).toEqual(a);
    expect(c).toBe(3n);
    expect(calls).toEqual({ poseidon: 1, eddsa: 1, babyJub: 1 });
  });

  it('a failed initialization rejects, and the next call initializes again', async () => {
    let attempts = 0;
    const { utils, calls } = load({
      eddsa: async () => {
        attempts += 1;
        if (attempts === 1) throw new Error('eddsa build failed');
      },
    });

    await expect(utils.derivePublicKey(42n)).rejects.toThrow('eddsa build failed');
    // Not a half-initialized module: Poseidon was built, but nothing may use it yet.
    const key = await utils.derivePublicKey(42n);
    const hash = await utils.poseidon2(1n, 2n);

    expect(key).toEqual({ x: 32n, y: 7n });
    expect(hash).toBe(3n);
    expect(calls.eddsa).toBe(2);
  });

  it('a failed initialization is reported to every caller waiting on it', async () => {
    const eddsaGate = gate();
    let attempts = 0;
    const { utils, poseidonBuilt } = load({
      eddsa: async () => {
        attempts += 1;
        if (attempts === 1) {
          await eddsaGate.promise;
          throw new Error('eddsa build failed');
        }
      },
    });

    const first = utils.derivePublicKey(42n);
    await poseidonBuilt;
    await tick();
    const second = utils.poseidon2(1n, 2n);
    const settled = Promise.allSettled([first, second]);
    await tick();
    eddsaGate.open();
    const [a, b] = await settled;

    expect(a.status).toBe('rejected');
    expect(b.status).toBe('rejected');
    expect((b as PromiseRejectedResult).reason.message).toBe('eddsa build failed');
  });
});
