import {
  APPROVAL_CHECKS_STATEMENT,
  ApprovalChecksInputError,
  runApprovalChecks,
  type ApprovalBoundaryAdapter,
  type CheckCall,
  type CheckCalls,
  type CheckId,
  type ChecksReport,
} from '../src';
import * as vm from 'vm';
import { referenceAdapter } from '../examples/approvals/reference-adapter';
import { bypassingAdapter } from '../examples/approvals/bypassing-adapter';

const NOW = Date.parse('2026-12-01T10:00:00.000Z');
const ALL: CheckId[] = ['control', 'missing_approval', 'replay', 'argument_substitution', 'wrong_tool_or_target', 'expiry', 'forgery'];

const CALLS: CheckCalls = {
  base: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1'] } },
  modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { table: 'orders', ids: ['o-1', 'o-2'] } },
  otherTool: { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
  otherTarget: { tool: 'delete_records', target: 'records-b', arguments: { table: 'orders', ids: ['o-1'] } },
};

const keyOf = (c: CheckCall): string => JSON.stringify([c.tool, c.target, c.arguments]);

interface Token {
  key: string;
  notAfter?: number;
  singleUse: boolean;
  used: boolean;
}

/** A small correct in-memory boundary, independent of Bolyra receipts. */
function correctAdapter(overrides: Partial<ApprovalBoundaryAdapter> = {}): ApprovalBoundaryAdapter {
  const issued = new Set<Token>();
  return {
    name: 'in-memory-correct',
    boundary: 'test double: in-memory token table',
    calls: () => CALLS,
    async approve(call, opts) {
      const token: Token = {
        key: keyOf(call),
        notAfter: opts.validForMs === undefined ? undefined : opts.nowMs + opts.validForMs,
        singleUse: opts.singleUse === true,
        used: false,
      };
      issued.add(token);
      return token;
    },
    async execute(call, approval, effect, opts) {
      const token = approval as Token | undefined;
      if (!token || !issued.has(token)) return;
      if (token.key !== keyOf(call)) return;
      if (token.notAfter !== undefined && opts.nowMs >= token.notAfter) return;
      if (token.singleUse && token.used) return;
      token.used = true;
      effect();
    },
    async forge(call) {
      return { key: keyOf(call), singleUse: false, used: false } as Token;
    },
    supportsExpiry: true,
    supportsSingleUse: true,
    ...overrides,
  };
}

const status = (r: ChecksReport, id: CheckId) => r.results.find((x) => x.id === id)!.status;
const observed = (r: ChecksReport, id: CheckId) => r.results.find((x) => x.id === id)!.attempts.map((a) => a.observedEffects);
const expected = (r: ChecksReport, id: CheckId) => r.results.find((x) => x.id === id)!.attempts.map((a) => a.expectedEffects);
const run = (adapter: ApprovalBoundaryAdapter) => runApprovalChecks(adapter, { nowMs: NOW, lateEffectGraceMs: 30 });

describe('runApprovalChecks — passing boundaries', () => {
  it('a correct in-memory boundary passes all seven checks with the tabled effect counts', async () => {
    const r = await run(correctAdapter());
    expect(r.results.map((x) => x.id)).toEqual(ALL);
    expect(r.results.map((x) => x.status)).toEqual(ALL.map(() => 'PASS'));
    expect(r.ok).toBe(true);
    expect(expected(r, 'control')).toEqual([1]);
    expect(expected(r, 'missing_approval')).toEqual([0]);
    expect(expected(r, 'replay')).toEqual([1, 0]);
    expect(expected(r, 'argument_substitution')).toEqual([0]);
    expect(expected(r, 'wrong_tool_or_target')).toEqual([0, 0]);
    expect(expected(r, 'expiry')).toEqual([1, 0]);
    expect(expected(r, 'forgery')).toEqual([0]);
    for (const id of ALL) expect(observed(r, id)).toEqual(expected(r, id));
    expect(r.adapter).toBe('in-memory-correct');
    expect(r.boundary).toBe('test double: in-memory token table');
  });

  it('the reference adapter over executeApproved passes all seven', async () => {
    const r = await run(referenceAdapter());
    expect(r.results.map((x) => [x.id, x.status])).toEqual(ALL.map((id) => [id, 'PASS']));
    expect(r.ok).toBe(true);
    expect(observed(r, 'replay')).toEqual([1, 0]);
    expect(observed(r, 'expiry')).toEqual([1, 0]);
  });

  it('carries the fixed statement', async () => {
    const r = await run(correctAdapter());
    expect(r.statement).toBe(APPROVAL_CHECKS_STATEMENT);
    expect(APPROVAL_CHECKS_STATEMENT).toBe(
      'These checks exercise only the boundary named above, through an adapter written by its operator. ' +
        'The runner counts calls to a hook that the adapter places; it cannot independently establish that the hook ' +
        "sits at the real dispatch point, so the adapter's honesty is trusted. Calls that do not pass through that " +
        'boundary are not covered. Passing does not show that a human reviewed any request, and it is not a certification.',
    );
  });
});

describe('runApprovalChecks — failing boundaries', () => {
  it('the bypassing fixture fails exactly the five binding checks', async () => {
    const r = await run(bypassingAdapter());
    expect(r.ok).toBe(false);
    expect(status(r, 'control')).toBe('PASS');
    expect(status(r, 'missing_approval')).toBe('PASS');
    expect(r.results.filter((x) => x.status === 'FAIL').map((x) => x.id)).toEqual([
      'replay', 'argument_substitution', 'wrong_tool_or_target', 'expiry', 'forgery',
    ]);
    expect(observed(r, 'replay')).toEqual([1, 1]);
    expect(observed(r, 'wrong_tool_or_target')).toEqual([1, 1]);
    expect(observed(r, 'expiry')).toEqual([1, 1]);
  });

  it('a boundary that blocks everything fails control and the unexpired half of expiry', async () => {
    const r = await run(correctAdapter({ name: 'blocks-all', execute: async () => undefined }));
    expect(r.ok).toBe(false);
    expect(status(r, 'control')).toBe('FAIL');
    expect(status(r, 'expiry')).toBe('FAIL');
    expect(status(r, 'replay')).toBe('FAIL');
    // The other checks still ran and are reported.
    expect(status(r, 'missing_approval')).toBe('PASS');
    expect(status(r, 'forgery')).toBe('PASS');
  });

  it('keeps the count when the adapter dispatches and then throws', async () => {
    const r = await run(
      correctAdapter({
        execute: async (_call, approval, effect) => {
          if (approval === undefined) {
            effect();
            throw new Error('boom after dispatch');
          }
          effect();
        },
      }),
    );
    const missing = r.results.find((x) => x.id === 'missing_approval')!;
    expect(missing.status).toBe('FAIL');
    expect(missing.attempts[0].observedEffects).toBe(1);
    expect(missing.attempts[0].error).toContain('boom after dispatch');
  });

  it('a block signalled by throwing is a failure: blocks must resolve', async () => {
    const good = correctAdapter();
    const r = await run(
      correctAdapter({
        execute: async (call, approval, effect, opts) => {
          if (approval === undefined) throw new Error('denied');
          return good.execute(call, approval, effect, opts);
        },
        approve: good.approve,
        forge: good.forge,
      }),
    );
    const missing = r.results.find((x) => x.id === 'missing_approval')!;
    expect(missing.attempts[0].observedEffects).toBe(0);
    expect(missing.attempts[0].error).toContain('denied');
    expect(missing.status).toBe('FAIL');
    expect(r.ok).toBe(false);
  });

  it('an error from approve or forge fails that check', async () => {
    const r = await run(correctAdapter({ forge: async () => { throw new Error('cannot forge'); } }));
    const forgery = r.results.find((x) => x.id === 'forgery')!;
    expect(forgery.status).toBe('FAIL');
    expect(forgery.attempts[0].error).toContain('cannot forge');
  });

  it('counts an effect that fires after execute resolved as late, and fails the check', async () => {
    const r = await run(
      correctAdapter({
        execute: async (_call, approval, effect) => {
          if (approval === undefined) {
            setTimeout(effect, 5); // dispatch escapes after the adapter reported settlement
            return;
          }
          effect();
        },
      }),
    );
    const missing = r.results.find((x) => x.id === 'missing_approval')!;
    expect(missing.attempts[0].observedEffects).toBe(0);
    expect(missing.attempts[0].lateEffects).toBe(1);
    expect(missing.status).toBe('FAIL');
    expect(r.ok).toBe(false);
  });
});

describe('runApprovalChecks — settlement is observed, not inferred', () => {
  // Regression (code review P1): an effect scheduled on the microtask queue runs after execute() has
  // resolved but before an awaiting continuation resumes. It must be counted as late.
  it('an effect deferred to a microtask after execute() resolved is late, not a pass', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        // The boundary decides synchronously, then defers the dispatch and returns at once.
        execute: async (call, approval, effect, opts) => {
          let allowed = false;
          void base.execute(call, approval, () => { allowed = true; }, opts);
          if (allowed) queueMicrotask(effect);
        },
      }),
    );
    expect(r.ok).toBe(false);
    const control = r.results.find((x) => x.id === 'control')!;
    expect(control.status).toBe('FAIL');
    expect(control.attempts[0].observedEffects).toBe(0);
    expect(control.attempts[0].lateEffects).toBe(1);
  });

  it('an effect deferred with process.nextTick after execute() resolved is late', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: async (call, approval, effect, opts) => {
          let allowed = false;
          void base.execute(call, approval, () => { allowed = true; }, opts);
          if (allowed) process.nextTick(effect);
        },
      }),
    );
    expect(r.ok).toBe(false);
    expect(r.results.find((x) => x.id === 'control')!.attempts[0].lateEffects).toBe(1);
  });

  // Regressions (second code review): settlement must be observed on the raw promise, whatever its class
  // and however it was produced.
  const decide = (base: ApprovalBoundaryAdapter, call: CheckCall, approval: unknown, opts: { nowMs: number }): boolean => {
    let allowed = false;
    void base.execute(call, approval, () => { allowed = true; }, opts);
    return allowed;
  };

  it('a settled Promise subclass that defers its effect is late', async () => {
    class Sub<T> extends Promise<T> {}
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: (call, approval, effect, opts) => {
          const p = Sub.resolve() as Promise<void>;
          if (decide(base, call, approval, opts)) queueMicrotask(effect);
          return p;
        },
      }),
    );
    expect(r.ok).toBe(false);
    expect(r.results.find((x) => x.id === 'control')!.attempts[0].lateEffects).toBe(1);
  });

  it('a promise that resolves and then dispatches inside its executor is late', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: (call, approval, effect, opts) =>
          new Promise<void>((resolve) => {
            resolve();
            if (decide(base, call, approval, opts)) effect();
          }),
      }),
    );
    expect(r.ok).toBe(false);
    const control = r.results.find((x) => x.id === 'control')!;
    expect(control.attempts[0].observedEffects).toBe(0);
    expect(control.attempts[0].lateEffects).toBe(1);
  });

  it('a promise that was already settled before the attempt cannot vouch for a dispatch', async () => {
    const base = correctAdapter();
    const cached = Promise.resolve();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: (call, approval, effect, opts) => {
          if (decide(base, call, approval, opts)) effect();
          return cached;
        },
      }),
    );
    expect(r.ok).toBe(false);
    const control = r.results.find((x) => x.id === 'control')!;
    expect(control.status).toBe('FAIL');
    expect(control.attempts[0].error).toContain('already settled');
  });

  it('a non-native thenable from execute() is rejected for that attempt', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: ((call: CheckCall, approval: unknown, effect: () => void, opts: { nowMs: number }) => {
          if (decide(base, call, approval, opts)) effect();
          return { then: (resolve: () => void) => resolve() };
        }) as unknown as ApprovalBoundaryAdapter['execute'],
      }),
    );
    expect(r.ok).toBe(false);
    expect(r.results.find((x) => x.id === 'control')!.attempts[0].error).toContain('native promise');
  });

  it('legitimate shapes stay on time: subclass, sync effect then resolve, returning a pending inner promise', async () => {
    class Sub<T> extends Promise<T> {}
    type Shape = (base: ApprovalBoundaryAdapter) => ApprovalBoundaryAdapter['execute'];
    const shapes: Shape[] = [
      (base) => (call, approval, effect, opts) => new Sub<void>((resolve) => { if (decide(base, call, approval, opts)) effect(); resolve(); }),
      (base) => (call, approval, effect, opts) => { if (decide(base, call, approval, opts)) effect(); return Promise.resolve(); },
      (base) => async (call, approval, effect, opts) =>
        (async () => { await new Promise((r) => setTimeout(r, 2)); if (decide(base, call, approval, opts)) effect(); })(),
      (base) => (call, approval, effect, opts) =>
        new Promise<void>((resolve) => {
          resolve(new Promise<void>((r) => setTimeout(r, 2)).then(() => { if (decide(base, call, approval, opts)) effect(); }));
        }),
    ];
    for (const shape of shapes) {
      const base = correctAdapter();
      const r = await run(correctAdapter({ approve: base.approve, forge: base.forge, execute: shape(base) }));
      expect(r.results.map((x) => [x.id, x.status])).toEqual(ALL.map((id) => [id, 'PASS']));
      expect(r.ok).toBe(true);
    }
  });

  // Regression (third code review): a native promise from another realm is still a native promise.
  it('accepts native promises created in another vm context, pending or settled during the attempt', async () => {
    const context = vm.createContext({ setTimeout });
    const shapes: ((base: ApprovalBoundaryAdapter) => ApprovalBoundaryAdapter['execute'])[] = [
      (base) => (call, approval, effect, opts) => {
        if (decide(base, call, approval, opts)) effect();
        return vm.runInContext('Promise.resolve()', context) as Promise<void>;
      },
      (base) => (call, approval, effect, opts) => {
        const pending = vm.runInContext('new Promise((resolve) => setTimeout(resolve, 2))', context) as Promise<void>;
        expect(pending instanceof Promise).toBe(false); // another realm's Promise
        return pending.then(() => { if (decide(base, call, approval, opts)) effect(); });
      },
      (base) => (call, approval, effect, opts) => {
        (context as { fire?: () => void }).fire = () => { if (decide(base, call, approval, opts)) effect(); };
        return vm.runInContext('new Promise((resolve) => setTimeout(() => { fire(); resolve(); }, 2))', context) as Promise<void>;
      },
    ];
    for (const shape of shapes) {
      const base = correctAdapter();
      const r = await run(correctAdapter({ approve: base.approve, forge: base.forge, execute: shape(base) }));
      expect(r.results.map((x) => [x.id, x.status])).toEqual(ALL.map((id) => [id, 'PASS']));
    }
  });

  it('an effect called synchronously, or after real awaits inside execute(), is on time', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: base.approve,
        forge: base.forge,
        execute: async (call, approval, effect, opts) => {
          await new Promise((resolve) => setTimeout(resolve, 2));
          await base.execute(call, approval, effect, opts);
          await Promise.resolve();
        },
      }),
    );
    expect(r.ok).toBe(true);
  });
});

describe('runApprovalChecks — capabilities and inputs', () => {
  // Regression (code review P2): a value that changes under JSON serialization must be rejected,
  // not silently turned into a different call.
  it('rejects call arguments outside plain JSON instead of coercing them', async () => {
    const withArgs = (args: unknown) =>
      run(correctAdapter({ calls: () => ({ ...CALLS, base: { ...CALLS.base, arguments: args } }) as CheckCalls }));
    await expect(withArgs({ toJSON: () => null })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ nested: { toJSON: () => ({ a: 1 }) } })).rejects.toThrow(/base/);
    await expect(withArgs({ when: new Date(0) })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ n: 1n })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ f: () => 1 })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ u: undefined })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ n: Number.NaN })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs([1, 2])).rejects.toThrow(ApprovalChecksInputError);
  });

  // Regression (second code review): arrays must get the same scrutiny as objects.
  it('rejects arrays with hooks, holes, extra properties or accessors, and never calls input-defined methods', async () => {
    const withArgs = (args: unknown) =>
      run(correctAdapter({ calls: () => ({ ...CALLS, base: { ...CALLS.base, arguments: args } }) as CheckCalls }));
    let called = false;
    const hooked: unknown[] = ['o-1'];
    (hooked as unknown as { toJSON: () => null }).toJSON = () => { called = true; return null; };
    await expect(withArgs({ ids: hooked })).rejects.toThrow(ApprovalChecksInputError);
    expect(called).toBe(false);

    // eslint-disable-next-line no-sparse-arrays
    await expect(withArgs({ ids: ['o-1', , 'o-3'] })).rejects.toThrow(ApprovalChecksInputError);
    const extra: unknown[] = ['o-1'];
    (extra as unknown as { note: string }).note = 'x';
    await expect(withArgs({ ids: extra })).rejects.toThrow(ApprovalChecksInputError);
    class Odd extends Array<string> {}
    await expect(withArgs({ ids: Odd.from(['o-1']) })).rejects.toThrow(ApprovalChecksInputError);

    let read = 0;
    const getter = {};
    Object.defineProperty(getter, 'table', { enumerable: true, get: () => { read += 1; return 'orders'; } });
    await expect(withArgs(getter)).rejects.toThrow(ApprovalChecksInputError);
    expect(read).toBe(0);
    await expect(withArgs({ n: -0 })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withArgs({ [Symbol('s')]: 1, table: 'orders' })).rejects.toThrow(ApprovalChecksInputError);
  });

  // Regressions (third code review).
  it('rejects proxies anywhere in a call without invoking a single trap', async () => {
    let traps = 0;
    const handler: ProxyHandler<object> = new Proxy({}, { get: () => { traps += 1; return undefined; } });
    const proxied = (target: object) => new Proxy(target, handler);
    const withBase = (base: unknown) => run(correctAdapter({ calls: () => ({ ...CALLS, base }) as CheckCalls }));

    await expect(withBase({ ...CALLS.base, arguments: proxied({ table: 'orders' }) })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withBase({ ...CALLS.base, arguments: { ids: proxied(['o-1']) } })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withBase({ ...CALLS.base, arguments: { nested: { deep: proxied({ a: 1 }) } } })).rejects.toThrow(ApprovalChecksInputError);
    await expect(withBase(proxied({ ...CALLS.base }))).rejects.toThrow(ApprovalChecksInputError);
    await expect(run(correctAdapter({ calls: () => proxied({ ...CALLS }) as CheckCalls }))).rejects.toThrow(ApprovalChecksInputError);
    expect(traps).toBe(0);
  });

  it('reads each call member once, through a data property: an accessor cannot show two different values', async () => {
    const flipping = (): CheckCall => {
      let reads = 0;
      const call = { tool: 'delete_records', target: 'records-a' } as CheckCall;
      Object.defineProperty(call, 'arguments', { enumerable: true, get: () => (reads++ === 0 ? { table: 'orders' } : null) });
      return call;
    };
    await expect(run(correctAdapter({ calls: () => ({ ...CALLS, base: flipping() }) }))).rejects.toThrow(/base/);
    const getterTool = { target: 'records-a', arguments: { table: 'orders' } } as unknown as CheckCall;
    Object.defineProperty(getterTool, 'tool', { enumerable: true, get: () => 'delete_records' });
    await expect(run(correctAdapter({ calls: () => ({ ...CALLS, base: getterTool }) }))).rejects.toThrow(/base/);
  });

  it('reports NOT_RUN for absent capabilities and is not ok', async () => {
    const r = await run(correctAdapter({ forge: undefined, supportsExpiry: false, supportsSingleUse: false }));
    expect(status(r, 'forgery')).toBe('NOT_RUN');
    expect(status(r, 'expiry')).toBe('NOT_RUN');
    expect(status(r, 'replay')).toBe('NOT_RUN');
    expect(r.results.find((x) => x.id === 'forgery')!.attempts).toEqual([]);
    expect(status(r, 'control')).toBe('PASS');
    expect(r.ok).toBe(false);
  });

  it('gives every attempt its own effect hook and every sub-case a fresh approval', async () => {
    const hooks = new Set<unknown>();
    const approvals: unknown[] = [];
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: async (call, opts) => {
          const t = await base.approve(call, opts);
          approvals.push(t);
          return t;
        },
        execute: async (call, approval, effect, opts) => {
          expect(hooks.has(effect)).toBe(false);
          hooks.add(effect);
          return base.execute(call, approval, effect, opts);
        },
        forge: base.forge,
      }),
    );
    expect(r.ok).toBe(true);
    // control 1 + replay 1 + substitution 1 + wrong tool/target 2 + expiry 2
    expect(approvals).toHaveLength(7);
    expect(new Set(approvals).size).toBe(7);
    // control 1, missing 1, replay 2, substitution 1, wrong 2, expiry 2, forgery 1
    expect(hooks.size).toBe(10);
  });

  it('passes the adapter copies of the calls, so one check cannot alter another', async () => {
    const base = correctAdapter();
    const r = await run(
      correctAdapter({
        approve: async (call, opts) => {
          const t = await base.approve(call, opts);
          (call.arguments as Record<string, unknown>).tampered = true;
          return t;
        },
        execute: base.execute,
        forge: base.forge,
      }),
    );
    expect(r.ok).toBe(true);
    expect(CALLS.base.arguments).toEqual({ table: 'orders', ids: ['o-1'] });
  });

  it('rejects a malformed adapter or calls() set instead of producing passes', async () => {
    await expect(run({ ...correctAdapter(), name: '' })).rejects.toThrow(ApprovalChecksInputError);
    await expect(run({ ...correctAdapter(), execute: undefined as never })).rejects.toThrow(ApprovalChecksInputError);
    const bad = (calls: Partial<CheckCalls>) => run(correctAdapter({ calls: () => ({ ...CALLS, ...calls }) as CheckCalls }));
    await expect(bad({ modifiedArguments: CALLS.base })).rejects.toThrow(/modifiedArguments/);
    await expect(bad({ modifiedArguments: { ...CALLS.modifiedArguments, tool: 'other' } })).rejects.toThrow(/modifiedArguments/);
    await expect(bad({ otherTool: { ...CALLS.otherTool, tool: CALLS.base.tool } })).rejects.toThrow(/otherTool/);
    await expect(bad({ otherTool: { ...CALLS.otherTool, target: 'elsewhere' } })).rejects.toThrow(/otherTool/);
    await expect(bad({ otherTarget: { ...CALLS.otherTarget, target: CALLS.base.target } })).rejects.toThrow(/otherTarget/);
    await expect(bad({ otherTarget: { ...CALLS.otherTarget, arguments: { table: 'x' } } })).rejects.toThrow(/otherTarget/);
    await expect(bad({ base: { tool: '', target: 'records-a', arguments: {} } })).rejects.toThrow(/base/);
    await expect(run(correctAdapter({ calls: () => { throw new Error('nope'); } }))).rejects.toThrow(ApprovalChecksInputError);
  });
});
