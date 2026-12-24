/**
 * Decode + structurally validate a `bvp/1` presentation bundle.
 *
 * Ported from `integrations/cli/src/verify/bundle.ts` for the Workers runtime:
 * base64url decoding uses `atob` (no Node `Buffer`), and envelope validation
 * reuses the SDK's pure `validateEnvelope` via a deep import so no circuit
 * crypto is pulled in. Purely structural — no proof math here.
 */

import {
  validateEnvelope,
  type ProofEnvelope,
} from '@bolyra/sdk/dist/envelope.js';
import { VerifyDenial } from './verdict';
import {
  decodeUtf8Strict,
  forEachShallowNumberToken,
  isExactSafeIntegerToken,
  isFieldElementString,
} from './strict';

export interface PointDec {
  x: string;
  y: string;
}

export interface AgentCredential {
  model_hash: string;
  operator_pubkey: PointDec;
  permission_bitmask: string;
  expiry: number;
}

export interface AgentSlot {
  envelope: ProofEnvelope;
  credential: AgentCredential;
}

export interface HumanSlot {
  envelope: ProofEnvelope;
}

export interface DelegationLeaf {
  delegatee_scope: string;
  delegatee_commitment: string;
  delegatee_expiry: number;
}

export interface DelegationHop {
  envelope: ProofEnvelope;
  leaf?: DelegationLeaf;
}

/**
 * The request-binding block the presentation commits to (spec §4.1, binding v2).
 * `expiry` (unix seconds) is signature-bound and MUST equal
 * `agent.credential.expiry`. The obsolete five-field v1 binding is rejected.
 */
export interface Binding {
  agent_name: string;
  project_key: string;
  program: string;
  model: string;
  capabilities: string[];
  /** Credential expiry, unix seconds — signature-bound in binding v2. */
  expiry: number;
}

export interface BundleSignature {
  R8: PointDec;
  S: string;
}

export interface ParsedBundle {
  bvp: 1;
  agent: AgentSlot;
  human?: HumanSlot;
  delegation?: DelegationHop[];
  binding: Binding;
  sig: BundleSignature;
}

const CIRCUIT_FOR_SLOT = {
  agent: 'AgentPolicy',
  human: 'HumanUniqueness',
  delegation: 'Delegation',
} as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * A field element in its one canonical spelling: decimal digits, no sign, no
 * leading zero, below the BN254 field order (spec §4.4). `BigInt()` alone also
 * accepts hexadecimal, octal, binary and surrounding whitespace.
 */
function isDecString(value: unknown): value is string {
  return isFieldElementString(value);
}

export function isPointDec(value: unknown): value is PointDec {
  return isPlainObject(value) && isDecString(value.x) && isDecString(value.y);
}

/**
 * base64url → string, or null when the input is not valid base64url or the
 * bytes are not valid UTF-8. A byte order mark is kept, so the JSON parse
 * rejects it.
 */
function base64urlToUtf8(input: string): string | null {
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(input)) return null;
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  let binary: string;
  try {
    binary = atob(b64);
  } catch {
    return null;
  }
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return decodeUtf8Strict(bytes);
}

/** The signed binding expiry and the revealed credential expiry it must equal (spec §4.1). */
function isExpiryPath(path: readonly string[]): boolean {
  return (
    (path.length === 2 && path[0] === 'binding' && path[1] === 'expiry') ||
    (path.length === 3 && path[0] === 'agent' && path[1] === 'credential' && path[2] === 'expiry')
  );
}

/**
 * `JSON.parse` rounds a number to a double, so `1800000600.000000001` arrives
 * as the integer `1800000600`. Judge the signed binding expiry and the
 * corresponding revealed credential expiry on their source text instead: every occurrence must denote an exact safe integer.
 * This check examines only the two expiry paths above.
 */
function assertExactExpiry(jsonText: string): void {
  forEachShallowNumberToken(jsonText, 3, (path, token) => {
    if (isExpiryPath(path) && !isExactSafeIntegerToken(token)) {
      throw new VerifyDenial('invalid_bundle', `${path.join('.')} must be an exact integer`);
    }
  });
}

/**
 * True when every `binding.expiry` number in a registration body's JSON text
 * denotes an exact safe integer. Registration parses the body with
 * `JSON.parse` like a presentation does, so it needs the same source-text
 * check: otherwise a body could register and then never verify.
 */
export function hasExactBindingExpiry(jsonText: string): boolean {
  let exact = true;
  forEachShallowNumberToken(jsonText, 2, (path, token) => {
    if (path.length === 2 && path[0] === 'binding' && path[1] === 'expiry' && !isExactSafeIntegerToken(token)) {
      exact = false;
    }
  });
  return exact;
}

/**
 * Decode raw-JSON or base64url-JSON transport encoding into a plain object.
 * For a `bvp: 1` bundle the binding and credential expiry members must be exact integers
 * in the JSON text; other versions are left for the `unsupported_version` check.
 */
function decode(bundleString: string): Record<string, unknown> {
  const jsonText = bundleString.trimStart().startsWith('{')
    ? bundleString
    : base64urlToUtf8(bundleString);

  let parsed: unknown;
  try {
    if (jsonText === null) throw new Error('bad base64url');
    parsed = JSON.parse(jsonText);
  } catch {
    throw new VerifyDenial('invalid_bundle', 'bundle is not decodable JSON', {
      hint: 'expected raw JSON object or base64url-encoded JSON',
    });
  }

  if (!isPlainObject(parsed)) {
    throw new VerifyDenial('invalid_bundle', 'bundle must be a JSON object', {
      got: Array.isArray(parsed) ? 'array' : typeof parsed,
    });
  }
  if (parsed.bvp === 1) assertExactExpiry(jsonText as string);
  return parsed;
}

function validateSlotEnvelope(
  raw: unknown,
  slot: keyof typeof CIRCUIT_FOR_SLOT,
  where: string,
): ProofEnvelope {
  if (!isPlainObject(raw)) {
    throw new VerifyDenial('invalid_proof', `${where}: missing proof envelope`, { slot });
  }
  let envelope: ProofEnvelope;
  try {
    envelope = validateEnvelope(raw);
  } catch (err) {
    throw new VerifyDenial('invalid_proof', `${where}: invalid proof envelope`, {
      slot,
      reason: err instanceof Error ? err.message : String(err),
    });
  }
  const expected = CIRCUIT_FOR_SLOT[slot];
  if (envelope.circuit.name !== expected) {
    throw new VerifyDenial('invalid_proof', `${where}: wrong circuit for slot`, {
      slot,
      expected,
      got: envelope.circuit.name,
    });
  }
  return envelope;
}

function parseAgent(raw: unknown): AgentSlot {
  if (!isPlainObject(raw)) {
    throw new VerifyDenial('invalid_bundle', 'agent slot is missing or malformed');
  }
  const envelope = validateSlotEnvelope(raw.envelope, 'agent', 'agent');

  const credential = raw.credential;
  if (!isPlainObject(credential)) {
    throw new VerifyDenial('invalid_bundle', 'agent.credential is missing or malformed');
  }
  if (
    !isDecString(credential.model_hash) ||
    !isPointDec(credential.operator_pubkey) ||
    !isDecString(credential.permission_bitmask) ||
    typeof credential.expiry !== 'number' ||
    !Number.isSafeInteger(credential.expiry) ||
    credential.expiry <= 0
  ) {
    throw new VerifyDenial('invalid_bundle', 'agent.credential has missing or ill-typed fields');
  }

  return {
    envelope,
    credential: {
      model_hash: credential.model_hash,
      operator_pubkey: { x: credential.operator_pubkey.x, y: credential.operator_pubkey.y },
      permission_bitmask: credential.permission_bitmask,
      expiry: credential.expiry,
    },
  };
}

function parseHuman(raw: unknown): HumanSlot | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) {
    throw new VerifyDenial('invalid_bundle', 'human slot is malformed');
  }
  const envelope = validateSlotEnvelope(raw.envelope, 'human', 'human');
  return { envelope };
}

function parseLeaf(raw: unknown): DelegationLeaf | undefined {
  if (raw === undefined) return undefined;
  if (
    !isPlainObject(raw) ||
    !isDecString(raw.delegatee_scope) ||
    !isDecString(raw.delegatee_commitment) ||
    typeof raw.delegatee_expiry !== 'number' ||
    !Number.isSafeInteger(raw.delegatee_expiry) ||
    raw.delegatee_expiry <= 0
  ) {
    throw new VerifyDenial('delegation_invalid', 'delegation leaf has missing or ill-typed fields');
  }
  return {
    delegatee_scope: raw.delegatee_scope,
    delegatee_commitment: raw.delegatee_commitment,
    delegatee_expiry: raw.delegatee_expiry,
  };
}

function parseDelegation(raw: unknown): DelegationHop[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new VerifyDenial('invalid_bundle', 'delegation must be an array');
  }
  if (raw.length === 0) return undefined;

  const hops: DelegationHop[] = raw.map((entry, i) => {
    if (!isPlainObject(entry)) {
      throw new VerifyDenial('invalid_bundle', `delegation[${i}] is malformed`);
    }
    const envelope = validateSlotEnvelope(entry.envelope, 'delegation', `delegation[${i}]`);
    const leaf = parseLeaf(entry.leaf);
    return leaf === undefined ? { envelope } : { envelope, leaf };
  });

  if (hops[hops.length - 1]!.leaf === undefined) {
    throw new VerifyDenial('delegation_invalid', 'final delegation hop must reveal its leaf', {
      index: hops.length - 1,
    });
  }
  return hops;
}

/** Keys a binding v2 object may carry — exactly these six, no more. */
const BINDING_V2_KEYS = new Set([
  'agent_name',
  'project_key',
  'program',
  'model',
  'capabilities',
  'expiry',
]);

/**
 * Parse + structurally validate the request-binding block (spec §4.1, v2).
 *
 * A well-formed FIVE-field v1 binding (no `expiry`) is rejected
 * `unsupported_version` — v1 did not signature-bind expiry and is obsolete.
 * Malformed shape, a non-integer/non-positive `expiry`, or any unexpected key
 * is `invalid_bundle`.
 *
 * Exported because the credential-registration route validates the SAME
 * binding shape: one validator, so a registration and the verify path cannot
 * disagree on the binding's canonical form.
 */
export function parseBinding(raw: unknown): Binding {
  if (
    !isPlainObject(raw) ||
    typeof raw.agent_name !== 'string' ||
    typeof raw.project_key !== 'string' ||
    typeof raw.program !== 'string' ||
    typeof raw.model !== 'string' ||
    !Array.isArray(raw.capabilities) ||
    !raw.capabilities.every((c): c is string => typeof c === 'string')
  ) {
    throw new VerifyDenial('invalid_bundle', 'binding is missing or has ill-typed fields');
  }
  // Exact-shape first: only a WELL-FORMED five-field v1 binding earns the
  // `unsupported_version` "please re-issue" signal; a binding with any
  // unexpected field is malformed (`invalid_bundle`), not a legacy v1.
  for (const key of Object.keys(raw)) {
    if (!BINDING_V2_KEYS.has(key)) {
      throw new VerifyDenial('invalid_bundle', `binding has unexpected field "${key}"`);
    }
  }
  if (raw.expiry === undefined) {
    throw new VerifyDenial(
      'unsupported_version',
      'binding v1 (expiry not signature-bound) is not accepted; re-issue with a v2 binding',
    );
  }
  if (typeof raw.expiry !== 'number' || !Number.isSafeInteger(raw.expiry) || raw.expiry <= 0) {
    throw new VerifyDenial('invalid_bundle', 'binding.expiry must be a positive integer');
  }
  return {
    agent_name: raw.agent_name,
    project_key: raw.project_key,
    program: raw.program,
    model: raw.model,
    capabilities: [...raw.capabilities],
    expiry: raw.expiry,
  };
}

export function parseSig(raw: unknown): BundleSignature {
  if (!isPlainObject(raw) || !isPointDec(raw.R8) || !isDecString(raw.S)) {
    throw new VerifyDenial('invalid_bundle', 'sig is missing or has ill-typed fields');
  }
  return { R8: { x: raw.R8.x, y: raw.R8.y }, S: raw.S };
}

/** Decode + structurally validate a `bvp/1` presentation bundle. */
export function parseBundle(bundleString: string): ParsedBundle {
  const obj = decode(bundleString);

  if (obj.bvp !== 1) {
    throw new VerifyDenial('unsupported_version', 'unsupported bvp version', {
      expected: 1,
      got: obj.bvp,
    });
  }

  const agent = parseAgent(obj.agent);
  const human = parseHuman(obj.human);
  const delegation = parseDelegation(obj.delegation);
  const binding = parseBinding(obj.binding);
  const sig = parseSig(obj.sig);

  const parsed: ParsedBundle = { bvp: 1, agent, binding, sig };
  if (human !== undefined) parsed.human = human;
  if (delegation !== undefined) parsed.delegation = delegation;
  return parsed;
}
