/**
 * Strict readers shared by the bundle parser, the classical verifier and the
 * external verifier transports. Each closes a gap left by a general-purpose
 * reader:
 *   - a lossy UTF-8 decode replaces invalid bytes; `decodeUtf8Strict` refuses them;
 *   - `BigInt()` accepts several spellings of one number; `isFieldElementString`
 *     accepts only the canonical decimal spelling;
 *   - `JSON.parse` rounds a number to a double; `isExactSafeIntegerToken`
 *     judges the exact value of the source token. It is a test of value, not
 *     of spelling: `1`, `1.0` and `10e-1` all denote the integer one.
 */

import { BN254_FIELD_ORDER } from '@bolyra/sdk/dist/identity.js';

/** Longest decimal string that can be below the BN254 field order. */
const MAX_FIELD_ELEMENT_DIGITS = 77;

/**
 * Decode bytes as UTF-8, or `null` when they are not valid UTF-8. A byte
 * order mark is kept in the text rather than dropped, so a JSON parse of the
 * result rejects it.
 */
export function decodeUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * True for the one canonical spelling of a field element: decimal digits, no
 * sign, no leading zero, no whitespace, below the BN254 field order
 * (spec §4.4). `BigInt()` alone also accepts hexadecimal, octal, binary,
 * surrounding whitespace and the empty string.
 */
export function isFieldElementString(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= MAX_FIELD_ELEMENT_DIGITS &&
    /^(0|[1-9][0-9]*)$/.test(value) &&
    BigInt(value) < BN254_FIELD_ORDER
  );
}

/**
 * True when a JSON number token denotes exactly an integer no larger than
 * `Number.MAX_SAFE_INTEGER` in magnitude. Decided on the token's digits,
 * never on the rounded double: `1800000600.000000001` is not an integer
 * although `JSON.parse` returns `1800000600` for it. Linear in the token.
 */
export function isExactSafeIntegerToken(token: string): boolean {
  const match = /^-?(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(token);
  if (match === null) return false;
  const digits = match[1] + (match[2] ?? '');
  let first = 0;
  while (first < digits.length && digits[first] === '0') first += 1;
  if (first === digits.length) return true; // zero, however it is written
  let last = digits.length;
  while (digits[last - 1] === '0') last -= 1;
  const significant = digits.slice(first, last);
  const trailingZeros = digits.length - last;

  // value = significant × 10^power, power = exponent − fraction digits + trailing zeros
  const exponentText = match[3] ?? '0';
  const negative = exponentText[0] === '-';
  let start = exponentText[0] === '-' || exponentText[0] === '+' ? 1 : 0;
  while (start < exponentText.length - 1 && exponentText[start] === '0') start += 1;
  const magnitude = exponentText.slice(start);
  // An exponent with more digits than this is larger than ten times the
  // token's own length, so no count of digits in the token can offset it:
  // the value is a fraction (negative) or far above 2^53 (positive).
  if (magnitude.length > String(token.length).length + 1) return false;
  const exponent = negative ? -Number(magnitude) : Number(magnitude);
  const power = exponent - (match[2]?.length ?? 0) + trailingZeros;
  if (power < 0) return false; // a non-zero digit sits after the decimal point
  if (significant.length + power > 16) return false; // above 2^53 - 1
  return BigInt(significant) * 10n ** BigInt(power) <= BigInt(Number.MAX_SAFE_INTEGER);
}

/**
 * Walk JSON text that `JSON.parse` has already accepted and call `onNumber`
 * with the source text of every number that is a member of an object nested
 * at most `maxDepth` objects deep with no array above it, together with the
 * member names leading to it. Deeper numbers and numbers inside arrays are
 * skipped without work proportional to their depth, so the walk is linear in
 * the text. Iterative: nesting depth cannot exhaust the stack.
 *
 * Every NUMBER occurrence of a repeated member name is reported, although
 * `JSON.parse` keeps only the last occurrence. Occurrences that are not
 * numbers are not reported; repeated names are otherwise left to the caller.
 */
export function forEachShallowNumberToken(
  text: string,
  maxDepth: number,
  onNumber: (path: readonly string[], token: string) => void,
): void {
  /** One entry per open container: true for an object, false for an array. */
  const isObject: boolean[] = [];
  /** Whether the next string in each open object is a member name. */
  const expectKey: boolean[] = [];
  /** Current member name of the outermost `maxDepth` containers. */
  const keys: string[] = [];
  let arrays = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    const depth = isObject.length;
    if (ch === 0x7b /* { */ || ch === 0x5b /* [ */) {
      const object = ch === 0x7b;
      isObject.push(object);
      expectKey.push(object);
      if (!object) arrays += 1;
      i += 1;
    } else if (ch === 0x7d /* } */ || ch === 0x5d /* ] */) {
      if (isObject.pop() === false) arrays -= 1;
      expectKey.pop();
      i += 1;
    } else if (ch === 0x2c /* , */) {
      if (depth > 0 && isObject[depth - 1]) expectKey[depth - 1] = true;
      i += 1;
    } else if (ch === 0x3a /* : */) {
      if (depth > 0) expectKey[depth - 1] = false;
      i += 1;
    } else if (ch === 0x22 /* " */) {
      let end = i + 1;
      for (;;) {
        const c = text.charCodeAt(end);
        if (c === 0x22) break;
        end += c === 0x5c /* \ */ ? 2 : 1;
      }
      if (depth > 0 && depth <= maxDepth && expectKey[depth - 1]) {
        keys[depth - 1] = JSON.parse(text.slice(i, end + 1)) as string;
      }
      i = end + 1;
    } else if (ch === 0x2d /* - */ || (ch >= 0x30 && ch <= 0x39)) {
      let end = i + 1;
      for (; end < text.length; end += 1) {
        const c = text.charCodeAt(end);
        const part =
          (c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2d || c === 0x2e || c === 0x45 || c === 0x65;
        if (!part) break;
      }
      if (arrays === 0 && depth > 0 && depth <= maxDepth) {
        onNumber(keys.slice(0, depth), text.slice(i, end));
      }
      i = end;
    } else {
      i += 1; // whitespace and the letters of true / false / null
    }
  }
}
