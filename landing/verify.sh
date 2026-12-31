#!/usr/bin/env bash
# landing/verify.sh — regression check for bolyra.ai/402
#
# Asserts the live page returns 200, that the Quickstart samples still
# reference the published npm package, and that the conformance figure
# stays grounded in the actual count of test vectors.
#
# Exit non-zero on first failure. Run after ./landing/deploy.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURES_DIR="$SCRIPT_DIR/fixtures"

URL_402="https://bolyra.ai/402"
URL_ROOT="https://bolyra.ai/"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "OK:   $*"; }

echo "→ HEAD $URL_402"
STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$URL_402")
[ "$STATUS" = "200" ] || fail "/402 returned HTTP $STATUS (expected 200)"
pass "/402 returns 200"

echo "→ HEAD $URL_ROOT"
STATUS_ROOT=$(curl -s -o /dev/null -w "%{http_code}" "$URL_ROOT")
[ "$STATUS_ROOT" = "200" ] || fail "/ returned HTTP $STATUS_ROOT (expected 200)"
pass "/ returns 200"

TMP=$(mktemp /tmp/bolyra-402.XXXXXX.html)
trap 'rm -f "$TMP"' EXIT
ROOT_TMP=$(mktemp /tmp/bolyra-root.XXXXXX.html)
trap 'rm -f "$TMP" "$ROOT_TMP"' EXIT
curl -fsSL "$URL_402" -o "$TMP"
curl -fsSL "$URL_ROOT" -o "$ROOT_TMP"

# Resolve the version to test for a package.
#
# These versions are deliberately NOT hardcoded. Hand-maintained pins go stale
# silently: the check keeps passing against an old published build while the
# page advertises a newer one, so it stops proving anything about what users
# actually install (exactly the blind spot the X402 outage created). Prefer the
# version the live page advertises, since "what the page claims works" is the
# invariant under test; fall back to the latest published version for packages
# the page mentions without pinning.
advertised_version() {
  local pkg="$1" vers count ver
  # The package must actually appear on the page. "No evidence found" is a
  # failure, not a reason to silently fall back to whatever npm calls latest.
  grep -Fqh -- "$pkg" "$ROOT_TMP" "$TMP" \
    || fail "$pkg is not mentioned on the live page — refusing to guess a version"

  # Collect every DISTINCT pinned version. Taking the first match would
  # reintroduce the stale-pin blind spot: a page carrying both an old and a new
  # reference would quietly test whichever appeared first.
  vers=$(grep -ohE "${pkg}@[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?" "$ROOT_TMP" "$TMP" 2>/dev/null \
         | sed "s|^${pkg}@||" | sort -u || true)
  count=$(printf '%s' "$vers" | grep -c . || true)

  if [ "$count" -gt 1 ]; then
    fail "$pkg is advertised at conflicting versions on the page: $(echo "$vers" | tr '\n' ' ')"
  elif [ "$count" -eq 1 ]; then
    printf '%s' "$vers"
    return
  fi

  # Mentioned but not pinned: test the latest published build, which is what a
  # reader following an unpinned install instruction would get.
  ver=$(npm view "$pkg" version 2>/dev/null | tr -d '[:space:]' || true)
  [ -n "$ver" ] || fail "could not resolve a version for $pkg (page pins none and npm view failed)"
  echo "      $pkg: mentioned but not pinned on the page, testing latest published ($ver)" >&2
  printf '%s' "$ver"
}
BYTES=$(wc -c < "$TMP" | tr -d ' ')
[ "$BYTES" -gt 10000 ] || fail "/402 body suspiciously small ($BYTES bytes)"
pass "downloaded /402 ($BYTES bytes)"

# Required string assertions.
declare -a NEEDLES=(
  "PAYMENT-REQUIRED"
  "@bolyra/sdk"
  "@bolyra/payment-protocols"
  "createX402Authorization"
  "verifyX402Authorization"
  'role="tablist"'
  'aria-selected'
)

for needle in "${NEEDLES[@]}"; do
  if grep -qF "$needle" "$TMP"; then
    pass "page contains: $needle"
  else
    fail "page missing: $needle"
  fi
done

# Negative assertions — these should NOT appear.
declare -a FORBIDDEN=(
  'onclick="copyPanel'
  'class="mono"'
)

for needle in "${FORBIDDEN[@]}"; do
  if grep -qF "$needle" "$TMP"; then
    fail "page still contains forbidden token: $needle"
  else
    pass "page is clean of: $needle"
  fi
done

# Root page (/) assertions: the acceptance-exercise offer (2026-10-11) replaced
# the "90 days, fixed fee" pilot line and the personal-Gmail CTA; neither may return.
declare -a ROOT_NEEDLES=(
  '$5,000 for a two-week acceptance exercise covering one customer-operated agent workflow'
  'Simulated sample'
  'mailto:hello@bolyra.ai?subject=acceptance%20exercise'
  'href="/evidence-report-sample"'
  'authorization preceded whatever the endpoint did'
  'class="limits-table"'
)

for needle in "${ROOT_NEEDLES[@]}"; do
  if grep -qF "$needle" "$ROOT_TMP"; then
    pass "root page contains: $needle"
  else
    fail "root page missing: $needle"
  fi
done

declare -a ROOT_FORBIDDEN=(
  '90 days, fixed fee'
  'kondojuviswanadha@gmail.com'
)

for needle in "${ROOT_FORBIDDEN[@]}"; do
  if grep -qF "$needle" "$ROOT_TMP"; then
    fail "root page still contains forbidden token: $needle"
  else
    pass "root page is clean of: $needle"
  fi
done

# Published SIMULATED evidence-report sample (2026-10-18): both HTML aliases and the
# five downloads must be byte-identical to the committed artifacts, so a stale or
# partial publication cannot pass on needles alone.
echo "→ evidence-report-sample: live bytes vs committed artifacts"
SAMPLE_TMP=$(mktemp -d /tmp/bolyra-sample.XXXXXX)
trap 'rm -rf "$SAMPLE_TMP" "$TMP" "$ROOT_TMP"' EXIT
sample_same() { # $1=url path  $2=committed file
  local url="https://bolyra.ai$1" code
  code=$(curl -s -o "$SAMPLE_TMP/live" -w "%{http_code}" "$url")
  [ "$code" = "200" ] || fail "$1 returned HTTP $code (expected 200)"
  cmp -s "$SAMPLE_TMP/live" "$2" || fail "$1 differs from committed $(basename "$2")"
  pass "$1 is byte-identical to the committed artifact"
}
sample_same "/evidence-report-sample"      "$SCRIPT_DIR/evidence-report-sample.html"
sample_same "/evidence-report-sample.html" "$SCRIPT_DIR/evidence-report-sample.html"
sample_same "/evidence-report-sample/report.json" "$SCRIPT_DIR/evidence-report-sample/report.json"
for BF in receipts.jsonl summary.json signer.json VERIFY.txt; do
  sample_same "/evidence-report-sample/bundle/$BF" "$SCRIPT_DIR/evidence-report-sample/bundle/$BF"
done
grep -qF 'SIMULATED SAMPLE' "$SCRIPT_DIR/evidence-report-sample.html" || fail "committed sample page lacks the SIMULATED SAMPLE banner"
node -e '
  const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const failed = r.findings.filter((f) => f.status === "FAILED").length;
  if (!r.findings.length || failed !== 0) { console.error("sample report.json: findings=" + r.findings.length + " FAILED=" + failed); process.exit(1); }
' "$SCRIPT_DIR/evidence-report-sample/report.json" || fail "committed sample report.json has no findings or a FAILED finding"
pass "sample report.json has findings and zero FAILED"

# npm registry sanity — the advertised @bolyra/payment-protocols must resolve.
PP_VERSION=$(advertised_version "@bolyra/payment-protocols")
echo "→ GET registry.npmjs.org/@bolyra/payment-protocols/$PP_VERSION"
NPM_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://registry.npmjs.org/@bolyra/payment-protocols/$PP_VERSION")
[ "$NPM_STATUS" = "200" ] || fail "@bolyra/payment-protocols@$PP_VERSION returned HTTP $NPM_STATUS"
pass "@bolyra/payment-protocols@$PP_VERSION resolves on npm"

# Runtime symbol resolution — the page advertises specific exports from the
# published npm packages. Grep proves "the symbol is mentioned on the page";
# this proves "the symbol actually exists on the npm tarball users install".
# Caught nothing on 2026-05-30 only because we already shipped 0.3.1; the
# preceding 14h X402 outage is what motivated this check (verify.sh saw the
# string in HTML, but createX402Authorization was missing from 0.3.0).
echo "→ runtime symbol resolution against published packages"
SDK_VERSION=$(advertised_version "@bolyra/sdk")
echo "      testing @bolyra/sdk@$SDK_VERSION, @bolyra/payment-protocols@$PP_VERSION"
WORKDIR=$(mktemp -d /tmp/bolyra-verify.XXXXXX)
trap 'rm -rf "$WORKDIR" "$SAMPLE_TMP" "$TMP" "$ROOT_TMP"' EXIT
(
  cd "$WORKDIR"
  npm init -y >/dev/null 2>&1
  npm install --silent --no-audit --no-fund \
    "@bolyra/sdk@${SDK_VERSION}" \
    "@bolyra/payment-protocols@${PP_VERSION}" >/dev/null 2>&1
) || fail "npm install of published packages failed"

( cd "$WORKDIR" && node -e '
const sdk = require("@bolyra/sdk");
const pp  = require("@bolyra/payment-protocols");
const expected = {
  "@bolyra/sdk": ["createHumanIdentity","createAgentCredential","proveHandshake","verifyHandshake","createDevIdentities"],
  "@bolyra/payment-protocols": ["createX402Authorization","verifyX402Authorization","verifyStripeACPSpend","createIssuerQuotePayeeResolver","x402LocalChallenge"],
};
const mods = { "@bolyra/sdk": sdk, "@bolyra/payment-protocols": pp };
let bad = 0;
for (const [pkg, syms] of Object.entries(expected)) {
  for (const s of syms) {
    const t = typeof mods[pkg][s];
    if (t === "function") console.log("OK:    " + pkg + "." + s + " resolves");
    else { console.error("FAIL:  " + pkg + "." + s + " is " + t + " (expected function)"); bad++; }
  }
}
process.exit(bad ? 1 : 0);
' ) || fail "advertised symbol(s) missing from published packages — see FAIL lines above"

# Tamper-rejection runtime gate — the #zk-demo section of bolyra.ai claims
# "flip one byte of a proof and the pairing check fails by construction".
# Prove it: run snarkjs.groth16.verify against the pinned proof fixtures
# under landing/fixtures/, using the vkeys shipped inside the published
# @bolyra/payment-protocols tarball. Then mutate one hex digit of
# agentProof.pi_a[0] and re-verify — the result MUST flip from true to
# false. If a tamper is silently accepted, the cryptographic claim on the
# landing is broken and we fail-fast before anyone trusts the site.
echo "→ runtime tamper-rejection test (1-byte flip of agentProof.pi_a[0])"
[ -f "$FIXTURES_DIR/humanProof.json" ] || fail "missing fixture: $FIXTURES_DIR/humanProof.json"
[ -f "$FIXTURES_DIR/agentProof.json" ] || fail "missing fixture: $FIXTURES_DIR/agentProof.json"
[ -f "$FIXTURES_DIR/nonce.txt" ]      || fail "missing fixture: $FIXTURES_DIR/nonce.txt"
cp -R "$FIXTURES_DIR" "$WORKDIR/fixtures"

( cd "$WORKDIR" && node -e '
const fs = require("fs");
const path = require("path");
const sdk = require("@bolyra/sdk");

const fixturesDir = path.join(process.cwd(), "fixtures");
// @bolyra/payment-protocols ships HumanUniqueness_vkey.json and
// AgentPolicy_groth16_vkey.json under vkeys/ — the same filenames the
// SDK looks for when circuitDir is set.
const vkeyDir     = path.join(process.cwd(), "node_modules/@bolyra/payment-protocols/vkeys");

const humanProof = JSON.parse(fs.readFileSync(path.join(fixturesDir, "humanProof.json"), "utf8"));
const agentProof = JSON.parse(fs.readFileSync(path.join(fixturesDir, "agentProof.json"), "utf8"));
const nonce      = BigInt(fs.readFileSync(path.join(fixturesDir, "nonce.txt"), "utf8").trim());

(async () => {
  // Leg 1: unmodified proofs must verify.
  const good = await sdk.verifyHandshake(humanProof, agentProof, nonce, { circuitDir: vkeyDir });
  if (!good.verified) {
    console.error("FAIL: pinned fixtures failed to verify against published vkeys (drift between @bolyra/sdk and @bolyra/payment-protocols vkeys?)");
    process.exit(1);
  }
  console.log("OK:    unmodified handshake verifies");

  // Leg 2: tamper agentProof.pi_a[0]. snarkjs decimal strings stay in
  // Fp regardless of which digit we flip; mutating a LOW-order digit
  // keeps the tampered value well-formed enough that the verifier
  // runs the pairing check and returns verified=false, rather than
  // throwing on a malformed encoding. We strictly assert
  // verified===false here (NOT "threw OR false") so the gate
  // distinguishes a real pairing rejection from an exception path.
  const tampered = JSON.parse(JSON.stringify(agentProof));
  const orig = tampered.proof.pi_a[0];
  // Flip the last digit; wraps 0..9 -> (d+1)%10.
  const lastDigit = parseInt(orig.slice(-1), 10);
  tampered.proof.pi_a[0] = orig.slice(0, -1) + ((lastDigit + 1) % 10).toString();

  const bad = await sdk.verifyHandshake(humanProof, tampered, nonce, { circuitDir: vkeyDir });
  if (bad.verified !== false) {
    console.error("FAIL: tampered agentProof.pi_a[0] was SILENTLY ACCEPTED (verified=" + bad.verified + ").");
    console.error("       The landing #zk-demo claim is broken — block this deploy.");
    process.exit(1);
  }
  console.log("OK:    tampered agentProof rejected (verified=false)");
  // snarkjs/ffjavascript leave worker threads + open handles after
  // groth16.verify. Without an explicit exit, node -e can sit idle
  // and block deploy.sh on the implicit shell timeout.
  process.exit(0);
})().catch((e) => { console.error("FAIL: tamper test threw unexpectedly:", e); process.exit(1); });
' ) || fail "tamper-rejection runtime gate failed"

# Version drift guard — the page must advertise the versions npm actually
# serves. Landing copy went stale twice in two days (still selling 0.2.x
# after 0.4.0 shipped, then 0.4.0 after 0.5.0); a third drift now blocks
# the deploy instead of shipping.
LIVE_HTML=$(curl -s "https://bolyra.ai/?vguard=$(date +%s)")
guard_version() { # $1=pkg  $2=literal prefix the page must show before the version
  local pkg="$1" prefix="$2" published
  published=$(npm view "$pkg" version 2>/dev/null) || fail "npm view $pkg failed — cannot verify advertised versions"
  # Herestring, not a pipe: under `set -o pipefail`, grep -q exiting on an
  # early match SIGPIPEs the echo and the successful check reads as failure.
  if grep -qF "${prefix}${published}" <<< "$LIVE_HTML"; then
    pass "version match: page advertises ${prefix}${published} ($pkg)"
  else
    fail "version drift: npm has $pkg@$published but page lacks '${prefix}${published}' — update landing/index.html"
  fi
}
guard_version "@bolyra/gateway" "@bolyra/gateway@"
guard_version "@bolyra/gateway" "npm v"
guard_version "@bolyra/sdk"     "TS SDK at v"
guard_version "@bolyra/cli"     "@bolyra/cli@"
# @bolyra/mpp is advertised with a pinned version but nothing verified it,
# which is the same blind spot the stale SDK/PP pins had: the page can claim
# a version that is no longer what `npm install` gives a reader.
guard_version "@bolyra/mpp"     "@bolyra/mpp@"
# Same blind spot, found 2026-11-17: receipts 0.12.0 (changelog 2026-10-25,
# on npm 2026-10-26) and the page kept advertising 0.11.0 for three weeks
# because nothing guarded it.
guard_version "@bolyra/receipts" "@bolyra/receipts@"
guard_version "@bolyra/payment-protocols" "@bolyra/payment-protocols@"
# @bolyra/adk is advertised with a pinned version in the Frameworks row.
guard_version "@bolyra/adk" "@bolyra/adk@"

# The "N vectors, set X" figure on the Standards card must equal the vector
# file in this checkout (also found stale 2026-11-17: 125 / 0.10.0 vs 126 / 0.11.0).
VEC_FILE="$SCRIPT_DIR/../spec/test-vectors.json"
VEC_CLAIM=$(node -e 'const d=require(process.argv[1]);process.stdout.write(d.vectors.length+" vectors, set "+d.version)' "$VEC_FILE") || fail "could not read $VEC_FILE"
grep -qF "$VEC_CLAIM" <<< "$LIVE_HTML" || fail "vector figure drift: spec/test-vectors.json is '$VEC_CLAIM' but the root page does not say so"
pass "root page vector figure matches spec/test-vectors.json ($VEC_CLAIM)"
# /402 carried a hand-typed "49 vectors" from June 2026 until this check
# replaced the hard-coded needle; it reads the same file as the root page.
grep -qF "$VEC_CLAIM" "$TMP" || fail "vector figure drift: spec/test-vectors.json is '$VEC_CLAIM' but /402 does not say so"
pass "/402 vector figure matches spec/test-vectors.json ($VEC_CLAIM)"

guard_version "@bolyra/evc-conformance" "@bolyra/evc-conformance@"

# The advertised vector count must equal what the ADVERTISED package version
# actually loads. Pin and count are both read from $LIVE_HTML — the SAME fetch —
# not from the earlier $ROOT_TMP snapshot, so two CDN edges cannot be validated
# against each other. Full semver (prerelease AND +build metadata) is captured
# so the whole-string comparison below cannot be satisfied by a truncation:
# guard_version above only proves the page CONTAINS the latest, which both
# "0.6.0-rc.1" and "0.6.0+build.1" would satisfy for 0.6.0.
EVC_ADVERTISED=$(grep -oE '@bolyra/evc-conformance@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?' <<< "$LIVE_HTML" | sed 's|^@bolyra/evc-conformance@||' | sort -u || true)
[ "$(printf '%s' "$EVC_ADVERTISED" | grep -c . || true)" = "1" ] || fail "page must pin exactly one @bolyra/evc-conformance version (got: '$(echo "$EVC_ADVERTISED" | tr '\n' ' ')')"
EVC_LATEST=$(npm view "@bolyra/evc-conformance" version 2>/dev/null | tr -d '[:space:]') || fail "npm view @bolyra/evc-conformance failed"
[ "$EVC_ADVERTISED" = "$EVC_LATEST" ] || fail "page pins @bolyra/evc-conformance@$EVC_ADVERTISED but npm latest is $EVC_LATEST"
# Exactly one DISTINCT advertised count: taking the first match would let a page
# that says both 40 and 41 pass against whichever the package happens to load.
ADVERTISED_COUNT=$(grep -oE '[0-9]+ wire-contract vectors' <<< "$LIVE_HTML" | grep -oE '^[0-9]+' | sort -u || true)
[ "$(printf '%s' "$ADVERTISED_COUNT" | grep -c . || true)" = "1" ] || fail "page must advertise exactly one wire-contract vector count (got: '$(echo "$ADVERTISED_COUNT" | tr '\n' ' ')')"
# Run the pinned package and require BOTH a zero exit and exactly one count
# line. The bare run executes the built-in reference host (exit 0 on 0.6.0);
# a `|| true` here would let a crash after the count line read as green.
EVC_TMP=$(mktemp -d)
if ! EVC_OUT=$(cd "$EVC_TMP" && npx -y "@bolyra/evc-conformance@${EVC_ADVERTISED}" 2>&1); then
  rm -rf "$EVC_TMP"; fail "@bolyra/evc-conformance@$EVC_ADVERTISED exited non-zero: $(tail -3 <<< "$EVC_OUT" | tr '\n' ' ')"
fi
rm -rf "$EVC_TMP"
LOADED_COUNT=$(grep -oE '^[0-9]+ test vectors loaded' <<< "$EVC_OUT" | grep -oE '^[0-9]+' | sort -u || true)
[ "$(printf '%s' "$LOADED_COUNT" | grep -c . || true)" = "1" ] || fail "expected exactly one '<N> test vectors loaded' line from @bolyra/evc-conformance@$EVC_ADVERTISED (got: '$(echo "$LOADED_COUNT" | tr '\n' ' ')')"
if [ "$ADVERTISED_COUNT" = "$LOADED_COUNT" ]; then
  pass "vector count: page advertises $ADVERTISED_COUNT, @bolyra/evc-conformance@$EVC_ADVERTISED loads $LOADED_COUNT"
else
  fail "vector count drift: page advertises $ADVERTISED_COUNT but @bolyra/evc-conformance@$EVC_ADVERTISED loads $LOADED_COUNT"
fi

# PR #244 decision (2026-12-12): permit the existing Hosted Verify design
# partner preview, without promising a production hosted platform.
# This supersedes the blanket 2026-08-27 positioning ban.
# Retired phrases remain forbidden; all required copy gates remain in force.
for phrase in "hosted verifier preview" "Hosted <code>POST /v1/verify</code> preview" "managed verifier path" "Managed operations when you need them"; do
  if grep -qF "$phrase" <<< "$LIVE_HTML"; then fail "removed copy reappeared on the live page: '$phrase'"; fi
done
pass "none of the retired hosted-platform phrases are on the live page"
grep -qF "11 domain-agnostic wire-envelope vectors" <<< "$LIVE_HTML" || fail "root page lacks '11 domain-agnostic wire-envelope vectors'"
grep -qF 'href="/conformance"' <<< "$LIVE_HTML" || fail "root page does not link /conformance"
pass "root page advertises 11 envelope vectors and links /conformance"

# Design partner page (2026-12-12): the root must link it and both URL forms
# must serve the page with its application form and its preview label.
grep -qF 'href="/design-partners"' <<< "$LIVE_HTML" || fail "root page does not link /design-partners"
for u in "https://bolyra.ai/design-partners" "https://bolyra.ai/design-partners.html"; do
  resp=$(curl -s -w $'\n%{http_code}' "$u?vguard=$(date +%s)") || fail "fetch failed: $u"
  [ "${resp##*$'\n'}" = "200" ] || fail "$u returned ${resp##*$'\n'}"
  grep -qF '<title>Bolyra design partner program</title>' <<< "$resp" || fail "$u is not the design partner page (wrong title)"
  grep -qF 'id="apply-form"' <<< "$resp" || fail "$u lacks the application form"
  grep -qF 'Not a production SLA offering' <<< "$resp" || fail "$u lacks the preview label"
done
pass "/design-partners and /design-partners.html serve the application form and the preview label"

# "How Bolyra works" walkthrough (2026-10-03): the root must link it and both URL
# forms must serve the inline page (title + stage persist key), with HTTP 200.
grep -qF 'href="/video-how-it-works"' <<< "$LIVE_HTML" || fail "root page does not link /video-how-it-works"
for u in "https://bolyra.ai/video-how-it-works" "https://bolyra.ai/video-how-it-works.html"; do
  resp=$(curl -s -w $'\n%{http_code}' "$u?vguard=$(date +%s)") || fail "fetch failed: $u"
  code=${resp##*$'\n'}; body=${resp%$'\n'*}
  [ "$code" = "200" ] || fail "$u returned HTTP $code"
  grep -qF 'persistKey="bolyra-how"' <<< "$body" || fail "$u lacks persistKey=\"bolyra-how\""
  grep -qF '<title>How Bolyra Works</title>' <<< "$body" || fail "$u lacks the How Bolyra Works title"
done
pass "root links /video-how-it-works; both URL forms serve the inline walkthrough"

# The live conformance page must be exactly the page generated from the
# registry in this checkout. First prove the checkout is self-consistent
# (page == registry): otherwise a stale local page and a stale live page could
# match each other after claims.json changed. Then compare every URL a reader
# can hit: the bare path links use, the .html path, and a cache-busted fetch
# (what a fresh edge serves). All three must be byte-identical to the local
# file. Convention: verify.sh runs from the same checkout deploy.sh deployed
# from; there is no deployed-commit marker on the site to anchor on.
node "$SCRIPT_DIR/gen-conformance.js" --check >/dev/null || fail "landing/conformance.html drifts from interop/claims.json in this checkout — run node landing/gen-conformance.js"
CONF_TMP=$(mktemp)
for url in "https://bolyra.ai/conformance" "https://bolyra.ai/conformance.html" "https://bolyra.ai/conformance?vguard=$(date +%s)"; do
  curl -fsS "$url" -o "$CONF_TMP" || { rm -f "$CONF_TMP"; fail "GET $url failed"; }
  cmp -s "$CONF_TMP" "$SCRIPT_DIR/conformance.html" || { rm -f "$CONF_TMP"; fail "$url differs from landing/conformance.html (stale CDN or wrong deploy source)"; }
done
rm -f "$CONF_TMP"
pass "/conformance, /conformance.html and a cache-busted fetch are byte-identical to landing/conformance.html ($(grep -c '<h2 class="claim-id">' "$SCRIPT_DIR/conformance.html") claims)"

# The live playground must be exactly the committed, gate-tested page. Same
# convention as /conformance: verify.sh runs from the checkout deploy.sh
# deployed from. Byte identity FIRST, so that everything executed below runs
# against bytes proven to be the locally tested artifact; then the needles,
# forbidden legacy markers, a three-way version equality (page pin ==
# apps/playground lockfile == bundle constant, via the artifact test), and the
# extracted-artifact smoke on the FETCHED bytes.
PLAYGROUND_APP="$SCRIPT_DIR/../apps/playground"
PG_TMP=$(mktemp)
for url in "https://bolyra.ai/playground" "https://bolyra.ai/playground.html" "https://bolyra.ai/playground?vguard=$(date +%s)"; do
  curl -fsS "$url" -o "$PG_TMP" || { rm -f "$PG_TMP"; fail "GET $url failed"; }
  cmp -s "$PG_TMP" "$SCRIPT_DIR/playground.html" || { rm -f "$PG_TMP"; fail "$url differs from landing/playground.html (stale CDN or wrong deploy source)"; }
done
pass "/playground, /playground.html and a cache-busted fetch are byte-identical to landing/playground.html"
PG_PIN=$(grep -oE '@bolyra/receipts@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' "$PG_TMP" | sed 's|^@bolyra/receipts@||' | sort -u || true)
[ "$(printf '%s' "$PG_PIN" | grep -c . || true)" = "1" ] || { rm -f "$PG_TMP"; fail "/playground must pin exactly one @bolyra/receipts version (got: '$(echo "$PG_PIN" | tr '\n' ' ')')"; }
for needle in "@bolyra/receipts@$PG_PIN" "Verify receipts" "Simulate spend policy" 'id="playground-bundle"' "is never included in analytics requests" "Our hosting access logs record request metadata, including IP addresses and browser information."; do
  grep -qF "$needle" "$PG_TMP" || { rm -f "$PG_TMP"; fail "/playground lacks '$needle'"; }
done
for forbidden in "text/babel" "unpkg.com/react" "secp256k1-keccak256" "Delegation Flow" "Gateway Simulation" "plausible.io" "loads Plausible analytics"; do
  ! grep -qF "$forbidden" "$PG_TMP" || { rm -f "$PG_TMP"; fail "/playground still contains legacy marker '$forbidden'"; }
done
pass "/playground needles present, legacy markers absent"
# The usage-signal endpoint must answer 200 (HEAD, no query: the usage report ignores requests without ev=).
E_STATUS=$(curl -s -o /dev/null -I -w "%{http_code}" "https://bolyra.ai/e") || true
[ "$E_STATUS" = "200" ] || { rm -f "$PG_TMP"; fail "usage-signal endpoint https://bolyra.ai/e returned $E_STATUS, expected 200"; }
pass "usage-signal endpoint /e answers 200"
PG_LOCK=$(node -e 'const l=require(require("path").resolve(process.argv[1]));process.stdout.write(l.packages["node_modules/@bolyra/receipts"].version)' "$PLAYGROUND_APP/package-lock.json") || { rm -f "$PG_TMP"; fail "cannot read @bolyra/receipts from apps/playground/package-lock.json"; }
PG_CONFIG=$(node -e 'process.stdout.write(require(require("path").resolve(process.argv[1])).config.receiptsVersion)' "$PLAYGROUND_APP/package.json")
[ "$PG_PIN" = "$PG_LOCK" ] && [ "$PG_PIN" = "$PG_CONFIG" ] || { rm -f "$PG_TMP"; fail "@bolyra/receipts version drift: page pins $PG_PIN, lockfile installs $PG_LOCK, package config says $PG_CONFIG"; }
PG_NPM=$(npm view "@bolyra/receipts@$PG_PIN" version 2>/dev/null | tr -d '[:space:]') || true
[ "$PG_NPM" = "$PG_PIN" ] || { rm -f "$PG_TMP"; fail "@bolyra/receipts@$PG_PIN is not resolvable on npm (got '$PG_NPM')"; }
pass "/playground pins @bolyra/receipts@$PG_PIN == lockfile == package config; version exists on npm (latest is not required)"
# Phase B: the 402 decoder mirrors the header/leg rules of a pinned @bolyra/payment-protocols
# (browser port, differentially tested); the page pin must equal the lockfile and the package
# config, and resolve on npm (latest not required).
PP_PIN=$(grep -oE '@bolyra/payment-protocols@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' "$PG_TMP" | sed 's|^@bolyra/payment-protocols@||' | sort -u || true)
[ "$(printf '%s' "$PP_PIN" | grep -c . || true)" = "1" ] || { rm -f "$PG_TMP"; fail "/playground must pin exactly one @bolyra/payment-protocols version (got: '$(echo "$PP_PIN" | tr '\n' ' ')')"; }
for needle in "Decode a 402" "EVC wire shapes" "@bolyra/payment-protocols@$PP_PIN"; do
  grep -qF "$needle" "$PG_TMP" || { rm -f "$PG_TMP"; fail "/playground lacks '$needle'"; }
done
PP_LOCK=$(node -e 'const l=require(require("path").resolve(process.argv[1]));process.stdout.write(l.packages["node_modules/@bolyra/payment-protocols"].version)' "$PLAYGROUND_APP/package-lock.json") || { rm -f "$PG_TMP"; fail "cannot read @bolyra/payment-protocols from apps/playground/package-lock.json"; }
PP_CONFIG=$(node -e 'process.stdout.write(require(require("path").resolve(process.argv[1])).config.paymentProtocolsVersion)' "$PLAYGROUND_APP/package.json")
[ "$PP_PIN" = "$PP_LOCK" ] && [ "$PP_PIN" = "$PP_CONFIG" ] || { rm -f "$PG_TMP"; fail "@bolyra/payment-protocols version drift: page pins $PP_PIN, lockfile installs $PP_LOCK, package config says $PP_CONFIG"; }
PP_NPM=$(npm view "@bolyra/payment-protocols@$PP_PIN" version 2>/dev/null | tr -d '[:space:]') || true
[ "$PP_NPM" = "$PP_PIN" ] || { rm -f "$PG_TMP"; fail "@bolyra/payment-protocols@$PP_PIN is not resolvable on npm (got '$PP_NPM')"; }
pass "/playground Phase B needles present; pins @bolyra/payment-protocols@$PP_PIN == lockfile == package config; version exists on npm"
# Execute the fetched bundle: repository fixtures in, expected verdicts out.
if ! PG_OUT=$(cd "$PLAYGROUND_APP" && PLAYGROUND_HTML="$PG_TMP" node --test test/artifact.test.js 2>&1); then
  rm -f "$PG_TMP"; fail "extracted-artifact smoke on the LIVE /playground failed: $(grep -E '^(not ok|✖)' <<< "$PG_OUT" | head -3 | tr '\n' ' ')"
fi
rm -f "$PG_TMP"
pass "live /playground bundle executes the repository fixtures correctly (extracted-artifact smoke)"

# The live proposal-approval demo must be exactly the committed, gate-tested
# page (apps/proposal-approval builds it; deploy.sh ran its unit, build-drift
# and browser gates on these same bytes before upload). Byte identity first,
# then the statements a visitor relies on, then the pinned verifier version
# against the app's lockfile.
PA_APP="$SCRIPT_DIR/../apps/proposal-approval"
PA_TMP=$(mktemp "$WORKDIR/proposal-approval.XXXXXX")
for url in "https://bolyra.ai/proposal-approval" "https://bolyra.ai/proposal-approval.html" "https://bolyra.ai/proposal-approval?vguard=$(date +%s)"; do
  curl -fsS "$url" -o "$PA_TMP" || { rm -f "$PA_TMP"; fail "GET $url failed"; }
  cmp -s "$PA_TMP" "$SCRIPT_DIR/proposal-approval.html" || { rm -f "$PA_TMP"; fail "$url differs from landing/proposal-approval.html (stale CDN or wrong deploy source)"; }
done
pass "/proposal-approval, /proposal-approval.html and the timestamped query URL are byte-identical to landing/proposal-approval.html"
for needle in 'id="limits"' 'Interactive demonstration using fictional data.' 'Hosted Verify is not contacted.' 'Sending is simulated. No email is sent.' 'id="proposal-approval-bundle"' "Our hosting access logs record request metadata"; do
  grep -qF "$needle" "$PA_TMP" || { rm -f "$PA_TMP"; fail "/proposal-approval lacks '$needle'"; }
done
PA_PIN=$(grep -oE '@bolyra/receipts@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?' "$PA_TMP" | sed 's|^@bolyra/receipts@||' | sort -u) || fail "cannot read /proposal-approval receipts pin"
grep -F '<p class="pin">' "$PA_TMP" | grep -F "<code>@bolyra/receipts@$PA_PIN</code>" >/dev/null || fail "/proposal-approval lacks the visible receipts pin"
rm -f "$PA_TMP"
[ "$(printf '%s' "$PA_PIN" | grep -c . || true)" = "1" ] || fail "/proposal-approval must pin exactly one @bolyra/receipts version (got: '$(echo "$PA_PIN" | tr '\n' ' ')')"
PA_LOCK=$(node -e 'const l=require(require("path").resolve(process.argv[1]));process.stdout.write(l.packages["node_modules/@bolyra/receipts"].version)' "$PA_APP/package-lock.json") || fail "cannot read @bolyra/receipts from apps/proposal-approval/package-lock.json"
[ "$PA_PIN" = "$PA_LOCK" ] || fail "/proposal-approval shows @bolyra/receipts@$PA_PIN but apps/proposal-approval/package-lock.json has $PA_LOCK"
pass "/proposal-approval limits notice present; pins @bolyra/receipts@$PA_PIN == lockfile"

# GitHub link sanity — the page CTAs must resolve for unauthenticated visitors.
# GitHub returns 404 (not 403) for private repos, so this catches re-privatization too.
declare -a GH_URLS=(
  "https://github.com/bolyra/bolyra"
  "https://github.com/bolyra/bolyra/tree/main/integrations/payment-protocols"
  "https://github.com/bolyra/bolyra/tree/main/sdk"
  "https://github.com/bolyra/bolyra/tree/main/spec"
)
for u in "${GH_URLS[@]}"; do
  GH_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -L "$u")
  if [ "$GH_STATUS" = "200" ]; then
    pass "GitHub link 200: $u"
  else
    fail "GitHub link $GH_STATUS (repo private or moved?): $u"
  fi
done

echo "✓ all checks passed"
