#!/usr/bin/env bash
# landing/deploy.sh — deploy bolyra.ai
#
# bolyra.ai is hosted on S3 + CloudFront (no GitHub auto-deploy).
# This script uploads index.html and invalidates the CDN cache.
#
# Prereq: aws cli authenticated against the account that owns
#   - S3 bucket:           bolyra-ai-landing
#   - CloudFront dist ID:  E28JZX72HEYVTP
#
# Run from repo root:  ./landing/deploy.sh
# Or from landing/:    ./deploy.sh

set -euo pipefail

BUCKET="bolyra-ai-landing"
DISTRIBUTION_ID="E28JZX72HEYVTP"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INDEX="$SCRIPT_DIR/index.html"
PROTOCOL="$SCRIPT_DIR/402.html"
BLOG="$SCRIPT_DIR/blog.html"
BLOG1="$SCRIPT_DIR/blog-1.html"
BLOG2="$SCRIPT_DIR/blog-2.html"
BLOG3="$SCRIPT_DIR/blog-3.html"
BLOG4="$SCRIPT_DIR/blog-4.html"
BLOG5="$SCRIPT_DIR/blog-5.html"
BLOG6="$SCRIPT_DIR/blog-6.html"
VIDEO="$SCRIPT_DIR/video.html"
VIDEO2="$SCRIPT_DIR/video-receipts.html"
VIDEO3="$SCRIPT_DIR/video-delegation.html"
VIDEO4="$SCRIPT_DIR/video-handshake.html"
VIDEO5="$SCRIPT_DIR/video-devmode.html"
VIDEO6="$SCRIPT_DIR/video-offchain.html"
VIDEO7="$SCRIPT_DIR/video-frameworks.html"
VIDEO8="$SCRIPT_DIR/video-oauth.html"
VIDEO9="$SCRIPT_DIR/video-how-it-works.html"
PLAYGROUND="$SCRIPT_DIR/playground.html"
PROPOSAL_APPROVAL="$SCRIPT_DIR/proposal-approval.html"
CONFORMANCE="$SCRIPT_DIR/conformance.html"
OPERATOR_TRIAL="$SCRIPT_DIR/operator-trial.html"
DESIGN_PARTNERS="$SCRIPT_DIR/design-partners.html"
USAGE_BEACON="$SCRIPT_DIR/e"
EVIDENCE_SAMPLE="$SCRIPT_DIR/evidence-report-sample.html"
EVIDENCE_SAMPLE_DIR="$SCRIPT_DIR/evidence-report-sample"

for f in "$INDEX" "$PROTOCOL" "$BLOG" "$BLOG1" "$BLOG2" "$BLOG3" "$BLOG4" "$BLOG5" "$BLOG6" "$VIDEO" "$VIDEO2" "$VIDEO3" "$VIDEO4" "$VIDEO5" "$VIDEO6" "$VIDEO7" "$VIDEO8" "$VIDEO9" "$PLAYGROUND" "$PROPOSAL_APPROVAL" "$CONFORMANCE" "$OPERATOR_TRIAL" "$DESIGN_PARTNERS" "$USAGE_BEACON" "$EVIDENCE_SAMPLE" "$EVIDENCE_SAMPLE_DIR/report.json" "$EVIDENCE_SAMPLE_DIR/bundle/receipts.jsonl" "$EVIDENCE_SAMPLE_DIR/bundle/summary.json" "$EVIDENCE_SAMPLE_DIR/bundle/signer.json" "$EVIDENCE_SAMPLE_DIR/bundle/VERIFY.txt"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: $f not found" >&2
    exit 1
  fi
done

# Pre-upload gate for the "How Bolyra works" walkthrough (2026-10-03): the index
# must link it, the production page must be the fully inline build of its
# sources (landing/video/inline-how.mjs), and it must carry no external JSX
# and no analytics tag. verify.sh re-checks the LIVE URLs after upload.
grep -qF 'href="/video-how-it-works"' "$INDEX" || { echo "ERROR: index.html does not link /video-how-it-works" >&2; exit 1; }
grep -qF 'persistKey="bolyra-how"' "$VIDEO9" || { echo "ERROR: $VIDEO9 lacks persistKey=\"bolyra-how\"" >&2; exit 1; }
node "$SCRIPT_DIR/video/inline-how.mjs" --check || exit 1
node -e '
  const html = require("fs").readFileSync(process.argv[1], "utf8");
  const tags = [...html.matchAll(/<script\b[^>]*>/gi)].map((m) => m[0]);
  const bad = tags.filter((t) => /\bsrc\s*=\s*["\x27][^"\x27]*\.jsx["\x27]/i.test(t));
  if (bad.length) { console.error("ERROR: external JSX in " + process.argv[1] + ": " + bad.join(" | ")); process.exit(1); }
  if (/plausible\.io/.test(html)) { console.error("ERROR: analytics tag in " + process.argv[1]); process.exit(1); }
' "$VIDEO9" || exit 1
echo "OK: video-how-it-works.html is inline, analytics-free and linked from the index"

# Pre-upload gate for the design partner page (2026-12-12): the index CTA must
# link it, and the page must carry the application form and the preview label.
grep -qF 'href="/design-partners"' "$INDEX" || { echo "ERROR: index.html does not link /design-partners" >&2; exit 1; }
grep -qF '<title>Bolyra design partner program</title>' "$DESIGN_PARTNERS" || { echo "ERROR: $DESIGN_PARTNERS is not the design partner page (wrong title)" >&2; exit 1; }
grep -qF 'id="apply-form"' "$DESIGN_PARTNERS" || { echo "ERROR: $DESIGN_PARTNERS lacks the application form" >&2; exit 1; }
grep -qF 'Not a production SLA offering' "$DESIGN_PARTNERS" || { echo "ERROR: $DESIGN_PARTNERS lacks the preview label" >&2; exit 1; }
echo "OK: design-partners.html is linked from the index and carries the form and the preview label"

# Pre-upload gate for the published SIMULATED evidence-report sample (2026-10-18):
# the index must link it, the committed page + JSON + bundle must match a fresh run
# of the UNCHANGED report tool on the committed fixture (landing/evidence-sample/
# build.mjs --check, which also asserts the baseline status counts), and nothing
# under examples/operator-trial may have changed since the commit the banner pins.
echo "→ evidence-report-sample pre-upload gates"
grep -qF 'href="/evidence-report-sample"' "$INDEX" || { echo "ERROR: index.html does not link /evidence-report-sample" >&2; exit 1; }
grep -qF 'SIMULATED SAMPLE' "$EVIDENCE_SAMPLE" || { echo "ERROR: $EVIDENCE_SAMPLE lacks the SIMULATED SAMPLE banner" >&2; exit 1; }
SAMPLE_PIN=$(grep -oE "PIN_COMMIT = '[0-9a-f]{40}'" "$SCRIPT_DIR/evidence-sample/build.mjs" | grep -oE '[0-9a-f]{40}') || { echo "ERROR: cannot read PIN_COMMIT from build.mjs" >&2; exit 1; }
git -C "$SCRIPT_DIR/.." merge-base --is-ancestor "$SAMPLE_PIN" HEAD || { echo "ERROR: pinned commit $SAMPLE_PIN is not an ancestor of HEAD" >&2; exit 1; }
# Tool sources, lockfile and fixture must be what the banner pins (the README is prose, not pinned).
# Compare the pin against HEAD AND the working tree (build.mjs reads working-tree files), and refuse
# untracked files there: an uncommitted tool edit must not ship under the old pin.
PINNED_PATHS=(examples/operator-trial/src examples/operator-trial/test/report-fixtures examples/operator-trial/package.json examples/operator-trial/package-lock.json examples/operator-trial/tsconfig.json)
git -C "$SCRIPT_DIR/.." diff --quiet "$SAMPLE_PIN" HEAD -- "${PINNED_PATHS[@]}" \
  || { echo "ERROR: operator-trial tool or fixture changed since pinned commit $SAMPLE_PIN; update PIN_COMMIT in landing/evidence-sample/build.mjs, regenerate, and re-review the banner" >&2; exit 1; }
git -C "$SCRIPT_DIR/.." diff --quiet "$SAMPLE_PIN" -- "${PINNED_PATHS[@]}" \
  || { echo "ERROR: working tree differs from pinned commit $SAMPLE_PIN under examples/operator-trial; commit or revert before deploying" >&2; exit 1; }
[ -z "$(git -C "$SCRIPT_DIR/.." status --porcelain --untracked-files=all -- "${PINNED_PATHS[@]}")" ] \
  || { echo "ERROR: uncommitted or untracked files under the pinned operator-trial paths; commit or remove them before deploying" >&2; exit 1; }
( cd "$SCRIPT_DIR/../examples/operator-trial" && npm ci --no-audit --no-fund >/dev/null ) || { echo "ERROR: npm ci in examples/operator-trial failed" >&2; exit 1; }
node "$SCRIPT_DIR/evidence-sample/build.mjs" --check || exit 1
echo "OK: evidence-report-sample matches a fresh build and the pinned operator-trial sources"

# Pre-upload version drift gate — block stale copy from ever reaching S3.
# (verify.sh re-checks the LIVE page post-deploy; this catches it earlier.)
echo "→ pre-upload version drift gate (local index.html vs npm registry)"
preflight_version() { # $1=pkg  $2=literal prefix the page must show before the version
  local pkg="$1" prefix="$2" published
  published=$(npm view "$pkg" version 2>/dev/null) || { echo "ERROR: npm view $pkg failed — cannot verify advertised versions" >&2; exit 1; }
  if ! grep -qF "${prefix}${published}" "$INDEX"; then
    echo "ERROR: version drift — npm has $pkg@$published but landing/index.html lacks '${prefix}${published}'. Fix the copy before deploying." >&2
    exit 1
  fi
  echo "OK: local page advertises ${prefix}${published} ($pkg)"
}
preflight_version "@bolyra/gateway" "@bolyra/gateway@"
preflight_version "@bolyra/gateway" "npm v"
preflight_version "@bolyra/sdk"     "TS SDK at v"
preflight_version "@bolyra/cli"     "@bolyra/cli@"
preflight_version "@bolyra/mpp"     "@bolyra/mpp@"
# verify.sh guards these two on the LIVE page after upload. Checking them here
# too stops a stale pin before any byte reaches S3 (2026-12-05: the page still
# advertised @bolyra/receipts@0.12.0 after 0.12.1, and only verify.sh noticed).
preflight_version "@bolyra/receipts" "@bolyra/receipts@"
preflight_version "@bolyra/payment-protocols" "@bolyra/payment-protocols@"
# @bolyra/adk is advertised with a pinned version in the Frameworks row.
preflight_version "@bolyra/adk" "@bolyra/adk@"

# Same exact-pin rule as @bolyra/evc-conformance below: preflight_version only
# proves the page CONTAINS the latest, so a page carrying both an old and a new
# @bolyra/mpp pin, or "0.6.0-rc.1" while latest is "0.6.0", would still pass.
MPP_PINS=$(grep -oE '@bolyra/mpp@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?' "$INDEX" | sed 's|^@bolyra/mpp@||' | sort -u || true)
MPP_LATEST=$(npm view "@bolyra/mpp" version 2>/dev/null | tr -d '[:space:]') || { echo "ERROR: npm view @bolyra/mpp failed" >&2; exit 1; }
[ "$MPP_PINS" = "$MPP_LATEST" ] || { echo "ERROR: landing/index.html must pin exactly @bolyra/mpp@$MPP_LATEST (found: '$(echo "$MPP_PINS" | tr '\n' ' ')')" >&2; exit 1; }
echo "OK: local page pins exactly @bolyra/mpp@$MPP_LATEST"
preflight_version "@bolyra/evc-conformance" "@bolyra/evc-conformance@"
# preflight_version only proves the page CONTAINS the latest. Also require that
# it pins exactly one @bolyra/evc-conformance version and that the pin IS the
# latest as a whole string, so "0.6.0-rc.1" cannot pass for 0.6.0 and a page
# carrying an old and a new pin cannot deploy.
EVC_PINS=$(grep -oE '@bolyra/evc-conformance@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?' "$INDEX" | sed 's|^@bolyra/evc-conformance@||' | sort -u || true)
EVC_LATEST=$(npm view "@bolyra/evc-conformance" version 2>/dev/null | tr -d '[:space:]') || { echo "ERROR: npm view @bolyra/evc-conformance failed" >&2; exit 1; }
[ "$EVC_PINS" = "$EVC_LATEST" ] || { echo "ERROR: landing/index.html must pin exactly @bolyra/evc-conformance@$EVC_LATEST (found: '$(echo "$EVC_PINS" | tr '\n' ' ')')" >&2; exit 1; }
# The committed page must match the registry; deploying a stale page is a
# silent lie about which claims exist.
node "$SCRIPT_DIR/gen-conformance.js" --check || { echo "ERROR: landing/conformance.html drifts from interop/claims.json — run node landing/gen-conformance.js" >&2; exit 1; }

# Playground pre-upload gates. landing/playground.html is GENERATED from
# apps/playground (React UI + the pinned @bolyra/receipts verifier bundled
# inline). Before any byte reaches S3: the committed page must match a fresh
# build, the extracted bundle must verify repository fixtures, the committed
# page must work in Chromium under the PRODUCTION CSP with no unexpected
# network, and the browser's own export must verify with the published CLI.
# The CSP the browser gate applies is a snapshot; if the live policy changed,
# the gate would be testing a stale contract, so compare first.
echo "→ playground pre-upload gates (apps/playground)"
[ -z "${PLAYGROUND_OFFLINE:-}" ] || { echo "ERROR: PLAYGROUND_OFFLINE is set; deploy.sh refuses to skip the CLI gate" >&2; exit 1; }
PLAYGROUND_APP="$SCRIPT_DIR/../apps/playground"
LIVE_CSP=$(curl -fsSI "https://bolyra.ai/playground?csp=$(date +%s)" | tr -d '\r' | grep -i '^content-security-policy:' | sed 's/^[^:]*: *//' | head -1)
SNAP_CSP=$(tr -d '\r' < "$PLAYGROUND_APP/test/fixtures/csp.txt" | sed '/^$/d' | head -1)
[ -n "$LIVE_CSP" ] || { echo "ERROR: live /playground returned no Content-Security-Policy header" >&2; exit 1; }
[ "$LIVE_CSP" = "$SNAP_CSP" ] || { echo "ERROR: live CSP differs from apps/playground/test/fixtures/csp.txt — update the snapshot (and re-run the browser gate) before deploying" >&2; echo "  live: $LIVE_CSP" >&2; echo "  snap: $SNAP_CSP" >&2; exit 1; }
echo "OK: live CSP matches the browser-gate snapshot"
( cd "$PLAYGROUND_APP" && npm ci --no-audit --no-fund >/dev/null && npm test && npm run check && npm run test:browser && npm run test:cli ) || { echo "ERROR: playground gates failed — landing/playground.html must not be deployed" >&2; exit 1; }
echo "OK: playground gates passed (unit, artifact, build drift, browser under production CSP, CLI on browser export)"

# Proposal-approval demo pre-upload gates. landing/proposal-approval.html is
# GENERATED from apps/proposal-approval. Before any byte reaches S3: the unit
# tests pass, the committed page matches a fresh build, and the committed page
# works in Chromium under the production CSP with no network beyond the
# document. Its browser gate applies its own CSP snapshot, which must be the
# same policy the playground gate just compared with the live site.
echo "→ proposal-approval pre-upload gates (apps/proposal-approval)"
PROPOSAL_APP="$SCRIPT_DIR/../apps/proposal-approval"
PROPOSAL_CSP=$(tr -d '\r' < "$PROPOSAL_APP/test/fixtures/csp.txt" | sed '/^$/d' | head -1)
[ "$PROPOSAL_CSP" = "$LIVE_CSP" ] || { echo "ERROR: live CSP differs from apps/proposal-approval/test/fixtures/csp.txt — update the snapshot (and re-run the browser gate) before deploying" >&2; exit 1; }
( cd "$PROPOSAL_APP" && npm ci --no-audit --no-fund >/dev/null && npm test && npm run check && npm run test:browser ) || { echo "ERROR: proposal-approval gates failed — landing/proposal-approval.html must not be deployed" >&2; exit 1; }
echo "OK: proposal-approval gates passed (unit, build drift, browser under production CSP)"

echo "→ uploading index.html to s3://$BUCKET/"
aws s3 cp "$INDEX" "s3://$BUCKET/index.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading 402.html to s3://$BUCKET/"
aws s3 cp "$PROTOCOL" "s3://$BUCKET/402.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
# Also publish at /402 (no extension) so bolyra.ai/402 resolves directly.
aws s3 cp "$PROTOCOL" "s3://$BUCKET/402" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog.html to s3://$BUCKET/"
aws s3 cp "$BLOG" "s3://$BUCKET/blog.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG" "s3://$BUCKET/blog" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-1.html to s3://$BUCKET/"
aws s3 cp "$BLOG1" "s3://$BUCKET/blog-1.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG1" "s3://$BUCKET/blog-1" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-2.html to s3://$BUCKET/"
aws s3 cp "$BLOG2" "s3://$BUCKET/blog-2.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG2" "s3://$BUCKET/blog-2" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-3.html to s3://$BUCKET/"
aws s3 cp "$BLOG3" "s3://$BUCKET/blog-3.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG3" "s3://$BUCKET/blog-3" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-4.html to s3://$BUCKET/"
aws s3 cp "$BLOG4" "s3://$BUCKET/blog-4.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG4" "s3://$BUCKET/blog-4" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-5.html to s3://$BUCKET/"
aws s3 cp "$BLOG5" "s3://$BUCKET/blog-5.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG5" "s3://$BUCKET/blog-5" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading blog-6.html to s3://$BUCKET/"
aws s3 cp "$BLOG6" "s3://$BUCKET/blog-6.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$BLOG6" "s3://$BUCKET/blog-6" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

for JSXF in animations.jsx system.jsx scenes_replaycheck.jsx scenes_cli.jsx; do
  echo "→ uploading $JSXF to s3://$BUCKET/"
  aws s3 cp "$SCRIPT_DIR/$JSXF" "s3://$BUCKET/$JSXF" \
    --content-type "application/javascript; charset=utf-8" \
    --cache-control "public, max-age=300"
done

echo "→ uploading benchmark.html to s3://$BUCKET/"
aws s3 cp "$SCRIPT_DIR/benchmark.html" "s3://$BUCKET/benchmark.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$SCRIPT_DIR/benchmark.html" "s3://$BUCKET/benchmark" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading agent-spend.html to s3://$BUCKET/"
aws s3 cp "$SCRIPT_DIR/agent-spend.html" "s3://$BUCKET/agent-spend.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$SCRIPT_DIR/agent-spend.html" "s3://$BUCKET/agent-spend" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading conformance.html to s3://$BUCKET/"
aws s3 cp "$CONFORMANCE" "s3://$BUCKET/conformance.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$CONFORMANCE" "s3://$BUCKET/conformance" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading operator-trial.html to s3://$BUCKET/"
aws s3 cp "$OPERATOR_TRIAL" "s3://$BUCKET/operator-trial.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$OPERATOR_TRIAL" "s3://$BUCKET/operator-trial" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading design-partners.html to s3://$BUCKET/"
aws s3 cp "$DESIGN_PARTNERS" "s3://$BUCKET/design-partners.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$DESIGN_PARTNERS" "s3://$BUCKET/design-partners" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-replay-check.html to s3://$BUCKET/"
aws s3 cp "$SCRIPT_DIR/video-replay-check.html" "s3://$BUCKET/video-replay-check.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$SCRIPT_DIR/video-replay-check.html" "s3://$BUCKET/video-replay-check" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-how-it-works.html to s3://$BUCKET/"
aws s3 cp "$VIDEO9" "s3://$BUCKET/video-how-it-works.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO9" "s3://$BUCKET/video-how-it-works" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-cli.html to s3://$BUCKET/"
aws s3 cp "$SCRIPT_DIR/video-cli.html" "s3://$BUCKET/video-cli.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$SCRIPT_DIR/video-cli.html" "s3://$BUCKET/video-cli" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video.html to s3://$BUCKET/"
aws s3 cp "$VIDEO" "s3://$BUCKET/video.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO" "s3://$BUCKET/video" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-receipts.html to s3://$BUCKET/"
aws s3 cp "$VIDEO2" "s3://$BUCKET/video-receipts.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO2" "s3://$BUCKET/video-receipts" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-delegation.html to s3://$BUCKET/"
aws s3 cp "$VIDEO3" "s3://$BUCKET/video-delegation.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO3" "s3://$BUCKET/video-delegation" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-handshake.html to s3://$BUCKET/"
aws s3 cp "$VIDEO4" "s3://$BUCKET/video-handshake.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO4" "s3://$BUCKET/video-handshake" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-devmode.html to s3://$BUCKET/"
aws s3 cp "$VIDEO5" "s3://$BUCKET/video-devmode.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO5" "s3://$BUCKET/video-devmode" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-offchain.html to s3://$BUCKET/"
aws s3 cp "$VIDEO6" "s3://$BUCKET/video-offchain.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO6" "s3://$BUCKET/video-offchain" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-frameworks.html to s3://$BUCKET/"
aws s3 cp "$VIDEO7" "s3://$BUCKET/video-frameworks.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO7" "s3://$BUCKET/video-frameworks" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading video-oauth.html to s3://$BUCKET/"
aws s3 cp "$VIDEO8" "s3://$BUCKET/video-oauth.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$VIDEO8" "s3://$BUCKET/video-oauth" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading playground.html to s3://$BUCKET/"
aws s3 cp "$PLAYGROUND" "s3://$BUCKET/playground.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$PLAYGROUND" "s3://$BUCKET/playground" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

echo "→ uploading proposal-approval.html to s3://$BUCKET/"
aws s3 cp "$PROPOSAL_APPROVAL" "s3://$BUCKET/proposal-approval.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$PROPOSAL_APPROVAL" "s3://$BUCKET/proposal-approval" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
echo "→ uploading evidence-report-sample (page, JSON, input bundle) to s3://$BUCKET/"
aws s3 cp "$EVIDENCE_SAMPLE" "s3://$BUCKET/evidence-report-sample.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$EVIDENCE_SAMPLE" "s3://$BUCKET/evidence-report-sample" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$EVIDENCE_SAMPLE_DIR/report.json" "s3://$BUCKET/evidence-report-sample/report.json" \
  --content-type "application/json; charset=utf-8" \
  --cache-control "public, max-age=300"
for BF in receipts.jsonl VERIFY.txt; do
  aws s3 cp "$EVIDENCE_SAMPLE_DIR/bundle/$BF" "s3://$BUCKET/evidence-report-sample/bundle/$BF" \
    --content-type "text/plain; charset=utf-8" \
    --cache-control "public, max-age=300"
done
for BF in summary.json signer.json; do
  aws s3 cp "$EVIDENCE_SAMPLE_DIR/bundle/$BF" "s3://$BUCKET/evidence-report-sample/bundle/$BF" \
    --content-type "application/json; charset=utf-8" \
    --cache-control "public, max-age=300"
done

# Usage-signal endpoint for the playground: an empty object so GET /e?v=1&ev=<name> returns 200.
# The signal is the CloudFront access-log line (apps/playground/tools/usage-report.mjs reads it).
aws s3 cp "$USAGE_BEACON" "s3://$BUCKET/e" \
  --content-type "text/plain" \
  --cache-control "no-store"

echo "→ uploading school.html to s3://$BUCKET/"
aws s3 cp "$SCRIPT_DIR/school.html" "s3://$BUCKET/school.html" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"
aws s3 cp "$SCRIPT_DIR/school.html" "s3://$BUCKET/school" \
  --content-type "text/html; charset=utf-8" \
  --cache-control "public, max-age=300"

for SCHOOL_JSX in school-animations.jsx school-kit.jsx school-scenes.jsx; do
  echo "→ uploading $SCHOOL_JSX to s3://$BUCKET/"
  aws s3 cp "$SCRIPT_DIR/$SCHOOL_JSX" "s3://$BUCKET/$SCHOOL_JSX" \
    --content-type "application/javascript; charset=utf-8" \
    --cache-control "public, max-age=300"
done

echo "→ invalidating CloudFront ($DISTRIBUTION_ID)"
INVALIDATION_ID=$(aws cloudfront create-invalidation \
  --distribution-id "$DISTRIBUTION_ID" \
  --paths "/index.html" "/" "/video-how-it-works.html" "/video-how-it-works" "/402.html" "/402" "/blog.html" "/blog" "/blog-1.html" "/blog-1" "/blog-2.html" "/blog-2" "/blog-3.html" "/blog-3" "/blog-4.html" "/blog-4" "/blog-5.html" "/blog-5" "/blog-6.html" "/blog-6" "/benchmark.html" "/benchmark" "/agent-spend.html" "/agent-spend" "/conformance.html" "/conformance" "/operator-trial.html" "/operator-trial" "/design-partners.html" "/design-partners" "/video-replay-check.html" "/video-replay-check" "/video-cli.html" "/video-cli" "/animations.jsx" "/system.jsx" "/scenes_replaycheck.jsx" "/scenes_cli.jsx" "/video.html" "/video" "/video-receipts.html" "/video-receipts" "/video-delegation.html" "/video-delegation" "/video-handshake.html" "/video-handshake" "/video-devmode.html" "/video-devmode" "/video-offchain.html" "/video-offchain" "/video-frameworks.html" "/video-frameworks" "/video-oauth.html" "/video-oauth" "/playground.html" "/playground" "/proposal-approval.html" "/proposal-approval" "/school.html" "/school" "/school-animations.jsx" "/school-kit.jsx" "/school-scenes.jsx" "/evidence-report-sample.html" "/evidence-report-sample" "/evidence-report-sample/report.json" "/evidence-report-sample/bundle/receipts.jsonl" "/evidence-report-sample/bundle/summary.json" "/evidence-report-sample/bundle/signer.json" "/evidence-report-sample/bundle/VERIFY.txt" \
  --query 'Invalidation.Id' \
  --output text)

echo "  invalidation id: $INVALIDATION_ID"
echo -n "  waiting for completion"
for ((poll=1; poll<=20; poll++)); do
  STATUS=$(aws cloudfront get-invalidation \
    --distribution-id "$DISTRIBUTION_ID" \
    --id "$INVALIDATION_ID" \
    --query 'Invalidation.Status' \
    --output text 2>/dev/null || echo "Unknown")
  if [ "$STATUS" = "Completed" ]; then
    echo " ✓"
    break
  fi
  echo -n "."
  sleep 10
done
[ "$STATUS" = "Completed" ] || { echo "ERROR: CloudFront invalidation $INVALIDATION_ID has not completed (status: $STATUS)" >&2; exit 1; }

echo "→ live at https://bolyra.ai and https://bolyra.ai/402"
curl -sI https://bolyra.ai      | grep -iE "last-modified|etag" || true
curl -sI https://bolyra.ai/402  | grep -iE "last-modified|etag|content-type" || true

# Post-deploy gate. Asserts the live pages return 200 and that every npm
# symbol the HTML advertises actually resolves on the published tarball.
# Catches the 2026-05-30 class of regression (page references a function
# that doesn't ship). Set BOLYRA_SKIP_VERIFY=1 to bypass — only for
# emergency redeploys where verify.sh itself is broken.
if [ "${BOLYRA_SKIP_VERIFY:-0}" = "1" ]; then
  echo "→ BOLYRA_SKIP_VERIFY=1 set, skipping post-deploy verification"
else
  echo "→ running post-deploy verification"
  bash "$SCRIPT_DIR/verify.sh"
fi
