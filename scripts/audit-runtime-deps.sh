#!/usr/bin/env bash
# audit-runtime-deps.sh [package-dir ...]
#
# Audits the runtime dependencies of every published package and the operated
# hosted-verify Worker, then fails if ANY of them failed. Every package is
# audited even after an earlier one fails, so one advisory cannot hide the
# state of the rest. Collecting results does not waive them: a single failed
# package fails the run.
#
# For each package: local @bolyra/* dependencies are resolved from this
# checkout via file: rewrites, the lockfile is regenerated with
# --package-lock-only (no build artifacts needed), and
# `npm audit --omit=dev --audit-level=high` gates on high and critical
# advisories in the runtime dependency tree.
#
# Each audited package's root-level npm overrides apply to its resolved tree.
# These results do not establish the dependency versions installed by
# downstream consumers.
#
# DESTRUCTIVE to the working tree: it rewrites package.json and replaces
# package-lock.json in each audited directory. Run it in CI or on a throwaway
# copy of the checkout, never on a tree you intend to commit.
#
# Exit codes: 0 every package clean, 1 at least one package failed,
# 2 usage error (unknown directory).

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
export BOLYRA_REPO_ROOT="$ROOT"

# 15 entries: 14 release packages and the operated hosted-verify. The
# dependency-free @bolyra/evc-conformance has nothing to audit.
DEFAULT_DIRS=(
  sdk
  integrations/receipts
  delegation
  circuits-package
  integrations/mcp
  integrations/openclaw
  integrations/payment-protocols
  integrations/cli
  integrations/gateway
  integrations/ai
  integrations/shield
  integrations/mpp-payments
  integrations/approvals
  integrations/adk
  integrations/hosted-verify
)

if [ "$#" -gt 0 ]; then DIRS=("$@"); else DIRS=("${DEFAULT_DIRS[@]}"); fi

for dir in "${DIRS[@]}"; do
  if [ ! -f "$ROOT/$dir/package.json" ]; then
    echo "audit-runtime-deps: no package.json in $dir" >&2
    exit 2
  fi
done

group()    { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::group::$1"; else echo "=== $1"; fi; }
endgroup() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::endgroup::"; fi; }

# Each step is chained explicitly: errexit is ignored inside a function called
# from an `if`, so `set -e` would not stop after a failed step here.
audit_one() (
  cd "$ROOT/$1" || exit 1
  node -e '
    const fs = require("fs"), path = require("path");
    const local = {
      "@bolyra/sdk": "sdk",
      "@bolyra/receipts": "integrations/receipts",
      "@bolyra/delegation": "delegation",
      "@bolyra/circuits": "circuits-package",
      "@bolyra/mcp": "integrations/mcp",
      "@bolyra/openclaw": "integrations/openclaw",
      "@bolyra/payment-protocols": "integrations/payment-protocols",
      "@bolyra/cli": "integrations/cli",
      "@bolyra/gateway": "integrations/gateway",
      "@bolyra/ai": "integrations/ai",
      "@bolyra/shield": "integrations/shield",
      "@bolyra/mpp": "integrations/mpp-payments",
      "@bolyra/approvals": "integrations/approvals",
      "@bolyra/adk": "integrations/adk",
    };
    const root = process.env.BOLYRA_REPO_ROOT;
    const p = JSON.parse(fs.readFileSync("package.json"));
    for (const name of Object.keys(p.dependencies || {})) {
      if (local[name]) {
        p.dependencies[name] =
          "file:" + path.relative(process.cwd(), path.join(root, local[name]));
      }
    }
    // A peer dependency that is ALSO listed under devDependencies (so the
    // package can be built and tested) is classified as dev by npm, and
    // --omit=dev would then leave it out of the audit. For the packages
    // listed here the dev duplicate is dropped from this temporary manifest,
    // so the peer a consumer installs at run time is audited. It is opt-in
    // per package: every other package keeps the previous behaviour, and its
    // peers are NOT covered by this audit.
    const auditPeers = new Set(["integrations/adk"]);
    const rel = path.relative(root, process.cwd()).split(path.sep).join("/");
    if (auditPeers.has(rel)) {
      for (const name of Object.keys(p.peerDependencies || {})) {
        if (p.devDependencies && name in p.devDependencies) delete p.devDependencies[name];
      }
    }
    fs.writeFileSync("package.json", JSON.stringify(p, null, 2));
  ' || exit 1
  rm -f package-lock.json || exit 1
  # --ignore-scripts: file:-linked siblings (and the package itself) may
  # declare prepare/build hooks that cannot run without node_modules. The
  # audit only needs dependency resolution, never lifecycle scripts.
  npm install --package-lock-only --ignore-scripts || exit 1
  npm audit --omit=dev --audit-level=high || exit 1
)

failed=()
passed=()
for dir in "${DIRS[@]}"; do
  group "Audit $dir"
  if audit_one "$dir"; then
    passed+=("$dir")
  else
    failed+=("$dir")
    echo "AUDIT FAILED: $dir"
  fi
  endgroup
done

echo
echo "Runtime dependency audit: ${#passed[@]} passed, ${#failed[@]} failed, ${#DIRS[@]} audited."
for dir in ${passed[@]+"${passed[@]}"}; do echo "  pass  $dir"; done
for dir in ${failed[@]+"${failed[@]}"}; do echo "  FAIL  $dir"; done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Runtime dependency audit"
    echo
    echo "${#passed[@]} passed, ${#failed[@]} failed, ${#DIRS[@]} audited."
    echo
    for dir in ${failed[@]+"${failed[@]}"}; do echo "- FAIL \`$dir\`"; done
    for dir in ${passed[@]+"${passed[@]}"}; do echo "- pass \`$dir\`"; done
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [ "${#failed[@]}" -gt 0 ]; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::error::runtime dependency audit failed for: ${failed[*]}"
  fi
  exit 1
fi
