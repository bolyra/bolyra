#!/usr/bin/env bash
# Packs @bolyra/adk, installs the tarball into an empty project together with its peer
# dependency, and runs the quickstart from there. Proves the published file set is complete
# and that a consumer can import the package. Usage: scripts/pack-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

npm pack --silent --pack-destination "$work" >/dev/null
tarball="$(ls "$work"/bolyra-adk-*.tgz)"
adk_version="$(node -p "require('./package.json').peerDependencies['@google/adk']")"

mkdir "$work/consumer"
cd "$work/consumer"
npm init -y >/dev/null
npm install --no-audit --no-fund --silent "$tarball" "@google/adk@${adk_version}"
cp node_modules/@bolyra/adk/examples/quickstart.mjs quickstart.mjs
node quickstart.mjs | tee quickstart.out
grep -qx 'QUICKSTART OK' quickstart.out
echo "pack-check OK: $(basename "$tarball")"
