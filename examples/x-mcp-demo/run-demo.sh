#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo ""
echo "============================================================"
echo "  Bolyra + X MCP Demo"
echo "  Shield wraps a mock X MCP server with per-tool authorization"
echo "============================================================"
echo ""

# The demo runs against the PUBLISHED @bolyra/sdk, @bolyra/mcp and
# @bolyra/shield from npm; nothing else in the repo needs building.
if [ ! -d "node_modules" ]; then
  echo "Installing demo dependencies..."
  npm install --no-audit --no-fund
fi

echo ""
echo "Running 3 scenarios against mock X MCP server..."
echo ""

# Scenario 1: Attacker
npx tsx src/attacker-client.ts

# Scenario 2: Legit agent
npx tsx src/legit-client.ts

# Scenario 3: Delegated agent
npx tsx src/delegated-client.ts

# `set -e` stops the script at the first scenario that exits non-zero, so
# reaching this point means every call behaved as documented.
echo "============================================================"
echo "  Demo complete: all scenarios behaved as documented."
echo ""
echo "  Key takeaways:"
echo "  1. Without proof: all tools rejected (auth required)"
echo "  2. Full-permission agent: all tools allowed"
echo "  3. Delegated agent: only read tools allowed"
echo "  4. Unknown tools: rejected (defaultDeny)"
echo ""
echo "  Mock only: mock X MCP server, mock proofs (shield.yaml devMode)."
echo "============================================================"
