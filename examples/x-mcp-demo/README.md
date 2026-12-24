# Bolyra + X MCP Demo

Demonstrates [Bolyra Shield](../../integrations/shield/) applying per-tool permission policies to a mock server modeled on X's MCP tools, using mock proofs. No request is made to X.

## What it shows

| Scenario | Proof | Result |
|----------|-------|--------|
| Attacker | None | Both read and write tools rejected |
| Legit agent | Full permissions (all 8 bits) | Search, bookmark, article all succeed |
| Delegated agent | READ_DATA only (1-hop delegation) | Search succeeds, bookmark + article denied |

All tools not listed in `shield.yaml` are rejected (`defaultDeny: true`).

## Run

```bash
# From this directory (installs dependencies on first run)
bash run-demo.sh

# Or individual scenarios, after `npm install`
npx tsx src/attacker-client.ts
npx tsx src/legit-client.ts
npx tsx src/delegated-client.ts
```

Needs Node 20 or newer. The demo installs the **published** `@bolyra/sdk`,
`@bolyra/mcp` and `@bolyra/shield` from npm at pinned versions, so it runs
from a fresh clone with nothing else in the repo built.

Each call is checked against the table above: an allowed call must return a
result, and a denied call must carry the expected error code and reason
(missing proof, or the specific permission gap). A scenario that deviates
exits non-zero and stops `run-demo.sh`. `npm test` checks that rule against
wrong-reason responses.

## Mock only

This demo runs against a mock server that stands in for X's MCP tools, with
mock proofs. `shield.yaml` sets `devMode: true`, which is what accepts those
mock proofs. Nothing here is a configuration for the real X API or for
production use.

## Tool Policy

| Tool | Required Permission | Bitmask |
|------|-------------------|---------|
| `search_recent_posts` | READ_DATA | `1` |
| `get_user_by_username` | READ_DATA | `1` |
| `get_me` | READ_DATA | `1` |
| `get_bookmarks` | READ_DATA | `1` |
| `add_bookmark` | WRITE_DATA | `2` |
| `remove_bookmark` | WRITE_DATA | `2` |
| `create_article` | WRITE_DATA + SIGN_ON_BEHALF | `34` |

Unknown tools are rejected (`defaultDeny: true`).
