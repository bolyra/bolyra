# @bolyra/cli

Unified CLI for Bolyra credential lifecycle management. Create, inspect, revoke, and list agent credentials. Generate Ed25519 operator keypairs. Verify signed audit receipts and hash-chained receipt logs. Generate dev identities for testing.

## Install

```bash
npm install -g @bolyra/cli
```

Or use directly in the monorepo:

```bash
cd integrations/cli && npm run build && node dist/main.js
```

## Requirements

- Node.js 18.11+
- `@bolyra/sdk` and `@bolyra/receipts` (installed as dependencies)

## Commands

### Verify an external proof bundle (`bolyra verify`)

A spawnable external verifier for MCP hosts and agent-coordination servers. The
host writes one JSON request to stdin and reads exactly one allow/deny verdict
from stdout — fail-closed on anything else (non-zero exit, timeout, unparseable
or multi-object stdout, missing fields).

```bash
echo '{"version":1,"bundle":"<opaque proof string>","request":{"agent_name":"BlueLake","project_key":"/data/proj","program":"claude-code","model":"opus-4.1","granted_capabilities":["send_message"]},"now_unix":1720000000}' \
  | bolyra verify --roots-file roots.json --capability-map caps.json --circuits-dir ./vkeys
# -> {"verdict":"allow"}   (or {"verdict":"deny","code":"...","message":"..."})
```

Flags: `--nonce-mode local|host` (default `local`), `--roots-file <path>`,
`--root <decimal>` (repeatable) / `BOLYRA_TRUSTED_ROOTS`, `--capability-map <path>`,
`--circuits-dir <path>` / `BOLYRA_CIRCUITS_DIR`, `--verbose`.

It verifies the proof envelope + Groth16 proof (vkeyHash-pinned), delegation-chain
non-expansion, scope/capability binding, model binding, strict expiry, trusted
Merkle roots, and nonce replay — all anchored to the proof's public commitments.
See the host-agnostic **[External Verifier Contract v1](../../spec/external-verifier-contract-v1.md)**
and the **[mcp_agent_mail integration guide](../../docs/integrations/mcp-agent-mail-verifier.md)**.

### Generate an operator keypair

```bash
bolyra key generate --out operator.key
# Creates operator.key (private, mode 0600) and operator.key.pub (public key JSON)
```

### Show public key from private key

```bash
bolyra key show operator.key
# Public Key:
#   x: 0x1234...
#   y: 0x5678...
#   DID: did:bolyra:operator:0x1234...
```

### Create a credential

```bash
bolyra cred create \
  --operator-key operator.key \
  --model gpt-4o \
  --permissions read,write,financial_small \
  --expiry 30d \
  --store
```

Flags:
- `--operator-key <path>` (required) Path to Ed25519 private key
- `--model <name>` (required) Model identifier
- `--permissions <list>` (required) Comma-separated: `read`, `write`, `financial_small`, `financial_medium`, `financial_unlimited`, `sign`, `delegate`, `pii`
- `--expiry <duration|timestamp>` (required) Duration (`30d`, `1y`, `8h`) or Unix timestamp
- `--out <path>` Write credential JSON to file (default: stdout)
- `--store` Also save to `~/.bolyra/credentials/`

### Inspect a credential

```bash
# From file
bolyra cred inspect credential.json

# From local store (by commitment)
bolyra cred inspect 12345678901234567890

# JSON output
bolyra cred inspect credential.json --json
```

### List credentials

```bash
bolyra cred list
bolyra cred list --filter active
bolyra cred list --json
```

### Revoke a credential

```bash
bolyra cred revoke 12345678901234567890 --reason "key compromised"
```

Note: Revocation is local-only in v1. It does not propagate to any registry or on-chain state.

### Verify a receipt

```bash
bolyra receipt verify receipt.json
bolyra receipt verify receipt.json --signer 0xabc...
bolyra receipt verify receipt.json --signer-from https://gateway.example/.well-known/bolyra-signers.json
cat receipt.json | bolyra receipt verify --stdin --max-age 3600
```

### Verify a receipt log as a hash chain

`receipt verify` checks one receipt; `receipt verify-chain` checks a whole
JSONL log (one signed receipt per line, e.g. a gateway audit log) — every
ES256K signature AND the hash chain each signed payload carries
(`chain: { seq, prevReceiptHash }`, genesis = 32 zero bytes):

```bash
bolyra receipt verify-chain audit-log.jsonl
bolyra receipt verify-chain audit-log.jsonl --signer 0xabc...
bolyra receipt verify-chain audit-log.jsonl --signer-from https://gateway.example/.well-known/bolyra-signers.json
bolyra receipt verify-chain audit-log.jsonl --expect-count 128 --expect-head 0xdef...
bolyra receipt verify-chain audit-log.jsonl --allow-unchained   # log STARTS with pre-chaining receipts
```

Detects, from the log alone: edited receipts, deleted lines, reordered lines,
inserted lines, and head truncation (a log that no longer starts at genesis).
**Not detectable from the log alone:** truncation from the tail — a chain cut
after any receipt is still internally consistent. On success the command
prints the chain head hash; pin it (and the count) externally — anchoring
mechanism and cadence are enterprise-configurable — and pass them back via
`--expect-head` / `--expect-count` to close that gap.

### Issue a spend mandate (`bolyra mandate issue`)

Issue a delegated spend mandate an AI agent presents to a payment route gated by
[`@bolyra/mpp`](../mpp-payments). The operator signs a request binding — the
agent, the audience (payee), a financial tier, and an expiry — and the command
prints the `bvp/1` presentation the gate verifies (the `X-Bolyra-Authorization`
header value):

```bash
# One-time: create the operator key the mandate is signed with.
bolyra key generate --out operator.key

# Issue a small-tier (< $100) mandate for one agent + one payee, good for 30 days.
bolyra mandate issue \
  --operator-key operator.key \
  --agent shopper-bot \
  --audience api.merchant.example \
  --model opus-4.1 \
  --tier small \
  --expiry 30d
# stdout: the bvp/1 presentation (base64url) — pipe it straight into a header.
# stderr: a human-readable summary + the operator public key to trust in the gate.

# Amount-first alternative: select the smallest tier that COVERS an amount.
# Not a spending limit — the mandate authorizes the whole tier.
bolyra mandate issue --operator-key operator.key --agent shopper-bot \
  --audience api.merchant.example --model opus-4.1 --covers-amount 5000 --expiry 30d
# $5000 -> medium tier, which authorizes any amount under $10,000.
# The summary prints an `authorizes:` line with that range.
```

Tiers are cumulative: `small` (< $100), `medium` (< $10,000, covers small),
`unlimited` (covers small + medium). The agent presents the output to the gate,
which verifies it **before** any payment logic runs (allow within tier, deny
over tier / expired / wrong-audience / tampered).

**This is issuance, not key management or a wallet.** The `--operator-key` is a
key you already hold (from `bolyra key generate`); this command never generates,
stores, or rotates keys, holds funds, or settles payments — it only signs one
mandate. Classical (EdDSA-binding) issuance only; it emits no ZK proof, matching
`@bolyra/mpp`'s default verifier.

**Classical trust boundary.** The operator signature binds the request binding —
`{agent, audience, program, model, capabilities, expiry}` (binding v2) — so the
**spend ceiling** (the signed capability tier) and the **time bound** (`--expiry`)
are both tamper-evident: a presenter can no longer re-anchor a later expiry on an
issued mandate. `--nonce` is an **unsigned, unverified** id for your own audit —
not a replay nonce and not tamper-evident. A spend mandate is a standing
authorization reusable within its tier and expiry by design.

### Run a local stdio MCP server with mock verification (`bolyra run`)

```bash
bolyra run --dev [--port 4100] [--policy run-policy.yaml] -- <server command>
```

`bolyra run` spawns a stdio MCP server and puts an HTTP listener in front of
it on `127.0.0.1` only. It is for local testing:

- `--dev` is required. The command has no credential resolver, so it cannot
  verify production proof bundles, and without `--dev` it refuses to start.
  Dev mode accepts dev bundles with mock verification.
- `tools/call` requests need a dev proof bundle. A verification failure of any
  kind is a denial. Decisions are written to stderr as one JSON object per line.

**Policy file.** `--policy` accepts this subset and nothing else:

```yaml
defaultDeny: true          # optional; true denies every tool not listed below
tools:
  read_file:
    requireBitmask: 1      # permission bits the caller must hold
  list_dir: {}             # listed, no bitmask requirement
```

Any other field stops startup with an error that names it. That includes
`minScore`, `maxChainDepth`, `devMode`, `nonce`, `receipts`, `server` and
`network`. `bolyra run` does not implement them, and accepting a field it does
not enforce would present a control that is not in force.

**Migrating an older file.** A `shield.yaml` written for `@bolyra/shield`, or
generated by `bolyra dev from-receipt` or an earlier `bolyra observe --output`,
is a full Shield configuration and is rejected. Write a separate
`run-policy.yaml` that contains only `defaultDeny` and the `tools` entries with
their `requireBitmask` values, and review each value: the generated values were
guesses. Pass dev mode with the `--dev` flag, not in the file. If you need
`minScore`, `maxChainDepth`, nonce or receipt settings, those are Shield
features: run the server under `@bolyra/shield` with the full file.

### Generate dev identities

```bash
bolyra dev
bolyra dev --permissions 0x07 --expiry 1750000000 --out dev-identities.json
```

**WARNING:** Dev identities use fixed seeds. Never use in production.

### Observe decisions and inventory tools (`bolyra observe`)

`bolyra observe` reads the allow/deny decision lines that `bolyra run` writes
to stderr (NDJSON) from stdin or `--file`, and prints them as they arrive.
Only lines whose `decision` is exactly `allow` or `deny` are counted.

Local testing only (`bolyra run` is mock verification):

```bash
bolyra run --dev -- <server command> 2>&1 | bolyra observe --suggest-policy --output run-policy.yaml
```

`--suggest-policy` prints a tool inventory: each observed tool with its allow
and deny counts and the recorded deny reasons, followed by a policy skeleton.
`--output <path>` writes the skeleton to a file.

The inventory and policy skeleton are produced on stdin EOF or Ctrl+C. With
`--file`, polling continues after EOF. Press Ctrl+C to finish, or redirect a
saved file through stdin for a one-shot inventory.

Empty, missing and non-string tool names are counted together as unnamed
requests. They are shown as `(unknown)` and are never policy entries. A tool
literally named `(unknown)` is shown in quotes and is listed as a tool. At most
20 distinct deny reasons are recorded per tool; further ones are counted
together as `other reasons not listed`, and denials with no reason as
`no reason recorded`.

The inventory is a record of traffic, not a recommendation. No permission is
inferred from it: a tool that was allowed or denied shows what callers tried,
not what they should be permitted to do. In the skeleton every tool is set to
`requireBitmask: OPERATOR_DECISION_REQUIRED`. That placeholder is not a valid
bitmask, so `bolyra run --policy` refuses the file until you replace each one
with a value you chose, or remove the tool. Tool names come from request
traffic, including denied and unauthenticated requests, so remove any you do
not recognise.

- The skeleton sets `defaultDeny: true` and never sets dev mode. Dev mode is
  the `--dev` flag of `bolyra run`, not a policy field.
- `defaultDeny` is enforced by `bolyra run` only in versions after 0.10.0.
  `@bolyra/cli` 0.10.0 and earlier ignore it, including when given a newly
  generated skeleton: with those versions unlisted tools are not denied.
- If you remove every tool, write `tools: {}` or delete the `tools` mapping. A
  bare `tools:` with nothing under it is rejected.
- If no named tool was observed, the skeleton is a valid deny-all policy
  (`defaultDeny: true`, `tools: {}`) that needs no editing, and the output
  says so.
- After editing, see `bolyra run --help` for what `bolyra run` requires.

**Limitation.** `--file` is not a reliable live tail. After each read it
re-opens the file at its current size, so lines appended between polling
attempts, or while a read is in progress, can be skipped and a live inventory can
undercount. For a live inventory, pipe stdin as shown above. A file that is no
longer being written is read in full.

**Changed from 0.10.0.** `--suggest-policy` and `--output` used to emit
`requireBitmask: 1` or `2` guessed from allow/deny history, and `--output`
also wrote `devMode`, `nonce` and `receipts`. A file generated by 0.10.0 or
earlier carries those guesses: review every `requireBitmask` in it before
relying on it.

## Credential Store

Credentials are stored locally at `~/.bolyra/credentials/`. Each credential is a JSON file named by its commitment hash prefix.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Verification/validation failure |
| 2 | Usage error (bad args, missing required flags) |

## License

Apache-2.0
