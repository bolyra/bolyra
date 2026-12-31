# Security Policy

The Bolyra project takes security seriously. This document describes how to
report vulnerabilities and what you can expect from the project in response.

## Scope

This policy covers vulnerabilities in code that ships under the official
Bolyra packages:

- `@bolyra/sdk` (TypeScript SDK, including `sdk/` source tree)
- `@bolyra/mcp` (MCP middleware, including `integrations/mcp/` source tree)
- `@bolyra/receipts` (signed receipts, including `integrations/receipts/` source tree)
- `@bolyra/approvals` (approval boundary checks, including `integrations/approvals/` source tree)
- `@bolyra/adk` (signed approvals for ADK TypeScript `FunctionTool`, including `integrations/adk/` source tree)
- The Bolyra circuits (`circuits/` source tree, including the trusted setup
  artifacts checked into `circuits/build/`)
- The Bolyra smart contracts (`contracts/` source tree)
- The Bolyra protocol specification (when published)

Third-party dependencies (snarkjs, circomlibjs, ethers, the MCP SDK, etc.) are
out of scope for this policy. Please report vulnerabilities in those projects
to their respective maintainers.

## Reporting a vulnerability

**Do not file a public GitHub issue for security-sensitive reports.**

Preferred channel: **GitHub Security Advisories** (private). Open a draft
advisory at:

  https://github.com/bolyra/bolyra/security/advisories/new

This keeps the report private to the maintainers, integrates CVE assignment
when a fix ships, and lets us coordinate the public disclosure with you in
the same thread.

If you do not have a GitHub account or prefer email, send your report to:

  **security@bolyra.ai**

A useful report includes:

1. A description of the vulnerability and its potential impact.
2. Steps to reproduce, ideally with a minimal proof of concept.
3. Affected versions, commits, or deployments.
4. Any suggested mitigations or fixes you have in mind.
5. Whether you would like public credit, and under what name.

For non-security inquiries, please use the public issue tracker — the
security address and private advisory channel are reserved for vulnerability
reports and will not get a faster response for general questions.

## Response timeline

- **Acknowledgement:** within 5 business days of receipt.
- **Initial triage and severity assessment:** within 10 business days.
- **Fix or mitigation:** target window depends on severity, generally 30-90
  days. Critical vulnerabilities are prioritized.
- **Coordinated disclosure:** we will work with you on disclosure timing. The
  default is a 90-day embargo from the date the report is acknowledged, with
  earlier disclosure if a fix ships sooner.

## Vulnerabilities specifically of interest

Because Bolyra is a zero-knowledge authentication protocol, the following
classes of issue are particularly important:

- Soundness bugs in the circuits (proofs that should not verify).
- Zero-knowledge or completeness bugs (correct provers that fail, or proofs
  that leak witness data).
- Trusted-setup compromise concerns or evidence of malformed ceremony output.
- Replay or scope-confusion attacks in the handshake protocol.
- Authentication bypass in the MCP middleware (`@bolyra/mcp`).
- Key recovery, malleability, or domain-separation issues.
- Memory safety issues in any native code we ship (e.g., the rapidsnark
  prover binary).

Demo files in `examples/mcp-demo/demo-data/` use deliberately fake credentials
and are not security-sensitive.

## Safe harbor

We will not pursue legal action against good-faith security researchers who:

- Make a reasonable effort to avoid privacy violations, destruction of data,
  and interruption or degradation of services.
- Do not access more data than is strictly necessary to demonstrate the
  vulnerability.
- Give the project a reasonable opportunity to respond before any public
  disclosure.

## Recognition

With your consent, we will credit you in the security advisory and the
project changelog. We do not currently operate a paid bug-bounty program.

## Known accepted residual Dependabot alerts

We track every Dependabot alert on the default branch. The vast majority are
resolved by direct version bumps or by `overrides` blocks in the relevant
`package.json` (which forces transitive resolution at install time). A small
set of alerts have been triaged and accepted as tolerable residuals because
the affected code is not reachable from any shipped Bolyra package or because
no upstream patch is yet available. They are documented here so consumers and
auditors can independently confirm our reasoning.

- **`elliptic` advisories (multiple, currently GHSA-848j-6mx2-7j84).**
  `elliptic` is pulled in transitively via `circomlibjs` (and its nested
  `ethers@5` subtree) in every package that depends on `@bolyra/sdk` —
  including `@bolyra/mcp`, `@bolyra/gateway`, `@bolyra/cli`,
  `@bolyra/shield`, `@bolyra/ai`, `@bolyra/hosted-verify`, and
  `@bolyra/mpp` (`integrations/mpp-payments/` and its
  `examples/mandate-demo/` lockfile) — plus the contracts Hardhat
  toolchain. At the time of writing there is no published
  `elliptic` release that addresses the open advisories (latest on npm is
  still 6.6.1). The affected code is not invoked by the Bolyra packages at
  runtime — signing in the shipped paths uses `@noble/*` and the
  circomlibjs Poseidon helpers, not `elliptic`'s EC primitives. We are
  tracking upstream and will pin a patched release as soon as one lands.

- **`snarkjs` v0.5.x transitively via `circom_tester` → `circomkit` →
  `@zk-kit/artifacts` (CLI).** The vulnerable `snarkjs` is only reachable via
  the `@zk-kit/artifacts` CLI entry point (`dist/cli/index.js`). The runtime
  entry that the published Bolyra packages actually import is
  `dist/index.node.js`, which does not depend on `circomkit` or the
  vulnerable `snarkjs`. The repository pins `snarkjs` to a fixed version via
  a nested `circom_tester.snarkjs` override in every manifest that exposes
  the `circom_tester` subtree, so installs and CI use the patched version
  even for the dev-only path.

- **`lodash`, `undici`, `uuid` advisories in `contracts/`.** These
  are reachable only through `@nomicfoundation/hardhat-toolbox` and its
  transitive dependencies. The contracts package is a development-only
  Hardhat workspace; none of these dependencies ship in any published
  Bolyra package. A clean fix requires a major-version Hardhat toolchain
  bump, which is on the roadmap but is deferred to keep the contracts build
  reproducible against the audited circuit verifier contracts.

- **`ai` (Vercel AI SDK) `< 5.0.52` (GHSA-rwvc-j5jr-mgvh) in
  `integrations/ai/`.** Low severity (file-upload whitelist bypass in the AI
  SDK's file handling). `ai` is a devDependency (tests) and a peerDependency
  (`^4.3.0` from 0.1.1; `>=3.0.0` in 0.1.0) of `@bolyra/ai` — it does not ship in the published package,
  and consumers resolve their own `ai` version. The fix requires the
  `ai` v4 → v5 major migration (`LanguageModelV1` → `V2` breaking API
  change), which is tracked as a separate feature change rather than a
  dependency bump. The transitive `jsondiffpatch` advisory in the same tree
  is already pinned to a patched version via an override.

- **`zod` `<4.6.6` ([GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5))
  in `integrations/ai/` — Dependabot #919.** High severity (memory exhaustion
  during array validation). `@bolyra/ai` 0.1.x defines four tool parameter
  schemas using only objects, strings and numbers. None invokes Zod array
  validation. `zod` is a required peer resolved by the consuming application.
  The repository tests `ai@4.3.19` with `zod@3.25.76`. AI SDK 4 requires
  Zod 3, which has
  [no patched release](https://github.com/colinhacks/zod/issues/6653).
  Consumers should upgrade to Zod 4.6.6 or later where their dependency
  combination supports it and enforce input-size limits before validating
  untrusted arrays. Forcing Zod 4 alongside AI SDK 4 breaks tool schema
  conversion. This assessment covers only the adapter's own schemas.
  Reassess when array schemas are introduced, a compatible patch becomes
  available, or the AI SDK integration is upgraded.

- **`@modelcontextprotocol/sdk` consumer caveat (`integrations/mcp/`).**
  `@bolyra/mcp` lists `@modelcontextprotocol/sdk` as a peer dependency.
  Repository-level `overrides` clean our lockfile but do **not** propagate
  to downstream consumers of `@bolyra/mcp`. Consumers are responsible for
  upgrading their own `@modelcontextprotocol/sdk` version when the SDK
  ships an advisory fix. We will publish a new `@bolyra/mcp` minor whenever
  the peer range needs to widen.

- **`ws` consumer caveat (`@bolyra/sdk` and its dependants).** The
  repository's updated `ws` overrides select `8.23.4`, addressing
  GHSA-37g9-w4hg-h9qr, GHSA-rx28-c24h-x234, GHSA-w7p6-25gg-jppr,
  GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525 in those repository
  installations. npm ignores
  overrides declared by installed dependencies, so these pins do not force a
  patched `ws` in downstream applications. Consumers must inspect their own
  resolved dependency tree, update affected dependencies or configure an
  appropriate application-root override, and rerun
  `npm audit --omit=dev --audit-level=high`.

- **`next` + `sharp` advisories in `apps/wallet/`.** The wallet app is an
  unpublished placeholder outside the audit gate. Its `next` advisories
  require a framework major upgrade, and its `sharp` (0.34.x, patched in
  0.35.0) rides the same Next toolchain; both are deferred to a dedicated
  upgrade/test pass rather than a lockfile triage (tracked 2026-07-23).

### CI gate

A `dependency-audit` job in `.github/workflows/ci.yml` runs
`npm audit --omit=dev --audit-level=high` against 15 entries (14
release packages — `sdk`, `integrations/receipts`, `delegation`,
`circuits-package`, `integrations/mcp`, `integrations/openclaw`,
`integrations/payment-protocols`, `integrations/cli`,
`integrations/gateway`, `integrations/ai`, `integrations/shield`,
`integrations/mpp-payments`, `integrations/approvals`, which has no
runtime dependencies, and `integrations/adk`; only `integrations/adk`
explicitly includes peers also declared as dev dependencies (its pinned
`@google/adk`), and other packages retain npm's default classification —
plus the
operated `integrations/hosted-verify`; the dependency-free
`integrations/evc-conformance` has nothing to audit and is outside the loop)
on every push and pull request to `main`. Local `@bolyra/*` dependencies are
resolved from this checkout via `file:` rewrites. Each audited package's
root-level npm overrides apply to its resolved tree. These results do not
establish the dependency versions installed by downstream consumers. A new
high or critical runtime advisory will fail CI. The loop is `scripts/audit-runtime-deps.sh`: it audits every
entry and fails at the end if any entry failed, so one failing package does
not hide the state of the others. The job intentionally excludes dev dependencies —
runtime-reachable risk is the gate.

A separate `lockfiles` job runs `scripts/verify-lockfiles.sh`, which
installs every committed lockfile with a clean `npm ci`. The audit job
above resolves siblings via `file:` rewrites, which tolerates an
incomplete lockfile; this job is what proves a consumer could reproducibly
install what we published. Six `file:`-dependent example manifests are
excluded, with the reason recorded in the script.

## Credential rotation posture

Known credential rotation exceptions are tracked privately, outside this
repository. They are deliberately parked, not forgotten: the control is an
explicit trigger, not calendar rotation.

Trusted Publisher (OIDC) is configured for the npm packages and releases
publish with provenance attestations (three exceptions, each the first version of a new package name published
manually without one: `@bolyra/ai` 0.1.0, `@bolyra/approvals` 0.1.0 and `@bolyra/adk` 0.1.0), but that does not revoke or disable
classic registry tokens. Any unrotated token must still be treated as a
live credential to the extent its scope permits publishing or API access.

Rotate affected credentials when any of the following becomes true:

- Any credible exposure of a secret, including a shared channel or issue,
  a commit, or a log or transcript that leaves the machine.
- Any access concern around the publishing surface, including a new
  contributor, a new CI runner, a new machine, or a lost or compromised
  device.
- Any publishing anomaly, including a release you did not initiate, an
  unexpected version on a registry, or a provenance or attestation check
  that fails.
- Before onboarding the first external pilot or design partner, since that
  is the point at which someone else's data starts depending on this.

If none of these hold, rotation stays parked. The private record holds the
affected credentials and the reason each exception remains open.
