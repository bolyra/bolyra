# Interop replay harness

Every external interoperability claim Bolyra publishes (in
`spec/IMPLEMENTER.md`, the IETF draft's Implementation Status section, or the
landing page) must be mechanically reproducible from pins alone on the day it
is published. This directory is that mechanism. A claim is a dated measurement:
if its source later stops being public, the claim stays on record and is marked
as no longer replayable (see [Source availability](#source-availability)).

```
node interop/replay.js            # replay every claim in claims.json
node interop/replay.js --check    # offline: validate registry + suite pins
node interop/replay.js --list --unavailable   # claims whose source is no longer public
node interop/replay.js --claim <id> --keep
```

## How a claim replays

`claims.json` pins four things per claim: the implementer's repo + commit,
our conformance-suite commit, the sha256 of that suite's `test-vectors.json`,
and the expected pass/fail/skip counts. `replay.js` shallow-clones the
implementer at its pin, materializes the suite via `git archive` at its pin
(so replaying needs full history — `git fetch --unshallow` on shallow
clones), verifies the vector digest, installs the implementer's dependencies
from its own lockfile with `--ignore-scripts`, and drives its host through
the pinned runner via the committed HUT adapter.

## Claim kinds

- **`bolyra-suite`** (default): our pinned conformance runner drives the
  implementer's host through a committed HUT adapter. The result is
  Bolyra-suite conformance.
- **`external-suite`**: the implementer's OWN test command replayed at its
  pin inside a digest-pinned container with networking disabled. The result
  is an **own-corpus reproduction** — it shows the implementer's published
  numbers reproduce, and says nothing about conformance to this repo's
  vectors. `claim_text` must carry that distinction.

## Rules

- **A red replay means investigate, never edit the claim.** Claims are
  historical statements about pinned commits. If a replay breaks, either the
  environment changed (fix the harness) or the published record is wrong
  (correct it everywhere it appears, loudly).
- **Adapters are pure I/O.** An adapter bridges the §16.2 HUT convention to
  the implementer's API and maps its distinct error messages 1:1 onto §16.3
  classes. It never adds behavior; an unmapped error exits non-zero and fails
  the vector rather than guessing a class.
- **Claims stay pinned.** New suite versions never retroactively apply to an
  existing claim; a re-verification at a newer set is a NEW claim row.
- **Third-party code runs here.** Installs use `--ignore-scripts` and pinned
  lockfiles, but replaying still executes the implementer's host code. Run
  in CI's ephemeral runner (the `interop-replay` workflow) or a container
  when the pin has not been run before.
- **Submitting a claim**: see [SUBMITTING.md](SUBMITTING.md). `verification_run_url`
  is a reserved field (not rendered in v1; rejected on submissions).

## Source availability

A claim replays only while the implementer's repository is public at the pinned
commit. When a maintainer observes that it no longer is, the claim gets
`"source_unavailable_observed_on": "YYYY-MM-DD"` (the day it was observed).
Pins, counts and the recorded verification date stay as they were.

- A full replay (`node interop/replay.js`, or the dispatch workflow with no
  `claim` input) does not try to clone such a source. It reports the claim as
  unavailable, never as reproduced, and the run exits non-zero:
  `1/5 claims reproduced, 4 unavailable`.
- Naming the claim (`--claim <id>`, or the workflow's `claim` input) still
  attempts it. If the source is public again and the replay is green, remove
  the field in the same change.
- `--check` keeps validating every record offline.
- The conformance page shows such a claim without links and with a dated
  notice, and every other place the claim is published says the same.
- The field is recorded by maintainers. A submission that carries it is
  refused.

Recorded so far:

- 2026-12-25: `stillmarcus24/x402-authority-verifier-kit` (four claims). The
  repository was public when each result was verified and was no longer
  publicly accessible on this date.

Correction, 2026-12-25: the registry text for the `660902f6` claim said the pin
"fails closed incorrectly" on a corrupt trust store. The measured behavior was
a fail-open (the verifier returned `allow` despite the corrupt trust store), as
`spec/IMPLEMENTER.md` §9 has stated since the result was recorded. The registry
text now says "fails open". No pin or count changed.

## CI

`.github/workflows/interop-replay.yml` runs the full replay on
`workflow_dispatch`. It is deliberately not part of per-push CI: it needs
network access to third-party repos and its failure modes (upstream deleted
a repo, GitHub outage) are not push-regressions. Run it before citing any
claim in a new public document, and after any conformance-runner change.
