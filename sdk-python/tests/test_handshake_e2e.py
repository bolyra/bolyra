"""End-to-end handshake through the Node bridge with real Groth16 proofs.

prove_handshake() and verify_handshake() spawn the Node SDK. snarkjs leaves
worker threads alive after proving and verifying, so the bridge script has to
end the process itself once the result is written. If it does not, the call
only returns when the bridge's 120 s timeout fires, as a ProofGenerationError.

Needs the built Node SDK (sdk/dist) and the circuit artifacts in
circuits/build. CI provides both and fails on any skipped test.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from bolyra.handshake import prove_handshake, verify_handshake
from bolyra.identity import create_dev_identities

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TS_DIST = _REPO_ROOT / "sdk" / "dist" / "index.js"
_ARTIFACTS = [
    _REPO_ROOT / "circuits" / "build" / "HumanUniqueness_js" / "HumanUniqueness.wasm",
    _REPO_ROOT / "circuits" / "build" / "HumanUniqueness_final.zkey",
    _REPO_ROOT / "circuits" / "build" / "AgentPolicy_js" / "AgentPolicy.wasm",
    _REPO_ROOT / "circuits" / "build" / "AgentPolicy_final.zkey",
]

requires_artifacts = pytest.mark.skipif(
    not (_TS_DIST.exists() and all(p.exists() for p in _ARTIFACTS)),
    reason="Requires @bolyra/sdk dist + handshake circuit artifacts on disk.",
)

# Proving and verifying each take a few seconds. The bridge gives up at 120 s,
# so anything near that means the Node process did not exit by itself.
_MAX_SECONDS = 60


@requires_artifacts
class TestHandshakeE2E:
    def test_prove_then_verify_returns_promptly(self):
        human, agent, _operator_key = create_dev_identities()

        started = time.monotonic()
        human_proof, agent_proof, nonce = prove_handshake(human, agent, scope=1)
        prove_seconds = time.monotonic() - started
        assert prove_seconds < _MAX_SECONDS, f"prove_handshake took {prove_seconds:.0f}s"

        started = time.monotonic()
        result = verify_handshake(human_proof, agent_proof, nonce)
        verify_seconds = time.monotonic() - started
        assert verify_seconds < _MAX_SECONDS, f"verify_handshake took {verify_seconds:.0f}s"

        assert result.verified is True
        assert result.session_nonce == nonce
