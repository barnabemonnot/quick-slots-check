"""Adversarial EVM refutation engine, L0-L5 ladder, and fail-closed OPEN_WORK gate."""

from refuter.verifier.adversary_checks import compute_proof_hash
from refuter.verifier.harness import audit_proof, evaluate_batch, refute_finding
from refuter.verifier.ladder import evaluate_ladder
from refuter.verifier.open_work import check_open_work, parse_open_work, render_open_work

__all__ = [
    "audit_proof",
    "check_open_work",
    "compute_proof_hash",
    "evaluate_batch",
    "evaluate_ladder",
    "parse_open_work",
    "refute_finding",
    "render_open_work",
]
