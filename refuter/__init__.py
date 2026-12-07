"""Execution-backed adversarial EVM refutation engine and fail-closed verification gate."""

from refuter.verifier import (
    audit_proof,
    check_open_work,
    compute_proof_hash,
    evaluate_batch,
    evaluate_ladder,
    parse_open_work,
    refute_finding,
    render_open_work,
)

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
