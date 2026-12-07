"""Top-level adversarial refutation harness coordinating refuter.replay.engine and L0-L5 ladder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from refuter.verifier.ladder import (
    build_error_verdict,
    evaluate_l0_only,
    evaluate_ladder,
    sanitize_finding_id,
)

ReplayFn = Callable[..., dict[str, Any]]


def _default_run_replay(
    candidate: dict[str, Any],
    *,
    backend: str = "foundry",
    rpc_url: str | None = None,
    work_dir: str | None = None,
) -> dict[str, Any]:
    """Import and execute the real EVM replay engine from refuter.replay.engine."""
    from refuter.replay.engine import run_replay

    return run_replay(
        candidate,
        backend=backend,
        rpc_url=rpc_url,
        work_dir=work_dir,
    )


def audit_proof(
    candidate: dict[str, Any],
    proof: dict[str, Any],
    *,
    proof_artifact: str | None = None,
    secondary_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Strictly audit a standalone ReplayProof against its CandidateFinding.

    Never trusts claims in candidate or proof; verifies L0 schema, canonical
    proof_hash, candidate-proof binding, real-EVM backend witness, CBOR-stripped
    reachability, differential divergence, 2x determinism, and mutant control.
    """
    return evaluate_ladder(
        candidate,
        proof,
        proof_artifact=proof_artifact,
        secondary_proof=secondary_proof,
    )


def refute_finding(
    candidate: dict[str, Any],
    *,
    backend: str = "foundry",
    rpc_url: str | None = None,
    work_dir: str | None = None,
    proof_out_path: str | Path | None = None,
    verdict_out_path: str | Path | None = None,
    secondary_backend: str | None = None,
    replay_fn: ReplayFn | None = None,
) -> dict[str, Any]:
    """Adversarially verify a CandidateFinding by executing the real EVM replay engine.

    In live verify/batch mode (replay_fn=None), ALWAYS executes
    `refuter.replay.engine.run_replay` directly and never trusts pre-baked traces.
    Any replay/RPC/subprocess exception is caught ONLY at this top-level
    boundary to emit an explicit fail-closed INCONCLUSIVE + AUTO_REJECT verdict.
    """
    # L0 runs before any RPC or EVM subprocess is invoked
    l0_failure = evaluate_l0_only(candidate)
    if l0_failure is not None:
        if verdict_out_path is not None:
            _write_json(verdict_out_path, l0_failure)
        return l0_failure

    executor = replay_fn if replay_fn is not None else _default_run_replay

    try:
        proof = executor(
            candidate,
            backend=backend,
            rpc_url=rpc_url,
            work_dir=work_dir,
        )
    except Exception as exc:
        verdict = build_error_verdict(
            candidate, exc, stage="L1_live_binding_reachability"
        )
        if verdict_out_path is not None:
            _write_json(verdict_out_path, verdict)
        return verdict

    secondary_proof: dict[str, Any] | None = None
    if secondary_backend:
        try:
            secondary_proof = executor(
                candidate,
                backend=secondary_backend,
                rpc_url=rpc_url,
                work_dir=work_dir,
            )
        except Exception as exc:
            verdict = build_error_verdict(
                candidate, exc, stage="L5_mainnet_or_cross_backend"
            )
            if verdict_out_path is not None:
                _write_json(verdict_out_path, verdict)
            return verdict

    proof_artifact_str: str | None = None
    if proof_out_path is not None and isinstance(proof, dict):
        _write_json(proof_out_path, proof)
        proof_artifact_str = str(proof_out_path)

    verdict = evaluate_ladder(
        candidate,
        proof,
        proof_artifact=proof_artifact_str,
        secondary_proof=secondary_proof,
    )

    if verdict_out_path is not None:
        _write_json(verdict_out_path, verdict)

    return verdict


def _find_duplicate_finding_ids(candidates: list[dict[str, Any]]) -> list[str]:
    """Detect duplicate finding_id values (raw or sanitized) across a batch."""
    seen_raw: set[str] = set()
    seen_safe: set[str] = set()
    duplicates: list[str] = []
    for idx, candidate in enumerate(candidates):
        raw_fid = candidate.get("finding_id") if isinstance(candidate, dict) else None
        if isinstance(raw_fid, str) and raw_fid.strip():
            raw_norm = raw_fid.strip()
            safe_fid = sanitize_finding_id(raw_norm, fallback=f"INVALID-{idx:03d}")
            if raw_norm in seen_raw or safe_fid in seen_safe:
                duplicates.append(raw_norm)
            seen_raw.add(raw_norm)
            seen_safe.add(safe_fid)
    return sorted(set(duplicates))


def evaluate_batch(
    candidates: list[dict[str, Any]],
    *,
    backend: str = "foundry",
    secondary_backend: str | None = None,
    rpc_url: str | None = None,
    work_dir: str | None = None,
    out_dir: str | Path | None = None,
    open_work_path: str | Path | None = None,
    replay_fn: ReplayFn | None = None,
) -> list[dict[str, Any]]:
    """Run adversarial refutation across a batch of CandidateFindings.

    Fails closed (raises ValueError) if duplicate finding_id values are present
    across batch inputs, preventing silent artifact overwrites and invalid
    OPEN_WORK.md boards.

    Optionally writes `<finding_id>.proof.json` and `<finding_id>.verdict.json`
    into `out_dir` and renders `OPEN_WORK.md` at `open_work_path`.
    """
    from refuter.verifier.open_work import render_open_work

    duplicates = _find_duplicate_finding_ids(candidates)
    if duplicates:
        raise ValueError(
            f"Duplicate finding_id(s) in batch input: {', '.join(duplicates)}"
        )

    out_path = Path(out_dir) if out_dir is not None else None
    if out_path is not None:
        out_path.mkdir(parents=True, exist_ok=True)

    verdicts: list[dict[str, Any]] = []
    for idx, candidate in enumerate(candidates):
        raw_fid = candidate.get("finding_id") if isinstance(candidate, dict) else None
        safe_fid = sanitize_finding_id(raw_fid, fallback=f"INVALID-{idx:03d}")

        proof_path = (out_path / f"{safe_fid}.proof.json") if out_path is not None else None
        verdict_path = (
            (out_path / f"{safe_fid}.verdict.json") if out_path is not None else None
        )

        verdict = refute_finding(
            candidate,
            backend=backend,
            secondary_backend=secondary_backend,
            rpc_url=rpc_url,
            work_dir=work_dir,
            proof_out_path=proof_path,
            verdict_out_path=verdict_path,
            replay_fn=replay_fn,
        )
        verdicts.append(verdict)

    if open_work_path is not None:
        markdown = render_open_work(verdicts, verdicts_dir=out_path)
        ow_path = Path(open_work_path)
        ow_path.parent.mkdir(parents=True, exist_ok=True)
        ow_path.write_text(markdown, encoding="utf-8")

    return verdicts


def _write_json(path: str | Path, payload: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
