"""L0-L5 adversarial verification ladder for EIP contract breakage claims."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from refuter.verifier.adversary_checks import (
    check_cbor_and_reachability,
    check_determinism_and_mutant,
    check_differential_divergence,
    check_l5_mainnet_or_cross_backend,
    check_live_binding_and_codehash,
    check_live_trace_execution,
    check_proof_candidate_binding,
    check_proof_hash_integrity,
    check_real_evm_backend,
)
from refuter.verifier.schema_validator import (
    VALID_EIPS,
    validate_candidate_finding,
    validate_replay_proof_schema,
    validate_verdict_schema,
)

LADDER_KEYS: tuple[tuple[str, str], ...] = (
    ("L0", "L0_schema_hygiene"),
    ("L1", "L1_live_binding_reachability"),
    ("L2", "L2_real_evm_trace"),
    ("L3", "L3_differential_eip_toggle"),
    ("L4", "L4_determinism_and_mutant"),
    ("L5", "L5_mainnet_or_cross_backend"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def sanitize_finding_id(raw_id: Any, *, fallback: str = "UNKNOWN_FINDING") -> str:
    """Sanitize a finding_id into a safe single-line filename/table identifier."""
    if not isinstance(raw_id, str):
        return fallback
    cleaned = "".join(
        ch if (ch.isalnum() or ch in "._-") else "_" for ch in raw_id.strip()
    )
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    cleaned = cleaned.strip(".")
    if not cleaned:
        return fallback
    return cleaned[:128]


def _safe_finding_id(candidate: Any) -> str:
    if isinstance(candidate, dict):
        return sanitize_finding_id(candidate.get("finding_id"))
    return "UNKNOWN_FINDING"


def _safe_eip(candidate: Any) -> str:
    if isinstance(candidate, dict):
        eip = candidate.get("eip")
        if isinstance(eip, str) and eip in VALID_EIPS:
            return eip
    return "UNKNOWN"


def _extract_evidence_meta(
    candidate: Any,
    proof: dict[str, Any] | None,
    proof_artifact: str | None = None,
) -> dict[str, Any]:
    target = candidate.get("target") if isinstance(candidate, dict) else None
    target = target if isinstance(target, dict) else {}
    live = proof.get("live_binding") if isinstance(proof, dict) else None
    live = live if isinstance(live, dict) else {}
    backend = proof.get("backend") if isinstance(proof, dict) else None
    backend = backend if isinstance(backend, dict) else {}
    div_obs = proof.get("divergence_observed") if isinstance(proof, dict) else None
    div_obs = div_obs if isinstance(div_obs, dict) else {}

    target_addr = live.get("target_address") or target.get("address")
    if target_addr is None and isinstance(target.get("fixture_contract"), str):
        target_addr = target.get("fixture_contract")
    elif target_addr is None and isinstance(target.get("contract_name"), str):
        target_addr = target.get("contract_name")

    pinned_block = live.get("pinned_block")
    if pinned_block is None:
        pb = target.get("pinned_block")
        pinned_block = pb if isinstance(pb, int) and not isinstance(pb, bool) else None

    return {
        "breakage_class": (
            candidate.get("breakage_class")
            if isinstance(candidate, dict) and isinstance(candidate.get("breakage_class"), str)
            else None
        ),
        "target_source": (
            live.get("source")
            if isinstance(live.get("source"), str)
            else (target.get("source") if isinstance(target.get("source"), str) else None)
        ),
        "target_address": target_addr if isinstance(target_addr, str) else None,
        "pinned_block": (
            pinned_block
            if isinstance(pinned_block, int) and not isinstance(pinned_block, bool)
            else None
        ),
        "divergence_kind": (
            div_obs.get("kind") if isinstance(div_obs.get("kind"), str) else None
        ),
        "backend_name": (
            backend.get("name") if isinstance(backend.get("name"), str) else None
        ),
        "is_real_evm": bool(backend.get("is_real_evm") is True),
        "proof_artifact": proof_artifact,
    }


def _compute_highest_level_passed(ladder: dict[str, dict[str, str]]) -> str:
    highest = "NONE"
    for label, key in LADDER_KEYS:
        if ladder[key]["status"] == "PASS":
            highest = label
        else:
            break
    return highest


def evaluate_l0_only(candidate: Any) -> dict[str, Any] | None:
    """Run L0 validation; return a fail-closed REFUTED verdict if L0 fails, else None."""
    l0_ok, l0_errors, l0_codes = validate_candidate_finding(candidate)
    if l0_ok:
        return None

    reason = "; ".join(l0_errors) if l0_errors else "L0 schema validation failed"
    ladder = {
        "L0_schema_hygiene": {"status": "FAIL", "reason": reason},
        "L1_live_binding_reachability": {
            "status": "SKIPPED",
            "reason": "Blocked by L0_schema_hygiene failure",
        },
        "L2_real_evm_trace": {
            "status": "SKIPPED",
            "reason": "Blocked by L0_schema_hygiene failure",
        },
        "L3_differential_eip_toggle": {
            "status": "SKIPPED",
            "reason": "Blocked by L0_schema_hygiene failure",
        },
        "L4_determinism_and_mutant": {
            "status": "SKIPPED",
            "reason": "Blocked by L0_schema_hygiene failure",
        },
        "L5_mainnet_or_cross_backend": {
            "status": "SKIPPED",
            "reason": "Blocked by L0_schema_hygiene failure",
        },
    }
    codes = l0_codes or ["INVALID_SCHEMA"]
    verdict = {
        "schema_version": "1.0.0",
        "finding_id": _safe_finding_id(candidate),
        "eip": _safe_eip(candidate),
        "verdict": "REFUTED",
        "gate_action": "AUTO_REJECT",
        "highest_level_passed": "NONE",
        "ladder": ladder,
        "refutation_codes": codes,
        "counterexample": {
            "summary": reason,
            "failed_level": "L0_schema_hygiene",
            "details": {"errors": l0_errors},
        },
        "proof_hash": None,
        "evaluated_at_utc": _utc_now_iso(),
        "evidence_meta": _extract_evidence_meta(candidate, None, None),
    }
    _assert_verdict_schema(verdict)
    return verdict


def build_error_verdict(
    candidate: dict[str, Any],
    error: BaseException,
    *,
    stage: str = "L1_live_binding_reachability",
) -> dict[str, Any]:
    """Emit a fail-closed INCONCLUSIVE verdict on any RPC/subprocess/environment error."""
    err_summary = f"{type(error).__name__}: {error}"
    target = candidate.get("target") or {}
    l0_reason = (
        f"Valid schema; pinned block {target.get('pinned_block')}"
        if target.get("source") == "mainnet"
        else f"Valid schema; target source={target.get('source')}"
    )
    ordered_keys = [key for _, key in LADDER_KEYS]
    effective_stage = stage if stage in ordered_keys else "L1_live_binding_reachability"
    stage_idx = ordered_keys.index(effective_stage)

    ladder: dict[str, dict[str, str]] = {}
    for idx, key in enumerate(ordered_keys):
        if key == "L0_schema_hygiene" and effective_stage != "L0_schema_hygiene":
            ladder[key] = {"status": "PASS", "reason": l0_reason}
        elif idx == stage_idx:
            ladder[key] = {"status": "ERROR", "reason": err_summary}
        elif idx < stage_idx:
            ladder[key] = {
                "status": "SKIPPED",
                "reason": f"Aborted due to error at {effective_stage}",
            }
        else:
            ladder[key] = {
                "status": "SKIPPED",
                "reason": f"Blocked by error at {effective_stage}",
            }
    verdict = {
        "schema_version": "1.0.0",
        "finding_id": _safe_finding_id(candidate),
        "eip": _safe_eip(candidate),
        "verdict": "INCONCLUSIVE",
        "gate_action": "AUTO_REJECT",
        "highest_level_passed": _compute_highest_level_passed(ladder),
        "ladder": ladder,
        "refutation_codes": ["RPC_OR_ENV_UNAVAILABLE"],
        "counterexample": {
            "summary": err_summary,
            "failed_level": stage,
            "details": {
                "exception_type": type(error).__name__,
                "exception_message": str(error),
            },
        },
        "proof_hash": None,
        "evaluated_at_utc": _utc_now_iso(),
        "evidence_meta": _extract_evidence_meta(candidate, None, None),
    }
    _assert_verdict_schema(verdict)
    return verdict


def evaluate_ladder(
    candidate: Any,
    proof: Any,
    *,
    proof_artifact: str | None = None,
    secondary_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the complete L0-L5 verification ladder over (candidate, proof).

    Always fail-closed: returns SURVIVES + ALLOW_OPEN_WORK if and only if
    L0..L4 PASS (and L5 PASS for mainnet) with zero refutation codes and valid
    cryptographic proof_hash.
    """
    # --- L0: Schema & semantic hygiene ---
    l0_fail = evaluate_l0_only(candidate)
    if l0_fail is not None:
        return l0_fail

    target = candidate["target"]
    l0_reason = (
        f"Valid schema, pinned block {target['pinned_block']}"
        if target["source"] == "mainnet"
        else f"Valid schema, source={target['source']}"
    )

    if not isinstance(proof, dict):
        return _build_refuted_verdict(
            candidate=candidate,
            proof=None,
            ladder={
                "L0_schema_hygiene": {"status": "PASS", "reason": l0_reason},
                "L1_live_binding_reachability": {
                    "status": "FAIL",
                    "reason": f"ReplayProof must be a JSON object, got {type(proof).__name__}",
                },
                "L2_real_evm_trace": {"status": "SKIPPED", "reason": "No ReplayProof object"},
                "L3_differential_eip_toggle": {"status": "SKIPPED", "reason": "No ReplayProof object"},
                "L4_determinism_and_mutant": {"status": "SKIPPED", "reason": "No ReplayProof object"},
                "L5_mainnet_or_cross_backend": {"status": "SKIPPED", "reason": "No ReplayProof object"},
            },
            codes=["INVALID_SCHEMA"],
            first_failure=("L1_live_binding_reachability", "ReplayProof is not a JSON object", {}),
            proof_artifact=proof_artifact,
        )

    all_codes: list[str] = []
    first_failure: tuple[str, str, dict[str, Any]] | None = None

    def _record_failure(level: str, summary: str, details: dict[str, Any]) -> None:
        nonlocal first_failure
        if first_failure is None:
            first_failure = (level, summary, details)

    # --- L1: Proof integrity, schema, live binding, CBOR strip & CFG reachability ---
    l1_codes: list[str] = []
    l1_reasons: list[str] = []
    l1_details: dict[str, Any] = {}

    hash_res = check_proof_hash_integrity(proof)
    if not hash_res.passed:
        l1_codes.extend(hash_res.codes)
        l1_reasons.extend(hash_res.reasons)
        l1_details.update(hash_res.details)

    schema_ok, schema_errors = validate_replay_proof_schema(proof)
    if not schema_ok:
        # Let L2 report MOCKED_OR_NON_EVM_BACKEND cleanly when only backend.name is non-EVM,
        # and let L1 report PROOF_HASH_TAMPERED cleanly when only proof_hash is malformed.
        filtered_schema_errors = [
            err
            for err in schema_errors
            if not err.startswith("$.backend.name:")
            and not (err.startswith("$.proof_hash:") and not hash_res.passed)
        ]
        if filtered_schema_errors:
            l1_codes.append("INVALID_SCHEMA")
            l1_reasons.extend(filtered_schema_errors)
            l1_details["proof_schema_errors"] = filtered_schema_errors

    binding_res = check_proof_candidate_binding(candidate, proof)
    if not binding_res.passed:
        l1_codes.extend(binding_res.codes)
        l1_reasons.extend(binding_res.reasons)
        l1_details.update(binding_res.details)

    codehash_res = check_live_binding_and_codehash(candidate, proof)
    if not codehash_res.passed:
        l1_codes.extend(codehash_res.codes)
        l1_reasons.extend(codehash_res.reasons)
        l1_details.update(codehash_res.details)

    reach_res = check_cbor_and_reachability(candidate, proof)
    if not reach_res.passed:
        l1_codes.extend(reach_res.codes)
        l1_reasons.extend(reach_res.reasons)
        l1_details.update(reach_res.details)

    if l1_codes:
        l1_step = {"status": "FAIL", "reason": "; ".join(l1_reasons)}
        all_codes.extend(l1_codes)
        _record_failure("L1_live_binding_reachability", l1_step["reason"], l1_details)
    else:
        l1_step = {
            "status": "PASS",
            "reason": f"{codehash_res.reasons[0]}; {reach_res.reasons[0]}",
        }

    # --- L2: Real EVM execution & live trace checks ---
    l2_codes: list[str] = []
    l2_reasons: list[str] = []
    l2_details: dict[str, Any] = {}

    backend_res = check_real_evm_backend(proof)
    if not backend_res.passed:
        l2_codes.extend(backend_res.codes)
        l2_reasons.extend(backend_res.reasons)
        l2_details.update(backend_res.details)

    trace_res = check_live_trace_execution(candidate, proof)
    if not trace_res.passed:
        l2_codes.extend(trace_res.codes)
        l2_reasons.extend(trace_res.reasons)
        l2_details.update(trace_res.details)

    if l2_codes:
        l2_step = {"status": "FAIL", "reason": "; ".join(l2_reasons)}
        all_codes.extend(l2_codes)
        _record_failure("L2_real_evm_trace", l2_step["reason"], l2_details)
    else:
        l2_step = {
            "status": "PASS",
            "reason": f"{backend_res.reasons[0]}; {trace_res.reasons[0]}",
        }

    # --- L3: Differential EIP toggle proof ---
    div_res = check_differential_divergence(candidate, proof)
    if not div_res.passed:
        l3_step = {"status": "FAIL", "reason": "; ".join(div_res.reasons)}
        all_codes.extend(div_res.codes)
        _record_failure("L3_differential_eip_toggle", l3_step["reason"], div_res.details)
    else:
        l3_step = {"status": "PASS", "reason": "; ".join(div_res.reasons)}

    # --- L4: Determinism (2x) and mutant control ---
    l4_res = check_determinism_and_mutant(proof)
    if not l4_res.passed:
        l4_step = {"status": "FAIL", "reason": "; ".join(l4_res.reasons)}
        all_codes.extend(l4_res.codes)
        _record_failure("L4_determinism_and_mutant", l4_step["reason"], l4_res.details)
    else:
        l4_step = {"status": "PASS", "reason": "; ".join(l4_res.reasons)}

    # --- L5: Mainnet pinned fork or cross-backend consensus ---
    l5_status, l5_codes, l5_reasons, l5_details = check_l5_mainnet_or_cross_backend(
        candidate, proof, secondary_proof=secondary_proof
    )
    l5_step = {"status": l5_status, "reason": "; ".join(l5_reasons)}
    if l5_status != "PASS" and l5_codes:
        all_codes.extend(l5_codes)
        _record_failure("L5_mainnet_or_cross_backend", l5_step["reason"], l5_details)
    elif l5_status == "FAIL":
        all_codes.append("RPC_OR_ENV_UNAVAILABLE")
        _record_failure("L5_mainnet_or_cross_backend", l5_step["reason"], l5_details)

    ladder = {
        "L0_schema_hygiene": {"status": "PASS", "reason": l0_reason},
        "L1_live_binding_reachability": l1_step,
        "L2_real_evm_trace": l2_step,
        "L3_differential_eip_toggle": l3_step,
        "L4_determinism_and_mutant": l4_step,
        "L5_mainnet_or_cross_backend": l5_step,
    }

    deduped_codes = _dedupe(all_codes)
    l0_to_l4_pass = all(
        ladder[key]["status"] == "PASS" for _, key in LADDER_KEYS[:5]
    )
    l5_ok = (
        l5_status == "PASS"
        if target["source"] == "mainnet"
        else l5_status in {"PASS", "SKIPPED"}
    )

    if l0_to_l4_pass and l5_ok and not deduped_codes:
        verdict = {
            "schema_version": "1.0.0",
            "finding_id": candidate["finding_id"],
            "eip": candidate["eip"],
            "verdict": "SURVIVES",
            "gate_action": "ALLOW_OPEN_WORK",
            "highest_level_passed": _compute_highest_level_passed(ladder),
            "ladder": ladder,
            "refutation_codes": [],
            "counterexample": None,
            "proof_hash": proof["proof_hash"],
            "evaluated_at_utc": _utc_now_iso(),
            "evidence_meta": _extract_evidence_meta(candidate, proof, proof_artifact),
        }
        _assert_verdict_schema(verdict)
        return verdict

    if not deduped_codes:
        deduped_codes = ["INVALID_SCHEMA"]
    if first_failure is None:
        first_failure = (
            "L5_mainnet_or_cross_backend",
            "Failed fail-closed ladder policy",
            {},
        )
    return _build_refuted_verdict(
        candidate=candidate,
        proof=proof,
        ladder=ladder,
        codes=deduped_codes,
        first_failure=first_failure,
        proof_artifact=proof_artifact,
    )


def _build_refuted_verdict(
    *,
    candidate: dict[str, Any],
    proof: dict[str, Any] | None,
    ladder: dict[str, dict[str, str]],
    codes: list[str],
    first_failure: tuple[str, str, dict[str, Any]],
    proof_artifact: str | None,
) -> dict[str, Any]:
    raw_hash = proof.get("proof_hash") if isinstance(proof, dict) else None
    valid_hash = (
        raw_hash
        if isinstance(raw_hash, str)
        and len(raw_hash) == 66
        and raw_hash.startswith("0x")
        and all(c in "0123456789abcdefABCDEF" for c in raw_hash[2:])
        else None
    )
    verdict = {
        "schema_version": "1.0.0",
        "finding_id": _safe_finding_id(candidate),
        "eip": _safe_eip(candidate),
        "verdict": "REFUTED",
        "gate_action": "AUTO_REJECT",
        "highest_level_passed": _compute_highest_level_passed(ladder),
        "ladder": ladder,
        "refutation_codes": _dedupe(codes),
        "counterexample": {
            "summary": first_failure[1],
            "failed_level": first_failure[0],
            "details": first_failure[2],
        },
        "proof_hash": valid_hash,
        "evaluated_at_utc": _utc_now_iso(),
        "evidence_meta": _extract_evidence_meta(candidate, proof, proof_artifact),
    }
    _assert_verdict_schema(verdict)
    return verdict


def _assert_verdict_schema(verdict: dict[str, Any]) -> None:
    ok, errs = validate_verdict_schema(verdict)
    if not ok:
        raise RuntimeError(
            f"Internal error: emitted RefutationVerdict violates schema: {errs}"
        )
