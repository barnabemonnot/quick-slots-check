"""Deterministic real-EVM differential replay orchestrator.

Orchestrates: fetch -> CBOR-stripped CFG reachability -> baseline vs post-EIP ->
2x determinism check -> mutant control -> cryptographically hashed ReplayProof.

Zero third-party Python runtime dependencies (stdlib only).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .backend_foundry import FoundryBackend, FoundryExecutionError
from .backend_nevm import NevmBackend, NevmUnavailableError
from .eip_rules import (
    BREAKAGE_CLASSES_BY_EIP,
    SUPPORTED_EIPS,
    classify_divergence,
    resolve_target_opcode,
)
from .fetcher import FetchError, fetch_contract, normalize_address, validate_rpc_url
from .reachability import analyze_bytecode_detailed, hex_to_bytes

SCHEMA_VERSION = "1.0.0"
_SAFE_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
_HEX_RE = re.compile(r"^0x([0-9a-fA-F]{2})*\Z")
_SELECTOR_RE = re.compile(r"^0x([0-9a-fA-F]{8})?\Z")
MAX_CALLDATA_HEX_LEN = 262_146  # 128 KiB raw calldata max


class ReplayError(RuntimeError):
    """Base error for invalid replay inputs or unsupported backends."""


def compute_proof_hash(proof: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over all ReplayProof fields except `proof_hash`."""
    payload = {k: v for k, v in proof.items() if k != "proof_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(canonical).hexdigest()


def _validate_candidate_basics(candidate: dict[str, Any]) -> None:
    if not isinstance(candidate, dict):
        raise ReplayError("candidate must be a JSON object")
    for req in ("finding_id", "eip", "breakage_class", "target", "call_spec"):
        if req not in candidate:
            raise ReplayError(f"candidate missing required field: {req}")

    finding_id = candidate["finding_id"]
    if (
        not isinstance(finding_id, str)
        or not _SAFE_FINDING_ID_RE.fullmatch(finding_id)
        or finding_id in (".", "..")
        or ".." in finding_id
    ):
        raise ReplayError(f"Invalid or unsafe finding_id: {finding_id!r}")

    eip = candidate["eip"]
    if eip not in SUPPORTED_EIPS:
        raise ReplayError(f"Unsupported EIP: {eip!r} (supported: {sorted(SUPPORTED_EIPS)})")
    bclass = candidate["breakage_class"]
    if bclass not in BREAKAGE_CLASSES_BY_EIP[eip]:
        raise ReplayError(f"Unsupported breakage_class {bclass!r} for {eip}")

    call_spec = candidate["call_spec"]
    if not isinstance(call_spec, dict):
        raise ReplayError("call_spec must be a JSON object")

    gas_limit = call_spec.get("gas_limit")
    if not isinstance(gas_limit, int) or isinstance(gas_limit, bool) or gas_limit < 21_000:
        raise ReplayError(f"call_spec.gas_limit must be an integer >= 21000, got: {gas_limit!r}")

    calldata = call_spec.get("calldata")
    if (
        not isinstance(calldata, str)
        or len(calldata) > MAX_CALLDATA_HEX_LEN
        or not _HEX_RE.fullmatch(calldata)
    ):
        raise ReplayError("call_spec.calldata must be a valid bounded 0x-prefixed even-length hex string")

    selector = call_spec.get("selector")
    if selector is not None and (not isinstance(selector, str) or not _SELECTOR_RE.fullmatch(selector)):
        raise ReplayError(f"call_spec.selector must be null, '0x', or 4-byte 0x hex, got: {selector!r}")

    # Validate caller & origin addresses up front
    try:
        normalize_address(str(call_spec.get("caller", "")))
        normalize_address(str(call_spec.get("origin", "")))
    except FetchError as exc:
        raise ReplayError(str(exc)) from exc


def run_replay(
    candidate: dict[str, Any],
    *,
    backend: str = "foundry",
    rpc_url: str | None = None,
    work_dir: str | None = None,
) -> dict[str, Any]:
    """Execute real EVM differential replay and return a canonical ReplayProof dict."""
    _validate_candidate_basics(candidate)

    if rpc_url is not None:
        rpc_url = validate_rpc_url(rpc_url)

    if backend not in ("foundry", "nevm"):
        raise ReplayError(
            f"Unsupported backend {backend!r}. Only real EVM backends ('foundry', 'nevm') are allowed."
        )

    # Fail-closed immediately if `nevm` requested but unavailable on host
    nevm_backend: NevmBackend | None = None
    if backend == "nevm":
        nevm_backend = NevmBackend()

    # 1. Fetch contract bytecode & pinned block / live binding metadata
    fetched = fetch_contract(candidate["target"], rpc_url=rpc_url)

    # 2. CBOR-stripped CFG reachability analysis
    target_opcode = resolve_target_opcode(candidate)
    call_spec = candidate["call_spec"]
    selector = call_spec.get("selector")
    reachability_detail = analyze_bytecode_detailed(
        fetched.runtime_bytecode,
        target_opcode=target_opcode,
        selector=selector,
    )

    # 3. Real EVM execution (baseline vs post-EIP + 2x determinism + mutant control)
    if backend == "nevm":
        assert nevm_backend is not None
        exec_bundle = nevm_backend.execute_replay(candidate, fetched, reachability_detail)
    else:
        foundry = FoundryBackend()
        wd = Path(work_dir) if work_dir else None
        exec_bundle = foundry.execute_full_replay(
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
            work_dir=wd,
            explicit_rpc_url=rpc_url,
        )

    backend_info = dict(exec_bundle["backend"])
    argv = list(backend_info.get("command_argv") or [])
    if argv and backend_info.get("engine_binary"):
        argv[0] = backend_info["engine_binary"]
    backend_info["command_argv"] = argv

    baseline_run = exec_bundle["baseline_run"]
    eip_run = exec_bundle["eip_run"]
    divergence_observed = classify_divergence(
        baseline_run,
        eip_run,
        eip=candidate["eip"],
        breakage_class=candidate["breakage_class"],
    )

    finding_id = str(candidate["finding_id"])
    calldata_bytes = hex_to_bytes(call_spec["calldata"])
    calldata_sha256 = "0x" + hashlib.sha256(calldata_bytes).hexdigest()
    target_obj = candidate["target"]
    fixture_contract = target_obj.get("fixture_contract") or target_obj.get("contract_name")

    proof: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": finding_id,
        "eip": candidate["eip"],
        "breakage_class": candidate["breakage_class"],
        "call_binding": {
            "selector": selector.lower() if isinstance(selector, str) else None,
            "calldata_sha256": calldata_sha256,
            "caller": normalize_address(call_spec["caller"]),
            "origin": normalize_address(call_spec["origin"]),
            "fixture_contract": fixture_contract if isinstance(fixture_contract, str) else None,
        },
        "backend": backend_info,
        "live_binding": {
            "source": fetched.source,
            "rpc_url": fetched.rpc_url,
            "pinned_block": fetched.pinned_block,
            "pinned_block_hash": fetched.pinned_block_hash,
            "target_address": fetched.target_address,
            "onchain_code_hash": fetched.onchain_code_hash,
            "raw_bytecode_len": reachability_detail["raw_bytecode_len"],
            "cbor_stripped_bytecode_len": reachability_detail["cbor_stripped_bytecode_len"],
            "sourcify_match": fetched.sourcify_match,
        },
        "reachability": reachability_detail["reachability"],
        "baseline_run": baseline_run,
        "eip_run": eip_run,
        "determinism_check": exec_bundle["determinism_check"],
        "mutant_control": exec_bundle["mutant_control"],
        "divergence_observed": divergence_observed,
        "repro_command": f"python3 -B refuter/cli.py verify --finding refuter/fixtures/replay/{finding_id}.json",
    }
    proof["proof_hash"] = compute_proof_hash(proof)
    return proof


__all__ = [
    "FetchError",
    "FoundryExecutionError",
    "NevmUnavailableError",
    "ReplayError",
    "compute_proof_hash",
    "run_replay",
]
