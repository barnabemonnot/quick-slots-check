"""Comprehensive tests for L0-L5 verification ladder and all Section 5 attack vectors."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from refuter.verifier.adversary_checks import (
    EMPTY_CODE_HASH,
    ZERO_HASH,
    compute_proof_hash,
    keccak256_hex,
)
from refuter.verifier.harness import audit_proof, evaluate_batch, refute_finding
from refuter.verifier.schema_validator import validate_verdict_schema

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "refuter"


def _load(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _resign(proof: dict) -> dict:
    p = copy.deepcopy(proof)
    p["proof_hash"] = compute_proof_hash(p)
    return p


def _assert_valid_verdict(verdict: dict) -> None:
    ok, errs = validate_verdict_schema(verdict)
    assert ok is True, errs


# --- Positive controls (SURVIVES) ---


def test_valid_mainnet_eip8141_survives_l5() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("valid_eip8141_mainnet.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES"
    assert verdict["gate_action"] == "ALLOW_OPEN_WORK"
    assert verdict["highest_level_passed"] == "L5"
    assert verdict["refutation_codes"] == []
    assert verdict["counterexample"] is None
    assert verdict["proof_hash"] == proof["proof_hash"]


def test_valid_synthetic_eip8037_gasleft_underflow_survives_l4() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    proof = _load("valid_eip8037_synthetic.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES"
    assert verdict["gate_action"] == "ALLOW_OPEN_WORK"
    assert verdict["highest_level_passed"] == "L4"
    assert verdict["ladder"]["L5_mainnet_or_cross_backend"]["status"] == "SKIPPED"
    assert verdict["refutation_codes"] == []


def test_synthetic_with_cross_backend_nevm_consensus_reaches_l5() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    foundry_proof = _load("valid_eip8037_synthetic.proof.json")
    nevm_proof = copy.deepcopy(foundry_proof)
    nevm_proof["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_proof = _resign(nevm_proof)

    verdict = audit_proof(finding, foundry_proof, secondary_proof=nevm_proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES"
    assert verdict["highest_level_passed"] == "L5"
    assert verdict["ladder"]["L5_mainnet_or_cross_backend"]["status"] == "PASS"


def test_cross_backend_disagreement_refutes_at_l5() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    foundry_proof = _load("valid_eip8037_synthetic.proof.json")
    nevm_proof = copy.deepcopy(foundry_proof)
    nevm_proof["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_proof["eip_run"]["success"] = True
    nevm_proof["eip_run"]["status"] = "SUCCESS"
    nevm_proof["divergence_observed"]["diverged"] = False
    nevm_proof["divergence_observed"]["kind"] = "NONE"
    nevm_proof = _resign(nevm_proof)

    verdict = audit_proof(finding, foundry_proof, secondary_proof=nevm_proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L4"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in verdict["refutation_codes"]


def test_l5_cross_backend_rejects_unrelated_finding_secondary_proof() -> None:
    """Regression PoC: valid nevm proof from an unrelated finding cannot forge L5 PASS."""
    finding = _load("valid_eip8037_synthetic.finding.json")
    foundry_proof = _load("valid_eip8037_synthetic.proof.json")

    # Build a valid nevm proof belonging to a DIFFERENT finding_id & call_binding
    unrelated_nevm = copy.deepcopy(foundry_proof)
    unrelated_nevm["finding_id"] = "OTHER-UNRELATED-FINDING-999"
    unrelated_nevm["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    unrelated_nevm = _resign(unrelated_nevm)

    verdict = audit_proof(finding, foundry_proof, secondary_proof=unrelated_nevm)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L4"
    assert "PROOF_HASH_TAMPERED" in verdict["refutation_codes"]

    # Same attack against a mainnet finding MUST also fail L5
    m_finding = _load("valid_eip8141_mainnet.finding.json")
    m_proof = _load("valid_eip8141_mainnet.proof.json")
    m_unrelated = copy.deepcopy(m_proof)
    m_unrelated["finding_id"] = "OTHER-MAINNET-999"
    m_unrelated["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8141"],
    }
    m_unrelated = _resign(m_unrelated)

    m_verdict = audit_proof(m_finding, m_proof, secondary_proof=m_unrelated)
    _assert_valid_verdict(m_verdict)
    assert m_verdict["verdict"] == "REFUTED"
    assert m_verdict["highest_level_passed"] == "L4"
    assert "PROOF_HASH_TAMPERED" in m_verdict["refutation_codes"]


# --- Section 5 Attack Vector 1: Dead code / CBOR metadata / unexecuted surface ---


def test_attack_1a_cbor_metadata_false_positive_refuted() -> None:
    finding = _load("attack_cbor_metadata.finding.json")
    proof = _load("attack_cbor_metadata.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L0"
    assert "CBOR_METADATA_FALSE_POSITIVE" in verdict["refutation_codes"]


def test_attack_1b_dead_code_unreachable_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["reachability"]["opcode_reachable_from_pc0"] = False
    proof["reachability"]["opcode_pcs"] = []
    proof["reachability"]["dead_code_suspected"] = True
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert "DEAD_CODE_UNREACHABLE" in verdict["refutation_codes"]


def test_attack_1c_eip_surface_not_executed_in_trace_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["baseline_run"]["trace_hit_eip_opcodes"] = []
    proof["eip_run"]["trace_hit_eip_opcodes"] = []
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L1"
    assert "EIP_SURFACE_NOT_EXECUTED" in verdict["refutation_codes"]


# --- Section 5 Attack Vector 2: Mocked backend / tampered hash / cross-finding replay ---


def test_attack_2a_mocked_backend_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_mock_backend.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert "MOCKED_OR_NON_EVM_BACKEND" in verdict["refutation_codes"]


def test_attack_2a_zero_trace_steps_and_low_gas_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["baseline_run"]["trace_step_count"] = 0
    proof["eip_run"]["gas_used"] = 500
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "MOCKED_OR_NON_EVM_BACKEND" in verdict["refutation_codes"]


def test_attack_2a_all_zero_trace_digest_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["baseline_run"]["trace_digest"] = ZERO_HASH
    proof["determinism_check"]["baseline_digests"] = [ZERO_HASH, ZERO_HASH]
    proof["mutant_control"]["control_trace_digest"] = ZERO_HASH
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "MOCKED_OR_NON_EVM_BACKEND" in verdict["refutation_codes"]


def test_attack_2b_tampered_proof_hash_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_tampered_hash.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L0"
    assert "PROOF_HASH_TAMPERED" in verdict["refutation_codes"]


def test_attack_2c_cross_finding_proof_replay_refuted() -> None:
    """Valid proof for Finding A submitted against Finding B MUST be rejected."""
    finding_b = copy.deepcopy(_load("valid_eip8141_mainnet.finding.json"))
    finding_b["finding_id"] = "EIP8141-OTHER-999"
    proof_a = _load("valid_eip8141_mainnet.proof.json")

    verdict = audit_proof(finding_b, proof_a)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert "PROOF_HASH_TAMPERED" in verdict["refutation_codes"]


def test_attack_2d_cross_block_proof_replay_refuted() -> None:
    """Valid proof pinned at block X submitted for finding pinned at block Y MUST fail."""
    finding = copy.deepcopy(_load("valid_eip8141_mainnet.finding.json"))
    finding["target"]["pinned_block"] = 26578399
    proof = _load("valid_eip8141_mainnet.proof.json")

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in verdict["refutation_codes"]


# --- Section 5 Attack Vector 3: No divergence / mismatch / failed mutant control ---


def test_attack_3a_same_behavior_no_divergence_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_no_divergence.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "L2"
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in verdict["refutation_codes"]


def test_attack_3a_lying_diverged_true_when_runs_identical_refuted() -> None:
    """Even if proof claims diverged=True, identical runs MUST be refuted."""
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("attack_no_divergence.proof.json"))
    proof["divergence_observed"]["diverged"] = True
    proof["divergence_observed"]["kind"] = "REVERT_ON_EIP"
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in verdict["refutation_codes"]


def test_attack_3b_divergence_kind_mismatch_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["divergence_observed"]["kind"] = "STATE_DIFF_DIVERGENCE"
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in verdict["refutation_codes"]


def test_attack_3b_gasleft_underflow_without_panic_0x11_refuted() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    proof = copy.deepcopy(_load("valid_eip8037_synthetic.proof.json"))
    proof["eip_run"]["return_data"] = "0x08c379a0"
    proof["eip_run"]["revert_reason"] = "generic revert"
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in verdict["refutation_codes"]


def test_attack_3c_mutant_control_failed_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["mutant_control"]["control_matches_baseline"] = False
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["highest_level_passed"] == "L3"
    assert "MUTANT_CONTROL_FAILED" in verdict["refutation_codes"]


def test_attack_3c_mutant_digest_mismatch_baseline_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["mutant_control"]["control_trace_digest"] = (
        "0x9999999999999999999999999999999999999999999999999999999999999999"
    )
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "MUTANT_CONTROL_FAILED" in verdict["refutation_codes"]


# --- Section 5 Attack Vector 4: Unpinned block / nondeterministic replay ---


def test_attack_4a_unpinned_mainnet_block_fails_at_l0_without_calling_replay() -> None:
    finding = _load("attack_unpinned_block.finding.json")
    called = False

    def boom_replay(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("run_replay must NOT be called when L0 fails")

    verdict = refute_finding(finding, replay_fn=boom_replay)
    _assert_valid_verdict(verdict)
    assert called is False
    assert verdict["verdict"] == "REFUTED"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["highest_level_passed"] == "NONE"
    assert "UNPINNED_BLOCK" in verdict["refutation_codes"]


def test_attack_4b_nondeterministic_replay_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_nondeterministic.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert verdict["highest_level_passed"] == "L3"
    assert "NONDETERMINISTIC_REPLAY" in verdict["refutation_codes"]


def test_attack_4b_repeat_runs_less_than_2_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["determinism_check"]["repeat_runs"] = 1
    proof["determinism_check"]["baseline_digests"] = [proof["baseline_run"]["trace_digest"]]
    proof["determinism_check"]["eip_digests"] = [proof["eip_run"]["trace_digest"]]
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "NONDETERMINISTIC_REPLAY" in verdict["refutation_codes"]


# --- Section 5 Attack Vector 5: EOA empty codehash / bogus selector / unreached target ---


def test_attack_5a_eoa_empty_codehash_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_eoa_empty_code.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "EMPTY_OR_MISMATCHED_CODEHASH" in verdict["refutation_codes"]


def test_attack_5b_bogus_selector_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("attack_bogus_selector.proof.json")
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in verdict["refutation_codes"]


def test_attack_5b_unreached_target_in_trace_refuted() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["eip_run"]["trace_reached_target"] = False
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in verdict["refutation_codes"]


# --- Section 5 Attack Vector 6: Silent error swallowing / fail-closed RPC errors ---


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("RPC timeout contacting publicnode"),
        RuntimeError("forge exited with status 101"),
        ConnectionError("525 SSL handshake failed"),
        FileNotFoundError("nevm native library not found in NEVM_LIB_DIR"),
    ],
)
def test_attack_6_rpc_or_env_error_fails_closed_inconclusive(exc: Exception) -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")

    def failing_replay(*args, **kwargs):
        raise exc

    verdict = refute_finding(finding, replay_fn=failing_replay)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "INCONCLUSIVE"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["refutation_codes"] == ["RPC_OR_ENV_UNAVAILABLE"]
    assert verdict["counterexample"] is not None
    assert type(exc).__name__ in verdict["counterexample"]["summary"]


def test_secondary_backend_error_marks_l5_as_error() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("valid_eip8141_mainnet.proof.json")

    def replay_with_nevm_failure(cand, *, backend="foundry", **kwargs):
        if backend == "nevm":
            raise RuntimeError("NEVM_LIB_DIR not configured")
        return proof

    verdict = refute_finding(
        finding,
        backend="foundry",
        secondary_backend="nevm",
        replay_fn=replay_with_nevm_failure,
    )
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "INCONCLUSIVE"
    assert verdict["gate_action"] == "AUTO_REJECT"
    assert verdict["ladder"]["L5_mainnet_or_cross_backend"]["status"] == "ERROR"
    assert "NEVM_LIB_DIR" in verdict["ladder"]["L5_mainnet_or_cross_backend"]["reason"]


# --- Red-team regression tests (#18 adversary findings) ---


def test_cross_finding_swap_different_calldata_selector_breakage_class_rejected() -> None:
    base_finding = _load("valid_eip8141_mainnet.finding.json")
    proof = _load("valid_eip8141_mainnet.proof.json")

    # 1. Different calldata
    f_cd = copy.deepcopy(base_finding)
    f_cd["call_spec"]["calldata"] = "0x6a761202" + "ff" * 32
    v1 = audit_proof(f_cd, proof)
    assert v1["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in v1["refutation_codes"]

    # 2. Different selector + matching calldata
    f_sel = copy.deepcopy(base_finding)
    f_sel["call_spec"]["selector"] = "0xdeadbeef"
    f_sel["call_spec"]["calldata"] = "0xdeadbeef00"
    v2 = audit_proof(f_sel, proof)
    assert v2["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in v2["refutation_codes"]

    # 3. Different breakage_class (same EIP)
    f_bc = copy.deepcopy(base_finding)
    f_bc["breakage_class"] = "VERIFY_STATICCALL"
    v3 = audit_proof(f_bc, proof)
    assert v3["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in v3["refutation_codes"]


def test_cross_finding_swap_local_bytecode_keccak_mismatch_rejected() -> None:
    finding = copy.deepcopy(_load("valid_eip8037_synthetic.finding.json"))
    proof = copy.deepcopy(_load("valid_eip8037_synthetic.proof.json"))
    finding["target"]["source"] = "local_bytecode"
    finding["target"]["runtime_bytecode"] = "0x00"
    proof["live_binding"]["source"] = "local_bytecode"
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    assert verdict["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in verdict["refutation_codes"]


def test_forged_backend_fields_rejected() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    base_proof = _load("valid_eip8141_mainnet.proof.json")

    # 1. Mock keyword in command_argv
    p1 = copy.deepcopy(base_proof)
    p1["backend"]["command_argv"] = ["mock-anvil", "--fake"]
    v1 = audit_proof(finding, _resign(p1))
    assert v1["verdict"] == "REFUTED"
    assert "MOCKED_OR_NON_EVM_BACKEND" in v1["refutation_codes"]

    # 2. Unapproved engine_binary ("python3") for foundry
    p2 = copy.deepcopy(base_proof)
    p2["backend"]["engine_binary"] = "python3"
    v2 = audit_proof(finding, _resign(p2))
    assert v2["verdict"] == "REFUTED"
    assert "MOCKED_OR_NON_EVM_BACKEND" in v2["refutation_codes"]

    # 3. Mock hardfork
    p3 = copy.deepcopy(base_proof)
    p3["backend"]["hardfork"] = "mock"
    v3 = audit_proof(finding, _resign(p3))
    assert v3["verdict"] == "REFUTED"
    assert "MOCKED_OR_NON_EVM_BACKEND" in v3["refutation_codes"]


def test_repeat_runs_5_with_only_2_digests_rejected() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["determinism_check"]["repeat_runs"] = 5
    verdict = audit_proof(finding, _resign(proof))
    assert verdict["verdict"] == "REFUTED"
    assert "NONDETERMINISTIC_REPLAY" in verdict["refutation_codes"]


def test_identical_trace_digests_rejected_as_no_divergence() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    same_digest = proof["baseline_run"]["trace_digest"]
    proof["eip_run"]["trace_digest"] = same_digest
    proof["determinism_check"]["eip_digests"] = [same_digest, same_digest]
    verdict = audit_proof(finding, _resign(proof))
    assert verdict["verdict"] == "REFUTED"
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in verdict["refutation_codes"]


def test_panic_0x01_assert_not_accepted_as_gasleft_underflow() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    proof = copy.deepcopy(_load("valid_eip8037_synthetic.proof.json"))
    proof["eip_run"]["return_data"] = "0x4e487b71" + ("00" * 31) + "01"
    proof["eip_run"]["revert_reason"] = "Panic(0x01): assertion failed"
    verdict = audit_proof(finding, _resign(proof))
    assert verdict["verdict"] == "REFUTED"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in verdict["refutation_codes"]



def test_evaluate_batch_writes_artifacts_and_open_work(tmp_path: Path) -> None:
    valid_f = _load("valid_eip8141_mainnet.finding.json")
    valid_p = _load("valid_eip8141_mainnet.proof.json")
    cbor_f = _load("attack_cbor_metadata.finding.json")
    cbor_p = _load("attack_cbor_metadata.proof.json")
    unpinned_f = _load("attack_unpinned_block.finding.json")

    proof_map = {
        valid_f["finding_id"]: valid_p,
        cbor_f["finding_id"]: cbor_p,
    }

    def fake_replay(cand, **kwargs):
        return proof_map[cand["finding_id"]]

    artifacts = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    verdicts = evaluate_batch(
        [valid_f, cbor_f, unpinned_f],
        out_dir=artifacts,
        open_work_path=ow_path,
        replay_fn=fake_replay,
    )
    assert len(verdicts) == 3
    assert [v["verdict"] for v in verdicts] == ["SURVIVES", "REFUTED", "REFUTED"]
    assert ow_path.is_file()
    assert (artifacts / "EIP8141-SAFE-001.verdict.json").is_file()
    assert (artifacts / "EIP8141-SAFE-001.proof.json").is_file()


# --- Keccak-256 pad10*1 boundary tests (Track B P0) ---

# Reference digests verified against Foundry `cast keccak` over deterministic byte sequences:
# data(n) = bytes((i * 31 + 7) % 256 for i in range(n))
_KECCAK_BOUNDARY_VECTORS: dict[int, str] = {
    0: "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    1: "0xee2a4bc7db81da2b7164e56b3649b1e2a09c58c455b15dabddd9146c7582cebc",
    134: "0x8b2af3b215fa1425ced8e97e7a45902093b060e08317780d936040bce17997d0",
    135: "0xadee8145bb33dc0320ad44945eeeb391e4668f0f7c69ccbbf6550a7cba245e52",
    136: "0xeaccfc5aa7bf6bf1941809ef7cc9ee6a2fa306a7dd1de3f2e8504849b0a5e3c4",
    137: "0xea0e0b9657469f0b4f53604f1068ab4bd4a5e7b0a458d24a78f1fe2ec7bd4db0",
    271: "0x407871b419dca15e033dd9777154af2116326a7849eacadbc46b1618055ee0a2",
    272: "0xc62d6a60780d4e03408834062e58004a549cff1c7487c0b9a130810621b0fcae",
}


@pytest.mark.parametrize("length", [0, 1, 134, 135, 136, 137, 271, 272])
def test_keccak256_pad10star1_boundary_lengths(length: int) -> None:
    data = bytes((i * 31 + 7) % 256 for i in range(length))
    assert keccak256_hex(data) == _KECCAK_BOUNDARY_VECTORS[length]


def test_local_bytecode_135_bytes_keccak_binding_passes() -> None:
    """Ensure L1 local_bytecode binding succeeds when bytecode len % 136 == 135."""
    bc_bytes = bytes((i * 31 + 7) % 256 for i in range(135))
    finding = copy.deepcopy(_load("valid_eip8037_synthetic.finding.json"))
    proof = copy.deepcopy(_load("valid_eip8037_synthetic.proof.json"))
    finding["target"]["source"] = "local_bytecode"
    finding["target"]["runtime_bytecode"] = "0x" + bc_bytes.hex()
    finding["target"]["expected_code_hash"] = _KECCAK_BOUNDARY_VECTORS[135]
    proof["live_binding"]["source"] = "local_bytecode"
    proof["live_binding"]["onchain_code_hash"] = _KECCAK_BOUNDARY_VECTORS[135]
    proof["live_binding"]["raw_bytecode_len"] = 135
    proof["live_binding"]["cbor_stripped_bytecode_len"] = 135
    proof = _resign(proof)

    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES", verdict


# --- EIP-3607 EOA_KEY_RETIREMENT_EIP3607 L1/L2 tests (Track B P0) ---


def _build_eip3607_pair(*, use_eoa_baseline: bool = False) -> tuple[dict, dict]:
    finding = copy.deepcopy(_load("valid_eip8037_synthetic.finding.json"))
    finding["finding_id"] = "EIP8298-3607-TEST"
    finding["eip"] = "EIP-8298"
    finding["breakage_class"] = "EOA_KEY_RETIREMENT_EIP3607"
    finding["eip_config"]["adopt_source_bytecode"] = None
    finding["eip_config"]["adopt_source_address"] = None
    finding["eip_config"]["adopt_source_fixture"] = "NonPayableAdoptedWallet"
    finding["expected_divergence"] = {
        "kind": "REVERT_ON_EIP",
        "baseline_expect_success": True,
        "eip_expect_success": False,
        "expected_revert_selector_or_reason": "EIP-3607",
        "expected_opcode_hit": None,
    }

    proof = copy.deepcopy(_load("valid_eip8037_synthetic.proof.json"))
    proof["finding_id"] = finding["finding_id"]
    proof["eip"] = "EIP-8298"
    proof["breakage_class"] = "EOA_KEY_RETIREMENT_EIP3607"
    if use_eoa_baseline:
        proof["live_binding"]["onchain_code_hash"] = EMPTY_CODE_HASH
        proof["live_binding"]["raw_bytecode_len"] = 0
        proof["live_binding"]["cbor_stripped_bytecode_len"] = 0
    proof["reachability"]["target_opcode"] = None
    proof["divergence_observed"]["kind"] = "REVERT_ON_EIP"
    proof["baseline_run"]["trace_reached_target"] = True
    proof["baseline_run"]["trace_matched_selector"] = True
    proof["baseline_run"]["trace_hit_eip_opcodes"] = ["SSTORE"]
    proof["eip_run"]["success"] = False
    proof["eip_run"]["status"] = "REVERT"
    proof["eip_run"]["revert_reason"] = "EIP-3607: origin has adopted code"
    proof["eip_run"]["trace_reached_target"] = False
    proof["eip_run"]["trace_matched_selector"] = False
    proof["eip_run"]["trace_step_count"] = 38
    proof["eip_run"]["trace_hit_eip_opcodes"] = ["EXTCODESIZE"]
    return finding, _resign(proof)


def test_eip3607_early_origin_gate_rejection_survives_l4() -> None:
    finding, proof = _build_eip3607_pair(use_eoa_baseline=False)
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES", verdict
    assert verdict["highest_level_passed"] == "L4"


def test_eip3607_adopt_source_fixture_allows_eoa_baseline() -> None:
    finding, proof = _build_eip3607_pair(use_eoa_baseline=True)
    verdict = audit_proof(finding, proof)
    _assert_valid_verdict(verdict)
    assert verdict["verdict"] == "SURVIVES", verdict
    assert verdict["ladder"]["L1_live_binding_reachability"]["status"] == "PASS"


def test_eip3607_strict_fail_closed_rejects_missing_reason_or_extcodesize_or_baseline() -> None:
    # 1. Missing "eip-3607" in revert_reason
    finding, proof = _build_eip3607_pair()
    proof["eip_run"]["revert_reason"] = "generic revert"
    finding["expected_divergence"]["expected_revert_selector_or_reason"] = None
    v1 = audit_proof(finding, _resign(proof))
    assert v1["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in v1["refutation_codes"]

    # 2. Missing EXTCODESIZE in eip_run.trace_hit_eip_opcodes
    finding2, proof2 = _build_eip3607_pair()
    proof2["eip_run"]["trace_hit_eip_opcodes"] = ["ORIGIN"]
    v2 = audit_proof(finding2, _resign(proof2))
    assert v2["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in v2["refutation_codes"]

    # 3. baseline_run did NOT reach target -> MUST STILL BE REFUTED
    finding3, proof3 = _build_eip3607_pair()
    proof3["baseline_run"]["trace_reached_target"] = False
    v3 = audit_proof(finding3, _resign(proof3))
    assert v3["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in v3["refutation_codes"]

    # 4. Non-3607 breakage class forging EIP-3607 revert -> MUST STILL BE REFUTED
    finding4 = _load("valid_eip8141_mainnet.finding.json")
    proof4 = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof4["eip_run"]["trace_reached_target"] = False
    proof4["eip_run"]["trace_matched_selector"] = False
    proof4["eip_run"]["revert_reason"] = "EIP-3607: forged"
    proof4["eip_run"]["trace_hit_eip_opcodes"] = ["EXTCODESIZE", "ORIGIN"]
    v4 = audit_proof(finding4, _resign(proof4))
    assert v4["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in v4["refutation_codes"]


# --- evaluate_batch hardening tests (Track B P1) ---


def test_evaluate_batch_rejects_duplicate_finding_ids_fail_closed(tmp_path: Path) -> None:
    valid_f = _load("valid_eip8141_mainnet.finding.json")
    dup_f = copy.deepcopy(valid_f)
    artifacts = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"

    with pytest.raises(ValueError, match="Duplicate finding_id"):
        evaluate_batch(
            [valid_f, dup_f],
            out_dir=artifacts,
            open_work_path=ow_path,
            replay_fn=lambda *a, **k: _load("valid_eip8141_mainnet.proof.json"),
        )
    assert not ow_path.exists()
    assert not artifacts.exists()


def test_evaluate_batch_secondary_backend_promotes_synthetic_to_l5(tmp_path: Path) -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    foundry_proof = _load("valid_eip8037_synthetic.proof.json")
    nevm_proof = copy.deepcopy(foundry_proof)
    nevm_proof["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.so",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_proof = _resign(nevm_proof)

    def dual_replay(cand, *, backend="foundry", **kwargs):
        return nevm_proof if backend == "nevm" else foundry_proof

    verdicts = evaluate_batch(
        [finding],
        backend="foundry",
        secondary_backend="nevm",
        out_dir=tmp_path / "artifacts",
        open_work_path=tmp_path / "OPEN_WORK.md",
        replay_fn=dual_replay,
    )
    assert len(verdicts) == 1
    assert verdicts[0]["verdict"] == "SURVIVES"
    assert verdicts[0]["highest_level_passed"] == "L5"


def test_refuter_and_cli_runtime_imports_are_stdlib_only() -> None:
    import ast
    import sys

    repo_root = Path(__file__).resolve().parents[1]
    allowed_roots = set(sys.stdlib_module_names) | {"src", "cli", "__future__"}
    for folder in (repo_root / "src" / "refuter", repo_root / "cli"):
        for py_file in sorted(folder.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        assert top in allowed_roots, f"Non-stdlib import {top!r} in {py_file}"
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top in allowed_roots, f"Non-stdlib import {top!r} in {py_file}"

