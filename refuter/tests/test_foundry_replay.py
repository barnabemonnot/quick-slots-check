"""Real Foundry EVM differential replay tests for EIP-8141, EIP-8298, EIP-8037,
dead-code filtering, bogus selectors, 2x determinism, mutant control, and nevm fail-closed behavior.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from refuter.replay import (
    FetchError,
    FoundryExecutionError,
    NevmUnavailableError,
    ReplayError,
    compute_proof_hash,
    run_replay,
)
from refuter.replay.backend_foundry import (
    _AnvilSession,
    _annotate_steps_with_frames,
    _extract_state_creation_ops,
    _find_binary,
    _flatten_call_tree,
    _plan_eip8037_from_anvil,
)
from refuter.replay.backend_nevm import NEVM_ABI_VERSION
from refuter.replay.fetcher import load_solidity_fixture_bytecode, validate_rpc_url

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = PROJECT_ROOT / "fixtures" / "replay"


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _assert_real_evm_invariants(proof: dict) -> None:
    assert proof["proof_hash"] == compute_proof_hash(proof)
    assert proof["backend"]["name"] == "foundry"
    assert proof["backend"]["is_real_evm"] is True
    assert proof["backend"]["engine_version"]

    for key in ("baseline_run", "eip_run"):
        run = proof[key]
        assert run["gas_used"] >= 21_000
        assert run["trace_step_count"] > 0
        assert run["state_diff_hash"].startswith("0x") and len(run["state_diff_hash"]) == 66
        assert run["trace_digest"].startswith("0x") and len(run["trace_digest"]) == 66

    det = proof["determinism_check"]
    assert det["repeat_runs"] == 2
    assert det["baseline_identical"] is True
    assert det["eip_identical"] is True
    assert len(det["baseline_digests"]) == 2
    assert det["baseline_digests"][0] == det["baseline_digests"][1]
    assert det["eip_digests"][0] == det["eip_digests"][1]

    mc = proof["mutant_control"]
    assert mc["executed"] is True
    assert mc["control_matches_baseline"] is True
    assert mc["control_trace_digest"] == proof["baseline_run"]["trace_digest"]


def test_eip8141_origin_guarded_vault_real_evm() -> None:
    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["trace_reached_target"] is True
    assert proof["baseline_run"]["trace_matched_selector"] is True
    assert "ORIGIN" in proof["baseline_run"]["trace_hit_eip_opcodes"]

    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["status"] == "REVERT"
    assert proof["eip_run"]["revert_reason"] == "only EOA origin"
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8141_verify_staticcall_real_evm() -> None:
    cand = _load_fixture("eip8141_verify_staticcall.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8141_gasprice_lower_bound_real_evm() -> None:
    cand = _load_fixture("eip8141_gasprice_lower_bound.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert "GASPRICE" in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["revert_reason"] == "gasprice too low"
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8298_codehash_pinned_registry_real_evm() -> None:
    cand = _load_fixture("eip8298_codehash_pinned_registry.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert "EXTCODEHASH" in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["revert_reason"] == "codehash mutated"
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8298_eth_receive_hook_break_real_evm() -> None:
    cand = _load_fixture("eip8298_eth_receive_hook_break.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["revert_reason"] == "eth push reverted"
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8298_rejects_0xef_source_bytecode_fail_closed() -> None:
    cand = _load_fixture("eip8298_codehash_pinned_registry.json")
    cand["eip_config"]["adopt_source_fixture"] = None
    cand["eip_config"]["adopt_source_bytecode"] = "0xef01001111111111111111111111111111111111111111"
    with pytest.raises(FoundryExecutionError, match="0xEF"):
        run_replay(cand)


def test_eip8037_fixed_stipend_writer_real_evm() -> None:
    cand = _load_fixture("eip8037_fixed_stipend_writer.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["state_creation_ops"]["sstore_zero_to_nonzero"] == 1
    assert "SSTORE" in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["status"] == "HALT"
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8037_gasleft_underflow_refill_real_evm() -> None:
    cand = _load_fixture("eip8037_gasleft_underflow_refill.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["state_creation_ops"]["sstore_zero_to_nonzero_to_zero"] == 1
    assert "GAS" in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["revert_reason"] == "Panic(0x11)"
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "GASLEFT_UNDERFLOW"


def test_dead_code_origin_contract_never_hits_origin_and_has_no_divergence() -> None:
    cand = _load_fixture("eip8141_dead_code_origin.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert "ORIGIN" not in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert "ORIGIN" not in proof["eip_run"]["trace_hit_eip_opcodes"]
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is True
    assert proof["divergence_observed"]["diverged"] is False


def test_benign_counter_negative_control_has_no_divergence() -> None:
    cand = _load_fixture("benign_counter_negative_control.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is True
    assert proof["baseline_run"]["state_diff_hash"] == proof["eip_run"]["state_diff_hash"]
    assert proof["divergence_observed"]["diverged"] is False


def test_bogus_selector_detected_as_unmatched() -> None:
    cand = copy.deepcopy(_load_fixture("eip8141_origin_guarded_vault.json"))
    cand["finding_id"] = "EIP8141-BOGUS-SEL"
    cand["call_spec"]["selector"] = "0xdeadbeef"
    cand["call_spec"]["calldata"] = "0xdeadbeef"

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["selector_present_in_code"] is False
    assert proof["baseline_run"]["trace_matched_selector"] is False
    assert proof["baseline_run"]["success"] is False
    assert proof["eip_run"]["success"] is False
    assert proof["divergence_observed"]["diverged"] is False


def test_local_bytecode_unreachable_dead_block_filtered() -> None:
    cand = copy.deepcopy(_load_fixture("eip8141_origin_guarded_vault.json"))
    cand["finding_id"] = "EIP8141-LOCAL-DEAD"
    cand["target"]["source"] = "local_bytecode"
    cand["target"]["fixture_contract"] = None
    # PC=0: STOP; PC=1: JUMPDEST (unreachable); PC=2: ORIGIN; PC=3: POP; PC=4: STOP
    cand["target"]["runtime_bytecode"] = "0x005b325000"
    cand["call_spec"]["selector"] = "0x"
    cand["call_spec"]["calldata"] = "0x"

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_in_executable_code"] is True
    assert proof["reachability"]["opcode_reachable_from_pc0"] is False
    assert proof["reachability"]["dead_code_suspected"] is True
    assert "ORIGIN" not in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert proof["divergence_observed"]["diverged"] is False


def test_nevm_backend_fails_closed_when_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    with pytest.raises(NevmUnavailableError) as exc_info:
        run_replay(cand, backend="nevm")
    assert exc_info.value.code == "RPC_OR_ENV_UNAVAILABLE"
    assert exc_info.value.details["abi_version"] == 2
    assert exc_info.value.details["available"] is False


def test_mainnet_unpinned_block_fails_closed() -> None:
    cand = copy.deepcopy(_load_fixture("mainnet_usdc_proxy_cbor_trap.json"))
    cand["target"]["pinned_block"] = 0
    with pytest.raises(FetchError, match="pinned_block"):
        run_replay(cand)


def test_unreachable_rpc_fails_closed() -> None:
    cand = _load_fixture("mainnet_usdc_proxy_cbor_trap.json")
    with pytest.raises(FetchError):
        run_replay(cand, rpc_url="http://127.0.0.1:1")


def test_refuter_package_uses_stdlib_only() -> None:
    """Enforce zero third-party runtime dependencies across all of refuter/ runtime modules."""
    stdlib = sys.stdlib_module_names | {"refuter"}
    py_files = [
        *sorted((PROJECT_ROOT / "replay").glob("*.py")),
        *sorted((PROJECT_ROOT / "verifier").glob("*.py")),
        PROJECT_ROOT / "bridge.py",
        PROJECT_ROOT / "cli.py",
    ]
    assert len(py_files) >= 12
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib, f"Non-stdlib import {top!r} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib, f"Non-stdlib import {top!r} in {py_file.name}"


def test_asymmetric_gas_stipend_cannot_trigger_false_positive_on_benign_counter() -> None:
    """Regression (#16 #1): Untrusted eip_config.gas_stipend must never fake EIP-8037 OOG on BenignCounter."""
    for stipend in (1, 45_000):
        cand = copy.deepcopy(_load_fixture("benign_counter_negative_control.json"))
        cand["eip_config"]["gas_stipend"] = stipend
        proof = run_replay(cand)
        _assert_real_evm_invariants(proof)
        assert proof["baseline_run"]["success"] is True
        assert proof["eip_run"]["success"] is True
        assert proof["divergence_observed"]["diverged"] is False


def test_safe_eip8037_unrelated_sub_does_not_false_positive() -> None:
    """Regression (#19 #1, #16 #2): Safe contract doing GAS; SSTORE(0,1); SSTORE(0,0); GAS; 10-1 SUB must NOT diverge."""
    cand = copy.deepcopy(_load_fixture("eip8037_gasleft_underflow_refill.json"))
    cand["finding_id"] = "EIP8037-SAFE-UNRELATED-SUB"
    cand["target"]["source"] = "local_bytecode"
    cand["target"]["fixture_contract"] = None
    cand["target"]["runtime_bytecode"] = (
        "0x60003560e01c63112233441460145760006000fd"
        "5b5a50600160005560006000555a506001600a0360005260206000f3"
    )
    cand["call_spec"]["selector"] = "0x11223344"
    cand["call_spec"]["calldata"] = "0x11223344"

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is True
    assert proof["divergence_observed"]["diverged"] is False


def test_non_cbor_local_bytecode_eip8141_survives_real_replay() -> None:
    """Regression (#16 #3): Valid non-CBOR local_bytecode target works cleanly end-to-end."""
    cand = copy.deepcopy(_load_fixture("eip8141_origin_guarded_vault.json"))
    cand["finding_id"] = "EIP8141-LOCAL-NONCBOR"
    cand["target"]["source"] = "local_bytecode"
    cand["target"]["fixture_contract"] = None
    cand["target"]["runtime_bytecode"] = "0x3233146009575f5ffd5b00"
    cand["call_spec"]["selector"] = "0x"
    cand["call_spec"]["calldata"] = "0x"

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)
    assert proof["reachability"]["cbor_metadata_stripped"] is True
    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["breakage_class"] == "ORIGIN_SEMANTICS"
    assert proof["call_binding"]["caller"] == cand["call_spec"]["caller"].lower()


def test_caller_equals_target_address_rejected_when_forwarder_needed() -> None:
    """Regression (#16 #2): Refuse to overwrite target bytecode when caller == target.address."""
    cand = copy.deepcopy(_load_fixture("eip8141_origin_guarded_vault.json"))
    cand["call_spec"]["caller"] = cand["target"]["address"]
    cand["call_spec"]["origin"] = cand["target"]["address"]
    with pytest.raises(FoundryExecutionError, match="Refusing to overwrite target"):
        run_replay(cand)


def test_eip8298_eip3607_executes_real_anvil_evm() -> None:
    """Regression (#16 #6): EIP-3607 runs real EVM EIP8298OriginGate (no synthetic Python result)."""
    cand = copy.deepcopy(_load_fixture("eip8298_eth_receive_hook_break.json"))
    cand["finding_id"] = "EIP8298-EIP3607-REAL"
    cand["breakage_class"] = "EOA_KEY_RETIREMENT_EIP3607"
    cand["eip_config"]["adopt_target_address"] = cand["call_spec"]["origin"]
    cand["expected_divergence"]["expected_opcode_hit"] = None

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)
    assert proof["baseline_run"]["success"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["revert_reason"] == "EIP-3607: origin has adopted code"
    assert proof["eip_run"]["trace_step_count"] > 10
    assert proof["divergence_observed"]["diverged"] is True


def test_security_input_validation_blocks_file_rpc_traversal_and_bad_inputs() -> None:
    """Regression (#16 #7, #19 #2, #19 #4): Block file:// RPC, flag injection, path traversal, bad inputs."""
    for bad_url in ("file:///etc/passwd", "--fork-url=http://evil", "ftp://example.com", "not-a-url"):
        with pytest.raises(FetchError):
            validate_rpc_url(bad_url)

    for bad_fixture in ("../../../../tmp/evil:Pwn", "../SyntheticTargets.sol:BenignCounter", "/etc/passwd"):
        with pytest.raises(FetchError):
            load_solidity_fixture_bytecode(bad_fixture)

    base = _load_fixture("eip8141_origin_guarded_vault.json")

    bad_id = copy.deepcopy(base)
    bad_id["finding_id"] = "../../pwned"
    with pytest.raises(ReplayError):
        run_replay(bad_id)

    bad_nl = copy.deepcopy(base)
    bad_nl["finding_id"] = "VALID-ID\n"
    with pytest.raises(ReplayError):
        run_replay(bad_nl)

    bad_gas = copy.deepcopy(base)
    bad_gas["call_spec"]["gas_limit"] = -1
    with pytest.raises(ReplayError):
        run_replay(bad_gas)

    bad_cd = copy.deepcopy(base)
    bad_cd["call_spec"]["calldata"] = "0x123"
    with pytest.raises(ReplayError):
        run_replay(bad_cd)

    assert f"{NEVM_ABI_VERSION}.0" == "2.0"


def test_eip8141_verify_gas_cap_real_evm() -> None:
    cand = _load_fixture("eip8141_verify_gas_cap.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["trace_reached_target"] is True
    assert proof["baseline_run"]["trace_matched_selector"] is True
    assert "SSTORE" in proof["baseline_run"]["trace_hit_eip_opcodes"]

    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["status"] == "HALT"
    assert proof["eip_run"]["revert_reason"] == "OutOfGas"
    assert proof["eip_run"]["trace_reached_target"] is True
    assert proof["eip_run"]["trace_matched_selector"] is True
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8298_deferred_codehash_read_real_evm() -> None:
    cand = _load_fixture("eip8298_deferred_codehash_read.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert "EXTCODEHASH" in proof["baseline_run"]["trace_hit_eip_opcodes"]
    assert "EXTCODEHASH" in proof["eip_run"]["trace_hit_eip_opcodes"]
    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["trace_reached_target"] is True
    assert proof["baseline_run"]["trace_matched_selector"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["status"] == "REVERT"
    assert proof["eip_run"]["revert_reason"] == "deferred codehash not yet committed"
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8298_eoa_key_retirement_eip3607_fixture_real_evm() -> None:
    cand = _load_fixture("eip8298_eoa_key_retirement_eip3607.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["baseline_run"]["success"] is True
    assert proof["baseline_run"]["trace_reached_target"] is True
    assert proof["baseline_run"]["trace_matched_selector"] is True
    assert proof["eip_run"]["success"] is False
    assert proof["eip_run"]["status"] == "REVERT"
    assert proof["eip_run"]["revert_reason"] == "EIP-3607: origin has adopted code"
    assert "EXTCODESIZE" in proof["eip_run"]["trace_hit_eip_opcodes"]
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"


def test_eip8037_inner_oog_outer_reservoir_real_evm() -> None:
    cand = _load_fixture("eip8037_inner_oog_outer_reservoir.json")
    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)

    assert proof["reachability"]["opcode_reachable_from_pc0"] is True
    assert proof["baseline_run"]["success"] is False
    assert proof["baseline_run"]["status"] == "HALT"
    assert proof["baseline_run"]["trace_reached_target"] is True
    assert proof["baseline_run"]["trace_matched_selector"] is True
    assert "SSTORE" in proof["baseline_run"]["trace_hit_eip_opcodes"]

    assert proof["eip_run"]["success"] is True
    assert proof["eip_run"]["status"] == "SUCCESS"
    assert proof["eip_run"]["return_data"] == "0x" + "00" * 31 + "01"
    assert proof["eip_run"]["trace_reached_target"] is True
    assert proof["eip_run"]["trace_matched_selector"] is True
    assert "SSTORE" in proof["eip_run"]["trace_hit_eip_opcodes"]
    assert proof["divergence_observed"]["diverged"] is True
    assert proof["divergence_observed"]["kind"] == "SUCCEED_ON_EIP"


def test_eip8298_invalid_source_negative_controls_fail_closed() -> None:
    # 1. Dedicated 0xEF / EIP-7702 fixture
    cand_0xef = _load_fixture("eip8298_invalid_0xef_source_negative_control.json")
    with pytest.raises(FoundryExecutionError, match="0xEF"):
        run_replay(cand_0xef)

    # 2. Explicit empty "0x" adopt_source_bytecode MUST fail closed (NOT silently skipped like None)
    cand_empty = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_empty["eip_config"]["adopt_source_fixture"] = None
    cand_empty["eip_config"]["adopt_source_bytecode"] = "0x"
    with pytest.raises(FoundryExecutionError, match="empty adopt_source_bytecode"):
        run_replay(cand_empty)

    # 3. Precompile / system adopt_target_address <= 0x0a MUST fail closed
    cand_precompile_target = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_precompile_target["eip_config"]["adopt_target_address"] = "0x000000000000000000000000000000000000000a"
    with pytest.raises(FoundryExecutionError, match="precompile/system adopt target"):
        run_replay(cand_precompile_target)

    # 4. Precompile adopt_source_address <= 0x0a MUST fail closed
    cand_precompile_src = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_precompile_src["eip_config"]["adopt_source_fixture"] = None
    cand_precompile_src["eip_config"]["adopt_source_bytecode"] = None
    cand_precompile_src["eip_config"]["adopt_source_address"] = "0x0000000000000000000000000000000000000001"
    with pytest.raises(FoundryExecutionError, match="precompile/system adopt source"):
        run_replay(cand_precompile_src)

    # 5. Empty EOA adopt_source_address (eth_getCode == "0x") MUST fail closed
    cand_empty_addr = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_empty_addr["eip_config"]["adopt_source_fixture"] = None
    cand_empty_addr["eip_config"]["adopt_source_bytecode"] = None
    cand_empty_addr["eip_config"]["adopt_source_address"] = "0x0000000000000000000000000000000000009999"
    with pytest.raises(FoundryExecutionError, match="empty adopt_source_bytecode"):
        run_replay(cand_empty_addr)

    # 6. Same-tx created source contract (`adopt_source_created_same_tx = True`) MUST fail closed
    cand_same_tx = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_same_tx["eip_config"]["adopt_source_created_same_tx"] = True
    with pytest.raises(FoundryExecutionError, match="same transaction"):
        run_replay(cand_same_tx)


def test_origin_not_equal_caller_symmetry_across_baseline_and_eip_lanes() -> None:
    """P0 regression: `origin != caller` must apply symmetrically to BOTH baseline and post-EIP lanes."""
    distinct_origin = "0x2222222222222222222222222222222222222222"
    distinct_caller = "0x1111111111111111111111111111111111111111"

    # 1. Benign contract under EIP-8298 (no adoption) with origin != caller MUST NOT falsely diverge
    #    (Before fix: baseline used forwarder while post-EIP skipped forwarder, diverging gas/origin!)
    cand_benign_8298 = copy.deepcopy(_load_fixture("benign_counter_negative_control.json"))
    cand_benign_8298["finding_id"] = "EIP8298-ORIGIN-SYM-BENIGN"
    cand_benign_8298["eip"] = "EIP-8298"
    cand_benign_8298["breakage_class"] = "EXTCODEHASH_MUTATION"
    cand_benign_8298["call_spec"]["origin"] = distinct_origin
    cand_benign_8298["call_spec"]["caller"] = distinct_caller
    proof_b8298 = run_replay(cand_benign_8298)
    _assert_real_evm_invariants(proof_b8298)
    assert proof_b8298["baseline_run"]["success"] is True
    assert proof_b8298["eip_run"]["success"] is True
    assert proof_b8298["baseline_run"]["gas_used"] == proof_b8298["eip_run"]["gas_used"]
    assert proof_b8298["baseline_run"]["trace_digest"] == proof_b8298["eip_run"]["trace_digest"]
    assert proof_b8298["divergence_observed"]["diverged"] is False

    # 2. EIP-8141 GASPRICE_LOWER_BOUND with origin != caller: both lanes use forwarder symmetrically
    cand_gp = copy.deepcopy(_load_fixture("eip8141_gasprice_lower_bound.json"))
    cand_gp["finding_id"] = "EIP8141-GP-ORIGIN-SYM"
    cand_gp["call_spec"]["origin"] = distinct_origin
    cand_gp["call_spec"]["caller"] = distinct_caller
    proof_gp = run_replay(cand_gp)
    _assert_real_evm_invariants(proof_gp)
    assert proof_gp["baseline_run"]["success"] is True
    assert proof_gp["eip_run"]["success"] is False
    assert proof_gp["eip_run"]["revert_reason"] == "gasprice too low"

    # 3. EIP-8037 benign counter with origin != caller: both lanes identical
    cand_b8037 = copy.deepcopy(_load_fixture("benign_counter_negative_control.json"))
    cand_b8037["finding_id"] = "EIP8037-ORIGIN-SYM-BENIGN"
    cand_b8037["call_spec"]["origin"] = distinct_origin
    cand_b8037["call_spec"]["caller"] = distinct_caller
    proof_b8037 = run_replay(cand_b8037)
    _assert_real_evm_invariants(proof_b8037)
    assert proof_b8037["baseline_run"]["gas_used"] == proof_b8037["eip_run"]["gas_used"]
    assert proof_b8037["baseline_run"]["trace_digest"] == proof_b8037["eip_run"]["trace_digest"]
    assert proof_b8037["divergence_observed"]["diverged"] is False

    # 4. EIP-8298 EXTCODEHASH_MUTATION with origin != caller still detects real mutation
    cand_8298 = copy.deepcopy(_load_fixture("eip8298_codehash_pinned_registry.json"))
    cand_8298["finding_id"] = "EIP8298-MUT-ORIGIN-SYM"
    cand_8298["call_spec"]["origin"] = distinct_origin
    cand_8298["call_spec"]["caller"] = distinct_caller
    proof_8298 = run_replay(cand_8298)
    _assert_real_evm_invariants(proof_8298)
    assert proof_8298["baseline_run"]["success"] is True
    assert proof_8298["eip_run"]["success"] is False
    assert proof_8298["eip_run"]["revert_reason"] == "codehash mutated"


def test_cross_invocation_and_cross_process_proof_hash_determinism() -> None:
    """P0 regression: separate Anvil restarts & separate Python processes produce identical proof_hash."""
    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    proof_a = run_replay(cand)
    proof_b = run_replay(cand)

    argv = proof_a["backend"]["command_argv"]
    port_idx = argv.index("--port")
    assert argv[port_idx + 1] == "0"
    assert proof_a["backend"]["command_argv"] == proof_b["backend"]["command_argv"]
    assert proof_a["proof_hash"] == proof_b["proof_hash"]

    # Cross-process check via independent Python subprocess
    script = (
        "import json; from pathlib import Path; from refuter.replay import run_replay; "
        f"c = json.loads(Path({str(FIXTURES_DIR / 'eip8141_origin_guarded_vault.json')!r}).read_text()); "
        "p = run_replay(c); print(p['proof_hash'])"
    )
    sub_hash = subprocess.check_output(
        [sys.executable, "-c", script],
        cwd=str(PROJECT_ROOT.parent),
        text=True,
    ).strip()
    assert sub_hash == proof_a["proof_hash"]


def test_anvil_session_process_hygiene_no_leaked_pids_on_timeout_or_interrupt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1 hygiene: _AnvilSession cleans up child anvil PID and stderr on timeout or BaseException."""
    anvil_bin = _find_binary("anvil")
    spawned_procs: list[subprocess.Popen[bytes]] = []
    real_popen = subprocess.Popen

    def _tracking_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        proc = real_popen(*args, **kwargs)  # type: ignore[arg-type]
        spawned_procs.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", _tracking_popen)

    # 1. Force immediate readiness timeout by failing rpc() and short-circuiting monotonic()
    def _fail_rpc(self: _AnvilSession, method: str, params: list, timeout_s: float = 30.0) -> object:
        raise FoundryExecutionError("simulated startup rpc error")

    monkeypatch.setattr(_AnvilSession, "rpc", _fail_rpc)
    clock_calls = {"n": 0}

    def _fast_monotonic() -> float:
        clock_calls["n"] += 1
        return 0.0 if clock_calls["n"] == 1 else 999.0

    monkeypatch.setattr("refuter.replay.backend_foundry.time.monotonic", _fast_monotonic)

    with pytest.raises(FoundryExecutionError, match="Timed out waiting for anvil RPC"):
        _AnvilSession(anvil_bin=anvil_bin, hardfork="osaka")

    assert len(spawned_procs) == 1
    p1 = spawned_procs[0]
    assert p1.poll() is not None, f"Leaked anvil PID {p1.pid} after readiness timeout"
    assert p1.stderr is not None and p1.stderr.closed
    with pytest.raises(ProcessLookupError):
        os.kill(p1.pid, 0)

    # 2. Simulate KeyboardInterrupt (BaseException) during readiness check
    def _interrupt_rpc(self: _AnvilSession, method: str, params: list, timeout_s: float = 30.0) -> object:
        raise KeyboardInterrupt("simulated ctrl-c")

    clock_calls["n"] = 0
    monkeypatch.setattr(_AnvilSession, "rpc", _interrupt_rpc)
    monkeypatch.setattr("refuter.replay.backend_foundry.time.monotonic", lambda: 0.0 if clock_calls["n"] < 2 else 1.0)

    with pytest.raises(KeyboardInterrupt):
        _AnvilSession(anvil_bin=anvil_bin, hardfork="osaka")

    assert len(spawned_procs) == 2
    p2 = spawned_procs[1]
    assert p2.poll() is not None, f"Leaked anvil PID {p2.pid} after KeyboardInterrupt"
    assert p2.stderr is not None and p2.stderr.closed


def test_eip8037_per_frame_attribution_siblings_reverted_and_empty_prestate() -> None:
    """P1: sibling frames at same depth aren't aggregated, reverted frames excluded, {} prestate caught."""
    # Call tree: root (depth 1) -> sibling A (depth 2, ok, 120k gas, 1 fresh SSTORE)
    #                           -> sibling B (depth 2, ok, 120k gas, 1 fresh SSTORE)
    #                           -> sibling C (depth 2, REVERTED, 50k gas, 3 fresh SSTOREs)
    # Per-frame: A uses 25k + 77,920 = 102,920 <= 120,000 (NO overflow!)
    #            B uses 25k + 77,920 = 102,920 <= 120,000 (NO overflow!)
    #            C reverted -> excluded!
    # Old buggy depth-based aggregation summed A+B+C = 5 SSTOREs -> 389,600 > 120,000 -> FALSE POSITIVE!
    sib_a = {"type": "CALL", "to": "0x000000000000000000000000000000000000aaaa", "gas": hex(120_000), "gasUsed": hex(25_000)}
    sib_b = {"type": "CALL", "to": "0x000000000000000000000000000000000000bbbb", "gas": hex(120_000), "gasUsed": hex(25_000)}
    sib_c = {"type": "CALL", "to": "0x000000000000000000000000000000000000cccc", "gas": hex(50_000), "gasUsed": hex(45_000), "error": "execution reverted"}
    call_tree = {
        "type": "CALL",
        "to": "0x0000000000000000000000000000000000001000",
        "gas": hex(500_000),
        "gasUsed": hex(100_000),
        "calls": [sib_a, sib_b, sib_c],
    }
    all_logs = [
        {"depth": 1, "op": "CALL", "gasCost": 100, "stack": ["0x0", "0x0", "0x0", "0x0", "0x0", "0xaaaa", "0x1d4c0"]},
        {"depth": 2, "op": "SSTORE", "gasCost": 22100, "stack": ["0x1", "0x1"]},
        {"depth": 1, "op": "CALL", "gasCost": 100, "stack": ["0x0", "0x0", "0x0", "0x0", "0x0", "0xbbbb", "0x1d4c0"]},
        {"depth": 2, "op": "SSTORE", "gasCost": 22100, "stack": ["0x2", "0x2"]},
        {"depth": 1, "op": "CALL", "gasCost": 100, "stack": ["0x0", "0x0", "0x0", "0x0", "0x0", "0xcccc", "0xc350"]},
        {"depth": 2, "op": "SSTORE", "gasCost": 22100, "stack": ["0x3", "0x3"]},
        {"depth": 2, "op": "SSTORE", "gasCost": 22100, "stack": ["0x4", "0x4"]},
        {"depth": 2, "op": "SSTORE", "gasCost": 22100, "stack": ["0x5", "0x5"]},
        {"depth": 1, "op": "STOP", "gasCost": 0, "stack": []},
    ]
    call_nodes = _flatten_call_tree(call_tree, depth=1)
    node_id_to_fid = {int(n["_node_obj_id"]): int(n["_frame_id"]) for n in call_nodes}
    step_frames = _annotate_steps_with_frames(all_logs, call_tree, node_id_to_frame_id=node_id_to_fid)

    # Empty `{}` pre-state account funded in post-state MUST be counted as new_accounts_created == 1
    prestate_diff = {
        "pre": {
            "0x000000000000000000000000000000000000dddd": {},
        },
        "post": {
            "0x000000000000000000000000000000000000dddd": {"balance": "0xde0b6b3a7640000"},
        },
    }
    ops, _ = _extract_state_creation_ops(all_logs, step_frames, prestate_diff, call_nodes, min_depth=1)
    assert ops["sstore_zero_to_nonzero"] == 2  # Sibling C's 3 reverted SSTOREs excluded!
    assert ops["new_accounts_created"] == 1  # Empty `{}` pre-state account caught!

    plan = _plan_eip8037_from_anvil(
        breakage_class="STATE_CREATION_OOG",
        baseline_success=True,
        baseline_gas_used=121_000,
        gas_limit=500_000,
        cpsb=1530,
        state_creation_ops={"sstore_zero_to_nonzero": 2, "sstore_zero_to_nonzero_to_zero": 0, "new_accounts_created": 0, "code_deposit_bytes": 0},
        transient_events=[],
        all_logs=all_logs,
        step_frames=step_frames,
        target_logs=all_logs,
        call_nodes=call_nodes,
        min_depth=1,
        target_runtime_bytecode="0x00",
    )
    assert plan["stipendOverflow"] is False


def test_eip8037_inner_oog_pure_cpu_loop_does_not_false_positive() -> None:
    """P0 regression (#47 #1): pure-CPU inner OOG (0 inner SSTORE/CREATE) gets zero reservoir rollback."""
    from refuter.verifier.harness import refute_finding

    # 1. Direct planner check: reverted_inner_state_gas == 0 -> eipGasBudget must equal gas_limit
    call_tree = {
        "type": "CALL",
        "to": "0x0000000000000000000000000000000000001000",
        "gas": hex(1_250_000),
        "gasUsed": hex(1_250_000),
        "error": "out of gas",
        "calls": [
            {
                "type": "CALL",
                "to": "0x0000000000000000000000000000000000001000",
                "gas": hex(1_200_000),
                "gasUsed": hex(1_200_000),
                "error": "out of gas",
            }
        ],
    }
    cpu_logs = [
        {"depth": 1, "op": "CALL", "gasCost": 100, "stack": ["0x0", "0x0", "0x0", "0x0", "0x0", "0x1000", "0x124f80"]},
        {"depth": 2, "op": "JUMPDEST", "gasCost": 1, "stack": []},
        {"depth": 2, "op": "JUMP", "gasCost": 8, "stack": ["0x0e"]},
        {"depth": 1, "op": "SSTORE", "gasCost": 22100, "stack": ["0x0", "0x1"]},
    ]
    call_nodes = _flatten_call_tree(call_tree, depth=1)
    node_id_to_fid = {int(n["_node_obj_id"]): int(n["_frame_id"]) for n in call_nodes}
    step_frames = _annotate_steps_with_frames(cpu_logs, call_tree, node_id_to_frame_id=node_id_to_fid)
    plan = _plan_eip8037_from_anvil(
        breakage_class="INNER_OOG_OUTER_RESERVOIR",
        baseline_success=False,
        baseline_gas_used=1_250_000,
        gas_limit=1_250_000,
        cpsb=1530,
        state_creation_ops={
            "sstore_zero_to_nonzero": 0,
            "sstore_zero_to_nonzero_to_zero": 0,
            "new_accounts_created": 0,
            "code_deposit_bytes": 0,
        },
        transient_events=[],
        all_logs=cpu_logs,
        step_frames=step_frames,
        target_logs=cpu_logs,
        call_nodes=call_nodes,
        min_depth=1,
        target_runtime_bytecode="0x00",
    )
    assert plan["eipGasBudget"] == 1_250_000

    # 2. Full real-EVM Anvil + refute_finding() check:
    # Inner call hits pure-CPU infinite loop OOG (0 inner SSTORE/CREATE); outer tries 1 fresh SSTORE.
    # At gas_limit=1_250_000, 1/64 (~19.2k) < 20k so baseline OOGs, whereas a bogus +97,920 rollback
    # would have pushed 1/64 to ~20.7k > 20k and falsely made EIP succeed!
    cand = copy.deepcopy(_load_fixture("eip8037_inner_oog_outer_reservoir.json"))
    cand["finding_id"] = "EIP8037-PURE-CPU-INNER-OOG"
    cand["target"]["source"] = "local_bytecode"
    cand["target"]["fixture_contract"] = None
    cand["target"]["runtime_bytecode"] = (
        "0x5f3560e01c631122334414603757"
        "5b7f" + ("ff" * 32) + "60020a50600e56"
        "5b5f5f5f5f5f305af15060015f5500"
    )
    cand["call_spec"]["function_signature"] = "cpuLoopAndStore()"
    cand["call_spec"]["selector"] = "0x11223344"
    cand["call_spec"]["calldata"] = "0x11223344"
    cand["call_spec"]["gas_limit"] = 1_250_000

    proof = run_replay(cand)
    _assert_real_evm_invariants(proof)
    assert proof["baseline_run"]["success"] is False
    assert proof["eip_run"]["success"] is False
    assert proof["divergence_observed"]["diverged"] is False

    verdict = refute_finding(cand)
    assert verdict["verdict"] == "REFUTED"
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in verdict["refutation_codes"]


