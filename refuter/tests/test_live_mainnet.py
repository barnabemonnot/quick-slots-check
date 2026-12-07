"""Live Ethereum mainnet fetch, CBOR-stripped reachability, and pinned-block fork replay tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from refuter.replay import analyze_bytecode_detailed, compute_proof_hash, fetch_contract, run_replay
from refuter.replay.reachability import list_executable_opcodes

pytestmark = pytest.mark.live

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PINNED_BLOCK = 26578305


@pytest.mark.live
def test_live_mainnet_usdc_proxy_cbor_metadata_trap() -> None:
    """USDC_Proxy has 0x32 (ORIGIN) ONLY in CBOR metadata tail; 0 executable occurrences."""
    fetched = fetch_contract(
        {
            "source": "mainnet",
            "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "pinned_block": PINNED_BLOCK,
        }
    )
    assert fetched.pinned_block == PINNED_BLOCK
    assert fetched.pinned_block_hash and fetched.pinned_block_hash.startswith("0x")
    assert fetched.sourcify_match in ("match", "exact_match", "partial_match", "none", None)

    detail = analyze_bytecode_detailed(fetched.runtime_bytecode, target_opcode="ORIGIN")
    assert detail["raw_bytecode_len"] == 2186
    assert detail["cbor_stripped_bytecode_len"] == 2143

    reach = detail["reachability"]
    assert reach["cbor_metadata_stripped"] is True
    assert reach["opcode_in_raw_bytes"] is True
    assert reach["opcode_in_executable_code"] is False
    assert reach["opcode_reachable_from_pc0"] is False
    assert reach["dead_code_suspected"] is True


@pytest.mark.live
def test_live_mainnet_safe_v1_4_1_and_weth9_reachability() -> None:
    """Safe v1.4.1 has reachable ORIGIN & execTransaction selector; WETH9 is clean negative control."""
    safe = fetch_contract(
        {
            "source": "mainnet",
            "address": "0x41675C099F32341bf84BFc5382aF534df5C7461a",
            "pinned_block": PINNED_BLOCK,
        }
    )
    safe_det = analyze_bytecode_detailed(
        safe.runtime_bytecode, target_opcode="ORIGIN", selector="0x6a761202"
    )
    assert safe_det["reachability"]["cbor_metadata_stripped"] is True
    assert safe_det["reachability"]["selector_present_in_code"] is True
    assert safe_det["reachability"]["opcode_reachable_from_pc0"] is True
    assert len(safe_det["reachability"]["opcode_pcs"]) >= 1

    weth = fetch_contract(
        {
            "source": "mainnet",
            "address": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
            "pinned_block": PINNED_BLOCK,
        }
    )
    weth_ops = list_executable_opcodes(weth.runtime_bytecode)
    assert weth_ops.get("ORIGIN", 0) == 0
    assert weth_ops.get("EXTCODEHASH", 0) == 0
    assert weth_ops.get("GAS", 0) == 0


@pytest.mark.live
def test_live_mainnet_usdc_proxy_full_replay() -> None:
    """Full live mainnet pinned-block fork replay of USDC_Proxy CBOR trap produces deterministic ReplayProof."""
    cand = json.loads(
        (PROJECT_ROOT / "fixtures" / "replay" / "mainnet_usdc_proxy_cbor_trap.json").read_text(
            encoding="utf-8"
        )
    )
    proof = run_replay(cand)
    assert proof["proof_hash"] == compute_proof_hash(proof)
    assert proof["live_binding"]["source"] == "mainnet"
    assert proof["live_binding"]["pinned_block"] == PINNED_BLOCK
    assert proof["reachability"]["cbor_metadata_stripped"] is True
    assert proof["reachability"]["opcode_in_raw_bytes"] is True
    assert proof["reachability"]["opcode_in_executable_code"] is False
    assert proof["determinism_check"]["baseline_identical"] is True
    assert proof["determinism_check"]["eip_identical"] is True
    assert proof["mutant_control"]["control_matches_baseline"] is True
    assert proof["divergence_observed"]["diverged"] is False
