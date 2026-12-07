"""Tests for the direct quick-slots-check bridge (`refuter/bridge.py` and CLI bridge commands)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from refuter.bridge import (
    audit_bytecode,
    audit_note,
    audit_scan_leads,
    extract_pinned_block,
    note_to_candidate_finding,
)
from refuter.cli import main

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "schema" / "examples"
CHECK_FIXTURES_DIR = REPO_ROOT / "check" / "fixtures"


def test_bridge_audits_qsc_schema_examples() -> None:
    """Audit quick-slots-check's own schema/examples/*.md notes directly."""
    valid = audit_note(EXAMPLES_DIR / "valid-ON1-001.md", strict_breaks=True)
    assert valid["note_id"] == "ON1-001"
    assert valid["schema_errors"] == []
    # Valid schema, but BREAKS with reproduction=none flags NEEDS_REPRO under strict mechanical bar
    assert valid["verdict"] == "NEEDS_REPRO"
    assert any("reproduction=none" in v for v in valid["mechanical_bar_violations"])

    valid_relaxed = audit_note(EXAMPLES_DIR / "valid-ON1-001.md", strict_breaks=False)
    assert valid_relaxed["verdict"] == "PASS"

    inv_med = audit_note(EXAMPLES_DIR / "invalid-named-medium.md")
    assert inv_med["verdict"] == "REFUTED"
    assert "INVALID_SCHEMA" in inv_med["codes"]
    assert len(inv_med["schema_errors"]) >= 2

    inv_miss = audit_note(EXAMPLES_DIR / "invalid-missing-fields.md")
    assert inv_miss["verdict"] == "REFUTED"
    assert "INVALID_SCHEMA" in inv_miss["codes"]


def test_bridge_rejects_unpinned_onchain_note_and_unverified_breaks(tmp_path: Path) -> None:
    unpinned_note = tmp_path / "ON1-099.md"
    unpinned_note.write_text(
        "---\n"
        "title: Unpinned onchain oracle claim\n"
        "id: ON1-099\n"
        "layer: onchain\n"
        "chain: mainnet\n"
        "addresses: [0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48]\n"
        "repos: []\n"
        "class: ON1\n"
        "cause: S1\n"
        "effect: BREAKS\n"
        "impact: LOW\n"
        "priority: P3\n"
        "at_10s: drifts after fork\n"
        "fix: piecewise clock\n"
        "common_wrong_fix: set 10s with old genesis\n"
        "who_acts: owner\n"
        "timing: before fork\n"
        "status: open\n"
        "evidence: UNVERIFIED\n"
        "reproduction: none\n"
        "---\n\n"
        "No pinned block given.\n",
        encoding="utf-8",
    )
    res = audit_note(unpinned_note)
    assert res["verdict"] == "REFUTED"
    assert "UNPINNED_BLOCK" in res["codes"]
    assert "INVALID_SCHEMA" in res["codes"]
    assert res["pinned_block"] is None


def test_bridge_extracts_pinned_block_and_converts_note_to_candidate_finding(tmp_path: Path) -> None:
    note_path = tmp_path / "ON1-002.md"
    note_path.write_text(
        "---\n"
        "title: Synthetic pinned oracle clock\n"
        "id: ON1-002\n"
        "layer: onchain\n"
        "chain: mainnet\n"
        "addresses: [0x41675C099F32341bf84BFc5382aF534df5C7461a]\n"
        "repos: []\n"
        "class: ON1\n"
        "cause: S1+S5\n"
        "effect: BREAKS\n"
        "impact: MEDIUM\n"
        "priority: P1\n"
        "at_10s: deadline gate closes after fork\n"
        "fix: piecewise schedule\n"
        "common_wrong_fix: constant 10\n"
        "who_acts: owner\n"
        "timing: before fork\n"
        "status: reproduced\n"
        "evidence: CHECKED\n"
        "reproduction: vectors/\n"
        "impact_axes: I2 T3 R2 recovery=owner\n"
        "reach_measure: synthetic example at block 26578305\n"
        "---\n\n"
        "Checked at pinned block 26578305.\n",
        encoding="utf-8",
    )
    res = audit_note(note_path)
    assert res["verdict"] == "PASS"
    assert res["pinned_block"] == 26578305

    finding = note_to_candidate_finding(
        note_path,
        eip="EIP-8141",
        breakage_class="ORIGIN_SEMANTICS",
        selector="0x6a761202",
        calldata="0x6a761202",
    )
    assert finding["finding_id"] == "ON1-002"
    assert finding["target"]["source"] == "mainnet"
    assert finding["target"]["pinned_block"] == 26578305
    assert finding["target"]["address"] == "0x41675c099f32341bf84bfc5382af534df5c7461a"


def test_bridge_audit_scan_on_qsc_solidity_fixtures() -> None:
    """Cross-verify check/scan.py hits on Synthetic12s.sol and CorrectSchedule.sol against compiled bytecode."""
    syn_report = audit_scan_leads([CHECK_FIXTURES_DIR / "Synthetic12s.sol"], compile_solidity=True)
    assert syn_report["compile_errors"] == {}
    assert syn_report["summary"]["total_leads"] > 0
    # currentEpoch (TIMESTAMP), deadline (NUMBER), oldHash (BLOCKHASH) are reachable in bytecode
    assert syn_report["summary"]["reachable_in_bytecode"] >= 4
    # Unused constants BEACON_ROOTS (SOL-4788) and WITHDRAWAL_REQUESTS (SOL-7002-7251) are omitted by solc!
    refuted_rules = {
        h["rule"]
        for h in syn_report["hits"]
        if h["reachability_status"] == "REFUTED_DEAD_OR_OMITTED"
    }
    assert refuted_rules == {"SOL-4788", "SOL-7002-7251"}

    clean_report = audit_scan_leads([CHECK_FIXTURES_DIR / "CorrectSchedule.sol"], compile_solidity=True)
    assert clean_report["summary"]["total_leads"] == 0


def test_bridge_audit_bytecode_cbor_and_unpinned_offline() -> None:
    # Bytecode with 0x32 (ORIGIN) ONLY inside a valid Solidity CBOR metadata trailer
    cbor_payload = bytes.fromhex("a164736f6c6343000832")  # {"solc": h'000832'} -> contains 0x32
    bc_hex = "0x600160005500" + cbor_payload.hex() + f"{len(cbor_payload):04x}"
    cbor_res = audit_bytecode(bc_hex, opcode="ORIGIN")
    assert cbor_res["verdict"] == "REFUTED"
    assert cbor_res["code"] == "CBOR_METADATA_FALSE_POSITIVE"

    # Mainnet address without --block fails closed with UNPINNED_BLOCK
    unpinned = audit_bytecode("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", opcode="ORIGIN")
    assert unpinned["verdict"] == "REFUTED"
    assert unpinned["code"] == "UNPINNED_BLOCK"


def test_cli_self_test_and_bridge_subcommands(capsys) -> None:
    assert main(["--self-test"]) == 0
    assert "refuter self-test: PASS" in capsys.readouterr().out

    rc_scan = main(["audit-scan", str(CHECK_FIXTURES_DIR / "Synthetic12s.sol"), "--json"])
    assert rc_scan == 0
    scan_json = json.loads(capsys.readouterr().out)
    assert scan_json["summary"]["refuted_dead_or_omitted"] >= 2

    rc_notes = main(["audit-notes", str(EXAMPLES_DIR / "valid-ON1-001.md"), "--json"])
    assert rc_notes == 0
    notes_json = json.loads(capsys.readouterr().out)
    assert notes_json[0]["verdict"] == "NEEDS_REPRO"

    rc_notes_strict = main(
        ["audit-notes", str(EXAMPLES_DIR / "valid-ON1-001.md"), "--strict"]
    )
    assert rc_notes_strict == 1


def _write_onchain_note(
    path: Path,
    *,
    chain: str = "mainnet",
    addresses: list[str],
) -> Path:
    addr_list = ", ".join(addresses)
    path.write_text(
        "---\n"
        "title: Synthetic proxy and implementation oracle\n"
        "id: ON1-010\n"
        "layer: onchain\n"
        f"chain: {chain}\n"
        f"addresses: [{addr_list}]\n"
        "repos: []\n"
        "class: ON1\n"
        "cause: S1+S5\n"
        "effect: BREAKS\n"
        "impact: MEDIUM\n"
        "priority: P1\n"
        "at_10s: deadline gate closes after fork\n"
        "fix: piecewise schedule\n"
        "common_wrong_fix: constant 10\n"
        "who_acts: owner\n"
        "timing: before fork\n"
        "status: reproduced\n"
        "evidence: CHECKED\n"
        "reproduction: vectors/\n"
        "impact_axes: I2 T3 R2 recovery=owner\n"
        "reach_measure: synthetic example at block 26578305\n"
        "---\n\n"
        "Checked at pinned block 26578305.\n",
        encoding="utf-8",
    )
    return path


def test_bridge_live_proxy_plus_impl_semantics(monkeypatch, tmp_path: Path) -> None:
    """Proxy+implementation notes pass if all addresses hold code and >=1 reaches target opcode."""
    from refuter.replay.fetcher import EMPTY_CODE_HASH, FetchedContract, keccak256_hex

    proxy_addr = "0x1111111111111111111111111111111111111111"
    impl_addr = "0x2222222222222222222222222222222222222222"
    eoa_addr = "0x3333333333333333333333333333333333333333"

    # Proxy bytecode: DELEGATECALL-only (no TIMESTAMP 0x42); Impl bytecode: executes TIMESTAMP (0x42)
    proxy_bc = "0x600060006000600060005af400"
    impl_bc = "0x4260005260206000f3"
    dead_bc = "0x600160005500"

    code_map = {
        proxy_addr: proxy_bc,
        impl_addr: impl_bc,
        eoa_addr: "0x",
    }

    def fake_fetch(target, **kwargs):
        addr = target["address"].lower()
        bc = code_map[addr]
        raw = bytes.fromhex(bc[2:]) if len(bc) > 2 else b""
        return FetchedContract(
            source="mainnet",
            rpc_url="https://rpc.example",
            pinned_block=target["pinned_block"],
            pinned_block_hash="0x" + "11" * 32,
            target_address=addr,
            runtime_bytecode=bc,
            onchain_code_hash=keccak256_hex(raw) if raw else EMPTY_CODE_HASH,
            sourcify_match=None,
        )

    monkeypatch.setattr("refuter.bridge.fetch_contract", fake_fetch)

    # 1. Valid [proxy, impl]: proxy lacks TIMESTAMP, impl reaches TIMESTAMP -> PASS
    note_ok = _write_onchain_note(tmp_path / "proxy_impl.md", addresses=[proxy_addr, impl_addr])
    res_ok = audit_note(note_ok, live=True)
    assert res_ok["verdict"] == "PASS", res_ok
    assert res_ok["codes"] == []

    # 2. [proxy, dead_impl]: neither reaches TIMESTAMP -> REFUTED (DEAD_CODE_UNREACHABLE)
    code_map[impl_addr] = dead_bc
    res_dead = audit_note(note_ok, live=True)
    assert res_dead["verdict"] == "REFUTED"
    assert "DEAD_CODE_UNREACHABLE" in res_dead["codes"]

    # 3. [impl_with_timestamp, eoa]: EOA address still rejected fail-closed
    code_map[impl_addr] = impl_bc
    note_eoa = _write_onchain_note(tmp_path / "impl_eoa.md", addresses=[impl_addr, eoa_addr])
    res_eoa = audit_note(note_eoa, live=True)
    assert res_eoa["verdict"] == "REFUTED"
    assert "EMPTY_OR_MISMATCHED_CODEHASH" in res_eoa["codes"]


def test_bridge_live_non_mainnet_requires_explicit_rpc_url(monkeypatch, tmp_path: Path) -> None:
    """Non-mainnet notes (e.g. arbitrum) must NOT silently query mainnet RPCs when --rpc-url is omitted."""
    def should_not_call(*args, **kwargs):
        raise AssertionError("fetch_contract must not be called for non-mainnet without --rpc-url")

    monkeypatch.setattr("refuter.bridge.fetch_contract", should_not_call)

    l2_note = _write_onchain_note(
        tmp_path / "l2.md",
        chain="arbitrum",
        addresses=["0x1111111111111111111111111111111111111111"],
    )
    res = audit_note(l2_note, live=True)
    assert res["verdict"] == "INCONCLUSIVE"
    assert res["codes"] == ["RPC_OR_ENV_UNAVAILABLE"]
    assert any("arbitrum" in v and "--rpc-url" in v for v in res["mechanical_bar_violations"])


def test_cli_audit_bytecode_handles_invalid_hex_and_unknown_opcode_cleanly(capsys) -> None:
    """Malformed hex or unknown EVM opcode must return structured REFUTED (exit 1), never a traceback."""
    rc_hex = main(["audit-bytecode", "not-valid-hex", "--json"])
    assert rc_hex == 1
    out_hex = json.loads(capsys.readouterr().out)
    assert out_hex["verdict"] == "REFUTED"
    assert out_hex["code"] == "INVALID_SCHEMA"

    rc_op = main(["audit-bytecode", "0x600000", "--opcode", "NOT_AN_OPCODE", "--json"])
    assert rc_op == 1
    out_op = json.loads(capsys.readouterr().out)
    assert out_op["verdict"] == "REFUTED"
    assert out_op["code"] == "INVALID_SCHEMA"


def test_cli_audit_scan_warns_on_stderr_when_compile_fails(monkeypatch, capsys) -> None:
    """Text-mode audit-scan must surface Solidity compile failures on stderr rather than silencing them."""
    def fake_compile(_sol_path):
        raise RuntimeError("simulated solc error")

    monkeypatch.setattr("refuter.bridge._compile_solidity_file", fake_compile)
    rc = main(["audit-scan", str(CHECK_FIXTURES_DIR / "Synthetic12s.sol")])
    assert rc == 0
    captured = capsys.readouterr()
    assert "WARNING: compile failed" in captured.err
    assert "simulated solc error" in captured.err


@pytest.mark.live
def test_bridge_live_mainnet_usdc_cbor_and_safe_reachable() -> None:
    """Live mainnet read-only CBOR-strip + CFG check on USDC_Proxy and Safe v1.4.1 at pinned block."""
    usdc = audit_bytecode(
        "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        pinned_block=26578305,
        opcode="ORIGIN",
    )
    assert usdc["verdict"] == "REFUTED"
    assert usdc["code"] == "CBOR_METADATA_FALSE_POSITIVE"

    safe = audit_bytecode(
        "0x41675C099F32341bf84BFc5382aF534df5C7461a",
        pinned_block=26578305,
        opcode="ORIGIN",
        selector="0x6a761202",
    )
    assert safe["verdict"] == "REACHABLE"
    assert safe["code"] == "OK"
