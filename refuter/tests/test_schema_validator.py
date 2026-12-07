"""Tests for zero-dependency JSON Schema validator and L0 semantic checks."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from refuter.verifier.schema_validator import (
    validate_candidate_finding,
    validate_replay_proof_schema,
    validate_verdict_schema,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "refuter"


def _load(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def test_valid_mainnet_candidate_passes_l0() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is True, errors
    assert errors == []
    assert codes == []


def test_valid_synthetic_candidate_passes_l0() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is True, errors
    assert codes == []


@pytest.mark.parametrize("bad_block", [None, 0, -5, "latest", True])
def test_mainnet_unpinned_block_rejected_with_unpinned_code(bad_block) -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["target"]["pinned_block"] = bad_block
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "UNPINNED_BLOCK" in codes
    assert any("pinned_block" in e for e in errors)


def test_additional_properties_rejected() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["sneaky_override"] = True
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes
    assert any("additional property" in e for e in errors)


def test_mismatched_eip_and_breakage_class_rejected() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["eip"] = "EIP-8037"
    # ORIGIN_SEMANTICS belongs to EIP-8141, not EIP-8037
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes
    assert any("breakage_class" in e for e in errors)


def test_local_bytecode_requires_non_empty_hex() -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    finding["target"]["source"] = "local_bytecode"
    finding["target"]["runtime_bytecode"] = "0x"
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


def test_calldata_must_start_with_selector() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["call_spec"]["calldata"] = "0xdeadbeef0000"
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes
    assert any("does not start with selector" in e for e in errors)


def test_revert_on_eip_contradictory_expectations_rejected() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["expected_divergence"]["baseline_expect_success"] = False
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


def test_bool_is_not_accepted_as_integer() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["call_spec"]["gas_limit"] = True
    ok, errors, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


def test_replay_proof_schema_validates_valid_fixtures() -> None:
    for name in ("valid_eip8141_mainnet.proof.json", "valid_eip8037_synthetic.proof.json"):
        proof = _load(name)
        ok, errs = validate_replay_proof_schema(proof)
        assert ok is True, errs


def test_replay_proof_schema_rejects_extra_field() -> None:
    proof = copy.deepcopy(_load("valid_eip8141_mainnet.proof.json"))
    proof["forged_extra"] = 123
    ok, errs = validate_replay_proof_schema(proof)
    assert ok is False
    assert any("additional property" in e for e in errs)


def test_verdict_schema_rejects_invalid_verdict_enum() -> None:
    ok, errs = validate_verdict_schema({"schema_version": "1.0.0", "verdict": "MAYBE"})
    assert ok is False
    assert errs


@pytest.mark.parametrize("bad_id", ["VALID-ID-1\n", "..", ".", "foo..bar", "a/b"])
def test_finding_id_rejects_trailing_newline_and_path_traversal(bad_id: str) -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["finding_id"] = bad_id
    ok, errs, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


def test_oversized_calldata_rejected_at_l0() -> None:
    finding = _load("valid_eip8141_mainnet.finding.json")
    finding["call_spec"]["calldata"] = "0x6a761202" + ("ab" * 100_000)
    ok, errs, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


@pytest.mark.parametrize("flag_val", [True, False, None])
def test_eip_config_accepts_optional_adopt_source_created_same_tx(flag_val) -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    finding["eip_config"]["adopt_source_created_same_tx"] = flag_val
    ok, errs, codes = validate_candidate_finding(finding)
    assert ok is True, errs
    assert codes == []


@pytest.mark.parametrize("bad_val", ["true", 1, []])
def test_eip_config_rejects_non_bool_adopt_source_created_same_tx(bad_val) -> None:
    finding = _load("valid_eip8037_synthetic.finding.json")
    finding["eip_config"]["adopt_source_created_same_tx"] = bad_val
    ok, errs, codes = validate_candidate_finding(finding)
    assert ok is False
    assert "INVALID_SCHEMA" in codes


