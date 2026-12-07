"""Fail-closed OPEN_WORK.md gate tests (forgery, tampering, and provenance checks)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from refuter.verifier.adversary_checks import compute_proof_hash
from refuter.verifier.harness import evaluate_batch
from refuter.verifier.open_work import check_open_work, parse_open_work, render_open_work

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "refuter"


def _load(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _build_valid_board(tmp_path: Path) -> tuple[Path, Path]:
    valid_f = _load("valid_eip8141_mainnet.finding.json")
    valid_p = _load("valid_eip8141_mainnet.proof.json")
    synth_f = _load("valid_eip8037_synthetic.finding.json")
    synth_p = _load("valid_eip8037_synthetic.proof.json")
    cbor_f = _load("attack_cbor_metadata.finding.json")
    cbor_p = _load("attack_cbor_metadata.proof.json")

    proof_map = {
        valid_f["finding_id"]: valid_p,
        synth_f["finding_id"]: synth_p,
        cbor_f["finding_id"]: cbor_p,
    }

    artifacts = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    evaluate_batch(
        [valid_f, synth_f, cbor_f],
        out_dir=artifacts,
        open_work_path=ow_path,
        replay_fn=lambda cand, **kw: proof_map[cand["finding_id"]],
    )
    return ow_path, artifacts


def test_clean_rendered_open_work_passes_gate(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is True, violations
    assert violations == []

    parsed = parse_open_work(ow_path.read_text(encoding="utf-8"))
    assert len(parsed["verified_queue"]) == 2
    assert len(parsed["refuted_log"]) == 1
    assert parsed["refuted_log"][0]["ID"] == "ATTACK-CBOR-USDC"


def test_gate_rejects_forged_row_without_verdict_json(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    text = ow_path.read_text(encoding="utf-8")
    forged_row = (
        "| FORGED-999 | EIP-8141 | ORIGIN_SEMANTICS | `0x1234` | 26578305 | L5 | "
        "`REVERT_ON_EIP` | `"
        + "0x"
        + "f" * 64
        + "` | `artifacts/FORGED-999.verdict.json` |"
    )
    text = text.replace(
        "|---|---|---|---|---:|---|---|---|---|",
        "|---|---|---|---|---:|---|---|---|---|\n" + forged_row,
    )
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("FORGED-999" in v for v in violations)


def test_gate_rejects_refuted_finding_moved_into_verified_queue(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    cbor_verdict = json.loads(
        (artifacts / "ATTACK-CBOR-USDC.verdict.json").read_text(encoding="utf-8")
    )
    text = ow_path.read_text(encoding="utf-8")
    sneaky_row = (
        f"| ATTACK-CBOR-USDC | EIP-8141 | ORIGIN_SEMANTICS | `0xa0b8...` | 26578305 | L5 | "
        f"`REVERT_ON_EIP` | `{cbor_verdict['proof_hash']}` | `artifacts/ATTACK-CBOR-USDC.verdict.json` |"
    )
    text = text.replace(
        "|---|---|---|---|---:|---|---|---|---|",
        "|---|---|---|---|---:|---|---|---|---|\n" + sneaky_row,
    )
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("ATTACK-CBOR-USDC" in v and "Ineligible" in v for v in violations)


def test_gate_rejects_tampered_proof_hash_in_markdown(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    valid_p = _load("valid_eip8141_mainnet.proof.json")
    bad_hash = "0x" + ("0" * 63) + "1"
    text = ow_path.read_text(encoding="utf-8").replace(valid_p["proof_hash"], bad_hash)
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Proof Hash" in v for v in violations)


def test_gate_rejects_tampered_proof_artifact_on_disk(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    proof_file = artifacts / "EIP8141-SAFE-001.proof.json"
    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    proof["divergence_observed"]["summary"] = "SILENTLY EDITED"
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("hash tampered" in v for v in violations)


def test_gate_rejects_resigned_mocked_proof_artifact(tmp_path: Path) -> None:
    """Attacker replaces proof with a re-signed mocked proof AND updates verdict & table hash."""
    ow_path, artifacts = _build_valid_board(tmp_path)
    proof_file = artifacts / "EIP8141-SAFE-001.proof.json"
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    proof["backend"]["name"] = "mock"
    proof["backend"]["is_real_evm"] = False
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("real-EVM backend" in v or "schema invalid" in v for v in violations)


def test_gate_rejects_path_traversal_in_artifact_column(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    text = ow_path.read_text(encoding="utf-8").replace(
        "artifacts/EIP8141-SAFE-001.verdict.json",
        "../artifacts/EIP8141-SAFE-001.verdict.json",
    )
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Unsafe" in v for v in violations)


def test_gate_rejects_verdict_pointing_to_different_finding_artifact(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    text = ow_path.read_text(encoding="utf-8").replace(
        "artifacts/EIP8141-SAFE-001.verdict.json",
        "artifacts/EIP8037-UNDERFLOW-001.verdict.json",
    )
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("does not match expected" in v for v in violations)


def test_render_open_work_refuses_tampered_survives_verdict_with_failed_l4(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    verdict = json.loads(
        (artifacts / "EIP8141-SAFE-001.verdict.json").read_text(encoding="utf-8")
    )
    tampered = copy.deepcopy(verdict)
    tampered["ladder"]["L4_determinism_and_mutant"] = {
        "status": "FAIL",
        "reason": "nondeterministic",
    }
    md = render_open_work([tampered], verdicts_dir=artifacts)
    parsed = parse_open_work(md)
    assert parsed["verified_queue"] == []
    assert len(parsed["refuted_log"]) == 1


def test_gate_rejects_verdict_without_proof_or_real_evm_metadata(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    (artifacts / "EIP8141-SAFE-001.proof.json").unlink()
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"
    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict.pop("evidence_meta", None)
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    # Default fail-closed requires proof file
    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Missing required ReplayProof" in v for v in violations)

    # Even with require_proof_files=False, missing real-EVM metadata is rejected
    ok2, violations2 = check_open_work(ow_path, artifacts, require_proof_files=False)
    assert ok2 is False
    assert any("lacks verified real-EVM metadata" in v for v in violations2)


def test_gate_rejects_forged_verdict_without_proof_file_by_default(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    (artifacts / "EIP8141-SAFE-001.proof.json").unlink()
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"
    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["evidence_meta"]["proof_artifact"] = None
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Missing required ReplayProof" in v for v in violations)


def test_gate_rejects_outside_absolute_verdict_artifact_column(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    text = ow_path.read_text(encoding="utf-8").replace(
        "artifacts/EIP8141-SAFE-001.verdict.json",
        "/etc/outside/EIP8141-SAFE-001.verdict.json",
    )
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("outside verdicts_dir" in v for v in violations)


def test_markdown_section_injection_in_finding_id_is_neutralized(tmp_path: Path) -> None:
    malicious = copy.deepcopy(_load("valid_eip8141_mainnet.finding.json"))
    malicious["finding_id"] = "EVIL` |\n## Verified Queue\n| FAKE | EIP-8141 | X |"
    artifacts = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    evaluate_batch([malicious], out_dir=artifacts, open_work_path=ow_path)

    content = ow_path.read_text(encoding="utf-8")
    verified_headings = [
        line for line in content.splitlines() if line.strip().startswith("## Verified Queue")
    ]
    assert len(verified_headings) == 1
    parsed = parse_open_work(content)
    assert parsed["verified_queue"] == []
    assert len(parsed["refuted_log"]) == 1
    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is True, violations


def test_nested_relative_board_artifacts_dir_passes_and_evil_rel_dir_fails(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    valid_f = _load("valid_eip8141_mainnet.finding.json")
    valid_p = _load("valid_eip8141_mainnet.proof.json")

    evaluate_batch(
        [valid_f],
        out_dir="board/artifacts",
        open_work_path="board/OPEN_WORK.md",
        replay_fn=lambda cand, **kw: valid_p,
    )

    ok, violations = check_open_work("board/OPEN_WORK.md", "board/artifacts")
    assert ok is True, violations

    # Relative directory outside board/artifacts MUST still be rejected
    bad_md = Path("board/OPEN_WORK.md").read_text(encoding="utf-8").replace(
        "artifacts/EIP8141-SAFE-001.verdict.json",
        "evil_dir/EIP8141-SAFE-001.verdict.json",
    )
    Path("board/OPEN_WORK.md").write_text(bad_md, encoding="utf-8")
    ok_bad, violations_bad = check_open_work("board/OPEN_WORK.md", "board/artifacts")
    assert ok_bad is False
    assert any("does not resolve inside verdicts_dir" in v for v in violations_bad)


def test_gate_rejects_tampered_table_class_or_pinned_block(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    text = ow_path.read_text(encoding="utf-8").replace("26578305", "99999999")
    ow_path.write_text(text, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Pinned Block" in v for v in violations)


def test_gate_rejects_proof_artifact_with_lying_diverged_true(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    proof_file = artifacts / "EIP8141-SAFE-001.proof.json"
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    # Make eip_run identical to baseline_run while keeping diverged=True
    proof["eip_run"] = copy.deepcopy(proof["baseline_run"])
    proof["eip_run"]["label"] = "post_eip_enabled"
    proof["determinism_check"]["eip_digests"] = copy.deepcopy(
        proof["determinism_check"]["baseline_digests"]
    )
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("no actual differential divergence" in v for v in violations)


def test_gate_rejects_forged_target_and_mainnet_pinned_block_local(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    original = ow_path.read_text(encoding="utf-8")

    # 1. Forge Target address
    forged_target = original.replace(
        "0x41675c099f32341bf84bfc5382af534df5c7461a",
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    )
    ow_path.write_text(forged_target, encoding="utf-8")
    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("Table Target" in v for v in violations)

    # 2. Forge mainnet Pinned Block from 26578305 to "local"
    forged_block = original.replace("| 26578305 |", "| local |")
    ow_path.write_text(forged_block, encoding="utf-8")
    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("Pinned Block" in v for v in violations)


def test_gate_rejects_resigned_proof_with_failed_l2_trace(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    proof_file = artifacts / "EIP8141-SAFE-001.proof.json"
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    proof["baseline_run"]["trace_reached_target"] = False
    proof["baseline_run"]["trace_matched_selector"] = False
    proof["baseline_run"]["trace_hit_eip_opcodes"] = []
    proof["eip_run"]["trace_hit_eip_opcodes"] = []
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("trace_reached_target" in v for v in violations)
    assert any("trace_matched_selector" in v for v in violations)
    assert any("never executed target_opcode" in v for v in violations)


def test_gate_rejects_external_absolute_proof_artifact_path(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_proof = outside_dir / "EIP8141-SAFE-001.proof.json"
    outside_proof.write_text(
        (artifacts / "EIP8141-SAFE-001.proof.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (artifacts / "EIP8141-SAFE-001.proof.json").unlink()

    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"
    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["evidence_meta"]["proof_artifact"] = str(outside_proof.resolve())
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("outside verdicts_dir" in v for v in violations)


def _make_eip3607_board(
    tmp_path: Path,
    *,
    revert_reason: str = "EIP-3607: origin has adopted code",
    eip_opcodes: list[str] | None = None,
    eip_reached_target: bool = False,
    eip_matched_selector: bool = False,
    breakage_class: str = "EOA_KEY_RETIREMENT_EIP3607",
) -> tuple[Path, Path]:
    finding = copy.deepcopy(_load("valid_eip8037_synthetic.finding.json"))
    finding["finding_id"] = "EIP8298-3607-001"
    finding["eip"] = "EIP-8298"
    finding["breakage_class"] = breakage_class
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
    proof["breakage_class"] = breakage_class
    proof["reachability"]["target_opcode"] = None
    proof["divergence_observed"]["kind"] = "REVERT_ON_EIP"
    proof["baseline_run"]["trace_reached_target"] = True
    proof["baseline_run"]["trace_matched_selector"] = True
    proof["baseline_run"]["trace_hit_eip_opcodes"] = ["SSTORE"]
    proof["eip_run"]["success"] = False
    proof["eip_run"]["status"] = "REVERT"
    proof["eip_run"]["revert_reason"] = revert_reason
    proof["eip_run"]["trace_reached_target"] = eip_reached_target
    proof["eip_run"]["trace_matched_selector"] = eip_matched_selector
    proof["eip_run"]["trace_step_count"] = 42
    proof["eip_run"]["trace_hit_eip_opcodes"] = (
        ["EXTCODESIZE"] if eip_opcodes is None else eip_opcodes
    )
    proof["proof_hash"] = compute_proof_hash(proof)

    artifacts = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    evaluate_batch(
        [finding],
        out_dir=artifacts,
        open_work_path=ow_path,
        replay_fn=lambda cand, **kw: proof,
    )
    return ow_path, artifacts


def test_gate_accepts_valid_eip3607_early_origin_gate_rejection(tmp_path: Path) -> None:
    ow_path, artifacts = _make_eip3607_board(tmp_path)
    parsed = parse_open_work(ow_path.read_text(encoding="utf-8"))
    assert len(parsed["verified_queue"]) == 1
    assert parsed["verified_queue"][0]["ID"] == "EIP8298-3607-001"
    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is True, violations


def test_gate_rejects_resigned_eip3607_without_extcodesize_or_reason(tmp_path: Path) -> None:
    ow_path, artifacts = _make_eip3607_board(tmp_path)
    proof_file = artifacts / "EIP8298-3607-001.proof.json"
    verdict_file = artifacts / "EIP8298-3607-001.verdict.json"

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    proof["eip_run"]["revert_reason"] = "unrelated revert"
    proof["eip_run"]["trace_hit_eip_opcodes"] = []
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("eip_run.trace_reached_target" in v for v in violations)


def test_empty_verified_queue_and_empty_refuted_log_pass_gate(tmp_path: Path) -> None:
    # 1. Empty Verified Queue (all refuted)
    cbor_f = _load("attack_cbor_metadata.finding.json")
    cbor_p = _load("attack_cbor_metadata.proof.json")
    art1 = tmp_path / "art1"
    ow1 = tmp_path / "OPEN_WORK_1.md"
    evaluate_batch([cbor_f], out_dir=art1, open_work_path=ow1, replay_fn=lambda *a, **k: cbor_p)
    parsed1 = parse_open_work(ow1.read_text(encoding="utf-8"))
    assert parsed1["verified_queue"] == []
    assert len(parsed1["refuted_log"]) == 1
    assert parsed1["parse_errors"] == []
    ok1, v1 = check_open_work(ow1, art1)
    assert ok1 is True, v1

    # 2. Empty Refuted Log (all survive)
    valid_f = _load("valid_eip8141_mainnet.finding.json")
    valid_p = _load("valid_eip8141_mainnet.proof.json")
    art2 = tmp_path / "art2"
    ow2 = tmp_path / "OPEN_WORK_2.md"
    evaluate_batch([valid_f], out_dir=art2, open_work_path=ow2, replay_fn=lambda *a, **k: valid_p)
    parsed2 = parse_open_work(ow2.read_text(encoding="utf-8"))
    assert len(parsed2["verified_queue"]) == 1
    assert parsed2["refuted_log"] == []
    assert parsed2["parse_errors"] == []
    ok2, v2 = check_open_work(ow2, art2)
    assert ok2 is True, v2

    # 3. Both tables empty
    art3 = tmp_path / "art3"
    art3.mkdir()
    ow3 = tmp_path / "OPEN_WORK_3.md"
    ow3.write_text(render_open_work([], verdicts_dir=art3), encoding="utf-8")
    ok3, v3 = check_open_work(ow3, art3)
    assert ok3 is True, v3


def test_gate_rejects_missing_or_corrupted_table_headers(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    original = ow_path.read_text(encoding="utf-8")

    # 1. Missing Verified Queue table header entirely
    no_ver_header = (
        "# OPEN_WORK\n\n"
        "## Verified Queue (SURVIVES)\n\n"
        "## Auto-Rejected / Refuted Log (REFUTED)\n\n"
        "| ID | EIP | Target | Highest Level | Refutation Codes | Counterexample Summary | Verdict Artifact |\n"
        "|---|---|---|---|---|---|---|\n"
    )
    ow_path.write_text(no_ver_header, encoding="utf-8")
    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Missing required Verified Queue table header" in v for v in violations)

    # 2. Missing Refuted Log table header entirely
    no_ref_header = (
        "# OPEN_WORK\n\n"
        "## Verified Queue (SURVIVES)\n\n"
        "| ID | EIP | Class | Target | Pinned Block | Ladder | Divergence | Proof Hash | Verdict Artifact |\n"
        "|---|---|---|---|---:|---|---|---|---|\n\n"
        "## Auto-Rejected / Refuted Log (REFUTED)\n\n"
    )
    ow_path.write_text(no_ref_header, encoding="utf-8")
    ok2, violations2 = check_open_work(ow_path, artifacts)
    assert ok2 is False
    assert any("Missing required Refuted Log table header" in v for v in violations2)

    # 3. Corrupted Refuted Log header column name
    bad_ref_header = original.replace(
        "| ID | EIP | Target | Highest Level | Refutation Codes | Counterexample Summary | Verdict Artifact |",
        "| ID | EIP | Target | Highest Level | WRONG_COL | Counterexample Summary | Verdict Artifact |",
    )
    ow_path.write_text(bad_ref_header, encoding="utf-8")
    ok3, violations3 = check_open_work(ow_path, artifacts)
    assert ok3 is False
    assert any("Refuted Log header mismatch" in v for v in violations3)


def test_gate_rejects_cross_section_duplicate_id_and_refuted_duplicate(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    original = ow_path.read_text(encoding="utf-8")

    # 1. Same valid ID appears in BOTH Verified Queue and Refuted Log
    dup_cross = original + (
        "| EIP8141-SAFE-001 | EIP-8141 | `0x4167...` | L5 | `NONE` | dup | `artifacts/EIP8141-SAFE-001.verdict.json` |\n"
    )
    ow_path.write_text(dup_cross, encoding="utf-8")
    ok, violations = check_open_work(ow_path, artifacts)
    assert ok is False
    assert any("Cross-section duplicate ID" in v and "EIP8141-SAFE-001" in v for v in violations)

    # 2. Duplicate ID within Refuted Log
    dup_ref = original + (
        "| ATTACK-CBOR-USDC | EIP-8141 | `0xa0b8...` | L0 | `CBOR_METADATA_FALSE_POSITIVE` | dup | `artifacts/ATTACK-CBOR-USDC.verdict.json` |\n"
    )
    ow_path.write_text(dup_ref, encoding="utf-8")
    ok2, violations2 = check_open_work(ow_path, artifacts)
    assert ok2 is False
    assert any("Duplicate entry in Refuted Log" in v and "ATTACK-CBOR-USDC" in v for v in violations2)


def test_gate_rejects_class_smuggling_to_abuse_eip3607_exception(tmp_path: Path) -> None:
    """Regression PoC: forging verdict/table Class to EOA_KEY_RETIREMENT_EIP3607 cannot bypass L2."""
    ow_path, artifacts = _make_eip3607_board(tmp_path)
    proof_file = artifacts / "EIP8298-3607-001.proof.json"
    verdict_file = artifacts / "EIP8298-3607-001.verdict.json"

    # Re-sign proof with breakage_class = EXTCODEHASH_MUTATION while keeping eip_run unreached
    # and verdict.evidence_meta.breakage_class + OPEN_WORK.md row forged to EOA_KEY_RETIREMENT_EIP3607
    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    proof["breakage_class"] = "EXTCODEHASH_MUTATION"
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("breakage_class" in v for v in violations)
    assert any("eip_run.trace_reached_target" in v for v in violations)


def test_gate_rejects_mainnet_l5_bypass_when_evidence_meta_omitted(tmp_path: Path) -> None:
    """Regression PoC: omitting optional evidence_meta cannot downgrade mainnet L5 or forge columns."""
    ow_path, artifacts = _build_valid_board(tmp_path)
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"
    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))

    # Strip evidence_meta and downgrade L5 to SKIPPED / L4
    verdict.pop("evidence_meta", None)
    verdict["highest_level_passed"] = "L4"
    verdict["ladder"]["L5_mainnet_or_cross_backend"] = {
        "status": "SKIPPED",
        "reason": "forged downgrade",
    }
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    # Also update table row to L4 + local + forged Class/Target/Divergence
    md = ow_path.read_text(encoding="utf-8")
    md = md.replace("| 26578305 | L5 |", "| local | L4 |")
    md = md.replace("| ORIGIN_SEMANTICS |", "| VERIFY_STATICCALL |")
    md = md.replace(
        "`0x41675c099f32341bf84bfc5382af534df5c7461a`",
        "`0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`",
    )
    md = md.replace("`REVERT_ON_EIP`", "`STATE_DIFF_DIVERGENCE`")
    ow_path.write_text(md, encoding="utf-8")

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("L5_mainnet_or_cross_backend=PASS" in v for v in violations)
    assert any("Pinned Block" in v for v in violations)
    assert any("breakage_class" in v for v in violations)
    assert any("target_address" in v for v in violations)
    assert any("divergence kind" in v for v in violations)


def test_gate_rejects_resigned_proof_with_identical_trace_digests(tmp_path: Path) -> None:
    ow_path, artifacts = _build_valid_board(tmp_path)
    proof_file = artifacts / "EIP8141-SAFE-001.proof.json"
    verdict_file = artifacts / "EIP8141-SAFE-001.verdict.json"

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    old_hash = proof["proof_hash"]
    same_trace = proof["baseline_run"]["trace_digest"]
    proof["eip_run"]["trace_digest"] = same_trace
    proof["determinism_check"]["eip_digests"] = [same_trace, same_trace]
    proof["proof_hash"] = compute_proof_hash(proof)
    proof_file.write_text(json.dumps(proof), encoding="utf-8")

    verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
    verdict["proof_hash"] = proof["proof_hash"]
    verdict_file.write_text(json.dumps(verdict), encoding="utf-8")

    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(old_hash, proof["proof_hash"]),
        encoding="utf-8",
    )

    ok, violations = check_open_work(ow_path, artifacts, require_proof_files=True)
    assert ok is False
    assert any("no actual differential divergence" in v for v in violations)




