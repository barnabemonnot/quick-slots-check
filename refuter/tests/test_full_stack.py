"""Offline full-stack integration tests executing real Foundry Anvil EVM.

Exercises the complete production stack (`refuter.verifier.harness._default_run_replay`
-> `refuter.replay.engine.run_replay` -> Foundry Anvil real EVM -> L0-L5 ladder ->
`OPEN_WORK.md` fail-closed gate -> `cli.main` subprocesses) across all 11
breakage classes, negative controls, and cross-process determinism checks.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from refuter.cli import main
from refuter.verifier.adversary_checks import check_proof_hash_integrity
from refuter.verifier.harness import evaluate_batch, refute_finding
from refuter.verifier.open_work import check_open_work, parse_open_work
from refuter.verifier.schema_validator import (
    EIP_BREAKAGE_CLASSES,
    validate_replay_proof_schema,
    validate_verdict_schema,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
REPLAY_FIXTURES_DIR = REPO_ROOT / "fixtures" / "replay"

ALL_11_POSITIVE_FIXTURES: tuple[tuple[str, str, str], ...] = (
    ("eip8141_origin_guarded_vault.json", "EIP-8141", "ORIGIN_SEMANTICS"),
    ("eip8141_verify_staticcall.json", "EIP-8141", "VERIFY_STATICCALL"),
    ("eip8141_verify_gas_cap.json", "EIP-8141", "VERIFY_GAS_CAP"),
    ("eip8141_gasprice_lower_bound.json", "EIP-8141", "GASPRICE_LOWER_BOUND"),
    ("eip8298_codehash_pinned_registry.json", "EIP-8298", "EXTCODEHASH_MUTATION"),
    ("eip8298_deferred_codehash_read.json", "EIP-8298", "DEFERRED_CODEHASH_READ"),
    ("eip8298_eoa_key_retirement_eip3607.json", "EIP-8298", "EOA_KEY_RETIREMENT_EIP3607"),
    ("eip8298_eth_receive_hook_break.json", "EIP-8298", "ETH_RECEIVE_HOOK_BREAK"),
    ("eip8037_fixed_stipend_writer.json", "EIP-8037", "STATE_CREATION_OOG"),
    ("eip8037_gasleft_underflow_refill.json", "EIP-8037", "GASLEFT_UNDERFLOW_REFILL"),
    ("eip8037_inner_oog_outer_reservoir.json", "EIP-8037", "INNER_OOG_OUTER_RESERVOIR"),
)


def _load_replay_fixture(filename: str) -> dict:
    return json.loads((REPLAY_FIXTURES_DIR / filename).read_text(encoding="utf-8"))


def test_fixture_matrix_covers_every_declared_breakage_class() -> None:
    expected_all = {
        (eip, bclass)
        for eip, classes in EIP_BREAKAGE_CLASSES.items()
        for bclass in classes
    }
    covered = {(eip, bclass) for _, eip, bclass in ALL_11_POSITIVE_FIXTURES}
    assert len(covered) == 11
    assert covered == expected_all


@pytest.mark.parametrize("filename,expected_eip,expected_class", ALL_11_POSITIVE_FIXTURES)
def test_all_11_breakage_classes_survive_real_anvil_evm(
    filename: str,
    expected_eip: str,
    expected_class: str,
    tmp_path: Path,
) -> None:
    candidate = _load_replay_fixture(filename)
    assert candidate["eip"] == expected_eip
    assert candidate["breakage_class"] == expected_class

    proof_out = tmp_path / f"{candidate['finding_id']}.proof.json"
    verdict_out = tmp_path / f"{candidate['finding_id']}.verdict.json"

    # Intentionally omit replay_fn so harness._default_run_replay executes real Foundry Anvil EVM
    verdict = refute_finding(
        candidate,
        backend="foundry",
        proof_out_path=proof_out,
        verdict_out_path=verdict_out,
    )

    ok_v, v_errs = validate_verdict_schema(verdict)
    assert ok_v is True, v_errs
    assert verdict["verdict"] == "SURVIVES", verdict
    assert verdict["gate_action"] == "ALLOW_OPEN_WORK"
    assert verdict["highest_level_passed"] == "L4"
    assert verdict["refutation_codes"] == []
    assert verdict["counterexample"] is None
    assert proof_out.is_file()
    assert verdict_out.is_file()

    proof = json.loads(proof_out.read_text(encoding="utf-8"))
    ok_p, p_errs = validate_replay_proof_schema(proof)
    assert ok_p is True, p_errs
    assert check_proof_hash_integrity(proof).passed is True
    assert proof["proof_hash"] == verdict["proof_hash"]
    assert proof["backend"]["name"] == "foundry"
    assert proof["backend"]["is_real_evm"] is True
    assert "--port" in proof["backend"]["command_argv"]
    port_idx = proof["backend"]["command_argv"].index("--port")
    assert proof["backend"]["command_argv"][port_idx + 1] == "0"


def test_offline_negative_controls_rejected_on_real_anvil_evm() -> None:
    # 1. Benign counter -> NO_DIVERGENCE_BEFORE_AFTER_TOGGLE
    benign = _load_replay_fixture("benign_counter_negative_control.json")
    v_benign = refute_finding(benign, backend="foundry")
    assert v_benign["verdict"] == "REFUTED"
    assert v_benign["gate_action"] == "AUTO_REJECT"
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in v_benign["refutation_codes"]

    # 2. Dead-code ORIGIN branch -> EIP_SURFACE_NOT_EXECUTED & NO_DIVERGENCE
    dead = _load_replay_fixture("eip8141_dead_code_origin.json")
    v_dead = refute_finding(dead, backend="foundry")
    assert v_dead["verdict"] == "REFUTED"
    assert v_dead["gate_action"] == "AUTO_REJECT"
    assert "EIP_SURFACE_NOT_EXECUTED" in v_dead["refutation_codes"]
    assert "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE" in v_dead["refutation_codes"]

    # 3. Invalid 0xEF EIP-8298 source -> fail-closed INCONCLUSIVE / AUTO_REJECT
    invalid_0xef = _load_replay_fixture("eip8298_invalid_0xef_source_negative_control.json")
    v_0xef = refute_finding(invalid_0xef, backend="foundry")
    assert v_0xef["verdict"] == "INCONCLUSIVE"
    assert v_0xef["gate_action"] == "AUTO_REJECT"
    assert v_0xef["refutation_codes"] == ["RPC_OR_ENV_UNAVAILABLE"]
    assert "0xEF" in (v_0xef["counterexample"] or {}).get("summary", "")

    # 4. Wrong claimed divergence kind on real reverting vault -> DIVERGENCE_MISMATCHES_CLAIM
    wrong_div = copy.deepcopy(_load_replay_fixture("eip8141_origin_guarded_vault.json"))
    wrong_div["finding_id"] = "INT-NEG-WRONG-DIV"
    wrong_div["expected_divergence"]["kind"] = "RETURN_DATA_DIVERGENCE"
    wrong_div["expected_divergence"]["eip_expect_success"] = True
    wrong_div["expected_divergence"]["expected_revert_selector_or_reason"] = None
    v_wrong = refute_finding(wrong_div, backend="foundry")
    assert v_wrong["verdict"] == "REFUTED"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in v_wrong["refutation_codes"]

    # 5. Bogus selector on real vault -> BOGUS_SELECTOR_OR_UNREACHED_TARGET
    bogus_sel = copy.deepcopy(_load_replay_fixture("eip8141_origin_guarded_vault.json"))
    bogus_sel["finding_id"] = "INT-NEG-BOGUS-SEL"
    bogus_sel["call_spec"]["selector"] = "0xdeadbeef"
    bogus_sel["call_spec"]["calldata"] = "0xdeadbeef"
    v_bogus = refute_finding(bogus_sel, backend="foundry")
    assert v_bogus["verdict"] == "REFUTED"
    assert "BOGUS_SELECTOR_OR_UNREACHED_TARGET" in v_bogus["refutation_codes"]


def test_full_stack_evaluate_batch_and_open_work_gate_with_real_evm(tmp_path: Path) -> None:
    """Batch-verify representative findings across all 3 EIPs (incl. EIP-3607) + negatives."""
    selected_positive = [
        _load_replay_fixture("eip8141_origin_guarded_vault.json"),
        _load_replay_fixture("eip8298_deferred_codehash_read.json"),
        _load_replay_fixture("eip8298_eoa_key_retirement_eip3607.json"),
        _load_replay_fixture("eip8037_inner_oog_outer_reservoir.json"),
    ]
    selected_negative = [
        _load_replay_fixture("benign_counter_negative_control.json"),
        _load_replay_fixture("eip8141_dead_code_origin.json"),
    ]

    artifacts_dir = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    verdicts = evaluate_batch(
        selected_positive + selected_negative,
        backend="foundry",
        out_dir=artifacts_dir,
        open_work_path=ow_path,
    )

    assert len(verdicts) == 6
    surviving = [v for v in verdicts if v["verdict"] == "SURVIVES"]
    refuted = [v for v in verdicts if v["verdict"] == "REFUTED"]
    assert len(surviving) == 4
    assert len(refuted) == 2

    parsed = parse_open_work(ow_path.read_text(encoding="utf-8"))
    assert parsed["parse_errors"] == []
    assert len(parsed["verified_queue"]) == 4
    assert len(parsed["refuted_log"]) == 2
    assert any(
        row["Class"] == "EOA_KEY_RETIREMENT_EIP3607" for row in parsed["verified_queue"]
    )

    ok, violations = check_open_work(ow_path, artifacts_dir, require_proof_files=True)
    assert ok is True, violations
    assert violations == []


def test_cross_process_cli_verify_determinism(tmp_path: Path) -> None:
    """Two independent OS subprocesses running `eip-refuter verify` must emit identical hashes."""
    fixture_path = REPLAY_FIXTURES_DIR / "eip8141_origin_guarded_vault.json"
    p1 = tmp_path / "run1.proof.json"
    v1 = tmp_path / "run1.verdict.json"
    p2 = tmp_path / "run2.proof.json"
    v2 = tmp_path / "run2.verdict.json"

    cmd_base = [
        sys.executable,
        "-m",
        "refuter.cli",
        "verify",
        "--finding",
        str(fixture_path),
        "--backend",
        "foundry",
        "--json",
    ]
    proc1 = subprocess.run(
        cmd_base + ["--proof-out", str(p1), "--verdict-out", str(v1)],
        cwd=str(REPO_ROOT.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    proc2 = subprocess.run(
        cmd_base + ["--proof-out", str(p2), "--verdict-out", str(v2)],
        cwd=str(REPO_ROOT.parent),
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc1.returncode == 0, proc1.stderr
    assert proc2.returncode == 0, proc2.stderr

    verdict1 = json.loads(proc1.stdout)
    verdict2 = json.loads(proc2.stdout)
    assert verdict1["verdict"] == "SURVIVES"
    assert verdict2["verdict"] == "SURVIVES"

    proof1 = json.loads(p1.read_text(encoding="utf-8"))
    proof2 = json.loads(p2.read_text(encoding="utf-8"))

    assert proof1["proof_hash"] == proof2["proof_hash"]
    assert verdict1["proof_hash"] == verdict2["proof_hash"] == proof1["proof_hash"]
    assert proof1["baseline_run"]["state_diff_hash"] == proof2["baseline_run"]["state_diff_hash"]
    assert proof1["eip_run"]["state_diff_hash"] == proof2["eip_run"]["state_diff_hash"]
    assert proof1["baseline_run"]["trace_digest"] == proof2["baseline_run"]["trace_digest"]
    assert proof1["eip_run"]["trace_digest"] == proof2["eip_run"]["trace_digest"]
    assert proof1["backend"]["command_argv"] == proof2["backend"]["command_argv"]


def test_full_stack_cli_replay_audit_batch_and_gate_real_evm(
    tmp_path: Path, capsys
) -> None:
    """Exercise `replay`, `audit-proof`, `batch`, and `gate-open-work` end-to-end on real EVM."""
    pos_fixture = REPLAY_FIXTURES_DIR / "eip8037_gasleft_underflow_refill.json"
    neg_fixture = REPLAY_FIXTURES_DIR / "benign_counter_negative_control.json"

    # 1. `eip-refuter replay --out`
    proof_out = tmp_path / "cli_replay.proof.json"
    rc_replay = main(
        ["replay", "--finding", str(pos_fixture), "--backend", "foundry", "--out", str(proof_out)]
    )
    assert rc_replay == 0
    assert proof_out.is_file()

    # 2. `eip-refuter audit-proof --verdict-out --json`
    verdict_out = tmp_path / "cli_audit.verdict.json"
    rc_audit = main(
        [
            "audit-proof",
            "--finding",
            str(pos_fixture),
            "--proof",
            str(proof_out),
            "--verdict-out",
            str(verdict_out),
            "--json",
        ]
    )
    assert rc_audit == 0
    audited = json.loads(capsys.readouterr().out)
    assert audited["verdict"] == "SURVIVES"
    assert audited["highest_level_passed"] == "L4"

    # 3. `eip-refuter batch --finding ... --out-dir ... --open-work ...`
    batch_art = tmp_path / "batch_artifacts"
    batch_ow = tmp_path / "OPEN_WORK.md"
    rc_batch = main(
        [
            "batch",
            "--finding",
            str(pos_fixture),
            "--finding",
            str(neg_fixture),
            "--backend",
            "foundry",
            "--out-dir",
            str(batch_art),
            "--open-work",
            str(batch_ow),
        ]
    )
    assert rc_batch == 0
    batch_out = capsys.readouterr().out
    assert "Summary: total=2 survives=1 refuted=1 inconclusive=0" in batch_out

    # 4. `eip-refuter gate-open-work --check ... --require-proof-files`
    rc_gate = main(
        [
            "gate-open-work",
            "--check",
            str(batch_ow),
            "--verdicts-dir",
            str(batch_art),
            "--require-proof-files",
        ]
    )
    assert rc_gate == 0
    assert "PASS:" in capsys.readouterr().out
