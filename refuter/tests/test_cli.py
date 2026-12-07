"""CLI tests for `eip-refuter` subcommands and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from refuter.cli import main
from refuter.verifier.harness import evaluate_batch

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "refuter"


def test_cli_audit_proof_survives_exits_0(capsys) -> None:
    rc = main(
        [
            "audit-proof",
            "--finding",
            str(FIXTURES_DIR / "valid_eip8141_mainnet.finding.json"),
            "--proof",
            str(FIXTURES_DIR / "valid_eip8141_mainnet.proof.json"),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "SURVIVES"
    assert out["highest_level_passed"] == "L5"


def test_cli_audit_proof_tampered_exits_1(capsys) -> None:
    rc = main(
        [
            "audit-proof",
            "--finding",
            str(FIXTURES_DIR / "valid_eip8141_mainnet.finding.json"),
            "--proof",
            str(FIXTURES_DIR / "attack_tampered_hash.proof.json"),
            "--json",
        ]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "REFUTED"
    assert "PROOF_HASH_TAMPERED" in out["refutation_codes"]


def test_cli_audit_proof_cbor_exits_1(capsys) -> None:
    rc = main(
        [
            "audit-proof",
            "--finding",
            str(FIXTURES_DIR / "attack_cbor_metadata.finding.json"),
            "--proof",
            str(FIXTURES_DIR / "attack_cbor_metadata.proof.json"),
        ]
    )
    assert rc == 1
    captured = capsys.readouterr().out
    assert "CBOR_METADATA_FALSE_POSITIVE" in captured


def test_cli_verify_unpinned_block_fails_at_l0_with_exit_1(capsys) -> None:
    rc = main(
        [
            "verify",
            "--finding",
            str(FIXTURES_DIR / "attack_unpinned_block.finding.json"),
            "--json",
        ]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "REFUTED"
    assert "UNPINNED_BLOCK" in out["refutation_codes"]


def test_cli_gate_open_work_render_and_check_roundtrip(tmp_path: Path, capsys) -> None:
    valid_f = json.loads(
        (FIXTURES_DIR / "valid_eip8141_mainnet.finding.json").read_text(encoding="utf-8")
    )
    valid_p = json.loads(
        (FIXTURES_DIR / "valid_eip8141_mainnet.proof.json").read_text(encoding="utf-8")
    )
    cbor_f = json.loads(
        (FIXTURES_DIR / "attack_cbor_metadata.finding.json").read_text(encoding="utf-8")
    )
    cbor_p = json.loads(
        (FIXTURES_DIR / "attack_cbor_metadata.proof.json").read_text(encoding="utf-8")
    )
    proof_map = {valid_f["finding_id"]: valid_p, cbor_f["finding_id"]: cbor_p}

    verdicts_dir = tmp_path / "artifacts"
    evaluate_batch(
        [valid_f, cbor_f],
        out_dir=verdicts_dir,
        replay_fn=lambda cand, **kw: proof_map[cand["finding_id"]],
    )

    ow_path = tmp_path / "OPEN_WORK.md"
    rc_render = main(
        [
            "gate-open-work",
            "--render",
            "--verdicts-dir",
            str(verdicts_dir),
            "--output",
            str(ow_path),
            "--require-proof-files",
        ]
    )
    assert rc_render == 0
    assert ow_path.is_file()

    rc_check = main(
        [
            "gate-open-work",
            "--check",
            str(ow_path),
            "--verdicts-dir",
            str(verdicts_dir),
            "--require-proof-files",
        ]
    )
    assert rc_check == 0

    # Tamper with OPEN_WORK.md and confirm non-zero exit code
    ow_path.write_text(
        ow_path.read_text(encoding="utf-8").replace(
            valid_p["proof_hash"], "0x" + "a" * 64
        ),
        encoding="utf-8",
    )
    rc_bad = main(
        [
            "gate-open-work",
            "--check",
            str(ow_path),
            "--verdicts-dir",
            str(verdicts_dir),
        ]
    )
    assert rc_bad == 1


def test_cli_verify_missing_file_exits_2() -> None:
    rc = main(["verify", "--finding", "/nonexistent/finding.json"])
    assert rc == 2


def test_cli_batch_returns_exit_2_on_inconclusive(monkeypatch, tmp_path: Path) -> None:
    finding_copy = tmp_path / "f1.json"
    finding_copy.write_text(
        (FIXTURES_DIR / "valid_eip8141_mainnet.finding.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    def boom_replay(*args, **kwargs):
        raise TimeoutError("RPC timeout")

    monkeypatch.setattr("refuter.verifier.harness._default_run_replay", boom_replay)
    rc = main(["batch", "--findings-dir", str(tmp_path), "--json"])
    assert rc == 2


def test_cli_rejects_malicious_rpc_url_schemes() -> None:
    finding = str(FIXTURES_DIR / "valid_eip8141_mainnet.finding.json")
    assert main(["verify", "--finding", finding, "--rpc-url", "file:///etc/passwd"]) == 2
    assert main(["verify", "--finding", finding, "--rpc-url=--flag-injection"]) == 2
    assert main(["replay", "--finding", finding, "--rpc-url", "file:///tmp/x.json"]) == 2
    assert main(["batch", "--finding", finding, "--rpc-url", "ftp://evil.example"]) == 2


def test_cli_replay_stdout_and_out_file_and_error(monkeypatch, tmp_path: Path, capsys) -> None:
    finding = str(FIXTURES_DIR / "valid_eip8037_synthetic.finding.json")
    proof = json.loads(
        (FIXTURES_DIR / "valid_eip8037_synthetic.proof.json").read_text(encoding="utf-8")
    )

    monkeypatch.setattr("refuter.replay.engine.run_replay", lambda *a, **k: proof)

    # 1. stdout
    rc_stdout = main(["replay", "--finding", finding])
    assert rc_stdout == 0
    emitted = json.loads(capsys.readouterr().out)
    assert emitted["proof_hash"] == proof["proof_hash"]

    # 2. --out file
    out_file = tmp_path / "nested" / "out.proof.json"
    rc_out = main(["replay", "--finding", finding, "--out", str(out_file)])
    assert rc_out == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))["proof_hash"] == proof["proof_hash"]

    # 3. replay exception -> exit 2
    def boom(*a, **k):
        raise RuntimeError("anvil failed")

    monkeypatch.setattr("refuter.replay.engine.run_replay", boom)
    rc_err = main(["replay", "--finding", finding])
    assert rc_err == 2


def test_cli_verify_out_dir_explicit_paths_and_secondary_backend(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    import copy
    from refuter.verifier.adversary_checks import compute_proof_hash

    finding_path = FIXTURES_DIR / "valid_eip8037_synthetic.finding.json"
    foundry_proof = json.loads(
        (FIXTURES_DIR / "valid_eip8037_synthetic.proof.json").read_text(encoding="utf-8")
    )
    nevm_proof = copy.deepcopy(foundry_proof)
    nevm_proof["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.so",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_proof["proof_hash"] = compute_proof_hash(nevm_proof)

    def fake_replay(cand, *, backend="foundry", **kwargs):
        return nevm_proof if backend == "nevm" else foundry_proof

    monkeypatch.setattr("refuter.verifier.harness._default_run_replay", fake_replay)

    # 1. --out-dir + --secondary-backend nevm
    out_dir = tmp_path / "out_dir"
    rc = main(
        [
            "verify",
            "--finding",
            str(finding_path),
            "--out-dir",
            str(out_dir),
            "--secondary-backend",
            "nevm",
            "--json",
        ]
    )
    assert rc == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["highest_level_passed"] == "L5"
    assert (out_dir / "EIP8037-UNDERFLOW-001.proof.json").is_file()
    assert (out_dir / "EIP8037-UNDERFLOW-001.verdict.json").is_file()

    # 2. Explicit --proof-out and --verdict-out
    explicit_proof = tmp_path / "custom" / "p.json"
    explicit_verdict = tmp_path / "custom" / "v.json"
    rc2 = main(
        [
            "verify",
            "--finding",
            str(finding_path),
            "--proof-out",
            str(explicit_proof),
            "--verdict-out",
            str(explicit_verdict),
        ]
    )
    assert rc2 == 0
    assert explicit_proof.is_file()
    assert explicit_verdict.is_file()
    assert "[SURVIVES]" in capsys.readouterr().out


def test_cli_batch_happy_path_finding_flag_secondary_and_edge_errors(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    import copy
    from refuter.verifier.adversary_checks import compute_proof_hash

    valid_f = json.loads(
        (FIXTURES_DIR / "valid_eip8037_synthetic.finding.json").read_text(encoding="utf-8")
    )
    valid_p = json.loads(
        (FIXTURES_DIR / "valid_eip8037_synthetic.proof.json").read_text(encoding="utf-8")
    )
    cbor_f = json.loads(
        (FIXTURES_DIR / "attack_cbor_metadata.finding.json").read_text(encoding="utf-8")
    )
    cbor_p = json.loads(
        (FIXTURES_DIR / "attack_cbor_metadata.proof.json").read_text(encoding="utf-8")
    )
    nevm_valid_p = copy.deepcopy(valid_p)
    nevm_valid_p["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.so",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_valid_p["proof_hash"] = compute_proof_hash(nevm_valid_p)

    fdir = tmp_path / "inputs"
    fdir.mkdir()
    p1 = fdir / "a.json"
    p2 = fdir / "b.json"
    p1.write_text(json.dumps(valid_f), encoding="utf-8")
    p2.write_text(json.dumps(cbor_f), encoding="utf-8")

    def fake_replay(cand, *, backend="foundry", **kwargs):
        if cand["finding_id"] == valid_f["finding_id"]:
            return nevm_valid_p if backend == "nevm" else valid_p
        return cbor_p

    monkeypatch.setattr("refuter.verifier.harness._default_run_replay", fake_replay)

    # 1. Happy path with --findings-dir, --out-dir, --open-work
    art_dir = tmp_path / "artifacts"
    ow_path = tmp_path / "OPEN_WORK.md"
    rc = main(
        [
            "batch",
            "--findings-dir",
            str(fdir),
            "--out-dir",
            str(art_dir),
            "--open-work",
            str(ow_path),
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Summary: total=2 survives=1 refuted=1 inconclusive=0" in stdout
    assert ow_path.is_file()

    # 2. Explicit --finding + --secondary-backend nevm + --json
    rc2 = main(
        [
            "batch",
            "--finding",
            str(p1),
            "--secondary-backend",
            "nevm",
            "--json",
        ]
    )
    assert rc2 == 0
    verdicts = json.loads(capsys.readouterr().out)
    assert len(verdicts) == 1
    assert verdicts[0]["highest_level_passed"] == "L5"

    # 3. Duplicate finding_id across --finding inputs -> exit 2 fail-closed
    dup_ow = tmp_path / "DUP_OPEN_WORK.md"
    rc_dup = main(
        [
            "batch",
            "--finding",
            str(p1),
            "--finding",
            str(p1),
            "--open-work",
            str(dup_ow),
        ]
    )
    assert rc_dup == 2
    assert "Duplicate finding_id" in capsys.readouterr().err
    assert not dup_ow.exists()

    # 4. Empty directory -> exit 2
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert main(["batch", "--findings-dir", str(empty_dir)]) == 2

    # 5. Missing directory -> exit 2
    assert main(["batch", "--findings-dir", str(tmp_path / "does_not_exist")]) == 2

    # 6. Corrupt JSON -> exit 2
    bad_json = tmp_path / "corrupt.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    assert main(["batch", "--finding", str(bad_json)]) == 2


def test_cli_audit_proof_secondary_proof_and_verdict_out(tmp_path: Path, capsys) -> None:
    import copy
    from refuter.verifier.adversary_checks import compute_proof_hash

    finding_path = FIXTURES_DIR / "valid_eip8037_synthetic.finding.json"
    proof_path = FIXTURES_DIR / "valid_eip8037_synthetic.proof.json"
    nevm_proof = copy.deepcopy(json.loads(proof_path.read_text(encoding="utf-8")))
    nevm_proof["backend"] = {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm ABI 2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "exec", "--eip", "8037"],
    }
    nevm_proof["proof_hash"] = compute_proof_hash(nevm_proof)
    sec_path = tmp_path / "nevm.proof.json"
    sec_path.write_text(json.dumps(nevm_proof), encoding="utf-8")
    verdict_out = tmp_path / "audit.verdict.json"

    rc = main(
        [
            "audit-proof",
            "--finding",
            str(finding_path),
            "--proof",
            str(proof_path),
            "--secondary-proof",
            str(sec_path),
            "--verdict-out",
            str(verdict_out),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["highest_level_passed"] == "L5"
    assert json.loads(verdict_out.read_text(encoding="utf-8"))["highest_level_passed"] == "L5"

    # Bad secondary proof JSON -> exit 2
    bad_sec = tmp_path / "bad_sec.json"
    bad_sec.write_text("{broken", encoding="utf-8")
    assert (
        main(
            [
                "audit-proof",
                "--finding",
                str(finding_path),
                "--proof",
                str(proof_path),
                "--secondary-proof",
                str(bad_sec),
            ]
        )
        == 2
    )

    # Missing primary proof -> exit 2
    assert (
        main(
            [
                "audit-proof",
                "--finding",
                str(finding_path),
                "--proof",
                str(tmp_path / "missing.proof.json"),
            ]
        )
        == 2
    )


def test_cli_gate_open_work_render_missing_dir_exits_2(tmp_path: Path) -> None:
    rc = main(
        [
            "gate-open-work",
            "--render",
            "--verdicts-dir",
            str(tmp_path / "missing_dir"),
            "--output",
            str(tmp_path / "OPEN_WORK.md"),
        ]
    )
    assert rc == 2



