#!/usr/bin/env python3
"""Command-line interface for the execution-backed adversarial refuter and gate.

  python3 -B refuter/cli.py --self-test
  python3 -B refuter/cli.py verify --finding <finding.json> --backend foundry
  python3 -B refuter/cli.py batch --findings-dir <dir> --out-dir <dir> --open-work OPEN_WORK.md
  python3 -B refuter/cli.py gate-open-work --check OPEN_WORK.md --verdicts-dir <dir>
  python3 -B refuter/cli.py audit-notes [FILE ...] [--live]
  python3 -B refuter/cli.py audit-scan <path> [<path> ...]
  python3 -B refuter/cli.py audit-bytecode <hex-or-address> [--block N] [--opcode OP]

Zero third-party Python runtime dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from refuter.bridge import audit_bytecode, audit_note, audit_scan_leads
from refuter.verifier.harness import audit_proof, evaluate_batch, refute_finding
from refuter.verifier.ladder import sanitize_finding_id
from refuter.verifier.open_work import (
    check_open_work,
    load_verdicts_from_dir,
    render_open_work,
)


def _validate_rpc_url(rpc_url: str | None) -> str | None:
    if rpc_url is None:
        return None
    stripped = rpc_url.strip()
    if not stripped or stripped.startswith("-"):
        raise ValueError(f"Invalid --rpc-url: {rpc_url!r}")
    parsed = urlparse(stripped)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"--rpc-url must use http:// or https:// with a valid host, got {rpc_url!r}"
        )
    return stripped


def _read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _verdict_exit_code(verdict: dict[str, Any]) -> int:
    status = verdict.get("verdict")
    if status == "SURVIVES":
        return 0
    if status == "REFUTED":
        return 1
    return 2


def _print_verdict_summary(verdict: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(verdict, indent=2, sort_keys=True))
        return

    fid = verdict.get("finding_id")
    eip = verdict.get("eip")
    status = verdict.get("verdict")
    gate = verdict.get("gate_action")
    lvl = verdict.get("highest_level_passed")
    codes = ", ".join(verdict.get("refutation_codes") or []) or "NONE"
    print(f"[{status}] {fid} ({eip}) | gate={gate} | highest={lvl} | codes={codes}")
    cex = verdict.get("counterexample")
    if isinstance(cex, dict) and cex.get("summary"):
        print(f"  counterexample ({cex.get('failed_level')}): {cex.get('summary')}")


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        rpc_url = _validate_rpc_url(args.rpc_url)
        candidate = _read_json(args.finding)
    except Exception as exc:
        print(f"ERROR: failed to load finding/options {args.finding}: {exc}", file=sys.stderr)
        return 2

    proof_out = Path(args.proof_out) if args.proof_out else None
    verdict_out = Path(args.verdict_out) if args.verdict_out else None
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_fid = candidate.get("finding_id") if isinstance(candidate, dict) else None
        safe_fid = sanitize_finding_id(raw_fid, fallback="UNKNOWN")
        if proof_out is None:
            proof_out = out_dir / f"{safe_fid}.proof.json"
        if verdict_out is None:
            verdict_out = out_dir / f"{safe_fid}.verdict.json"

    verdict = refute_finding(
        candidate,
        backend=args.backend,
        rpc_url=rpc_url,
        work_dir=args.work_dir,
        proof_out_path=proof_out,
        verdict_out_path=verdict_out,
        secondary_backend=args.secondary_backend,
    )
    _print_verdict_summary(verdict, as_json=args.json)
    return _verdict_exit_code(verdict)


def _cmd_batch(args: argparse.Namespace) -> int:
    try:
        rpc_url = _validate_rpc_url(args.rpc_url)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    finding_paths: list[Path] = []
    if args.findings_dir:
        fdir = Path(args.findings_dir)
        if not fdir.is_dir():
            print(f"ERROR: findings directory not found: {fdir}", file=sys.stderr)
            return 2
        finding_paths.extend(sorted(fdir.glob(args.glob)))
    if args.finding:
        finding_paths.extend(Path(p) for p in args.finding)

    if not finding_paths:
        print("ERROR: no candidate finding files provided", file=sys.stderr)
        return 2

    candidates: list[dict[str, Any]] = []
    for path in finding_paths:
        try:
            candidates.append(_read_json(path))
        except Exception as exc:
            print(f"ERROR: failed to load {path}: {exc}", file=sys.stderr)
            return 2

    try:
        verdicts = evaluate_batch(
            candidates,
            backend=args.backend,
            secondary_backend=args.secondary_backend,
            rpc_url=rpc_url,
            work_dir=args.work_dir,
            out_dir=args.out_dir,
            open_work_path=args.open_work,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    inconclusive = sum(1 for v in verdicts if v["verdict"] == "INCONCLUSIVE")
    if args.json:
        print(json.dumps(verdicts, indent=2, sort_keys=True))
    else:
        survives = sum(1 for v in verdicts if v["verdict"] == "SURVIVES")
        refuted = sum(1 for v in verdicts if v["verdict"] == "REFUTED")
        for v in verdicts:
            _print_verdict_summary(v, as_json=False)
        print(
            f"Summary: total={len(verdicts)} survives={survives} "
            f"refuted={refuted} inconclusive={inconclusive}"
        )
    return 2 if inconclusive > 0 else 0


def _cmd_gate_open_work(args: argparse.Namespace) -> int:
    if args.check:
        ok, violations = check_open_work(
            args.check,
            args.verdicts_dir,
            require_proof_files=args.require_proof_files,
        )
        if ok:
            print(f"PASS: {args.check} verified against {args.verdicts_dir}")
            return 0
        print(
            f"FAIL: {args.check} rejected by fail-closed gate ({len(violations)} violation(s)):",
            file=sys.stderr,
        )
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1

    if args.render:
        try:
            verdicts = load_verdicts_from_dir(args.verdicts_dir)
        except Exception as exc:
            print(f"ERROR: failed to load verdicts: {exc}", file=sys.stderr)
            return 2
        markdown = render_open_work(verdicts, verdicts_dir=args.verdicts_dir)
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8")

        ok, violations = check_open_work(
            out_path,
            args.verdicts_dir,
            require_proof_files=args.require_proof_files,
        )
        if not ok:
            print(
                f"ERROR: rendered {out_path} failed self-check: {violations}",
                file=sys.stderr,
            )
            return 1
        print(f"Rendered and verified {out_path} ({len(verdicts)} verdict(s))")
        return 0

    print("ERROR: specify either --check <OPEN_WORK.md> or --render", file=sys.stderr)
    return 2


def _cmd_replay(args: argparse.Namespace) -> int:
    try:
        rpc_url = _validate_rpc_url(args.rpc_url)
        candidate = _read_json(args.finding)
    except Exception as exc:
        print(f"ERROR: failed to load finding/options {args.finding}: {exc}", file=sys.stderr)
        return 2

    try:
        from refuter.replay.engine import run_replay

        proof = run_replay(
            candidate,
            backend=args.backend,
            rpc_url=rpc_url,
            work_dir=args.work_dir,
        )
    except Exception as exc:
        print(f"ERROR: replay failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(proof, indent=2, sort_keys=True)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


def _cmd_audit_proof(args: argparse.Namespace) -> int:
    try:
        candidate = _read_json(args.finding)
        proof = _read_json(args.proof)
    except Exception as exc:
        print(f"ERROR: failed to load JSON input: {exc}", file=sys.stderr)
        return 2

    secondary_proof = None
    if args.secondary_proof:
        try:
            secondary_proof = _read_json(args.secondary_proof)
        except Exception as exc:
            print(
                f"ERROR: failed to load secondary proof {args.secondary_proof}: {exc}",
                file=sys.stderr,
            )
            return 2

    verdict = audit_proof(
        candidate,
        proof,
        proof_artifact=str(args.proof),
        secondary_proof=secondary_proof,
    )
    if args.verdict_out:
        out_path = Path(args.verdict_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    _print_verdict_summary(verdict, as_json=args.json)
    return _verdict_exit_code(verdict)


def _cmd_audit_notes(args: argparse.Namespace) -> int:
    try:
        rpc_url = _validate_rpc_url(args.rpc_url)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.files:
        note_paths = [Path(p) for p in args.files]
    else:
        note_paths = [
            f for f in sorted((REPO_ROOT / "notes").glob("*.md")) if f.name != "README.md"
        ]

    results = [
        audit_note(
            p,
            live=args.live,
            rpc_url=rpc_url,
            opcode=args.opcode,
            strict_breaks=not args.allow_missing_repro,
        )
        for p in note_paths
    ]
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        if not results:
            print("audit-notes: 0 note files checked")
        for r in results:
            codes = ", ".join(r["codes"]) if r["codes"] else "NONE"
            print(
                f"[{r['verdict']}] {r['note_id']} ({r['path']}) | codes={codes}"
            )
            for err in r["schema_errors"]:
                print(f"  schema: {err}")
            for viol in r["mechanical_bar_violations"]:
                print(f"  bar: {viol}")

    if any(r["verdict"] == "INCONCLUSIVE" for r in results):
        return 2
    if any(r["verdict"] == "REFUTED" for r in results):
        return 1
    if args.strict and any(r["verdict"] != "PASS" for r in results):
        return 1
    return 0


def _cmd_audit_scan(args: argparse.Namespace) -> int:
    report = audit_scan_leads(args.paths, compile_solidity=not args.no_compile)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for h in report["hits"]:
            cname = f" ({h['contract']})" if h.get("contract") else ""
            print(
                f"[{h['reachability_status']}] {h['file']}:{h['line']}{cname}: "
                f"{h['rule']} [{h['class']}] -- {h['code']}"
            )
        for path_str, err in report.get("compile_errors", {}).items():
            print(f"WARNING: compile failed for {path_str}: {err}", file=sys.stderr)
        s = report["summary"]
        print(
            f"audit-scan: total={s['total_leads']} reachable={s['reachable_in_bytecode']} "
            f"refuted_dead_or_omitted={s['refuted_dead_or_omitted']} "
            f"static_only={s['static_lead_only']}"
        )
    if args.fail_on_reachable and report["summary"]["reachable_in_bytecode"] > 0:
        return 1
    return 0


def _cmd_audit_bytecode(args: argparse.Namespace) -> int:
    try:
        rpc_url = _validate_rpc_url(args.rpc_url)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    res = audit_bytecode(
        args.target,
        opcode=args.opcode,
        selector=args.selector,
        pinned_block=args.block,
        rpc_url=rpc_url,
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"[{res['verdict']}] code={res['code']} | {res['reason']}")

    if res["verdict"] == "REACHABLE":
        return 0
    if res["verdict"] == "REFUTED":
        return 1
    return 2


def self_test() -> int:
    """Zero-dependency offline self-test (no pytest or network required)."""
    fixtures_dir = REPO_ROOT / "refuter" / "fixtures" / "refuter"
    checks: list[tuple[str, bool, str]] = []

    # 1. Valid mainnet proof survives through L5
    v_valid = audit_proof(
        _read_json(fixtures_dir / "valid_eip8141_mainnet.finding.json"),
        _read_json(fixtures_dir / "valid_eip8141_mainnet.proof.json"),
    )
    checks.append(
        (
            "valid_eip8141_mainnet",
            v_valid["verdict"] == "SURVIVES" and v_valid["highest_level_passed"] == "L5",
            f"got {v_valid['verdict']}/{v_valid['highest_level_passed']}",
        )
    )

    # 2. Adversarial attack fixtures must all be REFUTED with exact codes
    attack_cases = [
        ("attack_cbor_metadata.finding.json", "attack_cbor_metadata.proof.json", "CBOR_METADATA_FALSE_POSITIVE"),
        ("valid_eip8141_mainnet.finding.json", "attack_tampered_hash.proof.json", "PROOF_HASH_TAMPERED"),
        ("valid_eip8141_mainnet.finding.json", "attack_mock_backend.proof.json", "MOCKED_OR_NON_EVM_BACKEND"),
        ("valid_eip8141_mainnet.finding.json", "attack_no_divergence.proof.json", "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE"),
        ("valid_eip8141_mainnet.finding.json", "attack_eoa_empty_code.proof.json", "EMPTY_OR_MISMATCHED_CODEHASH"),
        ("valid_eip8141_mainnet.finding.json", "attack_bogus_selector.proof.json", "BOGUS_SELECTOR_OR_UNREACHED_TARGET"),
        ("valid_eip8141_mainnet.finding.json", "attack_nondeterministic.proof.json", "NONDETERMINISTIC_REPLAY"),
    ]
    for f_name, p_name, expected_code in attack_cases:
        v = audit_proof(_read_json(fixtures_dir / f_name), _read_json(fixtures_dir / p_name))
        ok = v["verdict"] == "REFUTED" and expected_code in v["refutation_codes"]
        checks.append((p_name, ok, f"expected {expected_code}, got {v['verdict']} {v['refutation_codes']}"))

    # 3. Unpinned mainnet finding rejected at L0
    v_unpinned = refute_finding(_read_json(fixtures_dir / "attack_unpinned_block.finding.json"))
    checks.append(
        (
            "attack_unpinned_block",
            v_unpinned["verdict"] == "REFUTED" and "UNPINNED_BLOCK" in v_unpinned["refutation_codes"],
            f"got {v_unpinned['verdict']} {v_unpinned['refutation_codes']}",
        )
    )

    # 4. OPEN_WORK.md render + cryptographic check + tamper detection
    with tempfile.TemporaryDirectory(prefix="qsc-refuter-selftest-") as tmpdir:
        tmp = Path(tmpdir)
        valid_f = _read_json(fixtures_dir / "valid_eip8141_mainnet.finding.json")
        valid_p = _read_json(fixtures_dir / "valid_eip8141_mainnet.proof.json")
        cbor_f = _read_json(fixtures_dir / "attack_cbor_metadata.finding.json")
        cbor_p = _read_json(fixtures_dir / "attack_cbor_metadata.proof.json")
        pmap = {valid_f["finding_id"]: valid_p, cbor_f["finding_id"]: cbor_p}
        art = tmp / "artifacts"
        ow = tmp / "OPEN_WORK.md"
        evaluate_batch(
            [valid_f, cbor_f],
            out_dir=art,
            open_work_path=ow,
            replay_fn=lambda cand, **kw: pmap[cand["finding_id"]],
        )
        ok_clean, viol_clean = check_open_work(ow, art, require_proof_files=True)
        checks.append(("open_work_gate_clean", ok_clean and not viol_clean, f"violations={viol_clean}"))

        ow.write_text(
            ow.read_text(encoding="utf-8").replace(valid_p["proof_hash"], "0x" + "f" * 64),
            encoding="utf-8",
        )
        ok_tamper, viol_tamper = check_open_work(ow, art, require_proof_files=True)
        checks.append(("open_work_gate_tamper_rejected", not ok_tamper and bool(viol_tamper), "tamper must fail"))

    # 5. quick-slots-check note bridge on schema/examples/*.md
    ex_dir = REPO_ROOT / "schema" / "examples"
    ex_valid = audit_note(ex_dir / "valid-ON1-001.md", strict_breaks=True)
    ex_invalid_med = audit_note(ex_dir / "invalid-named-medium.md")
    ex_invalid_miss = audit_note(ex_dir / "invalid-missing-fields.md")
    checks.append(
        (
            "bridge_valid_note_needs_repro",
            ex_valid["verdict"] == "NEEDS_REPRO" and not ex_valid["schema_errors"],
            f"got {ex_valid['verdict']} {ex_valid['schema_errors']}",
        )
    )
    checks.append(
        (
            "bridge_invalid_notes_refuted",
            ex_invalid_med["verdict"] == "REFUTED" and ex_invalid_miss["verdict"] == "REFUTED",
            f"got {ex_invalid_med['verdict']}/{ex_invalid_miss['verdict']}",
        )
    )

    all_ok = True
    for name, passed, detail in checks:
        if passed:
            print(f"ok   {name}")
        else:
            all_ok = False
            print(f"FAIL {name}: {detail}")
    print(f"refuter self-test: {'PASS' if all_ok else 'FAIL'} ({len(checks)} checks)")
    return 0 if all_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="refuter",
        description="Adversarial EVM refutation engine, quick-slots-check bridge, and fail-closed OPEN_WORK gate.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run zero-dependency offline self-tests (matches check/scan.py --self-test)",
    )
    sub = parser.add_subparsers(dest="command")

    # verify
    p_verify = sub.add_parser(
        "verify",
        help="Verify a CandidateFinding via live real-EVM differential replay (L0-L5).",
    )
    p_verify.add_argument("--finding", required=True, help="Path to CandidateFinding JSON")
    p_verify.add_argument(
        "--backend", default="foundry", choices=["foundry", "nevm"], help="Real EVM backend"
    )
    p_verify.add_argument(
        "--secondary-backend",
        default=None,
        choices=["foundry", "nevm"],
        help="Optional second backend for L5 cross-backend consensus",
    )
    p_verify.add_argument("--rpc-url", default=None, help="Override mainnet RPC URL")
    p_verify.add_argument("--work-dir", default=None, help="Optional workspace directory")
    p_verify.add_argument(
        "--out-dir", default=None, help="Write <id>.proof.json and <id>.verdict.json here"
    )
    p_verify.add_argument("--proof-out", default=None, help="Explicit ReplayProof output path")
    p_verify.add_argument(
        "--verdict-out", default=None, help="Explicit RefutationVerdict output path"
    )
    p_verify.add_argument("--json", action="store_true", help="Print full verdict JSON")
    p_verify.set_defaults(func=_cmd_verify)

    # batch
    p_batch = sub.add_parser(
        "batch",
        help="Verify a directory/list of CandidateFindings and optionally render OPEN_WORK.md.",
    )
    p_batch.add_argument("--findings-dir", default=None, help="Directory of finding JSONs")
    p_batch.add_argument("--glob", default="*.json", help="Glob pattern inside --findings-dir")
    p_batch.add_argument(
        "--finding", action="append", default=None, help="Additional finding JSON path(s)"
    )
    p_batch.add_argument(
        "--backend", default="foundry", choices=["foundry", "nevm"], help="Real EVM backend"
    )
    p_batch.add_argument(
        "--secondary-backend",
        default=None,
        choices=["foundry", "nevm"],
        help="Optional second backend for L5 cross-backend consensus",
    )
    p_batch.add_argument("--rpc-url", default=None, help="Override mainnet RPC URL")
    p_batch.add_argument("--work-dir", default=None, help="Optional workspace directory")
    p_batch.add_argument("--out-dir", default=None, help="Directory for proof/verdict artifacts")
    p_batch.add_argument("--open-work", default=None, help="Render OPEN_WORK.md to this path")
    p_batch.add_argument("--json", action="store_true", help="Print JSON list of verdicts")
    p_batch.set_defaults(func=_cmd_batch)

    # gate-open-work
    p_gate = sub.add_parser(
        "gate-open-work",
        help="Render OPEN_WORK.md from verdicts or strictly verify an existing OPEN_WORK.md.",
    )
    mode = p_gate.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", metavar="OPEN_WORK_MD", help="Verify OPEN_WORK.md fail-closed")
    mode.add_argument("--render", action="store_true", help="Render OPEN_WORK.md from verdicts")
    p_gate.add_argument(
        "--verdicts-dir", required=True, help="Directory containing *.verdict.json artifacts"
    )
    p_gate.add_argument(
        "--output", default="OPEN_WORK.md", help="Output path when using --render"
    )
    p_gate.add_argument(
        "--require-proof-files",
        action="store_true",
        default=True,
        help="Require verified <id>.proof.json for every Verified Queue entry (enabled by default)",
    )
    p_gate.set_defaults(func=_cmd_gate_open_work)

    # replay
    p_replay = sub.add_parser(
        "replay",
        help="Execute raw real-EVM differential replay and emit ReplayProof JSON.",
    )
    p_replay.add_argument("--finding", required=True, help="Path to CandidateFinding JSON")
    p_replay.add_argument(
        "--backend", default="foundry", choices=["foundry", "nevm"], help="Real EVM backend"
    )
    p_replay.add_argument("--rpc-url", default=None, help="Override mainnet RPC URL")
    p_replay.add_argument("--work-dir", default=None, help="Optional workspace directory")
    p_replay.add_argument("--out", default=None, help="Write ReplayProof JSON to file")
    p_replay.set_defaults(func=_cmd_replay)

    # audit-proof
    p_audit = sub.add_parser(
        "audit-proof",
        help="Strictly audit a standalone ReplayProof artifact against its CandidateFinding.",
    )
    p_audit.add_argument("--finding", required=True, help="Path to CandidateFinding JSON")
    p_audit.add_argument("--proof", required=True, help="Path to ReplayProof JSON")
    p_audit.add_argument(
        "--secondary-proof",
        default=None,
        help="Optional second backend ReplayProof JSON for L5 consensus",
    )
    p_audit.add_argument(
        "--verdict-out", default=None, help="Write RefutationVerdict JSON to file"
    )
    p_audit.add_argument("--json", action="store_true", help="Print full verdict JSON")
    p_audit.set_defaults(func=_cmd_audit_proof)

    # audit-notes (direct quick-slots-check bridge)
    p_notes = sub.add_parser(
        "audit-notes",
        help="Audit quick-slots-check notes against schema/note.json, RATING.md, and HUNTING.md bar.",
    )
    p_notes.add_argument("files", nargs="*", help="Note files (.md or .json); defaults to notes/*.md")
    p_notes.add_argument(
        "--live",
        action="store_true",
        help="Read-only mainnet RPC check of onchain addresses at their pinned block",
    )
    p_notes.add_argument("--rpc-url", default=None, help="Override mainnet RPC URL for --live")
    p_notes.add_argument("--opcode", default=None, help="Override target EVM opcode for --live check")
    p_notes.add_argument(
        "--allow-missing-repro",
        action="store_true",
        help="Do not flag BREAKS notes with reproduction=none as NEEDS_REPRO",
    )
    p_notes.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 on NEEDS_REPRO in addition to REFUTED",
    )
    p_notes.add_argument("--json", action="store_true", help="Print JSON array of audit results")
    p_notes.set_defaults(func=_cmd_audit_notes)

    # audit-scan (direct check/scan.py -> CBOR-stripped CFG reachability bridge)
    p_scan = sub.add_parser(
        "audit-scan",
        help="Run check/scan.py and cross-check Solidity leads against CBOR-stripped CFG reachability.",
    )
    p_scan.add_argument("paths", nargs="+", help="Files or directories to scan")
    p_scan.add_argument(
        "--no-compile",
        action="store_true",
        help="Skip Solidity compilation and emit static leads only",
    )
    p_scan.add_argument(
        "--fail-on-reachable",
        action="store_true",
        help="Exit 1 if any scanned Solidity lead is confirmed reachable in bytecode",
    )
    p_scan.add_argument("--json", action="store_true", help="Print JSON report")
    p_scan.set_defaults(func=_cmd_audit_scan)

    # audit-bytecode (CBOR-strip + PC=0 CFG reachability check)
    p_bc = sub.add_parser(
        "audit-bytecode",
        help="Audit raw runtime bytecode hex or a pinned-block mainnet address via CBOR strip + PC=0 CFG.",
    )
    p_bc.add_argument("target", help="0x-prefixed runtime bytecode hex OR 20-byte mainnet address")
    p_bc.add_argument("--block", type=int, default=None, help="Pinned block number (required for mainnet address)")
    p_bc.add_argument("--opcode", default=None, help="Target EVM opcode mnemonic (e.g. ORIGIN, TIMESTAMP, SSTORE)")
    p_bc.add_argument("--selector", default=None, help="Optional 4-byte 0x function selector")
    p_bc.add_argument("--rpc-url", default=None, help="Override mainnet RPC URL")
    p_bc.add_argument("--json", action="store_true", help="Print JSON result")
    p_bc.set_defaults(func=_cmd_audit_bytecode)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not getattr(args, "func", None):
        parser.print_usage(sys.stderr)
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
