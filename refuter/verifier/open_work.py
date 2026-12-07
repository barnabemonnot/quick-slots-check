"""Fail-closed OPEN_WORK.md renderer, parser, and cryptographic board gate."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from refuter.verifier.adversary_checks import (
    EMPTY_CODE_HASH,
    REAL_EVM_BACKENDS,
    ZERO_HASH,
    check_determinism_and_mutant,
    check_proof_hash_integrity,
    check_real_evm_backend,
    is_valid_eip3607_early_rejection,
)
from refuter.verifier.ladder import LADDER_KEYS, sanitize_finding_id
from refuter.verifier.schema_validator import (
    HEX_HASH_RE,
    validate_replay_proof_schema,
    validate_verdict_schema,
)

VERIFIED_HEADING = "## Verified Queue (SURVIVES — Ready for Human/Protocol Triage)"
REFUTED_HEADING = "## Auto-Rejected / Refuted Log (REFUTED — Zero Human Triage Spent)"

VERIFIED_COLUMNS = (
    "ID",
    "EIP",
    "Class",
    "Target",
    "Pinned Block",
    "Ladder",
    "Divergence",
    "Proof Hash",
    "Verdict Artifact",
)
REFUTED_COLUMNS = (
    "ID",
    "EIP",
    "Target",
    "Highest Level",
    "Refutation Codes",
    "Counterexample Summary",
    "Verdict Artifact",
)


def _strip_code_ticks(cell: str) -> str:
    text = cell.strip()
    if len(text) >= 2 and text.startswith("`") and text.endswith("`"):
        return text[1:-1].strip()
    return text


def _escape_md(value: str) -> str:
    return (
        value.replace("\r", " ")
        .replace("\n", " ")
        .replace("`", "'")
        .replace("|", "\\|")
        .strip()
    )


def _format_target(target: str | None) -> str:
    if not target:
        return "N/A"
    return f"`{_escape_md(target)}`"


def _is_eligible_for_verified_queue(verdict: dict[str, Any]) -> tuple[bool, list[str]]:
    """Strictly verify whether a verdict JSON satisfies fail-closed Verified Queue rules."""
    reasons: list[str] = []

    schema_ok, schema_errs = validate_verdict_schema(verdict)
    if not schema_ok:
        return (False, [f"Verdict schema invalid: {'; '.join(schema_errs)}"])

    if verdict.get("verdict") != "SURVIVES":
        reasons.append(f"verdict is {verdict.get('verdict')!r}, required 'SURVIVES'")
    if verdict.get("gate_action") != "ALLOW_OPEN_WORK":
        reasons.append(
            f"gate_action is {verdict.get('gate_action')!r}, required 'ALLOW_OPEN_WORK'"
        )
    if verdict.get("refutation_codes"):
        reasons.append(
            f"refutation_codes must be empty for SURVIVES, got {verdict.get('refutation_codes')!r}"
        )

    ladder = verdict.get("ladder") or {}
    for label, key in LADDER_KEYS[:5]:
        step = ladder.get(key) or {}
        if step.get("status") != "PASS":
            reasons.append(f"{key} status is {step.get('status')!r}, required 'PASS'")

    meta = verdict.get("evidence_meta") or {}
    l5_step = ladder.get("L5_mainnet_or_cross_backend") or {}
    is_mainnet = meta.get("target_source") == "mainnet" or (
        isinstance(meta.get("pinned_block"), int) and meta.get("pinned_block") > 0
    )
    if is_mainnet and l5_step.get("status") != "PASS":
        reasons.append(
            f"Mainnet finding requires L5_mainnet_or_cross_backend=PASS, got {l5_step.get('status')!r}"
        )
    elif not is_mainnet and l5_step.get("status") not in {"PASS", "SKIPPED"}:
        reasons.append(
            f"L5_mainnet_or_cross_backend status {l5_step.get('status')!r} cannot enter Verified Queue"
        )

    expected_highest = "L5" if l5_step.get("status") == "PASS" else "L4"
    if verdict.get("highest_level_passed") != expected_highest:
        reasons.append(
            f"highest_level_passed={verdict.get('highest_level_passed')!r} != expected {expected_highest!r}"
        )

    proof_hash = verdict.get("proof_hash")
    if (
        not isinstance(proof_hash, str)
        or not HEX_HASH_RE.match(proof_hash)
        or proof_hash.lower() == ZERO_HASH
    ):
        reasons.append(f"Invalid or missing proof_hash: {proof_hash!r}")

    if meta:
        if meta.get("is_real_evm") is not True:
            reasons.append(
                f"evidence_meta.is_real_evm must be true, got {meta.get('is_real_evm')!r}"
            )
        backend_name = meta.get("backend_name")
        if backend_name not in REAL_EVM_BACKENDS:
            reasons.append(
                f"evidence_meta.backend_name {backend_name!r} not in {sorted(REAL_EVM_BACKENDS)}"
            )

    return (len(reasons) == 0, reasons)


def render_open_work(
    verdicts: list[dict[str, Any]],
    *,
    verdicts_dir: str | Path | None = None,
    artifact_prefix: str | None = None,
) -> str:
    """Render OPEN_WORK.md from a list of RefutationVerdict dicts (fail-closed)."""
    prefix = (
        artifact_prefix.rstrip("/")
        if artifact_prefix is not None
        else (Path(verdicts_dir).name if verdicts_dir is not None else "artifacts")
    )

    verified_rows: list[str] = []
    refuted_rows: list[str] = []

    sorted_verdicts = sorted(
        verdicts,
        key=lambda v: str(v.get("finding_id", "")) if isinstance(v, dict) else "",
    )

    for v in sorted_verdicts:
        if not isinstance(v, dict):
            continue
        fid = sanitize_finding_id(v.get("finding_id"), fallback="UNKNOWN")
        eip = _escape_md(str(v.get("eip", "UNKNOWN")))
        meta = v.get("evidence_meta") if isinstance(v.get("evidence_meta"), dict) else {}
        target_str = _format_target(meta.get("target_address"))
        artifact_rel = _escape_md(f"{prefix}/{fid}.verdict.json")

        eligible, _ = _is_eligible_for_verified_queue(v)
        if eligible:
            bclass = _escape_md(str(meta.get("breakage_class") or "UNKNOWN"))
            pblock = meta.get("pinned_block")
            pblock_str = str(pblock) if isinstance(pblock, int) and pblock > 0 else "local"
            ladder_lvl = _escape_md(str(v.get("highest_level_passed", "L4")))
            div_kind = _escape_md(str(meta.get("divergence_kind") or "DIVERGED"))
            phash = _escape_md(str(v.get("proof_hash", "")))
            verified_rows.append(
                f"| {_escape_md(fid)} | {eip} | {bclass} | {target_str} | "
                f"{pblock_str} | {ladder_lvl} | `{div_kind}` | `{phash}` | `{artifact_rel}` |"
            )
        else:
            highest = _escape_md(str(v.get("highest_level_passed", "NONE")))
            codes = v.get("refutation_codes") or ["INVALID_SCHEMA"]
            codes_str = ", ".join(f"`{_escape_md(str(c))}`" for c in codes)
            cex = v.get("counterexample")
            summary = (
                _escape_md(str(cex.get("summary", "")))
                if isinstance(cex, dict)
                else "Failed fail-closed verification policy"
            )
            if len(summary) > 160:
                summary = summary[:157] + "..."
            refuted_rows.append(
                f"| {_escape_md(fid)} | {eip} | {target_str} | {highest} | "
                f"{codes_str} | {summary} | `{artifact_rel}` |"
            )

    lines = [
        "# OPEN_WORK — EIP Impact Swarm Board",
        "",
        "> Gate policy: **FAIL-CLOSED**. Only findings with `verdict: SURVIVES` "
        "(L0–L4 PASS; L5 PASS for mainnet) and a valid `proof_hash` may enter "
        "**Verified Queue**. All others are auto-rejected to **Refuted Log**.",
        "",
        VERIFIED_HEADING,
        "",
        "| " + " | ".join(VERIFIED_COLUMNS) + " |",
        "|---|---|---|---|---:|---|---|---|---|",
    ]
    lines.extend(verified_rows)
    lines.extend(
        [
            "",
            REFUTED_HEADING,
            "",
            "| " + " | ".join(REFUTED_COLUMNS) + " |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    lines.extend(refuted_rows)
    lines.append("")
    return "\n".join(lines)


def _split_md_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    # Split on unescaped pipes
    parts = re.split(r"(?<!\\)\|", stripped)
    return [p.replace("\\|", "|").strip() for p in parts]


def _is_separator_row(cells: list[str]) -> bool:
    return bool(cells) and all(re.match(r"^:?-+:?$", c.strip()) for c in cells)


def parse_open_work(markdown_text: str) -> dict[str, Any]:
    """Parse OPEN_WORK.md into structured verified_queue and refuted_log row lists."""
    section: str | None = None
    found_verified_section = False
    found_refuted_section = False
    verified_headers: list[str] | None = None
    refuted_headers: list[str] | None = None
    verified_rows: list[dict[str, str]] = []
    refuted_rows: list[dict[str, str]] = []
    parse_errors: list[str] = []

    for lineno, raw_line in enumerate(markdown_text.splitlines(), start=1):
        line = raw_line.strip()
        if line.startswith("## Verified Queue"):
            if found_verified_section:
                parse_errors.append(
                    f"Line {lineno}: Duplicate '## Verified Queue' section in OPEN_WORK.md"
                )
            section = "verified"
            found_verified_section = True
            verified_headers = None
            continue
        if line.startswith("## Auto-Rejected") or line.startswith("## Refuted Log"):
            if found_refuted_section:
                parse_errors.append(
                    f"Line {lineno}: Duplicate '## Auto-Rejected / Refuted Log' section in OPEN_WORK.md"
                )
            section = "refuted"
            found_refuted_section = True
            refuted_headers = None
            continue
        if line.startswith("## "):
            section = None
            continue

        if section is None or not line.startswith("|"):
            continue

        cells = _split_md_row(line)
        if _is_separator_row(cells):
            continue

        if section == "verified":
            if verified_headers is None:
                verified_headers = cells
                if tuple(verified_headers) != VERIFIED_COLUMNS:
                    parse_errors.append(
                        f"Line {lineno}: Verified Queue header mismatch: got {tuple(verified_headers)}, "
                        f"expected {VERIFIED_COLUMNS}"
                    )
                continue
            if len(cells) != len(verified_headers):
                parse_errors.append(
                    f"Line {lineno}: Verified Queue row has {len(cells)} columns, expected {len(verified_headers)}"
                )
                continue
            row = {
                verified_headers[i]: _strip_code_ticks(cells[i])
                for i in range(len(verified_headers))
            }
            verified_rows.append(row)
        elif section == "refuted":
            if refuted_headers is None:
                refuted_headers = cells
                if tuple(refuted_headers) != REFUTED_COLUMNS:
                    parse_errors.append(
                        f"Line {lineno}: Refuted Log header mismatch: got {tuple(refuted_headers)}, "
                        f"expected {REFUTED_COLUMNS}"
                    )
                continue
            if len(cells) != len(refuted_headers):
                parse_errors.append(
                    f"Line {lineno}: Refuted Log row has {len(cells)} columns, expected {len(refuted_headers)}"
                )
                continue
            row = {
                refuted_headers[i]: _strip_code_ticks(cells[i])
                for i in range(len(refuted_headers))
            }
            refuted_rows.append(row)

    if not found_verified_section:
        parse_errors.append("Missing required '## Verified Queue' section in OPEN_WORK.md")
    elif verified_headers is None:
        parse_errors.append("Missing required Verified Queue table header in OPEN_WORK.md")
    if not found_refuted_section:
        parse_errors.append(
            "Missing required '## Auto-Rejected / Refuted Log' section in OPEN_WORK.md"
        )
    elif refuted_headers is None:
        parse_errors.append("Missing required Refuted Log table header in OPEN_WORK.md")

    return {
        "verified_queue": verified_rows,
        "refuted_log": refuted_rows,
        "parse_errors": parse_errors,
    }


def _resolve_artifact_file(
    artifact_ref: str, verdicts_dir: Path, expected_filename: str | None = None
) -> tuple[Path | None, str | None]:
    """Safely resolve a referenced artifact file strictly inside verdicts_dir."""
    if not artifact_ref or not artifact_ref.strip():
        return (None, f"Unsafe or empty artifact path: {artifact_ref!r}")

    ref_path = Path(artifact_ref)
    if ".." in ref_path.parts:
        return (None, f"Unsafe path traversal in artifact path: {artifact_ref!r}")

    v_dir_resolved = verdicts_dir.resolve()
    basename = ref_path.name
    if expected_filename is not None and basename != expected_filename:
        return (
            None,
            f"Artifact filename {basename!r} does not match expected {expected_filename!r}",
        )

    if ref_path.is_absolute():
        resolved = ref_path.resolve()
        try:
            resolved.relative_to(v_dir_resolved)
        except ValueError:
            return (
                None,
                f"Referenced artifact {artifact_ref!r} is outside verdicts_dir {verdicts_dir}",
            )
        if not resolved.is_file():
            return (None, f"Artifact file not found: {resolved}")
        return (resolved, None)

    # For relative paths with a directory component, accept either CWD-relative
    # (e.g. artifacts/<id>.proof.json) or board-dir-relative
    # (e.g. artifacts/<id>.verdict.json), strictly requiring containment inside verdicts_dir.
    if len(ref_path.parts) > 1:
        candidates = (ref_path.resolve(), (verdicts_dir.parent / ref_path).resolve())
        for cand in candidates:
            try:
                cand.relative_to(v_dir_resolved)
            except ValueError:
                continue
            if cand.is_file():
                return (cand, None)
            return (None, f"Artifact file not found: {cand}")
        return (
            None,
            f"Relative artifact path {artifact_ref!r} does not resolve inside verdicts_dir {verdicts_dir}",
        )

    candidate_in_dir = (verdicts_dir / basename).resolve()
    try:
        candidate_in_dir.relative_to(v_dir_resolved)
    except ValueError:
        return (None, f"Artifact path escapes verdicts_dir: {artifact_ref!r}")

    if candidate_in_dir.is_file():
        return (candidate_in_dir, None)

    return (None, f"Artifact file not found in {verdicts_dir}: {basename}")


def _verify_proof_artifact(
    proof_path: Path,
    *,
    finding_id: str,
    eip: str,
    expected_proof_hash: str,
    row_class: str | None = None,
    row_target: str | None = None,
    row_div: str | None = None,
    row_block: str | None = None,
    verdict: dict[str, Any] | None = None,
    meta_breakage_class: str | None = None,
) -> list[str]:
    """Strictly verify the ReplayProof JSON file referenced by a Verified Queue entry.

    Treats the cryptographically hashed ReplayProof as authoritative for
    breakage_class, live_binding (mainnet vs local, target_address, pinned_block),
    and divergence_observed.kind so unsigned verdict metadata or table columns
    cannot smuggle a mismatched class or downgrade a mainnet L5 requirement.
    """
    violations: list[str] = []
    try:
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{finding_id}: Failed to read proof artifact {proof_path}: {exc}"]

    schema_ok, schema_errs = validate_replay_proof_schema(proof)
    if not schema_ok:
        violations.append(
            f"{finding_id}: Proof artifact schema invalid: {'; '.join(schema_errs)}"
        )

    hash_res = check_proof_hash_integrity(proof)
    if not hash_res.passed:
        violations.append(
            f"{finding_id}: Proof artifact hash tampered: {'; '.join(hash_res.reasons)}"
        )

    if str(proof.get("proof_hash", "")).lower() != expected_proof_hash.lower():
        violations.append(
            f"{finding_id}: Proof artifact proof_hash {proof.get('proof_hash')!r} != verdict proof_hash {expected_proof_hash!r}"
        )

    if proof.get("finding_id") != finding_id:
        violations.append(
            f"{finding_id}: Proof artifact finding_id {proof.get('finding_id')!r} != {finding_id!r}"
        )
    if proof.get("eip") != eip:
        violations.append(
            f"{finding_id}: Proof artifact eip {proof.get('eip')!r} != {eip!r}"
        )

    proof_bclass = proof.get("breakage_class")
    if row_class is not None and proof_bclass != row_class:
        violations.append(
            f"{finding_id}: Proof artifact breakage_class {proof_bclass!r} != table Class {row_class!r}"
        )
    if meta_breakage_class is not None and proof_bclass != meta_breakage_class:
        violations.append(
            f"{finding_id}: Proof artifact breakage_class {proof_bclass!r} != verdict breakage_class {meta_breakage_class!r}"
        )

    backend_res = check_real_evm_backend(proof)
    if not backend_res.passed:
        violations.append(
            f"{finding_id}: Proof artifact failed real-EVM backend check: {'; '.join(backend_res.reasons)}"
        )

    allow_eoa_baseline = proof_bclass in {
        "EOA_KEY_RETIREMENT_EIP3607",
        "ETH_RECEIVE_HOOK_BREAK",
    }
    live = proof.get("live_binding") or {}
    proof_target = live.get("target_address")
    if row_target is not None and isinstance(proof_target, str) and proof_target.strip():
        if row_target.lower() != proof_target.strip().lower():
            violations.append(
                f"{finding_id}: Proof artifact target_address {proof_target!r} != table Target {row_target!r}"
            )

    onchain_hash = str(live.get("onchain_code_hash") or "").lower()
    raw_len = live.get("raw_bytecode_len")
    stripped_len = live.get("cbor_stripped_bytecode_len")
    if not allow_eoa_baseline:
        if (
            not HEX_HASH_RE.match(onchain_hash)
            or onchain_hash == ZERO_HASH
            or onchain_hash == EMPTY_CODE_HASH
        ):
            violations.append(
                f"{finding_id}: Proof artifact has empty/invalid onchain_code_hash: {onchain_hash!r}"
            )
        if (
            not isinstance(raw_len, int)
            or isinstance(raw_len, bool)
            or not isinstance(stripped_len, int)
            or isinstance(stripped_len, bool)
            or stripped_len <= 0
            or raw_len < stripped_len
        ):
            violations.append(
                f"{finding_id}: Proof artifact has invalid bytecode lengths (raw={raw_len!r}, stripped={stripped_len!r})"
            )

    reach = proof.get("reachability") or {}
    target_opcode = reach.get("target_opcode")
    if reach.get("cbor_metadata_stripped") is not True:
        violations.append(
            f"{finding_id}: Proof artifact did not strip CBOR metadata"
        )
    if reach.get("opcode_in_raw_bytes") is True and reach.get("opcode_in_executable_code") is False:
        violations.append(
            f"{finding_id}: Proof artifact indicates CBOR metadata false positive"
        )
    if reach.get("dead_code_suspected") is True or (
        isinstance(target_opcode, str)
        and target_opcode.strip()
        and reach.get("opcode_reachable_from_pc0") is False
    ):
        violations.append(
            f"{finding_id}: Proof artifact indicates dead/unreachable code"
        )

    # L2 live trace checks (target reached, selector matched, EIP opcode executed)
    # Uses authoritative cryptographically hashed `proof_bclass`, never unsigned verdict metadata.
    base = proof.get("baseline_run") or {}
    eip_run = proof.get("eip_run") or {}
    combined_hits: set[str] = set()
    for lane_name, run in (("baseline_run", base), ("eip_run", eip_run)):
        early_3607_reject = (
            lane_name == "eip_run"
            and is_valid_eip3607_early_rejection(proof_bclass, run)
        )
        if run.get("trace_reached_target") is not True and not early_3607_reject:
            violations.append(
                f"{finding_id}: Proof artifact {lane_name}.trace_reached_target is not true"
            )
        if (
            proof_bclass != "ETH_RECEIVE_HOOK_BREAK"
            and run.get("trace_matched_selector") is not True
            and not early_3607_reject
        ):
            violations.append(
                f"{finding_id}: Proof artifact {lane_name}.trace_matched_selector is not true"
            )
        hits = run.get("trace_hit_eip_opcodes")
        if isinstance(hits, list):
            for op in hits:
                if isinstance(op, str) and op.strip():
                    combined_hits.add(op.strip().upper())

    if isinstance(target_opcode, str) and target_opcode.strip():
        if target_opcode.strip().upper() not in combined_hits:
            violations.append(
                f"{finding_id}: Proof artifact live trace never executed target_opcode {target_opcode!r} (hits={sorted(combined_hits)})"
            )
    elif proof_bclass != "ETH_RECEIVE_HOOK_BREAK" and not combined_hits:
        violations.append(
            f"{finding_id}: Proof artifact live trace executed zero EIP surface opcodes"
        )

    div_obs = proof.get("divergence_observed") or {}
    proof_div_kind = div_obs.get("kind")
    if row_div is not None and proof_div_kind != row_div:
        violations.append(
            f"{finding_id}: Proof artifact divergence kind {proof_div_kind!r} != table Divergence {row_div!r}"
        )

    base_trace = str(base.get("trace_digest") or "").lower()
    eip_trace = str(eip_run.get("trace_digest") or "").lower()
    trace_diverged = bool(base_trace and eip_trace and base_trace != eip_trace)
    actually_diverged = (
        base.get("success") != eip_run.get("success")
        or base.get("status") != eip_run.get("status")
        or str(base.get("state_diff_hash", "")).lower()
        != str(eip_run.get("state_diff_hash", "")).lower()
        or str(base.get("return_data", "")).lower()
        != str(eip_run.get("return_data", "")).lower()
    ) and trace_diverged
    if div_obs.get("diverged") is not True or not actually_diverged:
        violations.append(
            f"{finding_id}: Proof artifact shows no actual differential divergence between baseline and post-EIP"
        )

    proof_source = live.get("source")
    if proof_source == "mainnet":
        pb = live.get("pinned_block")
        pbh = live.get("pinned_block_hash")
        if not isinstance(pb, int) or isinstance(pb, bool) or pb <= 0:
            violations.append(f"{finding_id}: Proof artifact mainnet pinned_block invalid: {pb!r}")
        elif row_block is not None and row_block != str(pb):
            violations.append(
                f"{finding_id}: Table Pinned Block {row_block!r} != proof mainnet pinned_block {pb}"
            )
        if not isinstance(pbh, str) or not HEX_HASH_RE.match(pbh) or pbh.lower() == ZERO_HASH:
            violations.append(f"{finding_id}: Proof artifact mainnet pinned_block_hash invalid: {pbh!r}")
        if isinstance(verdict, dict):
            l5 = (verdict.get("ladder") or {}).get("L5_mainnet_or_cross_backend") or {}
            if l5.get("status") != "PASS":
                violations.append(
                    f"{finding_id}: Mainnet proof artifact requires verdict L5_mainnet_or_cross_backend=PASS, got {l5.get('status')!r}"
                )
            if verdict.get("highest_level_passed") != "L5":
                violations.append(
                    f"{finding_id}: Mainnet proof artifact requires verdict highest_level_passed='L5', got {verdict.get('highest_level_passed')!r}"
                )
    elif row_block is not None and row_block.isdigit() and int(row_block) > 0:
        violations.append(
            f"{finding_id}: Table Pinned Block {row_block!r} conflicts with non-mainnet proof source {proof_source!r}"
        )

    det_mut_res = check_determinism_and_mutant(proof)
    if not det_mut_res.passed:
        violations.append(
            f"{finding_id}: Proof artifact failed determinism/mutant check: {'; '.join(det_mut_res.reasons)}"
        )

    return violations


def check_open_work(
    open_work_path: str | Path,
    verdicts_dir: str | Path,
    *,
    require_proof_files: bool = True,
) -> tuple[bool, list[str]]:
    """Fail-closed gate verifier for OPEN_WORK.md.

    Returns (is_valid, violations). Exits non-zero via CLI whenever violations
    is non-empty. Rejects forged rows, missing verdict JSONs, tampered hashes,
    non-SURVIVES verdicts, failed ladder levels, mocked backends, and tampered
    ReplayProof artifacts.
    """
    ow_path = Path(open_work_path)
    v_dir = Path(verdicts_dir)
    violations: list[str] = []

    if not ow_path.is_file():
        return (False, [f"OPEN_WORK.md not found: {ow_path}"])
    if not v_dir.is_dir():
        return (False, [f"Verdicts directory not found: {v_dir}"])

    parsed = parse_open_work(ow_path.read_text(encoding="utf-8"))
    if parsed["parse_errors"]:
        violations.extend(parsed["parse_errors"])

    seen_ids: set[str] = set()
    for row in parsed["verified_queue"]:
        fid = row.get("ID", "").strip()
        eip = row.get("EIP", "").strip()
        row_ladder = row.get("Ladder", "").strip()
        row_hash = row.get("Proof Hash", "").strip()
        row_artifact = row.get("Verdict Artifact", "").strip()
        row_block = row.get("Pinned Block", "").strip()

        if not fid:
            violations.append("Verified Queue row has empty ID")
            continue
        if fid in seen_ids:
            violations.append(f"{fid}: Duplicate entry in Verified Queue")
            continue
        seen_ids.add(fid)

        verdict_file, err = _resolve_artifact_file(
            row_artifact, v_dir, expected_filename=f"{fid}.verdict.json"
        )
        if err or verdict_file is None:
            violations.append(f"{fid}: {err or 'Verdict JSON missing'}")
            continue

        try:
            verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
        except Exception as exc:
            violations.append(f"{fid}: Corrupt verdict JSON {verdict_file}: {exc}")
            continue

        eligible, elig_reasons = _is_eligible_for_verified_queue(verdict)
        if not eligible:
            violations.append(
                f"{fid}: Ineligible for Verified Queue: {'; '.join(elig_reasons)}"
            )

        if verdict.get("finding_id") != fid:
            violations.append(
                f"{fid}: Verdict finding_id {verdict.get('finding_id')!r} != table ID {fid!r}"
            )
        if verdict.get("eip") != eip:
            violations.append(
                f"{fid}: Verdict eip {verdict.get('eip')!r} != table EIP {eip!r}"
            )
        if verdict.get("highest_level_passed") != row_ladder:
            violations.append(
                f"{fid}: Verdict highest_level_passed {verdict.get('highest_level_passed')!r} != table Ladder {row_ladder!r}"
            )

        verdict_hash = str(verdict.get("proof_hash") or "")
        if not HEX_HASH_RE.match(row_hash) or row_hash.lower() != verdict_hash.lower():
            violations.append(
                f"{fid}: Table Proof Hash {row_hash!r} does not match verdict proof_hash {verdict_hash!r}"
            )

        # Verify mainnet block requirement and cross-check table metadata against verdict
        meta = verdict.get("evidence_meta") if isinstance(verdict.get("evidence_meta"), dict) else {}
        row_class = row.get("Class", "").strip()
        row_target = row.get("Target", "").strip()
        row_div = row.get("Divergence", "").strip()
        if meta.get("breakage_class") and row_class != meta.get("breakage_class"):
            violations.append(
                f"{fid}: Table Class {row_class!r} != verdict breakage_class {meta.get('breakage_class')!r}"
            )
        meta_target = meta.get("target_address")
        if isinstance(meta_target, str) and meta_target.strip():
            if row_target.lower() != meta_target.strip().lower():
                violations.append(
                    f"{fid}: Table Target {row_target!r} != verdict target_address {meta_target!r}"
                )
        if meta.get("divergence_kind") and row_div != meta.get("divergence_kind"):
            violations.append(
                f"{fid}: Table Divergence {row_div!r} != verdict divergence_kind {meta.get('divergence_kind')!r}"
            )

        meta_block = meta.get("pinned_block")
        is_mainnet_verdict = meta.get("target_source") == "mainnet" or (
            isinstance(meta_block, int) and not isinstance(meta_block, bool) and meta_block > 0
        )
        if is_mainnet_verdict:
            l5 = (verdict.get("ladder") or {}).get("L5_mainnet_or_cross_backend") or {}
            if l5.get("status") != "PASS":
                violations.append(
                    f"{fid}: Mainnet verdict requires L5=PASS"
                )
            if not isinstance(meta_block, int) or isinstance(meta_block, bool) or meta_block <= 0:
                violations.append(
                    f"{fid}: Mainnet verdict missing valid pinned_block ({meta_block!r})"
                )
            elif row_block != str(meta_block):
                violations.append(
                    f"{fid}: Table Pinned Block {row_block!r} != mainnet verdict pinned_block {meta_block}"
                )
        elif row_block.isdigit() and int(row_block) > 0:
            l5 = (verdict.get("ladder") or {}).get("L5_mainnet_or_cross_backend") or {}
            if l5.get("status") != "PASS":
                violations.append(
                    f"{fid}: Mainnet pinned block {row_block} requires L5=PASS"
                )
            if meta and not is_mainnet_verdict:
                violations.append(
                    f"{fid}: Table Pinned Block {row_block!r} conflicts with non-mainnet verdict"
                )

        # Verify real-EVM proof provenance AND referenced/co-located proof artifact
        proof_ref = meta.get("proof_artifact")
        colocated_proof = v_dir / f"{fid}.proof.json"

        proof_path: Path | None = None
        if isinstance(proof_ref, str) and proof_ref.strip():
            proof_path, p_err = _resolve_artifact_file(
                proof_ref, v_dir, expected_filename=f"{fid}.proof.json"
            )
            if p_err or proof_path is None:
                violations.append(
                    f"{fid}: Referenced proof_artifact missing or unsafe ({proof_ref!r}): {p_err}"
                )
                continue
        elif colocated_proof.exists():
            colocated_resolved = colocated_proof.resolve()
            try:
                colocated_resolved.relative_to(v_dir.resolve())
            except ValueError:
                violations.append(
                    f"{fid}: Co-located proof artifact symlink escapes verdicts_dir"
                )
                continue
            if colocated_resolved.is_file():
                proof_path = colocated_resolved

        if proof_path is not None:
            violations.extend(
                _verify_proof_artifact(
                    proof_path,
                    finding_id=fid,
                    eip=eip,
                    expected_proof_hash=verdict_hash,
                    row_class=row_class,
                    row_target=row_target,
                    row_div=row_div,
                    row_block=row_block,
                    verdict=verdict,
                    meta_breakage_class=meta.get("breakage_class"),
                )
            )
        else:
            if require_proof_files:
                violations.append(
                    f"{fid}: Missing required ReplayProof artifact ({fid}.proof.json)"
                )
            elif not meta or meta.get("is_real_evm") is not True or meta.get("backend_name") not in REAL_EVM_BACKENDS:
                violations.append(
                    f"{fid}: No ReplayProof artifact found and verdict lacks verified real-EVM metadata"
                )

    seen_refuted_ids: set[str] = set()
    for row in parsed["refuted_log"]:
        fid = row.get("ID", "").strip()
        if not fid:
            violations.append("Refuted Log row has empty ID")
            continue
        if fid in seen_ids:
            violations.append(
                f"{fid}: Cross-section duplicate ID present in both Verified Queue and Refuted Log"
            )
        if fid in seen_refuted_ids:
            violations.append(f"{fid}: Duplicate entry in Refuted Log")
            continue
        seen_refuted_ids.add(fid)

    return (len(violations) == 0, violations)


def load_verdicts_from_dir(verdicts_dir: str | Path) -> list[dict[str, Any]]:
    """Load all *.verdict.json files from a directory."""
    v_dir = Path(verdicts_dir)
    if not v_dir.is_dir():
        raise FileNotFoundError(f"Verdicts directory not found: {v_dir}")
    verdicts: list[dict[str, Any]] = []
    for path in sorted(v_dir.glob("*.verdict.json")):
        verdicts.append(json.loads(path.read_text(encoding="utf-8")))
    return verdicts
