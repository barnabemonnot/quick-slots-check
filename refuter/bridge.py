"""Direct bridge between quick-slots-check artifacts and the execution-backed refuter.

Connects quick-slots-check's existing workflows (`notes/*.md`, `schema/note.json`,
`schema/examples/*.md`, and `check/scan.py` leads) directly to:
  1. Mechanical submission-bar verification (HUNTING.md / RATING.md rules).
  2. CBOR-stripped EVM bytecode disassembly and PC=0 CFG reachability analysis.
  3. Conversion of compatibility notes into `CandidateFinding` JSON inputs for
     real-EVM differential replay (`refuter/cli.py verify`).

Zero third-party Python dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from refuter.replay.fetcher import (
    EMPTY_CODE_HASH,
    FetchError,
    fetch_contract,
    keccak256_hex,
    normalize_address,
)
from refuter.replay.reachability import (
    analyze_bytecode_detailed,
    disassemble,
    hex_to_bytes,
    strip_cbor_metadata,
)
from refuter.verifier.schema_validator import (
    EIP_BREAKAGE_CLASSES,
    HEX_ADDR_RE,
    validate_candidate_finding,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTE_SCHEMA_PATH = REPO_ROOT / "schema" / "note.json"

# Maps quick-slots-check onchain note classes to default EVM surface opcodes
CLASS_DEFAULT_OPCODES: dict[str, str] = {
    "ON1": "TIMESTAMP",
    "ON2": "STATICCALL",
    "ON3": "TIMESTAMP",
    "ON4": "NUMBER",
    "ON5": "NUMBER",
    "ON6": "NUMBER",
    "ON7": "TIMESTAMP",
    "ON8": "TIMESTAMP",
    "R6": "BLOCKHASH",
    "R7": "CALL",
}

# Maps check/scan.py Solidity rules to sound runtime EVM witness checks.
# `requires_code_substr` ensures we only demand an opcode/address when the matched line actually uses it
# (avoiding false refutations on pure helper functions or public constant getters).
SCAN_RULE_WITNESSES: dict[str, dict[str, str]] = {
    "SOL-TIMESTAMP-DIV-12": {
        "kind": "opcode",
        "value": "TIMESTAMP",
        "requires_code_substr": "block.timestamp",
    },
    "GEN-DIV-12-FROM-GENESIS": {
        "kind": "opcode",
        "value": "TIMESTAMP",
        "requires_code_substr": "block.timestamp",
    },
    "SOL-BLOCK-DEADLINE": {"kind": "opcode", "value": "NUMBER"},
    "SOL-BLOCKS-PER-DAY": {
        "kind": "opcode",
        "value": "NUMBER",
        "requires_code_substr": "block.number",
    },
    "SOL-BLOCKS-PER-WEEK": {
        "kind": "opcode",
        "value": "NUMBER",
        "requires_code_substr": "block.number",
    },
    "SOL-2935": {
        "kind": "opcode",
        "value": "BLOCKHASH",
        "requires_code_substr": "blockhash(",
    },
    "SOL-4788": {
        "kind": "address_literal",
        "value": "000f3df6d732807ef1319fb7b8bb8522d0beac02",
        "requires_code_substr": "000f3df6d732807ef1319fb7b8bb8522d0beac02",
    },
    "SOL-7002-7251": {
        "kind": "address_literal_any",
        "value": "00000961ef480eb55e80d19ad83579a64c007002,0000bbddc7ce488642fb579f8b00f3a590007251",
    },
}

_PINNED_BLOCK_RE = re.compile(
    r"(?i)(?:pinned[\s_-]*block|at\s+block|block(?:\s+number)?)\s*[:=#]?\s*([1-9][0-9]{4,})"
)
_ADDRESS_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_CONTRACT_DEF_RE = re.compile(r"^\s*(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def _load_qsc_validator() -> tuple[Any, dict[str, Any]]:
    """Import quick-slots-check's own tools/validate.py without third-party deps."""
    import importlib.util

    val_path = REPO_ROOT / "tools" / "validate.py"
    spec = importlib.util.spec_from_file_location("qsc_tools_validate", val_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load validator module from {val_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    note_schema = json.loads(NOTE_SCHEMA_PATH.read_text(encoding="utf-8"))
    return mod, note_schema


def _load_qsc_scanner() -> Any:
    """Import quick-slots-check's own check/scan.py."""
    import importlib.util

    scan_path = REPO_ROOT / "check" / "scan.py"
    spec = importlib.util.spec_from_file_location("qsc_check_scan", scan_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load scanner module from {scan_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_qsc_note(path: str | Path) -> tuple[dict[str, Any], str]:
    """Parse a quick-slots-check compatibility note (.md with YAML front matter or .json)."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError(f"Note JSON must be an object: {p}")
        return obj, ""
    val_mod, _ = _load_qsc_validator()
    data = val_mod.front_matter(raw)
    end_idx = raw.find("\n---", 4)
    body = raw[end_idx + 4 :].strip() if end_idx >= 0 else ""
    return data, body


def extract_pinned_block(data: dict[str, Any], body: str) -> int | None:
    """Extract an integer pinned block from note front matter or Evidence body text."""
    for key in ("pinned_block", "block"):
        val = data.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
        if isinstance(val, str) and val.strip().isdigit() and int(val.strip()) > 0:
            return int(val.strip())

    search_blob = "\n".join(
        [
            str(data.get("reach_measure") or ""),
            " ".join(str(a) for a in (data.get("addresses") or [])),
            body,
        ]
    )
    match = _PINNED_BLOCK_RE.search(search_blob)
    if match:
        return int(match.group(1))
    return None


def extract_addresses(data: dict[str, Any]) -> list[str]:
    """Extract normalized 20-byte hex addresses from a note's `addresses` field."""
    raw_items = data.get("addresses")
    if not isinstance(raw_items, list):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        for match in _ADDRESS_RE.findall(str(item)):
            norm = match.lower()
            if norm not in seen:
                seen.add(norm)
                found.append(norm)
    return found


def audit_bytecode(
    target: str,
    *,
    opcode: str | None = None,
    selector: str | None = None,
    pinned_block: int | None = None,
    rpc_url: str | None = None,
) -> dict[str, Any]:
    """Audit raw runtime bytecode hex or a pinned-block mainnet address via CBOR strip + PC=0 CFG."""
    cleaned = target.strip()
    is_address = bool(HEX_ADDR_RE.match(cleaned))
    live_meta: dict[str, Any] = {}

    if is_address:
        if pinned_block is None or pinned_block <= 0:
            return {
                "verdict": "REFUTED",
                "code": "UNPINNED_BLOCK",
                "reason": "Mainnet address audit requires positive integer --block (RATING.md principle 3)",
                "target": cleaned.lower(),
            }
        try:
            fetched = fetch_contract(
                {"source": "mainnet", "address": cleaned, "pinned_block": pinned_block},
                rpc_url=rpc_url,
                query_sourcify=False,
            )
        except FetchError as exc:
            return {
                "verdict": "INCONCLUSIVE",
                "code": "RPC_OR_ENV_UNAVAILABLE",
                "reason": str(exc),
                "target": cleaned.lower(),
                "pinned_block": pinned_block,
            }
        raw_bytecode = fetched.runtime_bytecode
        live_meta = {
            "source": "mainnet",
            "target_address": fetched.target_address,
            "pinned_block": fetched.pinned_block,
            "pinned_block_hash": fetched.pinned_block_hash,
            "onchain_code_hash": fetched.onchain_code_hash,
            "rpc_url": fetched.rpc_url,
        }
        if fetched.onchain_code_hash.lower() == EMPTY_CODE_HASH or len(hex_to_bytes(raw_bytecode)) == 0:
            return {
                "verdict": "REFUTED",
                "code": "EMPTY_OR_MISMATCHED_CODEHASH",
                "reason": "Target address has empty bytecode (EOA or selfdestructed account) at pinned block",
                **live_meta,
            }
    else:
        try:
            raw_bytes = hex_to_bytes(cleaned)
        except ValueError as exc:
            return {
                "verdict": "REFUTED",
                "code": "INVALID_SCHEMA",
                "reason": f"Invalid runtime bytecode hex: {exc}",
            }
        if not raw_bytes:
            return {
                "verdict": "REFUTED",
                "code": "EMPTY_OR_MISMATCHED_CODEHASH",
                "reason": "Runtime bytecode is empty",
            }
        raw_bytecode = "0x" + raw_bytes.hex()
        live_meta = {"source": "local_bytecode"}

    try:
        detail = analyze_bytecode_detailed(raw_bytecode, target_opcode=opcode, selector=selector)
    except ValueError as exc:
        return {
            "verdict": "REFUTED",
            "code": "INVALID_SCHEMA",
            "reason": str(exc),
            **live_meta,
        }
    reach = detail["reachability"]

    verdict = "REACHABLE"
    code = "OK"
    reason = (
        f"CBOR stripped ({detail['raw_bytecode_len']}B -> {detail['cbor_stripped_bytecode_len']}B); "
        f"{reach['reachable_block_count']} reachable CFG blocks from PC=0"
    )

    if opcode:
        if reach["opcode_in_raw_bytes"] and not reach["opcode_in_executable_code"]:
            verdict = "REFUTED"
            code = "CBOR_METADATA_FALSE_POSITIVE"
            reason = f"Opcode {reach['target_opcode']} appears only in CBOR metadata or PUSH immediates, not executable code"
        elif not reach["opcode_reachable_from_pc0"]:
            verdict = "REFUTED"
            code = "DEAD_CODE_UNREACHABLE"
            reason = f"Opcode {reach['target_opcode']} is not reachable from PC=0"
        else:
            reason += f"; {reach['target_opcode']} reachable at PC(s) {reach['opcode_pcs'][:8]}"

    if verdict == "REACHABLE" and selector and not reach["selector_present_in_code"]:
        verdict = "REFUTED"
        code = "BOGUS_SELECTOR_OR_UNREACHED_TARGET"
        reason = f"Selector {selector} is not present in reachable executable bytecode"

    return {
        "verdict": verdict,
        "code": code,
        "reason": reason,
        "raw_bytecode_len": detail["raw_bytecode_len"],
        "cbor_stripped_bytecode_len": detail["cbor_stripped_bytecode_len"],
        "cbor_trailer_found": detail["cbor_trailer_found"],
        "reachability": reach,
        **live_meta,
    }


def audit_note(
    note_path: str | Path,
    *,
    live: bool = False,
    rpc_url: str | None = None,
    opcode: str | None = None,
    strict_breaks: bool = True,
) -> dict[str, Any]:
    """Audit a quick-slots-check note against schema/note.json, RATING.md, and HUNTING.md bar."""
    path = Path(note_path)
    val_mod, note_schema = _load_qsc_validator()

    try:
        data, body = parse_qsc_note(path)
    except Exception as exc:
        return {
            "path": str(path),
            "note_id": path.stem,
            "verdict": "REFUTED",
            "codes": ["INVALID_SCHEMA"],
            "schema_errors": [f"$: {exc}"],
            "mechanical_bar_violations": [],
            "live_checks": [],
        }

    schema_errors = val_mod.check(data, note_schema, "$") + val_mod.note_rules(data)
    codes: list[str] = []
    violations: list[str] = []

    if schema_errors:
        codes.append("INVALID_SCHEMA")

    effect = data.get("effect")
    evidence = data.get("evidence")
    reproduction = str(data.get("reproduction") or "").strip()
    layer = data.get("layer")
    note_class = str(data.get("class") or "")
    addresses = extract_addresses(data)
    pinned_block = extract_pinned_block(data, body)

    if effect == "BREAKS" and evidence == "UNVERIFIED":
        codes.append("INVALID_SCHEMA")
        violations.append("BREAKS claim carries UNVERIFIED evidence label (AGENTS.md rule 1)")

    if strict_breaks and effect == "BREAKS" and reproduction.lower() in ("", "none"):
        violations.append(
            "BREAKS note has reproduction=none; execution-backed verification requires a reproducible test or CandidateFinding"
        )

    if layer == "onchain" and addresses and pinned_block is None:
        codes.append("UNPINNED_BLOCK")
        violations.append(
            "Onchain note names contract address(es) without a pinned block number (RATING.md principle 3)"
        )

    live_checks: list[dict[str, Any]] = []
    if live and layer == "onchain":
        chain = str(data.get("chain") or "mainnet").strip().lower()
        if not addresses:
            violations.append("Live binding requested but note lists no 20-byte contract addresses")
        elif pinned_block is None:
            if "UNPINNED_BLOCK" not in codes:
                codes.append("UNPINNED_BLOCK")
        elif chain != "mainnet" and not rpc_url:
            codes.append("RPC_OR_ENV_UNAVAILABLE")
            violations.append(
                f"Live binding for non-mainnet chain {chain!r} requires an explicit --rpc-url"
            )
        else:
            check_opcode = opcode or CLASS_DEFAULT_OPCODES.get(note_class)
            any_opcode_reachable = False
            any_cbor_only = False
            any_non_empty_contract = False
            for addr in addresses:
                res = audit_bytecode(
                    addr,
                    opcode=check_opcode,
                    pinned_block=pinned_block,
                    rpc_url=rpc_url,
                )
                live_checks.append(res)
                if res["verdict"] == "INCONCLUSIVE":
                    codes.append("RPC_OR_ENV_UNAVAILABLE")
                    violations.append(f"Live binding RPC error for {addr}: {res['reason']}")
                elif res["code"] == "EMPTY_OR_MISMATCHED_CODEHASH":
                    codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
                    violations.append(f"Live binding failed for {addr}: {res['reason']}")
                elif res["code"] == "INVALID_SCHEMA":
                    codes.append("INVALID_SCHEMA")
                    violations.append(f"Live binding invalid input for {addr}: {res['reason']}")
                else:
                    any_non_empty_contract = True
                    if res["verdict"] == "REACHABLE":
                        any_opcode_reachable = True
                    elif res["code"] == "CBOR_METADATA_FALSE_POSITIVE":
                        any_cbor_only = True

            # Notes commonly list [proxy, implementation] (schema/note.json, notes/README.md):
            # every listed address must hold bytecode (checked above), and at least one listed
            # contract must reach `check_opcode` from PC=0.
            if (
                check_opcode
                and any_non_empty_contract
                and not any_opcode_reachable
                and "RPC_OR_ENV_UNAVAILABLE" not in codes
            ):
                if any_cbor_only:
                    codes.append("CBOR_METADATA_FALSE_POSITIVE")
                    violations.append(
                        f"None of {len(addresses)} contract(s) execute {check_opcode}; "
                        f"only CBOR metadata/non-executable bytes matched"
                    )
                else:
                    codes.append("DEAD_CODE_UNREACHABLE")
                    violations.append(
                        f"None of {len(addresses)} contract(s) reach {check_opcode} from PC=0"
                    )

    deduped_codes = list(dict.fromkeys(codes))
    if "RPC_OR_ENV_UNAVAILABLE" in deduped_codes:
        verdict = "INCONCLUSIVE"
    elif deduped_codes:
        verdict = "REFUTED"
    elif violations:
        verdict = "NEEDS_REPRO"
    else:
        verdict = "PASS"

    return {
        "path": str(path),
        "note_id": str(data.get("id") or path.stem),
        "title": data.get("title"),
        "layer": layer,
        "class": note_class,
        "effect": effect,
        "impact": data.get("impact"),
        "evidence": evidence,
        "reproduction": reproduction,
        "addresses": addresses,
        "pinned_block": pinned_block,
        "verdict": verdict,
        "codes": deduped_codes,
        "schema_errors": schema_errors,
        "mechanical_bar_violations": violations,
        "live_checks": live_checks,
    }


def note_to_candidate_finding(
    note_path: str | Path,
    *,
    eip: str = "EIP-8141",
    breakage_class: str = "ORIGIN_SEMANTICS",
    source: str | None = None,
    target_address: str | None = None,
    pinned_block: int | None = None,
    runtime_bytecode: str | None = None,
    fixture_contract: str | None = None,
    function_signature: str = "fallback()",
    selector: str | None = "0x",
    calldata: str = "0x",
    caller: str = "0x1111111111111111111111111111111111111111",
    origin: str = "0x1111111111111111111111111111111111111111",
) -> dict[str, Any]:
    """Convert a quick-slots-check note into a CandidateFinding JSON ready for `refuter verify`."""
    if eip not in EIP_BREAKAGE_CLASSES or breakage_class not in EIP_BREAKAGE_CLASSES[eip]:
        raise ValueError(f"Unsupported EIP/breakage_class pair: {eip} / {breakage_class}")

    data, body = parse_qsc_note(note_path)
    addresses = extract_addresses(data)
    resolved_addr = normalize_address(target_address) if target_address else (addresses[0] if addresses else None)
    resolved_block = pinned_block if pinned_block is not None else extract_pinned_block(data, body)

    resolved_source = source
    if resolved_source is None:
        if runtime_bytecode:
            resolved_source = "local_bytecode"
        elif fixture_contract:
            resolved_source = "solidity_fixture"
        else:
            resolved_source = "mainnet"

    raw_impact = str(data.get("impact") or "MEDIUM").upper()
    impact_map = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NONE": "INFO"}
    claimed_impact = impact_map.get(raw_impact, "MEDIUM")

    raw_effect = str(data.get("effect") or "BREAKS").upper()
    claimed_effect = raw_effect if raw_effect in ("BREAKS", "DRIFTS", "BENIGN") else "BREAKS"

    target_obj: dict[str, Any] = {
        "source": resolved_source,
        "chain_id": 1,
        "address": resolved_addr or "0x0000000000000000000000000000000000001000",
        "pinned_block": resolved_block if resolved_source == "mainnet" else (resolved_block or 0),
        "pinned_block_hash": None,
        "runtime_bytecode": runtime_bytecode,
        "expected_code_hash": None,
    }
    if fixture_contract:
        target_obj["fixture_contract"] = fixture_contract

    finding: dict[str, Any] = {
        "schema_version": "1.0.0",
        "finding_id": str(data.get("id") or Path(note_path).stem),
        "title": str(data.get("title") or Path(note_path).stem),
        "eip": eip,
        "breakage_class": breakage_class,
        "claimed_effect": claimed_effect,
        "claimed_impact": claimed_impact,
        "claimed_axes": str(data.get("impact_axes") or "I2 T2 R1 recovery=owner"),
        "target": target_obj,
        "call_spec": {
            "function_signature": function_signature,
            "selector": selector,
            "calldata": calldata,
            "caller": normalize_address(caller),
            "origin": normalize_address(origin),
            "value_wei": "0",
            "gas_limit": 500_000,
            "tx_gas_price_wei": "20000000000",
            "setup_state_overrides": {},
            "setup_calls": [],
        },
        "eip_config": {
            "mode": None,
            "frame_caller": None,
            "adopt_source_bytecode": None,
            "adopt_source_address": None,
            "cpsb": None,
            "gas_stipend": None,
        },
        "expected_divergence": {
            "kind": "REVERT_ON_EIP",
            "baseline_expect_success": True,
            "eip_expect_success": False,
            "expected_revert_selector_or_reason": None,
            "expected_opcode_hit": None,
        },
        "provenance": {
            "submitted_by": "quick-slots-check-bridge",
            "source_repo": "barnabemonnot/quick-slots-check",
            "submitted_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    }
    ok, errs, codes = validate_candidate_finding(finding)
    if not ok:
        raise ValueError(f"Generated CandidateFinding failed L0 validation ({codes}): {errs}")
    return finding


def _find_forge_binary() -> str | None:
    found = shutil.which("forge")
    if found:
        return found
    fallback = Path.home() / ".foundry" / "bin" / "forge"
    return str(fallback) if fallback.is_file() else None


def _to_eip55(addr: str) -> str:
    """Compute EIP-55 checksummed address using pure-Python Keccak-256."""
    body = addr[2:].lower()
    digest = keccak256_hex(body.encode("ascii"))[2:]
    chars = [
        ch.upper() if ch in "abcdef" and int(digest[i], 16) >= 8 else ch
        for i, ch in enumerate(body)
    ]
    return "0x" + "".join(chars)


def _checksum_address_literals(sol_text: str) -> str:
    return _ADDRESS_RE.sub(lambda m: _to_eip55(m.group(0)), sol_text)


def _compile_solidity_file(sol_path: Path) -> dict[str, str]:
    """Compile a standalone .sol file in an isolated temp directory and return {ContractName: deployedBytecode}."""
    forge_bin = _find_forge_binary()
    if not forge_bin:
        raise RuntimeError("Foundry `forge` binary not found in PATH or $HOME/.foundry/bin/forge")

    source_text = sol_path.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="qsc-sol-audit-") as tmpdir:
        tmp = Path(tmpdir)
        src_dir = tmp / "src"
        src_dir.mkdir()
        target_sol = src_dir / sol_path.name
        target_sol.write_text(source_text, encoding="utf-8")
        (tmp / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\nout = "out"\ncache_path = "cache"\n'
            'auto_detect_solc = true\noptimizer = true\noptimizer_runs = 200\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [forge_bin, "build"],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0 and "Error (9429)" in (proc.stderr + proc.stdout):
            # Retry temp copy with EIP-55 checksummed address literals (never mutating original file)
            target_sol.write_text(_checksum_address_literals(source_text), encoding="utf-8")
            proc = subprocess.run(
                [forge_bin, "build"],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"forge build failed on {sol_path}: {proc.stderr.strip()}")

        out_dir = tmp / "out" / sol_path.name
        bytecodes: dict[str, str] = {}
        if out_dir.is_dir():
            for artifact in sorted(out_dir.glob("*.json")):
                payload = json.loads(artifact.read_text(encoding="utf-8"))
                obj = payload.get("deployedBytecode", {}).get("object", "")
                if isinstance(obj, str) and obj.startswith("0x") and len(obj) > 2:
                    bytecodes[artifact.stem] = obj.lower()
        return bytecodes


def _map_lines_to_contracts(sol_text: str) -> dict[int, str]:
    """Best-effort mapping of 1-indexed source lines to enclosing Solidity contract name."""
    line_to_contract: dict[int, str] = {}
    current: str | None = None
    brace_depth = 0
    for lineno, line in enumerate(sol_text.splitlines(), start=1):
        m = _CONTRACT_DEF_RE.match(line)
        if m and brace_depth == 0:
            current = m.group(1)
        if current:
            line_to_contract[lineno] = current
        brace_depth += line.count("{") - line.count("}")
        if brace_depth <= 0:
            brace_depth = 0
            if "}" in line:
                current = None
    return line_to_contract


def _pushed_address_reachable(raw_bytecode: str, addr_hex_40: str) -> bool:
    """Return True iff a 20-byte address literal is pushed inside CBOR-stripped PC=0-reachable bytecode."""
    from refuter.replay.reachability import build_cfg, compute_reachable_blocks

    raw = hex_to_bytes(raw_bytecode)
    stripped, _ = strip_cbor_metadata(raw)
    instructions = disassemble(stripped)
    blocks, _ = build_cfg(instructions)
    reachable_starts = compute_reachable_blocks(blocks)
    target_int = int(addr_hex_40, 16)
    for start_pc in reachable_starts:
        for ins in blocks[start_pc].instructions:
            if 0x60 <= ins.opcode <= 0x7F and ins.immediate_int == target_int:
                return True
    return False


def audit_scan_leads(
    paths: list[str | Path],
    *,
    compile_solidity: bool = True,
) -> dict[str, Any]:
    """Run check/scan.py on paths and cross-verify Solidity leads against CBOR-stripped CFG reachability."""
    scanner = _load_qsc_scanner()
    raw_hits = list(scanner.scan_paths([str(p) for p in paths]))

    compiled_cache: dict[Path, dict[str, str] | None] = {}
    line_map_cache: dict[Path, dict[int, str]] = {}
    compile_errors: dict[str, str] = {}

    audited_hits: list[dict[str, Any]] = []
    counts = {
        "total_leads": len(raw_hits),
        "reachable_in_bytecode": 0,
        "refuted_dead_or_omitted": 0,
        "static_lead_only": 0,
    }

    for file_path, hit in raw_hits:
        fpath = Path(file_path).resolve()
        entry: dict[str, Any] = {
            "file": str(file_path),
            **hit,
            "contract": None,
            "reachability_status": "STATIC_LEAD_ONLY",
            "reachability_detail": None,
        }

        if fpath.suffix == ".sol" and compile_solidity:
            if fpath not in line_map_cache:
                line_map_cache[fpath] = _map_lines_to_contracts(
                    fpath.read_text(encoding="utf-8", errors="replace")
                )
            contract_name = line_map_cache[fpath].get(hit["line"])
            entry["contract"] = contract_name

            if fpath not in compiled_cache:
                try:
                    compiled_cache[fpath] = _compile_solidity_file(fpath)
                except Exception as exc:
                    compiled_cache[fpath] = None
                    compile_errors[str(file_path)] = str(exc)

            bytecodes = compiled_cache[fpath]
            witness = SCAN_RULE_WITNESSES.get(hit["rule"])
            req_sub = witness.get("requires_code_substr") if witness else None
            if req_sub and req_sub.lower() not in hit["code"].lower():
                witness = None
            if bytecodes and contract_name and contract_name in bytecodes and witness:
                bc = bytecodes[contract_name]
                if witness["kind"] == "opcode":
                    det = analyze_bytecode_detailed(bc, target_opcode=witness["value"])
                    reach = det["reachability"]
                    if reach["opcode_reachable_from_pc0"]:
                        entry["reachability_status"] = "REACHABLE_IN_BYTECODE"
                        entry["reachability_detail"] = {
                            "opcode": reach["target_opcode"],
                            "opcode_pcs": reach["opcode_pcs"],
                            "reachable_block_count": reach["reachable_block_count"],
                            "cbor_stripped_bytecode_len": det["cbor_stripped_bytecode_len"],
                        }
                    else:
                        entry["reachability_status"] = "REFUTED_DEAD_OR_OMITTED"
                        entry["reachability_detail"] = {
                            "opcode": reach["target_opcode"],
                            "reason": "Expected opcode absent or unreachable from PC=0 in CBOR-stripped runtime bytecode",
                        }
                elif witness["kind"] == "address_literal":
                    if _pushed_address_reachable(bc, witness["value"]):
                        entry["reachability_status"] = "REACHABLE_IN_BYTECODE"
                        entry["reachability_detail"] = {"address_literal": "0x" + witness["value"]}
                    else:
                        entry["reachability_status"] = "REFUTED_DEAD_OR_OMITTED"
                        entry["reachability_detail"] = {
                            "address_literal": "0x" + witness["value"],
                            "reason": "System contract address constant is omitted/unreachable in CBOR-stripped runtime bytecode",
                        }
                elif witness["kind"] == "address_literal_any":
                    candidates = witness["value"].split(",")
                    matched = [a for a in candidates if _pushed_address_reachable(bc, a)]
                    if matched:
                        entry["reachability_status"] = "REACHABLE_IN_BYTECODE"
                        entry["reachability_detail"] = {"address_literals": ["0x" + m for m in matched]}
                    else:
                        entry["reachability_status"] = "REFUTED_DEAD_OR_OMITTED"
                        entry["reachability_detail"] = {
                            "address_literals": ["0x" + c for c in candidates],
                            "reason": "System contract address constant is omitted/unreachable in CBOR-stripped runtime bytecode",
                        }

        status = entry["reachability_status"]
        if status == "REACHABLE_IN_BYTECODE":
            counts["reachable_in_bytecode"] += 1
        elif status == "REFUTED_DEAD_OR_OMITTED":
            counts["refuted_dead_or_omitted"] += 1
        else:
            counts["static_lead_only"] += 1
        audited_hits.append(entry)

    return {
        "summary": counts,
        "compile_errors": compile_errors,
        "hits": audited_hits,
    }
