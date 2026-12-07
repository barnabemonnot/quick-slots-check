"""Adversarial counterexample checks enforcing Section 5 threat model invariants.

Every check follows a strict fail-closed posture: any ambiguity, missing field,
mock signature, tampered hash, dead code, unreached target, missing divergence,
nondeterminism, or failed mutant control produces a concrete refutation code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from refuter.verifier.schema_validator import (
    HEX_HASH_RE,
    HEX_SELECTOR_RE,
    normalize_hex,
)

# keccak256("") — EOA / empty-account code hash
EMPTY_CODE_HASH = (
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)
ZERO_HASH = "0x" + ("00" * 32)
PANIC_ARITHMETIC_RETURN_DATA = "0x4e487b71" + ("00" * 31) + "11"
MIN_TX_INTRINSIC_GAS = 21_000

REAL_EVM_BACKENDS = frozenset({"foundry", "nevm"})
APPROVED_ENGINE_BINARIES: dict[str, frozenset[str]] = {
    "foundry": frozenset({"anvil", "forge", "cast"}),
    "nevm": frozenset({"nevm", "libnevm", "libnevm.so", "libnevm.dylib", "nevm.dll"}),
}
MOCK_TOKENS = (
    "mock",
    "fake",
    "stub",
    "dummy",
    "dry-run",
    "dryrun",
    "noop",
    "simulated",
    "synthetic-backend",
)
VERSION_DIGIT_RE = re.compile(r"\d+\.\d+")

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def keccak256_hex(data: bytes) -> str:
    """Pure-Python Ethereum Keccak-256 returning 0x-prefixed 64-char lowercase hex."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        for rc in _KECCAK_RC:
            c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK64) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    r = _KECCAK_ROT[x][y]
                    v = state[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & _MASK64 if r else v
            for x in range(5):
                for y in range(5):
                    state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & _MASK64) & b[(x + 2) % 5][y])
            state[0][0] ^= rc

    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return "0x" + out.hex()


def compute_calldata_sha256(calldata: str) -> str:
    """Compute canonical 0x-prefixed sha256 over decoded calldata bytes."""
    raw = bytes.fromhex(calldata[2:]) if calldata.startswith(("0x", "0X")) else bytes.fromhex(calldata)
    return "0x" + hashlib.sha256(raw).hexdigest()

ALL_REFUTATION_CODES = frozenset(
    {
        "INVALID_SCHEMA",
        "UNPINNED_BLOCK",
        "MOCKED_OR_NON_EVM_BACKEND",
        "EMPTY_OR_MISMATCHED_CODEHASH",
        "CBOR_METADATA_FALSE_POSITIVE",
        "DEAD_CODE_UNREACHABLE",
        "BOGUS_SELECTOR_OR_UNREACHED_TARGET",
        "EIP_SURFACE_NOT_EXECUTED",
        "NO_DIVERGENCE_BEFORE_AFTER_TOGGLE",
        "DIVERGENCE_MISMATCHES_CLAIM",
        "NONDETERMINISTIC_REPLAY",
        "MUTANT_CONTROL_FAILED",
        "PROOF_HASH_TAMPERED",
        "RPC_OR_ENV_UNAVAILABLE",
    }
)


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single adversarial verification check."""

    passed: bool
    codes: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


def compute_proof_hash(proof: dict[str, Any]) -> str:
    """Compute canonical sha256 proof_hash over all ReplayProof fields except proof_hash."""
    body = {k: v for k, v in proof.items() if k != "proof_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(canonical).hexdigest()


def _is_valid_nonzero_hash(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(HEX_HASH_RE.match(value))
        and value.lower() != ZERO_HASH
    )


def _contains_mock_keyword(value: str) -> bool:
    lowered = value.lower()
    return any(tok in lowered for tok in MOCK_TOKENS)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_proof_hash_integrity(proof: dict[str, Any]) -> CheckResult:
    """Verify ReplayProof cryptographic proof_hash has not been tampered with or forged."""
    claimed = proof.get("proof_hash")
    if not isinstance(claimed, str) or not HEX_HASH_RE.match(claimed):
        return CheckResult(
            passed=False,
            codes=["PROOF_HASH_TAMPERED"],
            reasons=[f"Missing or malformed proof_hash: {claimed!r}"],
            details={"claimed_proof_hash": claimed},
        )
    expected = compute_proof_hash(proof)
    if not hmac.compare_digest(claimed.lower(), expected.lower()):
        return CheckResult(
            passed=False,
            codes=["PROOF_HASH_TAMPERED"],
            reasons=[
                f"proof_hash mismatch: claimed {claimed}, recomputed {expected}"
            ],
            details={
                "claimed_proof_hash": claimed,
                "computed_proof_hash": expected,
            },
        )
    return CheckResult(passed=True, reasons=["Canonical sha256 proof_hash verified"])


def check_proof_candidate_binding(
    candidate: dict[str, Any], proof: dict[str, Any]
) -> CheckResult:
    """Ensure a valid proof for Finding A cannot be replayed to pass Finding B."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    if proof.get("finding_id") != candidate.get("finding_id"):
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append(
            f"Proof finding_id {proof.get('finding_id')!r} != candidate finding_id {candidate.get('finding_id')!r}"
        )
        details["proof_finding_id"] = proof.get("finding_id")
        details["candidate_finding_id"] = candidate.get("finding_id")

    if proof.get("eip") != candidate.get("eip"):
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append(
            f"Proof eip {proof.get('eip')!r} != candidate eip {candidate.get('eip')!r}"
        )
        details["proof_eip"] = proof.get("eip")
        details["candidate_eip"] = candidate.get("eip")

    if proof.get("breakage_class") != candidate.get("breakage_class"):
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append(
            f"Proof breakage_class {proof.get('breakage_class')!r} != candidate breakage_class {candidate.get('breakage_class')!r}"
        )
        details["proof_breakage_class"] = proof.get("breakage_class")
        details["candidate_breakage_class"] = candidate.get("breakage_class")

    call_spec = candidate.get("call_spec") or {}
    call_binding = proof.get("call_binding")
    if not isinstance(call_binding, dict):
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append("Proof missing required call_binding for cross-finding swap protection")
        details["call_binding"] = call_binding
    else:
        cand_sel = normalize_hex(call_spec.get("selector"))
        proof_sel = normalize_hex(call_binding.get("selector"))
        if proof_sel != cand_sel:
            codes.append("PROOF_HASH_TAMPERED")
            reasons.append(
                f"Proof call_binding.selector {proof_sel!r} != candidate call_spec.selector {cand_sel!r}"
            )
            details["proof_selector"] = proof_sel
            details["candidate_selector"] = cand_sel

        cand_calldata = call_spec.get("calldata")
        if isinstance(cand_calldata, str):
            try:
                expected_cd_hash = compute_calldata_sha256(cand_calldata)
            except ValueError:
                expected_cd_hash = None
            proof_cd_hash = normalize_hex(call_binding.get("calldata_sha256"))
            if expected_cd_hash is None or proof_cd_hash != expected_cd_hash:
                codes.append("PROOF_HASH_TAMPERED")
                reasons.append(
                    f"Proof call_binding.calldata_sha256 {proof_cd_hash!r} != candidate calldata sha256 {expected_cd_hash!r}"
                )
                details["proof_calldata_sha256"] = proof_cd_hash
                details["candidate_calldata_sha256"] = expected_cd_hash

        for addr_field in ("caller", "origin"):
            cand_a = normalize_hex(call_spec.get(addr_field))
            proof_a = normalize_hex(call_binding.get(addr_field))
            if proof_a != cand_a:
                codes.append("PROOF_HASH_TAMPERED")
                reasons.append(
                    f"Proof call_binding.{addr_field} {proof_a!r} != candidate call_spec.{addr_field} {cand_a!r}"
                )
                details[f"proof_{addr_field}"] = proof_a
                details[f"candidate_{addr_field}"] = cand_a

        target_for_fix = candidate.get("target") or {}
        if target_for_fix.get("source") == "solidity_fixture" and "fixture_contract" in call_binding:
            cand_fix = target_for_fix.get("fixture_contract") or target_for_fix.get("contract_name")
            if call_binding.get("fixture_contract") is not None and call_binding.get("fixture_contract") != cand_fix:
                codes.append("PROOF_HASH_TAMPERED")
                reasons.append(
                    f"Proof call_binding.fixture_contract {call_binding.get('fixture_contract')!r} != candidate {cand_fix!r}"
                )
                details["proof_fixture_contract"] = call_binding.get("fixture_contract")
                details["candidate_fixture_contract"] = cand_fix

    target = candidate.get("target") or {}
    live = proof.get("live_binding") or {}

    if live.get("source") != target.get("source"):
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append(
            f"Proof live_binding.source {live.get('source')!r} != candidate target.source {target.get('source')!r}"
        )
        details["proof_source"] = live.get("source")
        details["candidate_source"] = target.get("source")

    # Enforce target.address match for ALL sources whenever candidate specifies address
    cand_addr = normalize_hex(target.get("address"))
    proof_addr = normalize_hex(live.get("target_address"))
    if cand_addr and proof_addr != cand_addr:
        codes.append("PROOF_HASH_TAMPERED")
        reasons.append(
            f"Proof target_address {proof_addr!r} != candidate target.address {cand_addr!r}"
        )
        details["proof_target_address"] = proof_addr
        details["candidate_target_address"] = cand_addr

    # For local_bytecode, cryptographically bind runtime_bytecode keccak256 to proof onchain_code_hash
    if target.get("source") == "local_bytecode":
        runtime_bc = target.get("runtime_bytecode")
        if isinstance(runtime_bc, str) and runtime_bc.startswith(("0x", "0X")):
            try:
                expected_local_codehash = keccak256_hex(bytes.fromhex(runtime_bc[2:]))
            except ValueError:
                expected_local_codehash = None
            proof_codehash = normalize_hex(live.get("onchain_code_hash"))
            if expected_local_codehash is None or proof_codehash != expected_local_codehash:
                codes.append("PROOF_HASH_TAMPERED")
                reasons.append(
                    f"Proof onchain_code_hash {proof_codehash!r} != keccak256(candidate.target.runtime_bytecode) {expected_local_codehash!r}"
                )
                details["proof_onchain_code_hash"] = proof_codehash
                details["candidate_runtime_bytecode_keccak256"] = expected_local_codehash

    if target.get("source") == "mainnet":
        cand_block = target.get("pinned_block")
        proof_block = live.get("pinned_block")
        if not _is_int(proof_block) or proof_block <= 0:
            codes.append("UNPINNED_BLOCK")
            reasons.append(
                f"Proof live_binding.pinned_block must be > 0 for mainnet, got {proof_block!r}"
            )
            details["proof_pinned_block"] = proof_block
        elif proof_block != cand_block:
            codes.append("PROOF_HASH_TAMPERED")
            reasons.append(
                f"Proof pinned_block {proof_block} != candidate pinned_block {cand_block}"
            )
            details["proof_pinned_block"] = proof_block
            details["candidate_pinned_block"] = cand_block

        cand_bhash = normalize_hex(target.get("pinned_block_hash"))
        proof_bhash = normalize_hex(live.get("pinned_block_hash"))
        if cand_bhash and proof_bhash and cand_bhash != proof_bhash:
            codes.append("PROOF_HASH_TAMPERED")
            reasons.append(
                f"Proof pinned_block_hash {proof_bhash} != candidate pinned_block_hash {cand_bhash}"
            )
            details["proof_pinned_block_hash"] = proof_bhash
            details["candidate_pinned_block_hash"] = cand_bhash

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(passed=True, reasons=["Proof cryptographically bound to candidate"])


def check_live_binding_and_codehash(
    candidate: dict[str, Any], proof: dict[str, Any]
) -> CheckResult:
    """Verify non-empty bytecode, expected codehash match, and valid CBOR lengths."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    target = candidate.get("target") or {}
    live = proof.get("live_binding") or {}
    eip_config = candidate.get("eip_config") or {}
    bclass = candidate.get("breakage_class")

    onchain_hash = normalize_hex(live.get("onchain_code_hash"))
    raw_len = live.get("raw_bytecode_len")
    stripped_len = live.get("cbor_stripped_bytecode_len")

    # EOA code-adoption edge case for EIP-8298 only when an adopt source is supplied
    allow_eoa_baseline = bclass in {
        "EOA_KEY_RETIREMENT_EIP3607",
        "ETH_RECEIVE_HOOK_BREAK",
    } and bool(
        eip_config.get("adopt_source_bytecode")
        or eip_config.get("adopt_source_address")
        or eip_config.get("adopt_source_fixture")
    )

    if not _is_valid_nonzero_hash(onchain_hash):
        codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
        reasons.append(f"Invalid or zero onchain_code_hash: {onchain_hash!r}")
        details["onchain_code_hash"] = onchain_hash
    elif onchain_hash == EMPTY_CODE_HASH and not allow_eoa_baseline:
        codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
        reasons.append(
            "Target address has EMPTY_CODE_HASH (EOA or selfdestructed account)"
        )
        details["onchain_code_hash"] = onchain_hash

    expected_hash = normalize_hex(target.get("expected_code_hash"))
    if expected_hash and onchain_hash and expected_hash != onchain_hash:
        codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
        reasons.append(
            f"onchain_code_hash {onchain_hash} != expected_code_hash {expected_hash}"
        )
        details["expected_code_hash"] = expected_hash
        details["onchain_code_hash"] = onchain_hash

    if not allow_eoa_baseline:
        if not _is_int(raw_len) or raw_len <= 0:
            codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
            reasons.append(f"raw_bytecode_len must be > 0, got {raw_len!r}")
            details["raw_bytecode_len"] = raw_len
        if not _is_int(stripped_len) or stripped_len <= 0:
            codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
            reasons.append(
                f"cbor_stripped_bytecode_len must be > 0, got {stripped_len!r}"
            )
            details["cbor_stripped_bytecode_len"] = stripped_len
        if _is_int(raw_len) and _is_int(stripped_len) and stripped_len > raw_len:
            codes.append("EMPTY_OR_MISMATCHED_CODEHASH")
            reasons.append(
                f"cbor_stripped_bytecode_len ({stripped_len}) > raw_bytecode_len ({raw_len})"
            )

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"Live codehash {onchain_hash[:12]}... verified ({stripped_len}B post-CBOR)"
        ],
    )


def check_cbor_and_reachability(
    candidate: dict[str, Any], proof: dict[str, Any]
) -> CheckResult:
    """Catch CBOR metadata false positives, dead/unreachable opcodes, and bogus selectors."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    reach = proof.get("reachability") or {}
    call_spec = candidate.get("call_spec") or {}
    expected_div = candidate.get("expected_divergence") or {}
    bclass = candidate.get("breakage_class")

    if reach.get("cbor_metadata_stripped") is not True:
        codes.append("CBOR_METADATA_FALSE_POSITIVE")
        reasons.append(
            "CBOR metadata stripping was not executed (cbor_metadata_stripped != true)"
        )
        details["cbor_metadata_stripped"] = reach.get("cbor_metadata_stripped")

    target_opcode = reach.get("target_opcode") or expected_div.get("expected_opcode_hit")
    in_raw = reach.get("opcode_in_raw_bytes")
    in_exec = reach.get("opcode_in_executable_code")
    reachable_pc0 = reach.get("opcode_reachable_from_pc0")
    opcode_pcs = reach.get("opcode_pcs")
    block_count = reach.get("reachable_block_count")
    dead_suspected = reach.get("dead_code_suspected")

    if in_raw is True and in_exec is False:
        codes.append("CBOR_METADATA_FALSE_POSITIVE")
        reasons.append(
            f"Opcode {target_opcode!r} appears only in CBOR metadata / non-executable bytes (0 executable occurrences)"
        )
        details["target_opcode"] = target_opcode
        details["opcode_in_raw_bytes"] = True
        details["opcode_in_executable_code"] = False
    elif target_opcode:
        if in_exec is not True:
            codes.append("DEAD_CODE_UNREACHABLE")
            reasons.append(
                f"Target opcode {target_opcode!r} not present in executable bytecode"
            )
            details["target_opcode"] = target_opcode
            details["opcode_in_executable_code"] = in_exec
        elif (
            reachable_pc0 is not True
            or dead_suspected is True
            or not isinstance(opcode_pcs, list)
            or len(opcode_pcs) == 0
            or not _is_int(block_count)
            or block_count <= 0
        ):
            codes.append("DEAD_CODE_UNREACHABLE")
            reasons.append(
                f"Target opcode {target_opcode!r} is unreachable from PC=0 or flagged as dead code "
                f"(reachable={reachable_pc0}, dead_code_suspected={dead_suspected}, pcs={opcode_pcs})"
            )
            details["target_opcode"] = target_opcode
            details["opcode_reachable_from_pc0"] = reachable_pc0
            details["dead_code_suspected"] = dead_suspected
            details["opcode_pcs"] = opcode_pcs
            details["reachable_block_count"] = block_count

    selector = call_spec.get("selector")
    requires_selector = (
        isinstance(selector, str)
        and bool(HEX_SELECTOR_RE.match(selector))
        and bclass != "ETH_RECEIVE_HOOK_BREAK"
    )
    if requires_selector and reach.get("selector_present_in_code") is not True:
        codes.append("BOGUS_SELECTOR_OR_UNREACHED_TARGET")
        reasons.append(
            f"Call selector {selector} not present in target executable bytecode"
        )
        details["selector"] = selector
        details["selector_present_in_code"] = reach.get("selector_present_in_code")

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"CBOR stripped; opcode {target_opcode or 'N/A'} reachable across {block_count} CFG blocks"
        ],
    )


def check_real_evm_backend(proof: dict[str, Any]) -> CheckResult:
    """Reject mocked, fake, dry-run, or zero-trace execution backends."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    backend = proof.get("backend")
    if not isinstance(backend, dict):
        return CheckResult(
            passed=False,
            codes=["MOCKED_OR_NON_EVM_BACKEND"],
            reasons=["Missing backend metadata object in ReplayProof"],
        )

    name = backend.get("name")
    engine_binary = backend.get("engine_binary")
    engine_version = backend.get("engine_version")
    hardfork = backend.get("hardfork")
    is_real_evm = backend.get("is_real_evm")
    command_argv = backend.get("command_argv")

    if name not in REAL_EVM_BACKENDS:
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(
            f"Backend {name!r} is not an approved real EVM backend ({sorted(REAL_EVM_BACKENDS)})"
        )
        details["backend_name"] = name

    if is_real_evm is not True:
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(f"backend.is_real_evm must be true, got {is_real_evm!r}")
        details["is_real_evm"] = is_real_evm

    if (
        not isinstance(engine_binary, str)
        or not engine_binary.strip()
        or _contains_mock_keyword(engine_binary)
    ):
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(f"Suspicious or empty engine_binary: {engine_binary!r}")
        details["engine_binary"] = engine_binary
    elif name in APPROVED_ENGINE_BINARIES:
        bin_name = Path(engine_binary.strip()).name.lower()
        if bin_name not in APPROVED_ENGINE_BINARIES[name]:
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"engine_binary {engine_binary!r} is not an approved binary for backend {name!r} "
                f"(allowed: {sorted(APPROVED_ENGINE_BINARIES[name])})"
            )
            details["engine_binary"] = engine_binary

    if (
        not isinstance(engine_version, str)
        or not engine_version.strip()
        or _contains_mock_keyword(engine_version)
        or VERSION_DIGIT_RE.search(engine_version) is None
    ):
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(
            f"Missing, fake, or non-versioned engine_version: {engine_version!r}"
        )
        details["engine_version"] = engine_version

    if (
        not isinstance(hardfork, str)
        or not hardfork.strip()
        or _contains_mock_keyword(hardfork)
    ):
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(f"Missing or mocked backend.hardfork: {hardfork!r}")
        details["hardfork"] = hardfork

    if (
        not isinstance(command_argv, list)
        or len(command_argv) == 0
        or not all(isinstance(arg, str) and arg.strip() for arg in command_argv)
        or any(_contains_mock_keyword(arg) for arg in command_argv)
    ):
        codes.append("MOCKED_OR_NON_EVM_BACKEND")
        reasons.append(
            "backend.command_argv must be a non-empty list of non-mocked strings"
        )
        details["command_argv"] = command_argv

    for lane_name in ("baseline_run", "eip_run"):
        run = proof.get(lane_name)
        if not isinstance(run, dict):
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(f"Missing {lane_name} execution witness")
            continue

        steps = run.get("trace_step_count")
        if not _is_int(steps) or steps <= 0:
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"{lane_name}.trace_step_count must be > 0 for real EVM execution, got {steps!r}"
            )
            details[f"{lane_name}_trace_step_count"] = steps

        gas_used = run.get("gas_used")
        if not _is_int(gas_used) or gas_used < MIN_TX_INTRINSIC_GAS:
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"{lane_name}.gas_used ({gas_used!r}) < minimum intrinsic tx gas ({MIN_TX_INTRINSIC_GAS})"
            )
            details[f"{lane_name}_gas_used"] = gas_used

        if not _is_valid_nonzero_hash(run.get("trace_digest")):
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"{lane_name}.trace_digest is missing or all-zero: {run.get('trace_digest')!r}"
            )
            details[f"{lane_name}_trace_digest"] = run.get("trace_digest")

        if not _is_valid_nonzero_hash(run.get("state_diff_hash")):
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"{lane_name}.state_diff_hash is missing or all-zero: {run.get('state_diff_hash')!r}"
            )
            details[f"{lane_name}_state_diff_hash"] = run.get("state_diff_hash")

        run_success = run.get("success")
        run_status = run.get("status")
        if (run_success is True and run_status != "SUCCESS") or (
            run_success is False and run_status == "SUCCESS"
        ):
            codes.append("MOCKED_OR_NON_EVM_BACKEND")
            reasons.append(
                f"{lane_name} inconsistent success={run_success!r} vs status={run_status!r}"
            )
            details[f"{lane_name}_status_consistency"] = {
                "success": run_success,
                "status": run_status,
            }

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"Real EVM backend {name} ({engine_version}) verified with non-zero trace steps and gas >= 21000"
        ],
    )


def is_valid_eip3607_early_rejection(breakage_class: Any, run: dict[str, Any]) -> bool:
    """Return True iff `run` is a strict EIP-3607 origin-gate pre-target rejection.

    Applies ONLY to `EOA_KEY_RETIREMENT_EIP3607` on `eip_run`. Strictly fail-closed:
    requires `success=False`, `trace_step_count > 0`, `"eip-3607"` in `revert_reason`,
    and `"EXTCODESIZE"` in `trace_hit_eip_opcodes`.
    """
    if breakage_class != "EOA_KEY_RETIREMENT_EIP3607":
        return False
    if not isinstance(run, dict) or run.get("success") is not False:
        return False
    steps = run.get("trace_step_count")
    if not _is_int(steps) or steps <= 0:
        return False
    reason = run.get("revert_reason")
    if not isinstance(reason, str) or "eip-3607" not in reason.lower():
        return False
    hits = run.get("trace_hit_eip_opcodes")
    if not isinstance(hits, list):
        return False
    normalized_hits = {
        op.strip().upper() for op in hits if isinstance(op, str) and op.strip()
    }
    return "EXTCODESIZE" in normalized_hits


def check_live_trace_execution(
    candidate: dict[str, Any], proof: dict[str, Any]
) -> CheckResult:
    """Verify both lanes reached target, matched selector, and executed EIP surface opcodes."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    call_spec = candidate.get("call_spec") or {}
    expected_div = candidate.get("expected_divergence") or {}
    reach = proof.get("reachability") or {}
    bclass = candidate.get("breakage_class")

    selector = call_spec.get("selector")
    requires_selector = (
        isinstance(selector, str)
        and bool(HEX_SELECTOR_RE.match(selector))
        and bclass != "ETH_RECEIVE_HOOK_BREAK"
    )

    combined_hits: set[str] = set()
    for lane_name in ("baseline_run", "eip_run"):
        run = proof.get(lane_name) or {}
        early_3607_reject = (
            lane_name == "eip_run"
            and is_valid_eip3607_early_rejection(bclass, run)
        )
        if run.get("trace_reached_target") is not True and not early_3607_reject:
            codes.append("BOGUS_SELECTOR_OR_UNREACHED_TARGET")
            reasons.append(f"{lane_name} did not reach target contract")
            details[f"{lane_name}_reached_target"] = run.get("trace_reached_target")

        if (
            requires_selector
            and run.get("trace_matched_selector") is not True
            and not early_3607_reject
        ):
            codes.append("BOGUS_SELECTOR_OR_UNREACHED_TARGET")
            reasons.append(
                f"{lane_name} did not match selector {selector} in live EVM trace"
            )
            details[f"{lane_name}_matched_selector"] = run.get("trace_matched_selector")

        hits = run.get("trace_hit_eip_opcodes")
        if isinstance(hits, list):
            for op in hits:
                if isinstance(op, str) and op.strip():
                    combined_hits.add(op.strip().upper())

    expected_op = expected_div.get("expected_opcode_hit") or reach.get("target_opcode")
    if isinstance(expected_op, str) and expected_op.strip():
        expected_op_norm = expected_op.strip().upper()
        if expected_op_norm not in combined_hits:
            codes.append("EIP_SURFACE_NOT_EXECUTED")
            reasons.append(
                f"Expected EIP surface opcode {expected_op_norm!r} never executed in live EVM trace "
                f"(observed hits: {sorted(combined_hits)})"
            )
            details["expected_opcode_hit"] = expected_op_norm
            details["observed_eip_opcodes"] = sorted(combined_hits)
    elif not combined_hits:
        codes.append("EIP_SURFACE_NOT_EXECUTED")
        reasons.append("No EIP surface opcodes were executed in either live EVM trace")
        details["observed_eip_opcodes"] = []

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"Target & selector reached; live trace executed EIP opcodes {sorted(combined_hits)}"
        ],
    )


def _has_underflow_panic_signature(run: dict[str, Any]) -> bool:
    """Check whether a reverted run shows exact Solidity Panic(0x11) / arithmetic underflow."""
    ret = (run.get("return_data") or "").lower()
    reason = (run.get("revert_reason") or "").lower()
    if ret == PANIC_ARITHMETIC_RETURN_DATA:
        return True
    if any(
        token in reason
        for token in (
            "panic(0x11)",
            "panic(17)",
            "arithmetic underflow",
            "arithmetic overflow",
            "underflow",
        )
    ):
        return True
    return False


def check_differential_divergence(
    candidate: dict[str, Any], proof: dict[str, Any]
) -> CheckResult:
    """Independently verify baseline_run != eip_run and exact match to expected_divergence."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    base = proof.get("baseline_run") or {}
    eip = proof.get("eip_run") or {}
    div_obs = proof.get("divergence_observed") or {}
    exp = candidate.get("expected_divergence") or {}

    base_success = base.get("success")
    eip_success = eip.get("success")
    base_status = base.get("status")
    eip_status = eip.get("status")
    base_state = normalize_hex(base.get("state_diff_hash"))
    eip_state = normalize_hex(eip.get("state_diff_hash"))
    base_ret = normalize_hex(base.get("return_data"))
    eip_ret = normalize_hex(eip.get("return_data"))
    base_trace = normalize_hex(base.get("trace_digest"))
    eip_trace = normalize_hex(eip.get("trace_digest"))

    # Independently recompute behavioral divergence (never blindly trust div_obs.diverged)
    status_diverged = (base_success != eip_success) or (base_status != eip_status)
    state_diverged = base_state != eip_state
    return_diverged = base_ret != eip_ret
    trace_diverged = bool(base_trace and eip_trace and base_trace != eip_trace)
    actually_diverged = (status_diverged or state_diverged or return_diverged) and trace_diverged

    if div_obs.get("diverged") is not True or not actually_diverged:
        codes.append("NO_DIVERGENCE_BEFORE_AFTER_TOGGLE")
        reasons.append(
            f"No differential divergence between baseline (success={base_success}, status={base_status}) "
            f"and post-EIP (success={eip_success}, status={eip_status}, trace_diverged={trace_diverged}); "
            f"proof.divergence_observed.diverged={div_obs.get('diverged')!r}"
        )
        details.update(
            {
                "baseline_success": base_success,
                "baseline_status": base_status,
                "eip_success": eip_success,
                "eip_status": eip_status,
                "state_diverged": state_diverged,
                "return_diverged": return_diverged,
                "trace_diverged": trace_diverged,
                "claimed_diverged": div_obs.get("diverged"),
            }
        )
        return CheckResult(passed=False, codes=codes, reasons=reasons, details=details)

    # Check consistency between expected_divergence and observed execution
    exp_kind = exp.get("kind")
    obs_kind = div_obs.get("kind")

    if obs_kind != exp_kind:
        codes.append("DIVERGENCE_MISMATCHES_CLAIM")
        reasons.append(
            f"Observed divergence kind {obs_kind!r} != claimed expected_divergence.kind {exp_kind!r}"
        )
        details["observed_kind"] = obs_kind
        details["expected_kind"] = exp_kind

    if base_success != exp.get("baseline_expect_success"):
        codes.append("DIVERGENCE_MISMATCHES_CLAIM")
        reasons.append(
            f"baseline_run.success ({base_success}) != baseline_expect_success ({exp.get('baseline_expect_success')})"
        )
        details["baseline_success"] = base_success
        details["baseline_expect_success"] = exp.get("baseline_expect_success")

    if eip_success != exp.get("eip_expect_success"):
        codes.append("DIVERGENCE_MISMATCHES_CLAIM")
        reasons.append(
            f"eip_run.success ({eip_success}) != eip_expect_success ({exp.get('eip_expect_success')})"
        )
        details["eip_success"] = eip_success
        details["eip_expect_success"] = exp.get("eip_expect_success")

    # Concrete kind-specific assertions
    if exp_kind == "REVERT_ON_EIP":
        if not (base_success is True and eip_success is False):
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                f"REVERT_ON_EIP requires baseline success=true and eip success=false "
                f"(got baseline={base_success}, eip={eip_success})"
            )
    elif exp_kind == "SUCCEED_ON_EIP":
        if not (base_success is False and eip_success is True):
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                f"SUCCEED_ON_EIP requires baseline success=false and eip success=true "
                f"(got baseline={base_success}, eip={eip_success})"
            )
    elif exp_kind == "STATE_DIFF_DIVERGENCE":
        if not state_diverged:
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                "STATE_DIFF_DIVERGENCE claimed but baseline and post-EIP state_diff_hash are identical"
            )
    elif exp_kind == "RETURN_DATA_DIVERGENCE":
        if not return_diverged:
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                "RETURN_DATA_DIVERGENCE claimed but baseline and post-EIP return_data are identical"
            )
    elif exp_kind == "GASLEFT_UNDERFLOW":
        if not (
            base_success is True
            and eip_success is False
            and _has_underflow_panic_signature(eip)
        ):
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                "GASLEFT_UNDERFLOW requires baseline success=true and post-EIP Panic(0x11)/underflow revert"
            )
            details["eip_revert_reason"] = eip.get("revert_reason")
            details["eip_return_data"] = eip.get("return_data")

    expected_revert = exp.get("expected_revert_selector_or_reason")
    if isinstance(expected_revert, str) and expected_revert.strip():
        needle = expected_revert.strip().lower()
        target_run = base if exp_kind == "SUCCEED_ON_EIP" else eip
        haystack_reason = (target_run.get("revert_reason") or "").lower()
        haystack_ret = (target_run.get("return_data") or "").lower()
        if needle not in haystack_reason and needle not in haystack_ret:
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                f"Expected revert selector/reason {expected_revert!r} not found in "
                f"revert_reason={target_run.get('revert_reason')!r} or return_data={target_run.get('return_data')!r}"
            )
            details["expected_revert_selector_or_reason"] = expected_revert
            details["observed_revert_reason"] = target_run.get("revert_reason")

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"Differential divergence confirmed ({obs_kind}): baseline={base_status} != post-EIP={eip_status}"
        ],
    )


def check_determinism_and_mutant(proof: dict[str, Any]) -> CheckResult:
    """Verify 2x byte-identical replay determinism and baseline-matching mutant control."""
    codes: list[str] = []
    reasons: list[str] = []
    details: dict[str, Any] = {}

    det = proof.get("determinism_check") or {}
    mut = proof.get("mutant_control") or {}
    base = proof.get("baseline_run") or {}
    eip = proof.get("eip_run") or {}

    repeat_runs = det.get("repeat_runs")
    base_ident = det.get("baseline_identical")
    eip_ident = det.get("eip_identical")
    base_digests = det.get("baseline_digests")
    eip_digests = det.get("eip_digests")
    base_trace = normalize_hex(base.get("trace_digest"))
    eip_trace = normalize_hex(eip.get("trace_digest"))

    det_failed = False
    min_digests = repeat_runs if _is_int(repeat_runs) and repeat_runs >= 2 else 2
    if not _is_int(repeat_runs) or repeat_runs < 2:
        det_failed = True
        reasons.append(f"determinism_check.repeat_runs must be >= 2, got {repeat_runs!r}")
    if base_ident is not True or eip_ident is not True:
        det_failed = True
        reasons.append(
            f"Nondeterministic replay: baseline_identical={base_ident!r}, eip_identical={eip_ident!r}"
        )
    if (
        not isinstance(base_digests, list)
        or len(base_digests) < min_digests
        or not all(_is_valid_nonzero_hash(d) for d in base_digests)
        or len({d.lower() for d in base_digests}) != 1
    ):
        det_failed = True
        reasons.append(
            f"baseline_digests must contain >={min_digests} identical valid hashes, got {base_digests!r}"
        )
    elif base_trace and base_digests[0].lower() != base_trace:
        det_failed = True
        reasons.append(
            f"baseline_digests[0] ({base_digests[0]}) != baseline_run.trace_digest ({base_trace})"
        )

    if (
        not isinstance(eip_digests, list)
        or len(eip_digests) < min_digests
        or not all(_is_valid_nonzero_hash(d) for d in eip_digests)
        or len({d.lower() for d in eip_digests}) != 1
    ):
        det_failed = True
        reasons.append(
            f"eip_digests must contain >={min_digests} identical valid hashes, got {eip_digests!r}"
        )
    elif eip_trace and eip_digests[0].lower() != eip_trace:
        det_failed = True
        reasons.append(
            f"eip_digests[0] ({eip_digests[0]}) != eip_run.trace_digest ({eip_trace})"
        )

    if det_failed:
        codes.append("NONDETERMINISTIC_REPLAY")
        details["determinism_check"] = det

    # Mutant control: disabling EIP toggle MUST restore baseline behavior & digest
    mut_failed = False
    if mut.get("executed") is not True:
        mut_failed = True
        reasons.append("mutant_control.executed is not true")
    if mut.get("control_matches_baseline") is not True:
        mut_failed = True
        reasons.append("mutant_control.control_matches_baseline is not true")
    ctrl_digest = normalize_hex(mut.get("control_trace_digest"))
    if not _is_valid_nonzero_hash(ctrl_digest):
        mut_failed = True
        reasons.append(
            f"mutant_control.control_trace_digest invalid or missing: {ctrl_digest!r}"
        )
    elif base_trace and ctrl_digest != base_trace:
        mut_failed = True
        reasons.append(
            f"mutant_control.control_trace_digest ({ctrl_digest}) != baseline_run.trace_digest ({base_trace})"
        )

    if mut_failed:
        codes.append("MUTANT_CONTROL_FAILED")
        details["mutant_control"] = mut

    if codes:
        return CheckResult(
            passed=False, codes=_dedupe(codes), reasons=reasons, details=details
        )
    return CheckResult(
        passed=True,
        reasons=[
            f"{repeat_runs}x replay digests byte-identical; mutant control matched baseline digest"
        ],
    )


def check_l5_mainnet_or_cross_backend(
    candidate: dict[str, Any],
    proof: dict[str, Any],
    secondary_proof: dict[str, Any] | None = None,
) -> tuple[str, list[str], list[str], dict[str, Any]]:
    """Evaluate L5: pinned mainnet fork verification OR cross-backend consensus.

    Returns (status, codes, reasons, details) where status is PASS | FAIL | SKIPPED.
    Mainnet targets MUST PASS L5; synthetic/local targets PASS if cross-backend
    verified, otherwise SKIPPED (leaving L0-L4 PASS eligible for SURVIVES).
    """
    target = candidate.get("target") or {}
    live = proof.get("live_binding") or {}
    source = target.get("source")

    if source == "mainnet":
        codes: list[str] = []
        reasons: list[str] = []
        details: dict[str, Any] = {}

        pinned_block = live.get("pinned_block")
        pinned_bhash = live.get("pinned_block_hash")
        rpc_url = live.get("rpc_url")

        if not _is_int(pinned_block) or pinned_block <= 0:
            codes.append("UNPINNED_BLOCK")
            reasons.append(f"L5 mainnet requires pinned_block > 0, got {pinned_block!r}")
        if not _is_valid_nonzero_hash(pinned_bhash):
            codes.append("UNPINNED_BLOCK")
            reasons.append(
                f"L5 mainnet requires non-zero pinned_block_hash, got {pinned_bhash!r}"
            )
        if not isinstance(rpc_url, str) or not rpc_url.strip():
            codes.append("RPC_OR_ENV_UNAVAILABLE")
            reasons.append("L5 mainnet requires non-empty rpc_url provenance")

        if codes:
            details["live_binding"] = live
            return ("FAIL", _dedupe(codes), reasons, details)

        msg = (
            f"Live mainnet fork at pinned block {pinned_block} "
            f"({str(pinned_bhash)[:12]}...) verified via {rpc_url}"
        )
        if secondary_proof is not None:
            sec_ok, sec_codes, sec_reasons = _check_cross_backend_agreement(
                candidate, proof, secondary_proof
            )
            if not sec_ok:
                return (
                    "FAIL",
                    sec_codes or ["DIVERGENCE_MISMATCHES_CLAIM"],
                    sec_reasons,
                    {"cross_backend_mismatch": sec_reasons},
                )
            msg += f" + cross-backend agreement with {secondary_proof.get('backend', {}).get('name')}"
        return ("PASS", [], [msg], {})

    # Non-mainnet (local_bytecode or solidity_fixture)
    if secondary_proof is not None:
        sec_ok, sec_codes, sec_reasons = _check_cross_backend_agreement(
            candidate, proof, secondary_proof
        )
        if not sec_ok:
            return (
                "FAIL",
                sec_codes or ["DIVERGENCE_MISMATCHES_CLAIM"],
                sec_reasons,
                {"cross_backend_mismatch": sec_reasons},
            )
        sec_name = secondary_proof.get("backend", {}).get("name")
        return (
            "PASS",
            [],
            [f"Cross-backend agreement verified with {sec_name}"],
            {},
        )

    return (
        "SKIPPED",
        [],
        [
            f"Non-mainnet target ({source}); L0-L4 verified on real EVM, L5 cross-backend optional"
        ],
        {},
    )


def _check_cross_backend_agreement(
    candidate: dict[str, Any], primary: dict[str, Any], secondary: dict[str, Any]
) -> tuple[bool, list[str], list[str]]:
    """Verify two distinct real EVM backends agree on differential outcome for the same candidate."""
    codes: list[str] = []
    reasons: list[str] = []
    if not isinstance(secondary, dict):
        return (
            False,
            ["PROOF_HASH_TAMPERED"],
            [f"Secondary ReplayProof must be a JSON object, got {type(secondary).__name__}"],
        )

    hash_check = check_proof_hash_integrity(secondary)
    if not hash_check.passed:
        codes.extend(hash_check.codes)
        reasons.extend(hash_check.reasons)

    binding_check = check_proof_candidate_binding(candidate, secondary)
    if not binding_check.passed:
        codes.extend(binding_check.codes)
        reasons.extend(binding_check.reasons)

    backend_check = check_real_evm_backend(secondary)
    if not backend_check.passed:
        codes.extend(backend_check.codes)
        reasons.extend(backend_check.reasons)

    det_check = check_determinism_and_mutant(secondary)
    if not det_check.passed:
        codes.extend(det_check.codes)
        reasons.extend(det_check.reasons)

    p_name = (primary.get("backend") or {}).get("name")
    s_name = (secondary.get("backend") or {}).get("name")
    if p_name == s_name:
        codes.append("DIVERGENCE_MISMATCHES_CLAIM")
        reasons.append(
            f"Cross-backend L5 requires distinct backends, both used {p_name!r}"
        )

    p_div = primary.get("divergence_observed") or {}
    s_div = secondary.get("divergence_observed") or {}
    if p_div.get("diverged") != s_div.get("diverged") or p_div.get("kind") != s_div.get(
        "kind"
    ):
        codes.append("DIVERGENCE_MISMATCHES_CLAIM")
        reasons.append(
            f"Cross-backend divergence mismatch: {p_name}={p_div} vs {s_name}={s_div}"
        )

    for lane in ("baseline_run", "eip_run"):
        p_run = primary.get(lane) or {}
        s_run = secondary.get(lane) or {}
        if p_run.get("success") != s_run.get("success") or p_run.get("status") != s_run.get(
            "status"
        ):
            codes.append("DIVERGENCE_MISMATCHES_CLAIM")
            reasons.append(
                f"Cross-backend {lane} outcome mismatch: {p_name} "
                f"(success={p_run.get('success')}, status={p_run.get('status')}) vs {s_name} "
                f"(success={s_run.get('success')}, status={s_run.get('status')})"
            )

    return (len(reasons) == 0, _dedupe(codes), reasons)


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
