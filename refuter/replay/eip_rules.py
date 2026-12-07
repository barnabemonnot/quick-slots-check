"""Concrete EIP-8141, EIP-8298, and EIP-8037 rule encoders, trace analyzers, and divergence oracles.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

from typing import Any

from .reachability import hex_to_bytes

EIP8141_ENTRY_POINT = "0x00000000000000000000000000000000000000aa"
EIP8141_MAX_VERIFY_GAS = 100_000

EIP8037_DEFAULT_CPSB = 1530
EIP8037_STATE_BYTES_PER_STORAGE_SET = 64
EIP8037_STATE_BYTES_PER_NEW_ACCOUNT = 120
EIP8037_PRE_EIP_STORAGE_SET_GAS = 20_000
EIP8037_PRE_EIP_NEW_ACCOUNT_GAS = 25_000
EIP8037_PRE_EIP_CODE_DEPOSIT_PER_BYTE = 200
EIP8037_TX_MAX_GAS_LIMIT = 16_777_216

ZERO_WORD = "0x" + "00" * 32

SUPPORTED_EIPS = {"EIP-8141", "EIP-8298", "EIP-8037"}

BREAKAGE_CLASSES_BY_EIP: dict[str, set[str]] = {
    "EIP-8141": {
        "ORIGIN_SEMANTICS",
        "VERIFY_STATICCALL",
        "VERIFY_GAS_CAP",
        "GASPRICE_LOWER_BOUND",
    },
    "EIP-8298": {
        "EXTCODEHASH_MUTATION",
        "DEFERRED_CODEHASH_READ",
        "EOA_KEY_RETIREMENT_EIP3607",
        "ETH_RECEIVE_HOOK_BREAK",
    },
    "EIP-8037": {
        "STATE_CREATION_OOG",
        "GASLEFT_UNDERFLOW_REFILL",
        "INNER_OOG_OUTER_RESERVOIR",
    },
}

DEFAULT_TARGET_OPCODE: dict[str, str | None] = {
    "ORIGIN_SEMANTICS": "ORIGIN",
    "VERIFY_STATICCALL": "SSTORE",
    "VERIFY_GAS_CAP": "SSTORE",
    "GASPRICE_LOWER_BOUND": "GASPRICE",
    "EXTCODEHASH_MUTATION": "EXTCODEHASH",
    "DEFERRED_CODEHASH_READ": "EXTCODEHASH",
    "EOA_KEY_RETIREMENT_EIP3607": None,
    "ETH_RECEIVE_HOOK_BREAK": "CALL",
    "STATE_CREATION_OOG": "SSTORE",
    "GASLEFT_UNDERFLOW_REFILL": "GAS",
    "INNER_OOG_OUTER_RESERVOIR": "SSTORE",
}

EIP_RELEVANT_OPCODES: set[str] = {
    "ORIGIN",
    "GASPRICE",
    "EXTCODEHASH",
    "EXTCODESIZE",
    "EXTCODECOPY",
    "GAS",
    "SSTORE",
    "SLOAD",
    "STATICCALL",
    "CALL",
    "DELEGATECALL",
    "CREATE",
    "CREATE2",
    "SELFDESTRUCT",
    "SETCODEFROM",
}


def resolve_target_opcode(candidate: dict[str, Any]) -> str | None:
    expected = candidate.get("expected_divergence") or {}
    explicit = expected.get("expected_opcode_hit")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().upper()
    breakage = candidate.get("breakage_class", "")
    return DEFAULT_TARGET_OPCODE.get(breakage)


def decode_revert_reason(return_data_hex: str) -> str | None:
    """Decode Solidity Error(string), Panic(uint256), or custom error selector from revert returndata."""
    if not return_data_hex or return_data_hex in ("0x", "0X"):
        return None
    raw = hex_to_bytes(return_data_hex)
    if len(raw) < 4:
        return f"0x{raw.hex()}"

    selector = raw[:4].hex()
    # Error(string) = 0x08c379a0
    if selector == "08c379a0" and len(raw) >= 68:
        try:
            str_offset = int.from_bytes(raw[4:36], "big")
            len_start = 4 + str_offset
            str_len = int.from_bytes(raw[len_start : len_start + 32], "big")
            msg_bytes = raw[len_start + 32 : len_start + 32 + str_len]
            return msg_bytes.decode("utf-8", errors="replace")
        except Exception:
            return f"Error(0x{raw[4:].hex()})"

    # Panic(uint256) = 0x4e487b71
    if selector == "4e487b71" and len(raw) >= 36:
        code = int.from_bytes(raw[4:36], "big")
        return f"Panic(0x{code:02x})"

    return f"CustomError(0x{selector})"


def compute_eip8037_surcharge(state_creation_ops: dict[str, int], cpsb: int | None = None) -> int:
    """Compute exact EIP-8037 additional gas surcharge relative to pre-EIP-8037 gas schedule."""
    eff_cpsb = int(cpsb) if cpsb and int(cpsb) > 0 else EIP8037_DEFAULT_CPSB
    storage_delta = max(0, EIP8037_STATE_BYTES_PER_STORAGE_SET * eff_cpsb - EIP8037_PRE_EIP_STORAGE_SET_GAS)
    account_delta = max(0, EIP8037_STATE_BYTES_PER_NEW_ACCOUNT * eff_cpsb - EIP8037_PRE_EIP_NEW_ACCOUNT_GAS)
    code_delta = max(0, eff_cpsb - EIP8037_PRE_EIP_CODE_DEPOSIT_PER_BYTE)

    return (
        state_creation_ops.get("sstore_zero_to_nonzero", 0) * storage_delta
        + state_creation_ops.get("new_accounts_created", 0) * account_delta
        + state_creation_ops.get("code_deposit_bytes", 0) * code_delta
    )


def compute_eip8037_refill(transient_clears: int, cpsb: int | None = None) -> int:
    eff_cpsb = int(cpsb) if cpsb and int(cpsb) > 0 else EIP8037_DEFAULT_CPSB
    return max(0, transient_clears) * (EIP8037_STATE_BYTES_PER_STORAGE_SET * eff_cpsb)


def classify_divergence(
    baseline_run: dict[str, Any],
    eip_run: dict[str, Any],
    *,
    eip: str,
    breakage_class: str,
) -> dict[str, Any]:
    """Compare real Baseline vs Post-EIP runs and emit canonical `divergence_observed`."""
    b_ok = bool(baseline_run["success"])
    e_ok = bool(eip_run["success"])

    if b_ok and not e_ok:
        if breakage_class == "GASLEFT_UNDERFLOW_REFILL" and eip_run.get("revert_reason") == "Panic(0x11)":
            kind = "GASLEFT_UNDERFLOW"
        else:
            kind = "REVERT_ON_EIP"
        reason = eip_run.get("revert_reason") or eip_run.get("status")
        return {
            "diverged": True,
            "kind": kind,
            "summary": (
                f"Baseline succeeded (gas={baseline_run['gas_used']}); "
                f"{eip} ({breakage_class}) failed with status={eip_run['status']} reason={reason!r}"
            ),
        }

    if not b_ok and e_ok:
        return {
            "diverged": True,
            "kind": "SUCCEED_ON_EIP",
            "summary": (
                f"Baseline failed (status={baseline_run['status']}, reason={baseline_run.get('revert_reason')!r}); "
                f"{eip} ({breakage_class}) succeeded (gas={eip_run['gas_used']})"
            ),
        }

    if baseline_run["state_diff_hash"] != eip_run["state_diff_hash"]:
        return {
            "diverged": True,
            "kind": "STATE_DIFF_DIVERGENCE",
            "summary": (
                f"Both runs returned success={b_ok}, but state_diff_hash diverged under {eip} ({breakage_class}): "
                f"{baseline_run['state_diff_hash'][:14]}.. != {eip_run['state_diff_hash'][:14]}.."
            ),
        }

    if baseline_run["return_data"] != eip_run["return_data"]:
        return {
            "diverged": True,
            "kind": "RETURN_DATA_DIVERGENCE",
            "summary": (
                f"Both runs returned success={b_ok}, but return_data diverged under {eip} ({breakage_class}): "
                f"{baseline_run['return_data'][:18]} != {eip_run['return_data'][:18]}"
            ),
        }

    return {
        "diverged": False,
        "kind": None,
        "summary": (
            f"No behavioral divergence between Baseline and {eip} ({breakage_class}): "
            f"both ended with status={baseline_run['status']} and identical state_diff_hash & return_data"
        ),
    }
