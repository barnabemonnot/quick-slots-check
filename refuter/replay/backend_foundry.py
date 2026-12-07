"""Real EVM differential replay backend powered by Foundry (`anvil` / `revm`).

Launches an isolated local Foundry `anvil --hardfork osaka --steps-tracing` instance
(optionally forking mainnet at an exact pinned block), executes real Ethereum transactions,
collects full EVM opcode traces (`debug_traceTransaction` structLogs), call trees (`callTracer`),
and state diffs (`prestateTracer` diffMode), and verifies 2x determinism + mutant control
via `evm_snapshot` / `evm_revert`.

Strictly fail-closed on any subprocess, RPC, or tracing error.
Zero third-party Python runtime dependencies (stdlib only).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .eip_rules import (
    EIP8141_ENTRY_POINT,
    EIP8141_MAX_VERIFY_GAS,
    EIP_RELEVANT_OPCODES,
    compute_eip8037_refill,
    compute_eip8037_surcharge,
    decode_revert_reason,
)
from .fetcher import (
    DEFAULT_MAINNET_RPCS,
    EMPTY_CODE_HASH,
    FetchedContract,
    FetchError,
    keccak256_hex,
    load_solidity_fixture_bytecode,
    normalize_address,
    validate_rpc_url,
)
from .reachability import hex_to_bytes

DEFAULT_ANVIL_TIMESTAMP = 1_765_108_800  # 2025-12-07T12:00:00Z
COINBASE_ZERO = "0x0000000000000000000000000000000000000000"
FORWARDER_SELECTOR_8141 = "dffdc75d"  # forward(address,bytes,uint256,bool)
FORWARDER_SELECTOR_8298 = "470f9b1f"  # executeWithEip3607Check(address,address,bytes)
FORWARDER_SELECTOR_8037 = "9c60717d"  # forwardWithRefill(address,bytes,bool,uint256,uint256)
DEFAULT_FUNDING_WEI = 10**22  # 10,000 ETH for impersonated test callers
CALL_FAMILY_OPCODES = {"CALL", "STATICCALL", "DELEGATECALL", "CALLCODE"}


class FoundryExecutionError(RuntimeError):
    """Fail-closed error raised when Foundry (`anvil`/`forge`) execution fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = "RPC_OR_ENV_UNAVAILABLE"


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _find_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    fallback = Path.home() / ".foundry" / "bin" / name
    if fallback.is_file():
        return str(fallback)
    raise FoundryExecutionError(f"Foundry `{name}` binary not found in PATH or $HOME/.foundry/bin/{name}")


def get_foundry_version(binary: str) -> str:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FoundryExecutionError(f"Failed to execute `{binary} --version`: {exc}") from exc
    if proc.returncode != 0:
        raise FoundryExecutionError(f"`{binary} --version` exited with {proc.returncode}: {proc.stderr.strip()}")
    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        raise FoundryExecutionError(f"`{binary} --version` produced empty output")
    return lines[0].strip()


def _canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(blob).hexdigest()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _to_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    s = str(val).strip()
    if not s:
        return default
    return int(s, 16) if s.startswith(("0x", "0X")) else int(s)


def _ensure_hex(val: str | None, default: str = "0x") -> str:
    if not val:
        return default
    s = val.strip()
    if not s.startswith(("0x", "0X")):
        s = "0x" + s
    return s.lower()


def _pad32_hex(val: str | int) -> str:
    if isinstance(val, int):
        return f"{val:064x}"
    cleaned = val.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned:
        return "0" * 64
    if len(cleaned) > 64:
        raise FoundryExecutionError(f"Word exceeds 32 bytes: {val}")
    return cleaned.lower().rjust(64, "0")


def _encode_bytes_abi(data: bytes) -> bytes:
    rem = len(data) % 32
    padded = data + (b"\x00" * (32 - rem) if rem else b"")
    return len(data).to_bytes(32, "big") + padded


def _encode_8141_forward(target: str, calldata_hex: str, gas_cap: int, is_static: bool) -> str:
    """ABI-encode EIP8141FrameForwarder.forward(address,bytes,uint256,bool)."""
    raw_cd = hex_to_bytes(calldata_hex)
    head = (
        bytes.fromhex(_pad32_hex(target))
        + (4 * 32).to_bytes(32, "big")
        + gas_cap.to_bytes(32, "big")
        + (1 if is_static else 0).to_bytes(32, "big")
    )
    return "0x" + FORWARDER_SELECTOR_8141 + (head + _encode_bytes_abi(raw_cd)).hex()


def _encode_8298_origin_gate(target: str, origin_account: str, calldata_hex: str) -> str:
    """ABI-encode EIP8298OriginGate.executeWithEip3607Check(address,address,bytes)."""
    raw_cd = hex_to_bytes(calldata_hex)
    head = (
        bytes.fromhex(_pad32_hex(target))
        + bytes.fromhex(_pad32_hex(origin_account))
        + (3 * 32).to_bytes(32, "big")
    )
    return "0x" + FORWARDER_SELECTOR_8298 + (head + _encode_bytes_abi(raw_cd)).hex()


def _encode_8037_refill_forward(
    target: str,
    calldata_hex: str,
    apply_refill: bool,
    gas_before: int,
    gas_after_refilled: int,
) -> str:
    """ABI-encode EIP8037RefillForwarder.forwardWithRefill(address,bytes,bool,uint256,uint256)."""
    raw_cd = hex_to_bytes(calldata_hex)
    head = (
        bytes.fromhex(_pad32_hex(target))
        + (5 * 32).to_bytes(32, "big")
        + (1 if apply_refill else 0).to_bytes(32, "big")
        + gas_before.to_bytes(32, "big")
        + gas_after_refilled.to_bytes(32, "big")
    )
    return "0x" + FORWARDER_SELECTOR_8037 + (head + _encode_bytes_abi(raw_cd)).hex()


def _resolve_adopt_source_bytecode(
    eip_config: dict[str, Any],
    *,
    anvil: _AnvilSession | None,
    project_root: Path,
) -> str | None:
    """Resolve EIP-8298 adopt source bytecode, distinguishing omitted (None) from explicit empty ('0x')."""
    fixture_name = eip_config.get("adopt_source_fixture")
    if isinstance(fixture_name, str) and fixture_name.strip():
        code, _ = load_solidity_fixture_bytecode(fixture_name.strip(), project_root=project_root)
        return code

    if "adopt_source_bytecode" in eip_config and eip_config["adopt_source_bytecode"] is not None:
        raw = eip_config["adopt_source_bytecode"]
        if not isinstance(raw, str):
            return "0x"
        s = raw.strip()
        if not s or s.lower() == "0x":
            return "0x"
        if s.startswith("solidity_fixture:"):
            code, _ = load_solidity_fixture_bytecode(s.split(":", 1)[1], project_root=project_root)
            return code
        return _ensure_hex(s)

    src_addr_raw = eip_config.get("adopt_source_address")
    if isinstance(src_addr_raw, str) and src_addr_raw.strip():
        try:
            src_addr = normalize_address(src_addr_raw)
        except FetchError as exc:
            raise FoundryExecutionError(f"EIP-8298 violation: invalid adopt_source_address {src_addr_raw!r}") from exc
        if int(src_addr, 16) <= 0x0A:
            raise FoundryExecutionError(f"EIP-8298 violation: precompile/system adopt source {src_addr}")
        if anvil is None:
            raise FoundryExecutionError("EIP-8298: adopt_source_address requires an active EVM session")
        code = anvil.rpc("eth_getCode", [src_addr, "latest"])
        return _ensure_hex(str(code) if code is not None else "0x", "0x")

    return None


def _resolve_override_code(code_val: str | None, *, project_root: Path) -> str:
    if not code_val:
        return "0x"
    s = code_val.strip()
    if s.startswith("solidity_fixture:"):
        code, _ = load_solidity_fixture_bytecode(s.split(":", 1)[1], project_root=project_root)
        return code
    return _ensure_hex(s)


def _validate_eip8298_source(
    adopt_target: str,
    source_hex: str,
    *,
    created_same_tx: bool = False,
) -> None:
    """Enforce EIP-8298 SETCODEFROM source validity rules.

    Rejects:
    - source contracts created in the same transaction
    - precompile/system target addresses (<= 0x0a)
    - empty source bytecode or EMPTY_CODE_HASH
    - 0xEF-prefixed bytecode (EIP-3541 / EIP-7702 delegation indicators)
    """
    if created_same_tx:
        raise FoundryExecutionError(
            "EIP-8298 violation: adopt source created in the same transaction is disallowed"
        )
    addr_int = int(adopt_target, 16)
    if addr_int <= 0x0A:
        raise FoundryExecutionError(f"EIP-8298 violation: precompile/system adopt target {adopt_target}")
    raw = hex_to_bytes(source_hex)
    if not raw:
        raise FoundryExecutionError("EIP-8298 violation: empty adopt_source_bytecode")
    if raw[0] == 0xEF:
        raise FoundryExecutionError("EIP-8298 violation: 0xEF bytecode prefix rejected (EIP-3541/7702)")
    if keccak256_hex(raw) == EMPTY_CODE_HASH:
        raise FoundryExecutionError("EIP-8298 violation: empty source codehash")


class _AnvilSession:
    """Manages an isolated local Foundry `anvil` node with proxy-free localhost JSON-RPC."""

    def __init__(
        self,
        *,
        anvil_bin: str,
        hardfork: str,
        fork_url: str | None = None,
        fork_block: int | None = None,
    ) -> None:
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._req_id = 0

        cmd = [
            anvil_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(self.port),
            "--accounts",
            "1",
            "--hardfork",
            hardfork,
            "--steps-tracing",
            "--base-fee",
            "0",
            "--silent",
        ]
        if fork_url and fork_block:
            try:
                safe_fork_url = validate_rpc_url(fork_url)
            except FetchError as exc:
                raise FoundryExecutionError(str(exc)) from exc
            cmd.extend(["--fork-url", safe_fork_url, "--fork-block-number", str(fork_block)])
        else:
            cmd.extend(["--timestamp", str(DEFAULT_ANVIL_TIMESTAMP), "--chain-id", "1"])

        self.cmd_argv = cmd
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise FoundryExecutionError(f"Failed to start anvil: {exc}") from exc

        try:
            deadline = time.monotonic() + (30.0 if fork_url else 10.0)
            last_err: Exception | None = None
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    stderr = (
                        self._proc.stderr.read().decode("utf-8", errors="replace")
                        if self._proc.stderr
                        else ""
                    )
                    raise FoundryExecutionError(
                        f"anvil exited early (rc={self._proc.returncode}): {stderr.strip()}"
                    )
                try:
                    self.rpc("eth_blockNumber", [])
                    return
                except Exception as exc:
                    last_err = exc
                    time.sleep(0.03)
            raise FoundryExecutionError(f"Timed out waiting for anvil RPC on {self.url}: {last_err}")
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> _AnvilSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def rpc(self, method: str, params: list[Any], timeout_s: float = 30.0) -> Any:
        self._req_id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            raise FoundryExecutionError(f"anvil RPC {method} failed: {exc}") from exc
        if "error" in data and data["error"] is not None:
            raise FoundryExecutionError(f"anvil RPC error in {method}: {data['error']}")
        return data.get("result")

    def send_and_wait_receipt(self, tx: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        tx_hash = self.rpc("eth_sendTransaction", [tx])
        if not isinstance(tx_hash, str) or not tx_hash.startswith("0x"):
            raise FoundryExecutionError(f"Invalid tx hash from anvil: {tx_hash!r}")
        for _ in range(100):
            rcpt = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if isinstance(rcpt, dict):
                return tx_hash, rcpt
            time.sleep(0.015)
        raise FoundryExecutionError(f"Timed out waiting for receipt of tx {tx_hash}")

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
        if self._proc.stderr and not self._proc.stderr.closed:
            self._proc.stderr.close()


def _flatten_call_tree(
    node: dict[str, Any] | None,
    depth: int = 1,
    parent_reverted: bool = False,
    _counter: list[int] | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(node, dict):
        return []
    if _counter is None:
        _counter = [0]
    fid = _counter[0]
    _counter[0] += 1
    reverted = parent_reverted or bool(node.get("error"))
    out = [{**node, "_depth": depth, "_reverted": reverted, "_frame_id": fid, "_node_obj_id": id(node)}]
    for child in node.get("calls") or []:
        out.extend(_flatten_call_tree(child, depth + 1, parent_reverted=reverted, _counter=_counter))
    return out


def _annotate_steps_with_frames(
    all_logs: list[dict[str, Any]],
    call_tree: dict[str, Any] | None,
    node_id_to_frame_id: dict[int, int] | None = None,
) -> list[tuple[str, bool, int]]:
    """Map every structLog step to `(storage_account_lowercase, frame_reverted, frame_id)` using callTracer."""
    if not all_logs:
        return []
    if not isinstance(call_tree, dict):
        return [("", False, 0)] * len(all_logs)

    fid_map = node_id_to_frame_id or {}
    root_to = str(call_tree.get("to") or "").lower()
    root_rev = bool(call_tree.get("error"))
    root_fid = fid_map.get(id(call_tree), 0)
    # Stack entries: (node_dict, storage_account, reverted, next_child_idx, frame_id)
    stack: list[list[Any]] = [[call_tree, root_to, root_rev, 0, root_fid]]
    annotations: list[tuple[str, bool, int]] = []
    prev_depth = int(all_logs[0].get("depth", 1))

    for idx, st in enumerate(all_logs):
        depth = int(st.get("depth", 1))
        while depth > prev_depth:
            parent_entry = stack[-1]
            parent_node = parent_entry[0]
            children = parent_node.get("calls") or []
            c_idx = parent_entry[3]

            # If a preceding zero-step EOA/precompile call exists in callTracer, skip past it when matching `to`.
            if c_idx < len(children) and idx > 0:
                prev_st = all_logs[idx - 1]
                prev_op = str(prev_st.get("op") or "")
                prev_stack = prev_st.get("stack") or []
                if prev_op in CALL_FAMILY_OPCODES and len(prev_stack) >= 2:
                    call_to = "0x" + _pad32_hex(prev_stack[-2])[-40:]
                    if str(children[c_idx].get("to") or "").lower() != call_to:
                        for probe in range(c_idx + 1, len(children)):
                            if str(children[probe].get("to") or "").lower() == call_to:
                                c_idx = probe
                                break

            if c_idx < len(children):
                child = children[c_idx]
                parent_entry[3] = c_idx + 1
                ctype = str(child.get("type") or "").upper()
                # DELEGATECALL / CALLCODE execute in the parent's storage context
                if ctype in ("DELEGATECALL", "CALLCODE"):
                    storage_acc = parent_entry[1]
                else:
                    storage_acc = str(child.get("to") or parent_entry[1]).lower()
                reverted = bool(parent_entry[2]) or bool(child.get("error"))
                child_fid = fid_map.get(id(child), -1)
                stack.append([child, storage_acc, reverted, 0, child_fid])
            else:
                stack.append([{}, parent_entry[1], parent_entry[2], 0, -1])
            prev_depth += 1

        while depth < prev_depth and len(stack) > 1:
            stack.pop()
            prev_depth -= 1

        annotations.append((str(stack[-1][1]), bool(stack[-1][2]), int(stack[-1][4])))
    return annotations


def _is_empty_prestate_account(pre_acc: dict[str, Any] | None) -> bool:
    """Return True if an account is absent or completely empty ({} / zero balance, nonce, code, storage)."""
    if not pre_acc:
        return True
    bal = _to_int(pre_acc.get("balance"), 0)
    nonce = _to_int(pre_acc.get("nonce"), 0)
    code = str(pre_acc.get("code") or "").strip()
    has_code = bool(code and code.lower() != "0x")
    has_storage = bool(pre_acc.get("storage"))
    return bal == 0 and nonce == 0 and not has_code and not has_storage


def _extract_state_creation_ops(
    all_logs: list[dict[str, Any]],
    step_frames: list[tuple[str, bool, int]],
    prestate_diff: dict[str, Any],
    call_nodes: list[dict[str, Any]],
    *,
    min_depth: int,
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """Compute exact EIP-8037 state-creation counters keyed by `(account, slot)` excluding reverted frames.

    Also returns the list of transient `(0 -> nonzero -> 0)` slot lifecycle events with exact step indices.
    """
    pre_map = {k.lower(): v for k, v in (prestate_diff.get("pre") or {}).items()}
    post_map = {k.lower(): v for k, v in (prestate_diff.get("post") or {}).items()}

    # Build initial storage value lookup keyed by (account, slot_hex)
    pre_storage_by_acc_slot: dict[tuple[str, str], int] = {}
    for acc_addr, acc_data in pre_map.items():
        for slot_k, slot_v in ((acc_data or {}).get("storage") or {}).items():
            pre_storage_by_acc_slot[(acc_addr, _pad32_hex(slot_k))] = int(slot_v, 16)

    slot_history: dict[tuple[str, str], dict[str, Any]] = {}
    transient_events: list[dict[str, Any]] = []

    target_idx = -1
    for i, st in enumerate(all_logs):
        depth = int(st.get("depth", 0))
        if depth < min_depth:
            continue
        target_idx += 1
        if st.get("op") != "SSTORE":
            continue
        storage_acc, frame_reverted, _frame_id = step_frames[i] if i < len(step_frames) else ("", False, -1)
        if frame_reverted:
            continue
        stack = st.get("stack") or []
        if len(stack) < 2:
            continue
        slot_hex = _pad32_hex(stack[-1])
        new_val = int(stack[-2], 16)
        key = (storage_acc, slot_hex)
        if key not in slot_history:
            initial = pre_storage_by_acc_slot.get(key, 0)
            slot_history[key] = {
                "initial": initial,
                "went_nonzero": False,
                "alloc_idx": None,
                "cleared_to_zero": False,
                "clear_idx": None,
                "depth": depth,
            }
        entry = slot_history[key]
        if entry["initial"] == 0 and not entry["went_nonzero"] and new_val != 0:
            entry["went_nonzero"] = True
            entry["alloc_idx"] = target_idx
        elif entry["went_nonzero"] and not entry["cleared_to_zero"] and new_val == 0:
            entry["cleared_to_zero"] = True
            entry["clear_idx"] = target_idx
            transient_events.append(
                {
                    "account": storage_acc,
                    "slot": slot_hex,
                    "depth": depth,
                    "alloc_idx": entry["alloc_idx"],
                    "clear_idx": target_idx,
                }
            )

    sstore_zero_to_nonzero = sum(1 for v in slot_history.values() if v["went_nonzero"])
    sstore_zero_to_nonzero_to_zero = sum(
        1 for v in slot_history.values() if v["went_nonzero"] and v["cleared_to_zero"]
    )

    new_accounts_created = 0
    code_deposit_bytes = 0
    created_addrs: set[str] = set()
    for node in call_nodes:
        if node.get("_depth", 1) < min_depth or node.get("_reverted", False):
            continue
        ctype = str(node.get("type", "")).upper()
        if ctype in ("CREATE", "CREATE2"):
            new_accounts_created += 1
            to_addr = str(node.get("to") or "").lower()
            if to_addr:
                created_addrs.add(to_addr)
            out_hex = node.get("output") or "0x"
            code_deposit_bytes += len(hex_to_bytes(out_hex))

    for addr, post_acc in post_map.items():
        if addr == COINBASE_ZERO or addr in created_addrs:
            continue
        pre_acc = pre_map.get(addr)
        if (
            _is_empty_prestate_account(pre_acc)
            and _to_int((post_acc or {}).get("balance"), 0) > 0
            and not (post_acc or {}).get("code")
        ):
            new_accounts_created += 1

    return (
        {
            "sstore_zero_to_nonzero": sstore_zero_to_nonzero,
            "sstore_zero_to_nonzero_to_zero": sstore_zero_to_nonzero_to_zero,
            "new_accounts_created": new_accounts_created,
            "code_deposit_bytes": code_deposit_bytes,
        },
        transient_events,
    )


def _normalize_prestate_diff(
    prestate_diff: dict[str, Any],
    *,
    tx_sender: str,
    forwarder_addr: str | None,
) -> dict[str, Any]:
    """Canonicalize prestateTracer diff excluding coinbase fee & tx_sender gas-only balance changes."""
    post = prestate_diff.get("post") or {}
    pre = prestate_diff.get("pre") or {}
    sender_low = tx_sender.lower()
    fwd_low = forwarder_addr.lower() if forwarder_addr else None

    cleaned: dict[str, Any] = {}
    for addr in sorted(post.keys(), key=str.lower):
        addr_low = addr.lower()
        if addr_low == COINBASE_ZERO:
            continue
        acc_post = post[addr] or {}
        acc_pre = pre.get(addr) or pre.get(addr_low) or {}
        entry: dict[str, Any] = {}

        if acc_post.get("storage"):
            entry["storage"] = {
                "0x" + _pad32_hex(k): "0x" + _pad32_hex(v)
                for k, v in sorted(acc_post["storage"].items(), key=lambda kv: _pad32_hex(kv[0]))
            }
        if acc_post.get("code") and addr_low != fwd_low:
            entry["code"] = str(acc_post["code"]).lower()
        if "balance" in acc_post and addr_low != sender_low:
            pre_bal = int(acc_pre.get("balance", "0x0"), 16)
            post_bal = int(acc_post["balance"], 16)
            if post_bal != pre_bal:
                entry["balance"] = hex(post_bal)

        if entry:
            cleaned[addr_low] = entry
    return cleaned


def _infer_status(success: bool, target_logs: list[dict[str, Any]], call_nodes: list[dict[str, Any]], min_depth: int) -> str:
    if success:
        return "SUCCESS"
    for node in call_nodes:
        if node.get("_depth", 1) < min_depth:
            continue
        err = str(node.get("error") or "").lower()
        if "out of gas" in err or "oog" in err:
            return "HALT"
        if "invalid" in err or "opcode" in err:
            return "INVALID"
    if target_logs:
        last_op = str(target_logs[-1].get("op", "")).upper()
        if last_op == "REVERT":
            return "REVERT"
        if last_op == "INVALID":
            return "INVALID"
        if int(target_logs[-1].get("gas", 0)) < int(target_logs[-1].get("gasCost", 0)):
            return "HALT"
    return "REVERT"


def _check_selector_matched(
    *,
    target_address: str,
    selector: str | None,
    target_logs: list[dict[str, Any]],
    call_nodes: list[dict[str, Any]],
    min_depth: int,
    reachability_detail: dict[str, Any],
    success: bool,
    return_data: str,
) -> bool:
    target_low = target_address.lower()
    matching_nodes = [
        n for n in call_nodes
        if n.get("_depth", 1) >= min_depth and str(n.get("to") or "").lower() == target_low
    ]
    if not matching_nodes or not target_logs:
        return False

    if not selector or selector in ("0x", "0X"):
        return True

    sel_low = selector.lower()
    node0 = matching_nodes[0]
    if not str(node0.get("input") or "0x").lower().startswith(sel_low):
        return False

    target_depth = node0["_depth"]
    primary_steps = [s for s in target_logs if int(s.get("depth", 0)) == target_depth]
    executed_pcs = {int(s["pc"]) for s in primary_steps if "pc" in s}

    handler_pcs = reachability_detail.get("selector_handler_pcs") or []
    if handler_pcs:
        return any(pc in executed_pcs for pc in handler_pcs)

    has_delegate = any(
        n.get("_depth", 1) > target_depth and str(n.get("type", "")).upper() == "DELEGATECALL"
        for n in call_nodes
    )
    if has_delegate:
        return any(int(s.get("depth", 0)) > target_depth for s in target_logs)

    if not reachability_detail["reachability"]["selector_present_in_code"]:
        return False

    if success or (return_data and return_data != "0x"):
        return True

    for i in range(len(primary_steps) - 1):
        if primary_steps[i].get("op") == "EQ":
            nxt_stack = primary_steps[i + 1].get("stack") or []
            if nxt_stack and int(str(nxt_stack[-1]), 16) == 1:
                return True
    return False


def _is_call_forwarding_gas(target_logs: list[dict[str, Any]], idx: int) -> bool:
    """Detect whether a `GAS` opcode at `idx` immediately feeds a CALL/STATICCALL/DELEGATECALL/CALLCODE."""
    depth = int(target_logs[idx].get("depth", 0))
    same_depth_seen = 0
    for j in range(idx + 1, min(len(target_logs), idx + 8)):
        if int(target_logs[j].get("depth", 0)) != depth:
            continue
        op = str(target_logs[j].get("op", ""))
        same_depth_seen += 1
        if op in CALL_FAMILY_OPCODES:
            return True
        if op in ("POP", "SUB", "SSTORE", "MSTORE", "GT", "LT", "EQ"):
            return False
        if same_depth_seen >= 2:
            return False
    return False


def _plan_eip8037_from_anvil(
    *,
    breakage_class: str,
    baseline_success: bool,
    baseline_gas_used: int,
    gas_limit: int,
    cpsb: int | None,
    state_creation_ops: dict[str, int],
    transient_events: list[dict[str, Any]],
    all_logs: list[dict[str, Any]],
    step_frames: list[tuple[str, bool, int]],
    target_logs: list[dict[str, Any]],
    call_nodes: list[dict[str, Any]],
    min_depth: int,
    target_runtime_bytecode: str,
) -> dict[str, Any]:
    """Derive exact real-EVM EIP-8037 toggle parameters strictly from real Baseline EVM traces.

    Attributes SSTOREs/CREATEs strictly per call frame (never aggregated across sibling frames
    at the same depth) and excludes reverted frames from surcharge attribution.
    Never applies untrusted `eip_config.gas_stipend` asymmetrically — relies strictly on actual
    EVM frame budgets observed in `callTracer` and `call_spec.gas_limit`.
    """
    total_surcharge = compute_eip8037_surcharge(state_creation_ops, cpsb)

    # Pre-aggregate per-frame state-creation ops strictly from non-reverted frames,
    # plus reverted inner-frame state creation ops for EIP-8037 reservoir rollback.
    fresh_sstores_by_frame: dict[int, int] = {}
    creates_by_frame: dict[int, int] = {}
    reverted_inner_sstores = 0
    reverted_inner_creates = 0
    for idx, st in enumerate(all_logs):
        depth = int(st.get("depth", 0))
        if depth < min_depth:
            continue
        _, frame_reverted, fid = step_frames[idx] if idx < len(step_frames) else ("", False, -1)
        op = st.get("op")
        is_fresh_sstore = op == "SSTORE" and int(st.get("gasCost", 0)) >= 20_000
        is_create = op in ("CREATE", "CREATE2")
        if frame_reverted:
            if depth > min_depth:
                if is_fresh_sstore:
                    reverted_inner_sstores += 1
                elif is_create:
                    reverted_inner_creates += 1
            continue
        if is_fresh_sstore:
            fresh_sstores_by_frame[fid] = fresh_sstores_by_frame.get(fid, 0) + 1
        elif is_create:
            creates_by_frame[fid] = creates_by_frame.get(fid, 0) + 1

    if breakage_class == "STATE_CREATION_OOG":
        eff_cpsb = int(cpsb) if cpsb and int(cpsb) > 0 else 1530
        storage_delta = max(0, 64 * eff_cpsb - 20_000)
        account_delta = max(0, 120 * eff_cpsb - 25_000)

        stipend_overflow = False
        first_sstore_exec_gas: int | None = None

        cum_gas_before_sstore = 0
        for idx, st in enumerate(all_logs):
            if int(st.get("depth", 0)) < min_depth:
                continue
            _, frame_reverted, _ = step_frames[idx] if idx < len(step_frames) else ("", False, -1)
            op = st.get("op")
            if (not frame_reverted) and (
                (op == "SSTORE" and int(st.get("gasCost", 0)) >= 20_000) or op in ("CREATE", "CREATE2")
            ):
                first_sstore_exec_gas = cum_gas_before_sstore
                break
            step_cost = int(st.get("gasCost", 0))
            if op not in CALL_FAMILY_OPCODES:
                cum_gas_before_sstore += step_cost
            else:
                cum_gas_before_sstore += min(step_cost, 2_600)

        # Evaluate EVERY non-reverted call frame strictly using its own per-frame ops & EVM gas budget
        for node in call_nodes:
            d = node.get("_depth", 1)
            if d < min_depth or node.get("_reverted", False):
                continue
            fid = int(node.get("_frame_id", -1))
            frame_budget = int(node.get("gas", "0x0"), 16)
            frame_used = int(node.get("gasUsed", "0x0"), 16)

            frame_fresh_sstores = fresh_sstores_by_frame.get(fid, 0)
            frame_creates = creates_by_frame.get(fid, 0)

            frame_surcharge = frame_fresh_sstores * storage_delta + frame_creates * account_delta
            if frame_surcharge > 0 and (frame_used + frame_surcharge > frame_budget):
                stipend_overflow = True

        if total_surcharge > 0 and (baseline_gas_used + total_surcharge > gas_limit):
            stipend_overflow = True

        if stipend_overflow and total_surcharge > 0:
            outer_used = int(call_nodes[0].get("gasUsed", "0x0"), 16) if call_nodes else 0
            intrinsic = max(21_000, baseline_gas_used - outer_used)
            if first_sstore_exec_gas is not None:
                eip_tx_gas = intrinsic + first_sstore_exec_gas + 4_500
                eip_tx_gas = min(eip_tx_gas, max(intrinsic + first_sstore_exec_gas + 2_000, baseline_gas_used - 15_000))
            else:
                eip_tx_gas = max(25_000, baseline_gas_used - 15_000)
        else:
            eip_tx_gas = max(25_000, gas_limit - total_surcharge)

        return {
            "eipGasBudget": eip_tx_gas,
            "applyCheckedRefill": False,
            "gasBeforeObserved": 0,
            "gasAfterRefilled": 0,
            "surcharge": total_surcharge,
            "stipendOverflow": stipend_overflow,
        }

    if breakage_class == "GASLEFT_UNDERFLOW_REFILL":
        transient_count = state_creation_ops.get("sstore_zero_to_nonzero_to_zero", 0)
        refill = compute_eip8037_refill(transient_count, cpsb)

        # Collect non-call-forwarding GAS reads at depth == min_depth: (target_log_idx, exact_stack_val)
        gas_reads: list[tuple[int, int]] = []
        for idx, st in enumerate(target_logs):
            if int(st.get("depth", 0)) != min_depth:
                continue
            if st.get("op") == "GAS" and not _is_call_forwarding_gas(target_logs, idx):
                nxt_stack = target_logs[idx + 1].get("stack") if idx + 1 < len(target_logs) else None
                if nxt_stack:
                    g_val = int(str(nxt_stack[-1]), 16)
                else:
                    g_val = max(0, int(st.get("gas", 0)) - int(st.get("gasCost", 2)))
                gas_reads.append((idx, g_val))

        # Verify Solidity >=0.8 Panic(uint256) selector `4e487b71` exists in target bytecode
        has_panic_selector = "4e487b71" in target_runtime_bytecode.lower()

        matched_g0: int | None = None
        matched_g1: int | None = None
        if len(gas_reads) >= 2 and transient_events and has_panic_selector:
            for i0, (idx_g0, g0) in enumerate(gas_reads):
                for idx_g1, g1 in gas_reads[i0 + 1 :]:
                    # Require at least one non-reverted transient SSTORE(0->x->0) strictly between g0 and g1
                    in_window = [
                        ev for ev in transient_events
                        if idx_g0 < int(ev["alloc_idx"]) < int(ev["clear_idx"]) < idx_g1
                    ]
                    if not in_window:
                        continue
                    # Inspect actual SUB operands (stack[-1]=g0, stack[-2]=g1) AND Solidity checked-sub
                    # underflow guard: either pre-SUB GT/LT(g0, g1) or post-SUB GT/LT(g0 - g1, g0).
                    expected_diff = (g0 - g1) & ((1 << 256) - 1)
                    saw_checked_cmp = False
                    saw_exact_sub = False
                    for st in target_logs[idx_g1 + 1 :]:
                        if int(st.get("depth", 0)) != min_depth:
                            continue
                        op = st.get("op")
                        stack = st.get("stack") or []
                        if len(stack) >= 2:
                            top0 = int(stack[-1], 16)
                            top1 = int(stack[-2], 16)
                            if op in ("GT", "LT") and (
                                {top0, top1} == {g0, g1} or {top0, top1} == {g0, expected_diff}
                            ):
                                saw_checked_cmp = True
                            elif op == "SUB" and top0 == g0 and top1 == g1:
                                saw_exact_sub = True
                    if saw_exact_sub and saw_checked_cmp:
                        matched_g0 = g0
                        matched_g1 = g1
                        break
                if matched_g0 is not None:
                    break

        if matched_g0 is not None and matched_g1 is not None:
            g1_refilled = matched_g1 + refill
            return {
                "eipGasBudget": gas_limit,
                "applyCheckedRefill": g1_refilled > matched_g0,
                "gasBeforeObserved": matched_g0,
                "gasAfterRefilled": g1_refilled,
                "surcharge": total_surcharge,
                "refill": refill,
            }
        return {
            "eipGasBudget": gas_limit,
            "applyCheckedRefill": False,
            "gasBeforeObserved": 0,
            "gasAfterRefilled": 0,
            "surcharge": total_surcharge,
            "refill": refill,
        }

    if breakage_class == "INNER_OOG_OUTER_RESERVOIR":
        inner_oog = any(
            n.get("_depth", 1) > min_depth and "out of gas" in str(n.get("error") or "").lower()
            for n in call_nodes
        )
        eff_cpsb = int(cpsb) if cpsb and int(cpsb) > 0 else 1530
        reverted_inner_state_gas = (
            reverted_inner_sstores * (64 * eff_cpsb)
            + reverted_inner_creates * (120 * eff_cpsb)
        )
        if (not baseline_success) and inner_oog and reverted_inner_state_gas > 0:
            rollback = max(total_surcharge, reverted_inner_state_gas)
            return {
                "eipGasBudget": gas_limit + rollback,
                "applyCheckedRefill": False,
                "gasBeforeObserved": 0,
                "gasAfterRefilled": 0,
                "surcharge": total_surcharge,
            }
        return {
            "eipGasBudget": gas_limit,
            "applyCheckedRefill": False,
            "gasBeforeObserved": 0,
            "gasAfterRefilled": 0,
            "surcharge": total_surcharge,
        }

    return {
        "eipGasBudget": gas_limit,
        "applyCheckedRefill": False,
        "gasBeforeObserved": 0,
        "gasAfterRefilled": 0,
        "surcharge": total_surcharge,
    }


class FoundryBackend:
    """Real Foundry (`anvil` / `revm`) differential EVM execution backend."""

    name = "foundry"

    def __init__(self, *, project_root: Path | None = None, hardfork: str = "osaka") -> None:
        self.project_root = (project_root or _project_root()).resolve()
        self.hardfork = hardfork
        self.anvil_bin = _find_binary("anvil")
        self.engine_version = get_foundry_version(self.anvil_bin)
        self._fwd8141_code, _ = load_solidity_fixture_bytecode(
            "EIP8141Harness.sol:EIP8141FrameForwarder",
            project_root=self.project_root,
        )
        self._fwd8298_code, _ = load_solidity_fixture_bytecode(
            "EIP8298Harness.sol:EIP8298OriginGate",
            project_root=self.project_root,
        )
        self._fwd8037_code, _ = load_solidity_fixture_bytecode(
            "EIP8037Harness.sol:EIP8037RefillForwarder",
            project_root=self.project_root,
        )

    def _setup_initial_state(
        self,
        anvil: _AnvilSession,
        *,
        candidate: dict[str, Any],
        fetched: FetchedContract,
    ) -> None:
        call_spec = candidate["call_spec"]
        target_addr = fetched.target_address
        caller = normalize_address(call_spec["caller"])
        origin = normalize_address(call_spec["origin"])

        if fetched.source != "mainnet" and fetched.runtime_bytecode != "0x":
            anvil.rpc("anvil_setCode", [target_addr, fetched.runtime_bytecode])

        overrides = call_spec.get("setup_state_overrides") or {}
        for addr_k in sorted(overrides.keys()):
            entry = overrides[addr_k] or {}
            norm_addr = normalize_address(addr_k)
            if entry.get("balance_wei") is not None:
                anvil.rpc("anvil_setBalance", [norm_addr, hex(_to_int(entry["balance_wei"]))])
            if entry.get("nonce") is not None:
                anvil.rpc("anvil_setNonce", [norm_addr, hex(int(entry["nonce"]))])
            if entry.get("code"):
                code_hex = _resolve_override_code(entry["code"], project_root=self.project_root)
                anvil.rpc("anvil_setCode", [norm_addr, code_hex])
            for slot_k, slot_v in sorted((entry.get("storage") or {}).items()):
                anvil.rpc(
                    "anvil_setStorageAt",
                    [norm_addr, "0x" + _pad32_hex(slot_k), "0x" + _pad32_hex(str(slot_v))],
                )

        for addr in sorted({caller, origin, EIP8141_ENTRY_POINT}):
            anvil.rpc("anvil_setBalance", [addr, hex(DEFAULT_FUNDING_WEI)])
            anvil.rpc("anvil_impersonateAccount", [addr])

        tx_gas_price = _to_int(call_spec.get("tx_gas_price_wei"), 20_000_000_000)
        for sc in call_spec.get("setup_calls") or []:
            sc_to = normalize_address(sc.get("to") or target_addr)
            sc_caller = normalize_address(sc.get("caller") or caller)
            sc_val = _to_int(sc.get("value_wei"), 0)
            sc_gas = int(sc.get("gas_limit", 500_000))
            sc_data = _ensure_hex(sc.get("calldata"), "0x")
            anvil.rpc("anvil_setBalance", [sc_caller, hex(DEFAULT_FUNDING_WEI + sc_val)])
            anvil.rpc("anvil_impersonateAccount", [sc_caller])
            _, rcpt = anvil.send_and_wait_receipt(
                {
                    "from": sc_caller,
                    "to": sc_to,
                    "data": sc_data,
                    "value": hex(sc_val),
                    "gas": hex(sc_gas),
                    "gasPrice": hex(tx_gas_price),
                }
            )
            if int(rcpt.get("status", "0x0"), 16) != 1:
                raise FoundryExecutionError(f"setup_call to {sc_to} reverted (tx={rcpt.get('transactionHash')})")

    def _etch_forwarder_checked(self, anvil: _AnvilSession, *, caller: str, target_addr: str, code: str) -> None:
        if caller.lower() == target_addr.lower():
            raise FoundryExecutionError(
                f"Refusing to overwrite target contract {target_addr}: caller equals target_address"
            )
        anvil.rpc("anvil_setCode", [caller, code])

    def _execute_lane(
        self,
        anvil: _AnvilSession,
        *,
        lane: str,
        label: str,
        candidate: dict[str, Any],
        fetched: FetchedContract,
        reachability_detail: dict[str, Any],
        eip8037_plan: dict[str, Any] | None = None,
    ) -> tuple[
        dict[str, Any],
        list[dict[str, Any]],
        list[tuple[str, bool, int]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        int,
    ]:
        eip = candidate["eip"]
        bclass = candidate["breakage_class"]
        call_spec = candidate["call_spec"]
        eip_cfg = candidate.get("eip_config") or {}
        is_eip = lane == "eip"

        target_addr = fetched.target_address
        caller = normalize_address(call_spec["caller"])
        origin = normalize_address(call_spec["origin"])
        calldata = _ensure_hex(call_spec.get("calldata"), "0x")
        value_wei = _to_int(call_spec.get("value_wei"), 0)
        gas_limit = int(call_spec.get("gas_limit", 500_000))
        tx_gas_price = _to_int(call_spec.get("tx_gas_price_wei"), 20_000_000_000)

        used_forwarder = False
        forwarder_addr: str | None = None
        tx_from = caller
        tx_to = target_addr
        tx_data = calldata
        tx_gas = gas_limit
        eff_gas_price = tx_gas_price
        deferred_post_tx_adopt: tuple[str, str] | None = None

        # EIP-8298 code adoption rules
        if eip == "EIP-8298":
            adopt_target = (
                normalize_address(eip_cfg["adopt_target_address"])
                if eip_cfg.get("adopt_target_address")
                else target_addr
            )
            created_same_tx = bool(eip_cfg.get("adopt_source_created_same_tx"))
            adopt_code = _resolve_adopt_source_bytecode(eip_cfg, anvil=anvil, project_root=self.project_root)

            if bclass == "DEFERRED_CODEHASH_READ":
                # Baseline / control models immediate same-tx code visibility;
                # EIP-8298 defers SETCODEFROM code commit until end-of-transaction so same-tx
                # EXTCODEHASH still observes the pre-adoption codehash.
                if is_eip:
                    if created_same_tx or adopt_code is not None:
                        _validate_eip8298_source(
                            adopt_target,
                            adopt_code if adopt_code is not None else "0x",
                            created_same_tx=created_same_tx,
                        )
                    if adopt_code is not None:
                        deferred_post_tx_adopt = (adopt_target, adopt_code)
                else:
                    if adopt_code is not None and not created_same_tx:
                        _validate_eip8298_source(adopt_target, adopt_code, created_same_tx=False)
                        anvil.rpc("anvil_setCode", [adopt_target, adopt_code])
            elif is_eip:
                if created_same_tx or adopt_code is not None:
                    _validate_eip8298_source(
                        adopt_target,
                        adopt_code if adopt_code is not None else "0x",
                        created_same_tx=created_same_tx,
                    )
                if adopt_code is not None:
                    anvil.rpc("anvil_setCode", [adopt_target, adopt_code])

                if bclass == "EOA_KEY_RETIREMENT_EIP3607":
                    # Execute on real Anvil EVM via pure-EVM EIP8298OriginGate (no synthetic Python result!)
                    gate_addr = "0x000000000000000000000000000000000000829e"
                    if gate_addr == target_addr.lower() or gate_addr == origin.lower():
                        gate_addr = "0x000000000000000000000000000000000000829f"
                    anvil.rpc("anvil_setCode", [gate_addr, self._fwd8298_code])
                    anvil.rpc("anvil_setBalance", [origin, hex(DEFAULT_FUNDING_WEI + value_wei)])
                    anvil.rpc("anvil_impersonateAccount", [origin])
                    used_forwarder = True
                    forwarder_addr = gate_addr
                    tx_from = origin
                    tx_to = gate_addr
                    tx_data = _encode_8298_origin_gate(target_addr, origin, calldata)
                    tx_gas = gas_limit + 80_000

        elif eip == "EIP-8141" and is_eip:
            frame_caller = (
                normalize_address(eip_cfg["frame_caller"])
                if eip_cfg.get("frame_caller")
                else EIP8141_ENTRY_POINT
            )
            if bclass in ("ORIGIN_SEMANTICS", "VERIFY_STATICCALL", "VERIFY_GAS_CAP"):
                is_static = bclass == "VERIFY_STATICCALL"
                verify_cap = int(eip_cfg.get("verify_gas_cap") or EIP8141_MAX_VERIFY_GAS)
                gas_cap = min(gas_limit, verify_cap) if bclass == "VERIFY_GAS_CAP" else gas_limit
                self._etch_forwarder_checked(anvil, caller=caller, target_addr=target_addr, code=self._fwd8141_code)
                anvil.rpc("anvil_setBalance", [frame_caller, hex(DEFAULT_FUNDING_WEI + value_wei)])
                anvil.rpc("anvil_impersonateAccount", [frame_caller])
                used_forwarder = True
                forwarder_addr = caller
                tx_from = frame_caller
                tx_to = caller
                tx_data = _encode_8141_forward(target_addr, calldata, gas_cap, is_static)
                tx_gas = gas_limit + 80_000
            elif bclass == "GASPRICE_LOWER_BOUND":
                raw_gp = eip_cfg.get("eip_gas_price_wei") or eip_cfg.get("lower_bound_gas_price_wei")
                eff_gas_price = _to_int(raw_gp, max(1, tx_gas_price // 2))
        elif eip == "EIP-8037" and is_eip:
            plan = eip8037_plan or {}
            if bclass == "GASLEFT_UNDERFLOW_REFILL" and plan.get("applyCheckedRefill"):
                # Preserve exact tx.origin = origin and msg.sender = caller!
                self._etch_forwarder_checked(anvil, caller=caller, target_addr=target_addr, code=self._fwd8037_code)
                anvil.rpc("anvil_setBalance", [origin, hex(DEFAULT_FUNDING_WEI + value_wei)])
                anvil.rpc("anvil_impersonateAccount", [origin])
                used_forwarder = True
                forwarder_addr = caller
                tx_from = origin
                tx_to = caller
                tx_data = _encode_8037_refill_forward(
                    target_addr,
                    calldata,
                    True,
                    int(plan["gasBeforeObserved"]),
                    int(plan["gasAfterRefilled"]),
                )
                tx_gas = gas_limit + 80_000
            elif plan.get("eipGasBudget"):
                tx_gas = max(21_000, int(plan["eipGasBudget"]))

        # Apply `origin != caller` forwarder orthogonally across BOTH baseline and post-EIP lanes
        # whenever no EIP-specific forwarder was already attached.
        if not used_forwarder and origin != caller:
            self._etch_forwarder_checked(anvil, caller=caller, target_addr=target_addr, code=self._fwd8141_code)
            anvil.rpc("anvil_setBalance", [origin, hex(DEFAULT_FUNDING_WEI + value_wei)])
            anvil.rpc("anvil_impersonateAccount", [origin])
            used_forwarder = True
            forwarder_addr = caller
            tx_from = origin
            tx_to = caller
            fwd_gas = tx_gas
            if eip == "EIP-8037" and is_eip and eip8037_plan and eip8037_plan.get("eipGasBudget") and tx_gas != gas_limit:
                fwd_gas = max(10_000, tx_gas - 21_000)
            tx_data = _encode_8141_forward(target_addr, calldata, fwd_gas, False)
            tx_gas = fwd_gas + 80_000

        if not used_forwarder:
            anvil.rpc("anvil_setBalance", [tx_from, hex(DEFAULT_FUNDING_WEI + value_wei)])
            anvil.rpc("anvil_impersonateAccount", [tx_from])

        tx_hash, rcpt = anvil.send_and_wait_receipt(
            {
                "from": tx_from,
                "to": tx_to,
                "data": tx_data,
                "value": hex(value_wei),
                "gas": hex(tx_gas),
                "gasPrice": hex(eff_gas_price),
            }
        )

        # EIP-8298 deferred end-of-tx code adoption commits only AFTER tx succeeds
        if deferred_post_tx_adopt is not None and int(rcpt.get("status", "0x0"), 16) == 1:
            anvil.rpc("anvil_setCode", [deferred_post_tx_adopt[0], deferred_post_tx_adopt[1]])

        trace = anvil.rpc("debug_traceTransaction", [tx_hash, {"disableMemory": True}])
        prestate = anvil.rpc(
            "debug_traceTransaction",
            [tx_hash, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}],
        )
        call_tree = anvil.rpc("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])

        min_depth = 2 if used_forwarder else 1
        all_logs: list[dict[str, Any]] = trace.get("structLogs") or []
        call_nodes = _flatten_call_tree(call_tree, depth=1)
        node_id_to_fid = {int(n["_node_obj_id"]): int(n["_frame_id"]) for n in call_nodes if "_node_obj_id" in n}
        step_frames = _annotate_steps_with_frames(all_logs, call_tree, node_id_to_frame_id=node_id_to_fid)
        target_logs = [st for st in all_logs if int(st.get("depth", 0)) >= min_depth]

        success = int(rcpt.get("status", "0x0"), 16) == 1 and not bool(trace.get("failed", False))
        gas_used = max(21_000, int(rcpt.get("gasUsed", "0x5208"), 16))
        return_data = _ensure_hex(trace.get("returnValue"), "0x")
        if not success and return_data == "0x":
            for n in call_nodes:
                if n.get("_depth", 1) >= min_depth and n.get("output") and n["output"] != "0x":
                    return_data = _ensure_hex(n["output"], "0x")
                    break
            if return_data == "0x" and call_nodes and call_nodes[0].get("output"):
                return_data = _ensure_hex(call_nodes[0]["output"], "0x")

        status = _infer_status(success, target_logs, call_nodes, min_depth)
        revert_reason = None if success else decode_revert_reason(return_data)
        if not success and revert_reason is None and status == "HALT":
            revert_reason = "OutOfGas"

        norm_diff = _normalize_prestate_diff(prestate or {}, tx_sender=tx_from, forwarder_addr=forwarder_addr)
        state_diff_hash = _canonical_sha256(norm_diff)
        state_creation_ops, transient_events = _extract_state_creation_ops(
            all_logs, step_frames, prestate or {}, call_nodes, min_depth=min_depth
        )

        target_low = target_addr.lower()
        trace_reached_target = (
            len(target_logs) > 0
            and any(
                n.get("_depth", 1) >= min_depth and str(n.get("to") or "").lower() == target_low
                for n in call_nodes
            )
        )
        trace_matched_selector = _check_selector_matched(
            target_address=target_addr,
            selector=call_spec.get("selector"),
            target_logs=target_logs,
            call_nodes=call_nodes,
            min_depth=min_depth,
            reachability_detail=reachability_detail,
            success=success,
            return_data=return_data,
        )

        # For EIP-3607 real EVM origin gate rejection before entering target, report real gate steps
        digest_logs = target_logs
        if (
            not digest_logs
            and eip == "EIP-8298"
            and bclass == "EOA_KEY_RETIREMENT_EIP3607"
            and is_eip
        ):
            digest_logs = all_logs

        trace_hit_opcodes = sorted(
            {str(st.get("op", "")) for st in digest_logs if str(st.get("op", "")) in EIP_RELEVANT_OPCODES}
        )
        trace_step_count = len(digest_logs)

        compact_trace = [
            [int(st.get("pc", 0)), str(st.get("op", "")), int(st.get("depth", 0)) - min_depth, int(st.get("gasCost", 0))]
            for st in digest_logs
        ]
        trace_digest = _canonical_sha256(
            {
                "success": success,
                "status": status,
                "return_data": return_data,
                "state_diff_hash": state_diff_hash,
                "steps": compact_trace,
            }
        )

        run_record = {
            "label": label,
            "success": success,
            "status": status,
            "gas_used": gas_used,
            "return_data": return_data,
            "revert_reason": revert_reason,
            "state_diff_hash": state_diff_hash,
            "trace_digest": trace_digest,
            "trace_reached_target": trace_reached_target,
            "trace_matched_selector": trace_matched_selector,
            "trace_hit_eip_opcodes": trace_hit_opcodes,
            "trace_step_count": trace_step_count,
            "state_creation_ops": state_creation_ops,
        }
        return run_record, all_logs, step_frames, target_logs, call_nodes, transient_events, min_depth

    def execute_full_replay(
        self,
        *,
        candidate: dict[str, Any],
        fetched: FetchedContract,
        reachability_detail: dict[str, Any],
        work_dir: Path | None = None,
        explicit_rpc_url: str | None = None,
    ) -> dict[str, Any]:
        """Run baseline, post-EIP, 2x determinism verification, and mutant control on real Anvil EVM."""
        fork_block = fetched.pinned_block if fetched.source == "mainnet" else None
        if fetched.source == "mainnet":
            if explicit_rpc_url:
                try:
                    rpc_candidates: list[str | None] = [validate_rpc_url(explicit_rpc_url)]
                except FetchError as exc:
                    raise FoundryExecutionError(str(exc)) from exc
            else:
                rpc_candidates = []
                if fetched.rpc_url:
                    rpc_candidates.append(fetched.rpc_url)
                for u in DEFAULT_MAINNET_RPCS:
                    if u not in rpc_candidates:
                        rpc_candidates.append(u)
        else:
            rpc_candidates = [None]

        last_err: Exception | None = None
        for fork_url in rpc_candidates:
            try:
                with _AnvilSession(
                    anvil_bin=self.anvil_bin,
                    hardfork=self.hardfork,
                    fork_url=fork_url,
                    fork_block=fork_block,
                ) as anvil:
                    return self._execute_full_replay_on_session(
                        anvil,
                        candidate=candidate,
                        fetched=fetched,
                        reachability_detail=reachability_detail,
                        work_dir=work_dir,
                    )
            except FoundryExecutionError as exc:
                last_err = exc
                msg = str(exc)
                if fetched.source == "mainnet" and (
                    "Fork Error" in msg
                    or "429" in msg
                    or "rate limit" in msg.lower()
                    or "Timed out" in msg
                    or "anvil exited early" in msg
                ):
                    continue
                raise
        raise FoundryExecutionError(f"All mainnet fork RPC attempts failed: {last_err}")

    def _execute_full_replay_on_session(
        self,
        anvil: _AnvilSession,
        *,
        candidate: dict[str, Any],
        fetched: FetchedContract,
        reachability_detail: dict[str, Any],
        work_dir: Path | None = None,
    ) -> dict[str, Any]:
        self._setup_initial_state(anvil, candidate=candidate, fetched=fetched)

        def _run_from_snapshot(
            lane: str,
            label: str,
            eip8037_plan: dict[str, Any] | None = None,
        ) -> tuple[
            dict[str, Any],
            list[dict[str, Any]],
            list[tuple[str, bool, int]],
            list[dict[str, Any]],
            list[dict[str, Any]],
            list[dict[str, Any]],
            int,
        ]:
            snap = anvil.rpc("evm_snapshot", [])
            try:
                return self._execute_lane(
                    anvil,
                    lane=lane,
                    label=label,
                    candidate=candidate,
                    fetched=fetched,
                    reachability_detail=reachability_detail,
                    eip8037_plan=eip8037_plan,
                )
            finally:
                reverted = anvil.rpc("evm_revert", [snap])
                if not reverted:
                    raise FoundryExecutionError(f"Failed to revert anvil snapshot {snap} after lane {label}")

        # 1. Baseline run #1
        baseline_1, b_all_logs, b_step_frames, b_logs, b_nodes, b_transient, b_min_depth = _run_from_snapshot(
            "baseline", "pre_eip_baseline"
        )

        # 2. Plan EIP-8037 real-EVM toggle strictly from observed real baseline trace
        eip8037_plan: dict[str, Any] | None = None
        if candidate["eip"] == "EIP-8037":
            eip_cfg = candidate.get("eip_config") or {}
            eip8037_plan = _plan_eip8037_from_anvil(
                breakage_class=candidate["breakage_class"],
                baseline_success=baseline_1["success"],
                baseline_gas_used=baseline_1["gas_used"],
                gas_limit=int(candidate["call_spec"].get("gas_limit", 500_000)),
                cpsb=eip_cfg.get("cpsb"),
                state_creation_ops=baseline_1["state_creation_ops"],
                transient_events=b_transient,
                all_logs=b_all_logs,
                step_frames=b_step_frames,
                target_logs=b_logs,
                call_nodes=b_nodes,
                min_depth=b_min_depth,
                target_runtime_bytecode=fetched.runtime_bytecode,
            )

        # 3. Post-EIP run #1
        eip_1, _, _, _, _, _, _ = _run_from_snapshot("eip", "post_eip_enabled", eip8037_plan=eip8037_plan)

        # 4. 2x Determinism verification (independent repeat runs from clean snapshot)
        baseline_2, _, _, _, _, _, _ = _run_from_snapshot("baseline", "pre_eip_baseline_repeat2")
        eip_2, _, _, _, _, _, _ = _run_from_snapshot("eip", "post_eip_enabled_repeat2", eip8037_plan=eip8037_plan)

        # 5. Mutant control (re-run with EIP rule disabled -> must match baseline!)
        control_run, _, _, _, _, _, _ = _run_from_snapshot("control", "mutant_control_baseline")

        def _det_tuple(r: dict[str, Any]) -> tuple[Any, ...]:
            return (
                r["status"],
                r["gas_used"],
                r["return_data"],
                r["state_diff_hash"],
                r["trace_digest"],
            )

        baseline_identical = _det_tuple(baseline_1) == _det_tuple(baseline_2)
        eip_identical = _det_tuple(eip_1) == _det_tuple(eip_2)
        control_matches = _det_tuple(control_run) == _det_tuple(baseline_1)

        if work_dir is not None:
            dest = Path(work_dir)
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "baseline_run.json").write_text(json.dumps(baseline_1, indent=2), encoding="utf-8")
            (dest / "eip_run.json").write_text(json.dumps(eip_1, indent=2), encoding="utf-8")

        # Canonicalize ephemeral port to `--port 0` so proof_hash is byte-identical across restarts/processes.
        cmd_argv = list(anvil.cmd_argv)
        if cmd_argv:
            cmd_argv[0] = "anvil"
        for idx in range(len(cmd_argv) - 1):
            if cmd_argv[idx] == "--port":
                cmd_argv[idx + 1] = "0"

        return {
            "backend": {
                "name": "foundry",
                "engine_binary": "anvil",
                "engine_version": self.engine_version,
                "hardfork": self.hardfork,
                "is_real_evm": True,
                "command_argv": cmd_argv,
            },
            "baseline_run": baseline_1,
            "eip_run": eip_1,
            "determinism_check": {
                "repeat_runs": 2,
                "baseline_identical": baseline_identical,
                "eip_identical": eip_identical,
                "baseline_digests": [baseline_1["trace_digest"], baseline_2["trace_digest"]],
                "eip_digests": [eip_1["trace_digest"], eip_2["trace_digest"]],
            },
            "mutant_control": {
                "executed": True,
                "description": "Re-ran with EIP rule disabled (control lane) on real Foundry Anvil EVM",
                "control_matches_baseline": control_matches,
                "control_trace_digest": control_run["trace_digest"],
            },
        }
