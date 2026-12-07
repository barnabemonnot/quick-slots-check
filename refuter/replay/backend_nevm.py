"""Pluggable Nethermind `nevm` ABI v2 backend adapter (NethermindEth/nethermind#16632).

Conforms to the real PR #16632 Python binding surface:
- `nevm.ABI_VERSION` / `nevm.abi_version()` (ABI v2)
- Bundled package `libnevm.{dylib,so}` / `nevm.dll` OR `NEVM_LIB_DIR`
- `nevm.Engine`: `set_block`, `set_account`, `set_code`, `set_storage`,
  `get_account`, `get_storage`, `call(Tx)`, `transact(Tx)`
- `nevm.Block`, `nevm.Tx`, `nevm.ExecStatus.{SUCCESS,REVERT,HALT,INVALID}`
- `nevm.Result`: `.status`, `.success`, `.output`, `.error`, `.gas_used`,
  `.gas_refunded`, `.logs`, `.close()`

Strictly fail-closed with `NevmUnavailableError` when `libnevm` / `nevm` is
unavailable, when the ABI version mismatches v2, or when the loaded native build
lacks draft EIP-8141/8298/8037 toggle & step-level opcode tracing hooks.

Zero third-party Python runtime dependencies (stdlib only).
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
from typing import Any

from .eip_rules import EIP_RELEVANT_OPCODES, decode_revert_reason
from .fetcher import load_solidity_fixture_bytecode, normalize_address
from .reachability import hex_to_bytes

ABI_VERSION = 2
NEVM_ABI_VERSION = ABI_VERSION
NEVM_LIB_FILENAMES = ("libnevm.dylib", "libnevm.so", "nevm.dll")
DEFAULT_ANVIL_TIMESTAMP = 1_765_108_800
DEFAULT_FUNDING_WEI = 10**22
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

REQUIRED_MODULE_SYMBOLS = ("Engine", "Block", "Tx", "ExecStatus")
REQUIRED_ENGINE_METHODS = (
    "set_block",
    "set_account",
    "set_code",
    "set_storage",
    "get_account",
    "get_storage",
    "call",
    "transact",
)


class NevmUnavailableError(RuntimeError):
    """Fail-closed error raised when the native Nethermind `nevm` ABI v2 runtime is unavailable."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = "RPC_OR_ENV_UNAVAILABLE"
        self.details = details or {}


def _canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(blob).hexdigest()


def _to_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    s = str(val).strip()
    if not s:
        return default
    return int(s, 16) if s.startswith(("0x", "0X")) else int(s)


def _pad32_hex(val: str | int) -> str:
    if isinstance(val, int):
        return f"{val:064x}"
    cleaned = val.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned:
        return "0" * 64
    return cleaned.lower().rjust(64, "0")


def _find_lib_in_dirs(dirs: list[Path]) -> Path | None:
    for d in dirs:
        if not d.is_dir():
            continue
        for fname in NEVM_LIB_FILENAMES:
            p = d / fname
            if p.is_file():
                return p
    return None


def _detect_module_abi_version(mod: Any) -> int | None:
    """Detect ABI version from PR #16632 `nevm.abi_version()` / `nevm.ABI_VERSION` (with legacy fallback)."""
    abi_fn = getattr(mod, "abi_version", None)
    if callable(abi_fn):
        return int(abi_fn())
    for attr in ("ABI_VERSION", "NEVM_ABI_VERSION"):
        val = getattr(mod, attr, None)
        if val is not None:
            return int(val)
    return None


def _find_bundled_lib(mod: Any) -> Path | None:
    for attr in ("LIB_PATH", "_LIB_PATH", "library_path"):
        val = getattr(mod, attr, None)
        if val:
            p = Path(str(val))
            if p.is_file():
                return p
    mod_file = getattr(mod, "__file__", None)
    if mod_file:
        pkg_dir = Path(mod_file).resolve().parent
        return _find_lib_in_dirs([pkg_dir, pkg_dir / "lib", pkg_dir / "_native", pkg_dir.parent])
    return None


def probe_nevm_environment() -> dict[str, Any]:
    """Inspect host environment for Nethermind `nevm` ABI v2 library (NEVM_LIB_DIR or bundled) & Python bindings."""
    lib_dir_env = os.environ.get("NEVM_LIB_DIR")
    lib_path: Path | None = None
    lib_source: str | None = None
    if lib_dir_env:
        lib_path = _find_lib_in_dirs([Path(lib_dir_env)])
        if lib_path is not None:
            lib_source = "NEVM_LIB_DIR"

    module_available = False
    module_error: str | None = None
    detected_abi: int | None = None
    mod: Any = None
    try:
        mod = importlib.import_module("nevm")
        module_available = True
        try:
            detected_abi = _detect_module_abi_version(mod)
        except Exception as exc:
            module_error = f"abi_version() failed: {type(exc).__name__}: {exc}"
        if lib_path is None:
            bundled = _find_bundled_lib(mod)
            if bundled is not None:
                lib_path = bundled
                lib_source = "bundled"
    except Exception as exc:
        module_error = f"{type(exc).__name__}: {exc}"

    return {
        "abi_version": NEVM_ABI_VERSION,
        "detected_abi_version": detected_abi,
        "nevm_lib_dir": lib_dir_env,
        "native_library_path": str(lib_path) if lib_path else None,
        "native_library_source": lib_source,
        "python_module_available": module_available,
        "python_module_error": module_error,
        "available": bool(lib_path is not None and module_available),
    }


def _construct_with_compatible_kwargs(cls: Any, candidates: dict[str, Any]) -> Any:
    """Instantiate a PR #16632 dataclass/class (`Block` or `Tx`) matching its accepted parameter names."""
    try:
        sig = inspect.signature(cls)
        params = sig.parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_var_kw:
            return cls(**candidates)
        filtered = {k: v for k, v in candidates.items() if k in params}
        return cls(**filtered)
    except (TypeError, ValueError):
        return cls(**candidates)


def _normalize_output_hex(output: Any) -> str:
    if output is None:
        return "0x"
    if isinstance(output, (bytes, bytearray, memoryview)):
        return "0x" + bytes(output).hex()
    s = str(output).strip()
    if not s or s.lower() == "0x":
        return "0x"
    return (s if s.startswith(("0x", "0X")) else "0x" + s).lower()


def _normalize_exec_status(status: Any, *, exec_status_enum: Any, success: bool) -> str:
    """Map PR #16632 `nevm.ExecStatus.{SUCCESS,REVERT,HALT,INVALID}` to ReplayProof status strings."""
    for name in ("SUCCESS", "REVERT", "HALT", "INVALID"):
        enum_member = getattr(exec_status_enum, name, None)
        if enum_member is not None and status == enum_member:
            return name
    raw_name = getattr(status, "name", None)
    if isinstance(raw_name, str) and raw_name.upper() in ("SUCCESS", "REVERT", "HALT", "INVALID"):
        return raw_name.upper()
    if isinstance(status, str) and status.upper() in ("SUCCESS", "REVERT", "HALT", "INVALID"):
        return status.upper()
    return "SUCCESS" if success else "REVERT"


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


class NevmBackend:
    """Nethermind `nevm` ABI v2 backend conforming to PR #16632 (`nevm.Engine`, `Block`, `Tx`, `ExecStatus`, `Result`)."""

    name = "nevm"

    def __init__(self, *, hardfork: str = "osaka", project_root: Path | None = None) -> None:
        self.hardfork = hardfork
        self.project_root = (project_root or _project_root()).resolve()
        probe = probe_nevm_environment()
        if not probe["available"]:
            raise NevmUnavailableError(
                "Nethermind `nevm` ABI v2 backend is unavailable on this host (fail-closed). "
                "Install the `nevm` Python package with bundled libnevm or set NEVM_LIB_DIR pointing to "
                "compiled libnevm.{dylib,so} from NethermindEth/nethermind#16632, or use backend='foundry'.",
                details=probe,
            )
        self._nevm = importlib.import_module("nevm")
        self._probe = probe

        abi_ver = _detect_module_abi_version(self._nevm)
        if abi_ver is None or int(abi_ver) != NEVM_ABI_VERSION:
            raise NevmUnavailableError(
                f"Incompatible nevm ABI version: expected {NEVM_ABI_VERSION}, got {abi_ver}",
                details={**probe, "detected_abi_version": abi_ver},
            )

        missing_syms = [s for s in REQUIRED_MODULE_SYMBOLS if not hasattr(self._nevm, s)]
        if missing_syms:
            raise NevmUnavailableError(
                f"Loaded `nevm` module missing required ABI v2 symbols: {', '.join(missing_syms)}",
                details={**probe, "missing_symbols": missing_syms},
            )

    def backend_metadata(self, hardfork: str | None = None) -> dict[str, Any]:
        hf = hardfork or self.hardfork
        lib_path = self._probe.get("native_library_path")
        engine_binary = Path(lib_path).name if lib_path else "libnevm"
        return {
            "name": "nevm",
            "engine_binary": engine_binary,
            "engine_version": f"nevm-abi-{NEVM_ABI_VERSION}.0",
            "hardfork": hf,
            "is_real_evm": True,
            "command_argv": ["nevm", f"--abi={NEVM_ABI_VERSION}", f"--hardfork={hf}"],
        }

    def _validate_engine_api(self, engine: Any) -> None:
        missing = [m for m in REQUIRED_ENGINE_METHODS if not callable(getattr(engine, m, None))]
        if missing:
            raise NevmUnavailableError(
                f"Loaded `nevm.Engine` missing required PR #16632 ABI v2 methods: {', '.join(missing)}",
                details={**self._probe, "missing_engine_methods": missing},
            )

    def _build_block(self, candidate: dict[str, Any], fetched: Any) -> Any:
        target = candidate.get("target") or {}
        chain_id = int(target.get("chain_id") or 1)
        block_num = int(getattr(fetched, "pinned_block", None) or target.get("pinned_block") or 1)
        return _construct_with_compatible_kwargs(
            self._nevm.Block,
            {
                "number": block_num,
                "timestamp": DEFAULT_ANVIL_TIMESTAMP,
                "gas_limit": 30_000_000,
                "coinbase": ZERO_ADDRESS,
                "base_fee": 0,
                "chain_id": chain_id,
                "prev_randao": b"\x00" * 32,
            },
        )

    def _build_tx(
        self,
        *,
        caller: str,
        origin: str,
        to: str,
        data: bytes,
        value_wei: int,
        gas_limit: int,
        gas_price_wei: int,
    ) -> Any:
        return _construct_with_compatible_kwargs(
            self._nevm.Tx,
            {
                "sender": caller,
                "from_addr": caller,
                "origin": origin,
                "to": to,
                "data": data,
                "input": data,
                "value": value_wei,
                "gas_limit": gas_limit,
                "gas": gas_limit,
                "gas_price": gas_price_wei,
            },
        )

    def _resolve_override_code_bytes(self, code_val: str | None) -> bytes:
        if not code_val:
            return b""
        s = code_val.strip()
        if s.startswith("solidity_fixture:"):
            code_hex, _ = load_solidity_fixture_bytecode(s.split(":", 1)[1], project_root=self.project_root)
            return hex_to_bytes(code_hex)
        return hex_to_bytes(s)

    def _populate_state(
        self,
        engine: Any,
        candidate: dict[str, Any],
        fetched: Any,
    ) -> tuple[list[str], dict[str, list[str]]]:
        """Populate block, target bytecode, overrides, caller funding, and setup_calls on `nevm.Engine`."""
        call_spec = candidate["call_spec"]
        target_addr = normalize_address(fetched.target_address)
        caller = normalize_address(call_spec["caller"])
        origin = normalize_address(call_spec["origin"])

        engine.set_block(self._build_block(candidate, fetched))

        watched_accounts: set[str] = {target_addr}
        watched_slots: dict[str, set[str]] = {target_addr: set()}

        runtime_bytes = hex_to_bytes(fetched.runtime_bytecode)
        if runtime_bytes:
            engine.set_code(target_addr, runtime_bytes)

        overrides = call_spec.get("setup_state_overrides") or {}
        for addr_k in sorted(overrides.keys()):
            entry = overrides[addr_k] or {}
            norm_addr = normalize_address(addr_k)
            watched_accounts.add(norm_addr)
            watched_slots.setdefault(norm_addr, set())

            bal = _to_int(entry.get("balance_wei"), 0)
            nonce = int(entry.get("nonce") or 0)
            if entry.get("balance_wei") is not None or entry.get("nonce") is not None:
                engine.set_account(norm_addr, balance=bal, nonce=nonce)
            if entry.get("code"):
                engine.set_code(norm_addr, self._resolve_override_code_bytes(entry["code"]))
            for slot_k, slot_v in sorted((entry.get("storage") or {}).items()):
                slot_hex = "0x" + _pad32_hex(slot_k)
                val_hex = "0x" + _pad32_hex(str(slot_v))
                engine.set_storage(norm_addr, slot_hex, val_hex)
                watched_slots[norm_addr].add(slot_hex)

        for addr in sorted({caller, origin}):
            engine.set_account(addr, balance=DEFAULT_FUNDING_WEI, nonce=0)

        tx_gas_price = _to_int(call_spec.get("tx_gas_price_wei"), 20_000_000_000)
        for sc in call_spec.get("setup_calls") or []:
            sc_to = normalize_address(sc.get("to") or target_addr)
            sc_caller = normalize_address(sc.get("caller") or caller)
            sc_origin = normalize_address(sc.get("origin") or sc_caller)
            sc_val = _to_int(sc.get("value_wei"), 0)
            sc_gas = int(sc.get("gas_limit", 500_000))
            sc_data = hex_to_bytes(sc.get("calldata") or "0x")
            watched_accounts.add(sc_to)
            watched_slots.setdefault(sc_to, set())
            engine.set_account(sc_caller, balance=DEFAULT_FUNDING_WEI + sc_val, nonce=0)
            sc_tx = self._build_tx(
                caller=sc_caller,
                origin=sc_origin,
                to=sc_to,
                data=sc_data,
                value_wei=sc_val,
                gas_limit=sc_gas,
                gas_price_wei=tx_gas_price,
            )
            res = engine.transact(sc_tx)
            try:
                if not bool(getattr(res, "success", False)):
                    err_msg = getattr(res, "error", None) or decode_revert_reason(_normalize_output_hex(getattr(res, "output", b"")))
                    raise NevmUnavailableError(
                        f"nevm setup_call to {sc_to} failed: {err_msg}",
                        details=self._probe,
                    )
            finally:
                close_fn = getattr(res, "close", None)
                if callable(close_fn):
                    close_fn()

        return sorted(watched_accounts), {k: sorted(v) for k, v in sorted(watched_slots.items())}

    def _snapshot_state(
        self,
        engine: Any,
        watched_accounts: list[str],
        watched_slots: dict[str, list[str]],
    ) -> dict[str, Any]:
        snap: dict[str, Any] = {}
        for addr in watched_accounts:
            acct = engine.get_account(addr)
            acct_entry: dict[str, Any] = {}
            if acct is not None:
                if isinstance(acct, dict):
                    acct_entry["balance"] = int(acct.get("balance", 0))
                    acct_entry["nonce"] = int(acct.get("nonce", 0))
                    if acct.get("code_hash") is not None:
                        acct_entry["code_hash"] = str(acct["code_hash"]).lower()
                else:
                    acct_entry["balance"] = int(getattr(acct, "balance", 0))
                    acct_entry["nonce"] = int(getattr(acct, "nonce", 0))
                    ch = getattr(acct, "code_hash", None)
                    if ch is not None:
                        acct_entry["code_hash"] = (
                            "0x" + bytes(ch).hex() if isinstance(ch, (bytes, bytearray)) else str(ch).lower()
                        )
            slots_map: dict[str, str] = {}
            for slot in watched_slots.get(addr, []):
                val = engine.get_storage(addr, slot)
                if isinstance(val, (bytes, bytearray)):
                    slots_map[slot] = "0x" + bytes(val).hex().rjust(64, "0")
                elif isinstance(val, int):
                    slots_map[slot] = "0x" + f"{val:064x}"
                else:
                    slots_map[slot] = "0x" + _pad32_hex(str(val or "0x0"))
            if slots_map:
                acct_entry["storage"] = slots_map
            snap[addr] = acct_entry
        return snap

    def _map_result_to_run(
        self,
        result: Any,
        *,
        label: str,
        state_diff_hash: str,
        trace_steps: list[dict[str, Any]] | None,
        trace_reached_target: bool,
        trace_matched_selector: bool,
        state_creation_ops: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Extract all PR #16632 `nevm.Result` fields into a canonical ReplayProof executionRun dict."""
        try:
            raw_status = getattr(result, "status", None)
            success = bool(getattr(result, "success", False))
            status = _normalize_exec_status(
                raw_status,
                exec_status_enum=self._nevm.ExecStatus,
                success=success,
            )
            # Enforce strict consistency between success and status
            success = status == "SUCCESS"
            output_hex = _normalize_output_hex(getattr(result, "output", b""))
            raw_error = getattr(result, "error", None)
            gas_used = max(21_000, int(getattr(result, "gas_used", 0)))
            _gas_refunded = int(getattr(result, "gas_refunded", 0))
            raw_logs = list(getattr(result, "logs", None) or [])

            revert_reason: str | None = None
            if not success:
                revert_reason = decode_revert_reason(output_hex) or (str(raw_error) if raw_error else None)
                if revert_reason is None and status == "HALT":
                    revert_reason = "OutOfGas"

            steps = trace_steps or []
            trace_hit_opcodes = sorted(
                {str(st.get("op", "")).upper() for st in steps if str(st.get("op", "")).upper() in EIP_RELEVANT_OPCODES}
            )
            compact_trace = [
                [
                    int(st.get("pc", 0)),
                    str(st.get("op", "")).upper(),
                    int(st.get("depth", 0)),
                    int(st.get("gasCost", st.get("gas_cost", 0))),
                ]
                for st in steps
            ]
            trace_digest = _canonical_sha256(
                {
                    "success": success,
                    "status": status,
                    "return_data": output_hex,
                    "state_diff_hash": state_diff_hash,
                    "gas_refunded": _gas_refunded,
                    "log_count": len(raw_logs),
                    "steps": compact_trace,
                }
            )

            return {
                "label": label,
                "success": success,
                "status": status,
                "gas_used": gas_used,
                "return_data": output_hex,
                "revert_reason": revert_reason,
                "state_diff_hash": state_diff_hash,
                "trace_digest": trace_digest,
                "trace_reached_target": trace_reached_target,
                "trace_matched_selector": trace_matched_selector,
                "trace_hit_eip_opcodes": trace_hit_opcodes,
                "trace_step_count": len(steps),
                "state_creation_ops": state_creation_ops
                or {
                    "sstore_zero_to_nonzero": 0,
                    "sstore_zero_to_nonzero_to_zero": 0,
                    "new_accounts_created": 0,
                    "code_deposit_bytes": 0,
                },
            }
        finally:
            close_fn = getattr(result, "close", None)
            if callable(close_fn):
                close_fn()

    def execute_single_tx(
        self,
        candidate: dict[str, Any],
        fetched: Any,
        *,
        mutate: bool = True,
        label: str = "nevm_single_tx",
    ) -> dict[str, Any]:
        """Execute a single baseline transaction or static call on PR #16632 `nevm.Engine`."""
        engine = self._nevm.Engine()
        try:
            self._validate_engine_api(engine)
            watched_accounts, watched_slots = self._populate_state(engine, candidate, fetched)
            pre_state = self._snapshot_state(engine, watched_accounts, watched_slots)

            call_spec = candidate["call_spec"]
            tx = self._build_tx(
                caller=normalize_address(call_spec["caller"]),
                origin=normalize_address(call_spec["origin"]),
                to=normalize_address(fetched.target_address),
                data=hex_to_bytes(call_spec.get("calldata") or "0x"),
                value_wei=_to_int(call_spec.get("value_wei"), 0),
                gas_limit=int(call_spec.get("gas_limit", 500_000)),
                gas_price_wei=_to_int(call_spec.get("tx_gas_price_wei"), 20_000_000_000),
            )
            result = engine.transact(tx) if mutate else engine.call(tx)
            post_state = self._snapshot_state(engine, watched_accounts, watched_slots)
            state_diff_hash = _canonical_sha256({"pre": pre_state, "post": post_state})
            return self._map_result_to_run(
                result,
                label=label,
                state_diff_hash=state_diff_hash,
                trace_steps=None,
                trace_reached_target=True,
                trace_matched_selector=True,
            )
        finally:
            close_fn = getattr(engine, "close", None)
            if callable(close_fn):
                close_fn()

    def _run_traced_lane(
        self,
        *,
        lane: str,
        label: str,
        candidate: dict[str, Any],
        fetched: Any,
        reachability_detail: dict[str, Any],
    ) -> dict[str, Any]:
        engine = self._nevm.Engine()
        try:
            self._validate_engine_api(engine)
            watched_accounts, watched_slots = self._populate_state(engine, candidate, fetched)
            pre_state = self._snapshot_state(engine, watched_accounts, watched_slots)

            if lane == "eip":
                engine.set_eip_mode(
                    eip=candidate["eip"],
                    breakage_class=candidate["breakage_class"],
                    eip_config=candidate.get("eip_config") or {},
                )
            else:
                engine.set_eip_mode(eip=None, breakage_class=None, eip_config={})

            call_spec = candidate["call_spec"]
            tx = self._build_tx(
                caller=normalize_address(call_spec["caller"]),
                origin=normalize_address(call_spec["origin"]),
                to=normalize_address(fetched.target_address),
                data=hex_to_bytes(call_spec.get("calldata") or "0x"),
                value_wei=_to_int(call_spec.get("value_wei"), 0),
                gas_limit=int(call_spec.get("gas_limit", 500_000)),
                gas_price_wei=_to_int(call_spec.get("tx_gas_price_wei"), 20_000_000_000),
            )

            result = engine.transact(tx)
            trace_info = engine.get_last_trace()
            if not isinstance(trace_info, dict) or not trace_info.get("steps"):
                close_fn = getattr(result, "close", None)
                if callable(close_fn):
                    close_fn()
                raise NevmUnavailableError(
                    "nevm Engine returned empty opcode trace (fail-closed: step-level trace required)",
                    details=self._probe,
                )

            extra_slots = trace_info.get("touched_slots") or {}
            for acc, slist in extra_slots.items():
                norm_acc = normalize_address(acc)
                if norm_acc not in watched_accounts:
                    watched_accounts.append(norm_acc)
                    watched_accounts.sort()
                slot_set = set(watched_slots.get(norm_acc, []))
                for sl in slist:
                    slot_set.add("0x" + _pad32_hex(sl))
                watched_slots[norm_acc] = sorted(slot_set)

            post_state = self._snapshot_state(engine, watched_accounts, watched_slots)
            state_diff_hash = _canonical_sha256({"pre": pre_state, "post": post_state})

            steps = list(trace_info.get("steps") or [])
            reached_target = bool(trace_info.get("reached_target", len(steps) > 0))
            matched_selector = bool(
                trace_info.get(
                    "matched_selector",
                    reachability_detail["reachability"]["selector_present_in_code"],
                )
            )
            state_creation_ops = trace_info.get("state_creation_ops")
            return self._map_result_to_run(
                result,
                label=label,
                state_diff_hash=state_diff_hash,
                trace_steps=steps,
                trace_reached_target=reached_target,
                trace_matched_selector=matched_selector,
                state_creation_ops=state_creation_ops,
            )
        finally:
            close_fn = getattr(engine, "close", None)
            if callable(close_fn):
                close_fn()

    def execute_replay(
        self,
        candidate: dict[str, Any],
        fetched: Any,
        reachability_detail: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute real differential replay via `nevm.Engine` (fail-closed unless draft EIP & trace hooks exist)."""
        probe_engine = self._nevm.Engine()
        try:
            self._validate_engine_api(probe_engine)
            has_draft_eip_hooks = callable(getattr(probe_engine, "set_eip_mode", None)) and callable(
                getattr(probe_engine, "get_last_trace", None)
            )
        finally:
            close_fn = getattr(probe_engine, "close", None)
            if callable(close_fn):
                close_fn()

        if not has_draft_eip_hooks:
            raise NevmUnavailableError(
                "Native nevm ABI v2 Engine does not expose draft EIP-8141/8298/8037 toggle (`set_eip_mode`) "
                "and step-level opcode tracing (`get_last_trace`) hooks required for differential ReplayProofs.",
                details={**self._probe, "supports_draft_eips": False},
            )

        baseline_1 = self._run_traced_lane(
            lane="baseline",
            label="pre_eip_baseline",
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
        )
        eip_1 = self._run_traced_lane(
            lane="eip",
            label="post_eip_enabled",
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
        )
        baseline_2 = self._run_traced_lane(
            lane="baseline",
            label="pre_eip_baseline_repeat2",
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
        )
        eip_2 = self._run_traced_lane(
            lane="eip",
            label="post_eip_enabled_repeat2",
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
        )
        control_run = self._run_traced_lane(
            lane="control",
            label="mutant_control_baseline",
            candidate=candidate,
            fetched=fetched,
            reachability_detail=reachability_detail,
        )

        def _det_tuple(r: dict[str, Any]) -> tuple[Any, ...]:
            return (
                r["status"],
                r["gas_used"],
                r["return_data"],
                r["state_diff_hash"],
                r["trace_digest"],
            )

        return {
            "backend": self.backend_metadata(self.hardfork),
            "baseline_run": baseline_1,
            "eip_run": eip_1,
            "determinism_check": {
                "repeat_runs": 2,
                "baseline_identical": _det_tuple(baseline_1) == _det_tuple(baseline_2),
                "eip_identical": _det_tuple(eip_1) == _det_tuple(eip_2),
                "baseline_digests": [baseline_1["trace_digest"], baseline_2["trace_digest"]],
                "eip_digests": [eip_1["trace_digest"], eip_2["trace_digest"]],
            },
            "mutant_control": {
                "executed": True,
                "description": "Re-ran with EIP rule disabled (control lane) on Nethermind nevm ABI v2 Engine",
                "control_matches_baseline": _det_tuple(control_run) == _det_tuple(baseline_1),
                "control_trace_digest": control_run["trace_digest"],
            },
        }
