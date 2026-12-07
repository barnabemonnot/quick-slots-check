"""Comprehensive tests for the Nethermind `nevm` ABI v2 backend adapter (NethermindEth/nethermind#16632).

Covers:
- Environment probing (`NEVM_LIB_DIR` AND bundled package `libnevm`)
- ABI v2 verification (`nevm.ABI_VERSION` and `nevm.abi_version()`, plus mismatch fail-closed)
- `backend_metadata()` schema & real-EVM checks
- Full PR #16632 `nevm.Engine` adapter flow (`set_block`, `set_account`, `set_code`, `set_storage`,
  `get_account`, `get_storage`, `call`, `transact`, `Block`, `Tx`, `ExecStatus`, `Result.*` + `.close()`)
- Fail-closed behavior on missing symbols/methods, stock Engine lacking draft EIP toggles/tracing,
  empty traces, and failed setup calls
- End-to-end `run_replay(..., backend="nevm")` + cross-backend L5 consensus against real Foundry EVM
"""

from __future__ import annotations

import enum
import json
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from refuter.verifier.adversary_checks import check_l5_mainnet_or_cross_backend, check_real_evm_backend
from refuter.replay import compute_proof_hash, fetch_contract, run_replay
from refuter.replay.backend_nevm import (
    ABI_VERSION,
    NEVM_ABI_VERSION,
    NevmBackend,
    NevmUnavailableError,
    probe_nevm_environment,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = PROJECT_ROOT / "fixtures" / "replay"


def _load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _encode_error_string(msg: str) -> bytes:
    raw_msg = msg.encode("utf-8")
    pad = (32 - (len(raw_msg) % 32)) % 32
    return (
        bytes.fromhex("08c379a0")
        + (32).to_bytes(32, "big")
        + len(raw_msg).to_bytes(32, "big")
        + raw_msg
        + (b"\x00" * pad)
    )


def _make_pr16632_module(
    *,
    abi_ver: int = 2,
    use_abi_fn: bool = True,
    bundled_lib_path: Path | None = None,
    with_draft_eip_hooks: bool = False,
    exec_behavior: Any = None,
) -> types.ModuleType:
    """Build an in-memory PR #16632 ABI v2 conforming `nevm` Python binding module."""
    mod = types.ModuleType("nevm")
    if bundled_lib_path is not None:
        mod.__file__ = str(bundled_lib_path.parent / "__init__.py")

    mod.ABI_VERSION = abi_ver  # type: ignore[attr-defined]
    if use_abi_fn:
        mod.abi_version = lambda: abi_ver  # type: ignore[attr-defined]

    class ExecStatus(enum.IntEnum):
        SUCCESS = 0
        REVERT = 1
        HALT = 2
        INVALID = 3

    @dataclass
    class Block:
        number: int = 1
        timestamp: int = 0
        gas_limit: int = 30_000_000
        coinbase: str = "0x0000000000000000000000000000000000000000"
        base_fee: int = 0
        chain_id: int = 1
        prev_randao: bytes = b"\x00" * 32

    @dataclass
    class Tx:
        sender: str
        to: str
        data: bytes = b""
        value: int = 0
        gas_limit: int = 500_000
        gas_price: int = 0
        origin: str | None = None

    @dataclass
    class AccountState:
        balance: int = 0
        nonce: int = 0
        code: bytes = b""
        storage: dict[str, str] = field(default_factory=dict)

    class Result:
        def __init__(
            self,
            *,
            status: ExecStatus,
            output: bytes = b"",
            error: str | None = None,
            gas_used: int = 25_000,
            gas_refunded: int = 0,
            logs: list[dict[str, Any]] | None = None,
        ) -> None:
            self.status = status
            self.success = status == ExecStatus.SUCCESS
            self.output = output
            self.error = error
            self.gas_used = gas_used
            self.gas_refunded = gas_refunded
            self.logs = logs or []
            self.closed = False

        def close(self) -> None:
            self.closed = True

    recorded: dict[str, Any] = {
        "engines_created": 0,
        "engines_closed": 0,
        "results": [],
        "blocks": [],
        "txs": [],
        "calls": [],
    }
    mod._recorded = recorded  # type: ignore[attr-defined]

    class Engine:
        def __init__(self) -> None:
            recorded["engines_created"] += 1
            self.block: Block | None = None
            self.accounts: dict[str, AccountState] = {}
            self.eip_mode: dict[str, Any] = {}
            self._last_trace: dict[str, Any] | None = None
            self.closed = False

        def set_block(self, block: Block) -> None:
            self.block = block
            recorded["blocks"].append(block)

        def set_account(self, address: str, *, balance: int = 0, nonce: int = 0) -> None:
            key = address.lower()
            acc = self.accounts.setdefault(key, AccountState())
            acc.balance = balance
            acc.nonce = nonce

        def set_code(self, address: str, code: bytes) -> None:
            key = address.lower()
            acc = self.accounts.setdefault(key, AccountState())
            acc.code = bytes(code)

        def set_storage(self, address: str, slot: str, value: str) -> None:
            key = address.lower()
            acc = self.accounts.setdefault(key, AccountState())
            acc.storage[slot.lower()] = value.lower()

        def get_account(self, address: str) -> dict[str, Any]:
            acc = self.accounts.get(address.lower(), AccountState())
            return {"balance": acc.balance, "nonce": acc.nonce}

        def get_storage(self, address: str, slot: str) -> str:
            acc = self.accounts.get(address.lower(), AccountState())
            return acc.storage.get(slot.lower(), "0x" + "00" * 32)

        def _exec(self, tx: Tx, *, mutate: bool) -> Result:
            if mutate:
                recorded["txs"].append(tx)
            else:
                recorded["calls"].append(tx)
            if callable(exec_behavior):
                res, trace = exec_behavior(self, tx, mutate, Result, ExecStatus)
            else:
                # Default deterministic behavior: mutate storage slot 0x0 on transact
                if mutate:
                    slot0 = "0x" + "00" * 32
                    self.set_storage(tx.to, slot0, "0x" + (1).to_bytes(32, "big").hex())
                res = Result(
                    status=ExecStatus.SUCCESS,
                    output=(1).to_bytes(32, "big"),
                    gas_used=43_210,
                    gas_refunded=0,
                    logs=[],
                )
                trace = {
                    "steps": [
                        {"pc": 0, "op": "PUSH1", "depth": 0, "gasCost": 3},
                        {"pc": 2, "op": "ORIGIN", "depth": 0, "gasCost": 2},
                        {"pc": 3, "op": "SSTORE", "depth": 0, "gasCost": 20000},
                    ],
                    "reached_target": True,
                    "matched_selector": True,
                    "touched_slots": {tx.to: ["0x" + "00" * 32]},
                }
            self._last_trace = trace
            recorded["results"].append(res)
            return res

        def call(self, tx: Tx) -> Result:
            return self._exec(tx, mutate=False)

        def transact(self, tx: Tx) -> Result:
            return self._exec(tx, mutate=True)

        def close(self) -> None:
            if not self.closed:
                self.closed = True
                recorded["engines_closed"] += 1

    if with_draft_eip_hooks:

        def set_eip_mode(
            self: Engine,
            *,
            eip: str | None,
            breakage_class: str | None,
            eip_config: dict[str, Any],
        ) -> None:
            self.eip_mode = {"eip": eip, "breakage_class": breakage_class, "eip_config": eip_config}

        def get_last_trace(self: Engine) -> dict[str, Any] | None:
            return self._last_trace

        Engine.set_eip_mode = set_eip_mode  # type: ignore[attr-defined]
        Engine.get_last_trace = get_last_trace  # type: ignore[attr-defined]

    mod.ExecStatus = ExecStatus  # type: ignore[attr-defined]
    mod.Block = Block  # type: ignore[attr-defined]
    mod.Tx = Tx  # type: ignore[attr-defined]
    mod.Result = Result  # type: ignore[attr-defined]
    mod.Engine = Engine  # type: ignore[attr-defined]
    return mod


def test_probe_nevm_unavailable_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.delitem(sys.modules, "nevm", raising=False)
    probe = probe_nevm_environment()
    assert probe["abi_version"] == ABI_VERSION == NEVM_ABI_VERSION == 2
    assert probe["available"] is False
    assert probe["native_library_path"] is None
    assert probe["python_module_available"] is False


def test_probe_detects_nevm_lib_dir_and_bundled_package_lib(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Via NEVM_LIB_DIR
    lib_dir = tmp_path / "env_lib"
    lib_dir.mkdir()
    lib_file = lib_dir / "libnevm.so"
    lib_file.write_bytes(b"\x7fELF")

    mod_env = _make_pr16632_module(abi_ver=2, use_abi_fn=True)
    monkeypatch.setenv("NEVM_LIB_DIR", str(lib_dir))
    monkeypatch.setitem(sys.modules, "nevm", mod_env)

    probe_env = probe_nevm_environment()
    assert probe_env["available"] is True
    assert probe_env["native_library_source"] == "NEVM_LIB_DIR"
    assert probe_env["native_library_path"] == str(lib_file)
    assert probe_env["detected_abi_version"] == 2

    # 2. Via bundled package libnevm.dylib with NEVM_LIB_DIR unset
    pkg_dir = tmp_path / "nevm_pkg"
    pkg_dir.mkdir()
    bundled_lib = pkg_dir / "libnevm.dylib"
    bundled_lib.write_bytes(b"\xcf\xfa\xed\xfe")

    mod_bundled = _make_pr16632_module(abi_ver=2, use_abi_fn=False, bundled_lib_path=bundled_lib)
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod_bundled)

    probe_bundled = probe_nevm_environment()
    assert probe_bundled["available"] is True
    assert probe_bundled["native_library_source"] == "bundled"
    assert probe_bundled["native_library_path"] == str(bundled_lib)
    assert probe_bundled["detected_abi_version"] == 2

    backend = NevmBackend()
    meta = backend.backend_metadata("osaka")
    assert meta == {
        "name": "nevm",
        "engine_binary": "libnevm.dylib",
        "engine_version": "nevm-abi-2.0",
        "hardfork": "osaka",
        "is_real_evm": True,
        "command_argv": ["nevm", "--abi=2", "--hardfork=osaka"],
    }


@pytest.mark.parametrize("bad_abi,use_fn", [(1, True), (3, False)])
def test_nevm_abi_mismatch_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_abi: int,
    use_fn: bool,
) -> None:
    lib_file = tmp_path / "libnevm.dylib"
    lib_file.write_bytes(b"bin")
    mod = _make_pr16632_module(abi_ver=bad_abi, use_abi_fn=use_fn, bundled_lib_path=lib_file)
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod)

    with pytest.raises(NevmUnavailableError, match="Incompatible nevm ABI version") as exc_info:
        NevmBackend()
    assert exc_info.value.code == "RPC_OR_ENV_UNAVAILABLE"
    assert exc_info.value.details["detected_abi_version"] == bad_abi


def test_nevm_missing_symbols_or_engine_methods_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib_file = tmp_path / "libnevm.so"
    lib_file.write_bytes(b"bin")

    # Missing ExecStatus on module
    mod_bad_sym = _make_pr16632_module(abi_ver=2, bundled_lib_path=lib_file)
    delattr(mod_bad_sym, "ExecStatus")
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod_bad_sym)
    with pytest.raises(NevmUnavailableError, match="missing required ABI v2 symbols"):
        NevmBackend()

    # Engine missing get_storage / set_block
    mod_bad_engine = _make_pr16632_module(abi_ver=2, bundled_lib_path=lib_file)
    delattr(mod_bad_engine.Engine, "get_storage")
    monkeypatch.setitem(sys.modules, "nevm", mod_bad_engine)
    backend = NevmBackend()
    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    fetched = fetch_contract(cand["target"])
    with pytest.raises(NevmUnavailableError, match="missing required PR #16632 ABI v2 methods"):
        backend.execute_single_tx(cand, fetched)


def test_nevm_engine_single_tx_state_tx_result_mapping_and_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib_file = tmp_path / "libnevm.dylib"
    lib_file.write_bytes(b"bin")

    status_outcomes = [
        ("SUCCESS", b"\x00" * 31 + b"\x64", None, 42_000, 4_800, [{"topics": ["0x01"]}]),
        ("REVERT", _encode_error_string("only EOA origin"), None, 28_500, 0, []),
        ("HALT", b"", None, 500_000, 0, []),
        ("INVALID", b"", "invalid opcode 0xfe", 23_000, 0, []),
    ]
    call_idx = {"n": 0}

    def _behavior(engine: Any, tx: Any, mutate: bool, ResultCls: Any, StatusEnum: Any) -> tuple[Any, dict[str, Any]]:
        if tx.to.lower() == "0x0000000000000000000000000000000000008298" and tx.data.startswith(bytes.fromhex("bd05f772")):
            # setup_call succeeds cleanly
            return ResultCls(status=StatusEnum.SUCCESS, output=b"\x01" * 32, gas_used=30_000), {}
        name, out, err, gas_u, gas_r, logs = status_outcomes[call_idx["n"]]
        call_idx["n"] += 1
        if mutate and name == "SUCCESS":
            engine.set_storage(tx.to, "0x" + "00" * 32, "0x" + (100).to_bytes(32, "big").hex())
        return (
            ResultCls(
                status=getattr(StatusEnum, name),
                output=out,
                error=err,
                gas_used=gas_u,
                gas_refunded=gas_r,
                logs=logs,
            ),
            {},
        )

    mod = _make_pr16632_module(abi_ver=2, bundled_lib_path=lib_file, exec_behavior=_behavior)
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod)

    backend = NevmBackend()
    cand = _load_fixture("eip8298_codehash_pinned_registry.json")
    fetched = fetch_contract(cand["target"])

    # 1. SUCCESS via transact(Tx) — also exercises setup_state_overrides & setup_calls
    run_ok = backend.execute_single_tx(cand, fetched, mutate=True, label="ok")
    assert run_ok["success"] is True
    assert run_ok["status"] == "SUCCESS"
    assert run_ok["gas_used"] == 42_000
    assert run_ok["return_data"] == "0x" + "00" * 31 + "64"
    assert run_ok["revert_reason"] is None

    # 2. REVERT via call(Tx) (`mutate=False`)
    run_rev = backend.execute_single_tx(cand, fetched, mutate=False, label="rev")
    assert run_rev["success"] is False
    assert run_rev["status"] == "REVERT"
    assert run_rev["revert_reason"] == "only EOA origin"

    # 3. HALT -> defaults to OutOfGas
    run_halt = backend.execute_single_tx(cand, fetched, mutate=True, label="halt")
    assert run_halt["success"] is False
    assert run_halt["status"] == "HALT"
    assert run_halt["revert_reason"] == "OutOfGas"

    # 4. INVALID -> preserves result.error
    run_inv = backend.execute_single_tx(cand, fetched, mutate=True, label="invalid")
    assert run_inv["success"] is False
    assert run_inv["status"] == "INVALID"
    assert run_inv["revert_reason"] == "invalid opcode 0xfe"

    # Verify every Result and Engine was properly closed and call() vs transact() were used
    assert len(mod._recorded["calls"]) == 1
    assert len(mod._recorded["txs"]) >= 4  # setup calls + transact calls
    assert all(r.closed for r in mod._recorded["results"])
    assert mod._recorded["engines_created"] == mod._recorded["engines_closed"] == 4


def test_stock_pr16632_engine_fails_closed_on_execute_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stock PR #16632 libnevm without draft EIP toggle/trace hooks MUST fail closed on run_replay."""
    lib_file = tmp_path / "libnevm.dylib"
    lib_file.write_bytes(b"bin")
    mod = _make_pr16632_module(abi_ver=2, bundled_lib_path=lib_file, with_draft_eip_hooks=False)
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod)

    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    with pytest.raises(NevmUnavailableError, match="set_eip_mode"):
        run_replay(cand, backend="nevm")


def test_nevm_empty_trace_and_failed_setup_call_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib_file = tmp_path / "libnevm.dylib"
    lib_file.write_bytes(b"bin")

    # Empty trace fails closed
    def _empty_trace(engine: Any, tx: Any, mutate: bool, ResultCls: Any, StatusEnum: Any) -> tuple[Any, dict[str, Any]]:
        return ResultCls(status=StatusEnum.SUCCESS, gas_used=25_000), {"steps": []}

    mod_empty = _make_pr16632_module(
        abi_ver=2,
        bundled_lib_path=lib_file,
        with_draft_eip_hooks=True,
        exec_behavior=_empty_trace,
    )
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod_empty)
    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    with pytest.raises(NevmUnavailableError, match="empty opcode trace"):
        run_replay(cand, backend="nevm")
    assert all(r.closed for r in mod_empty._recorded["results"])

    # Failed setup_call fails closed and still closes Result
    def _fail_setup(engine: Any, tx: Any, mutate: bool, ResultCls: Any, StatusEnum: Any) -> tuple[Any, dict[str, Any]]:
        return ResultCls(status=StatusEnum.REVERT, output=_encode_error_string("setup boom"), gas_used=25_000), {}

    mod_setup = _make_pr16632_module(
        abi_ver=2,
        bundled_lib_path=lib_file,
        with_draft_eip_hooks=False,
        exec_behavior=_fail_setup,
    )
    monkeypatch.setitem(sys.modules, "nevm", mod_setup)
    cand_setup = _load_fixture("eip8298_codehash_pinned_registry.json")
    fetched_setup = fetch_contract(cand_setup["target"])
    with pytest.raises(NevmUnavailableError, match="setup boom"):
        NevmBackend().execute_single_tx(cand_setup, fetched_setup)
    assert all(r.closed for r in mod_setup._recorded["results"])


def test_nevm_full_replay_and_cross_backend_l5_consensus_with_foundry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify full PR #16632 nevm replay integrates with run_replay() and L5 cross-backend consensus."""
    lib_file = tmp_path / "libnevm.dylib"
    lib_file.write_bytes(b"bin")

    cand = _load_fixture("eip8141_origin_guarded_vault.json")
    foundry_proof = run_replay(cand, backend="foundry")

    def _eip8141_behavior(
        engine: Any,
        tx: Any,
        mutate: bool,
        ResultCls: Any,
        StatusEnum: Any,
    ) -> tuple[Any, dict[str, Any]]:
        is_eip = engine.eip_mode.get("eip") == "EIP-8141"
        if not is_eip:
            engine.set_storage(tx.to, "0x" + "00" * 32, "0x" + (100).to_bytes(32, "big").hex())
            return (
                ResultCls(
                    status=StatusEnum.SUCCESS,
                    output=(100).to_bytes(32, "big"),
                    gas_used=66_500,
                ),
                {
                    "steps": [
                        {"pc": 0, "op": "CALLDATALOAD", "depth": 0, "gasCost": 3},
                        {"pc": 40, "op": "ORIGIN", "depth": 0, "gasCost": 2},
                        {"pc": 60, "op": "SSTORE", "depth": 0, "gasCost": 20000},
                    ],
                    "reached_target": True,
                    "matched_selector": True,
                    "touched_slots": {tx.to: ["0x" + "00" * 32]},
                },
            )
        return (
            ResultCls(
                status=StatusEnum.REVERT,
                output=_encode_error_string("only EOA origin"),
                gas_used=23_500,
            ),
            {
                "steps": [
                    {"pc": 0, "op": "CALLDATALOAD", "depth": 0, "gasCost": 3},
                    {"pc": 40, "op": "ORIGIN", "depth": 0, "gasCost": 2},
                    {"pc": 45, "op": "REVERT", "depth": 0, "gasCost": 0},
                ],
                "reached_target": True,
                "matched_selector": True,
            },
        )

    mod = _make_pr16632_module(
        abi_ver=2,
        bundled_lib_path=lib_file,
        with_draft_eip_hooks=True,
        exec_behavior=_eip8141_behavior,
    )
    monkeypatch.delenv("NEVM_LIB_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "nevm", mod)

    nevm_proof = run_replay(cand, backend="nevm")
    assert nevm_proof["proof_hash"] == compute_proof_hash(nevm_proof)
    assert nevm_proof["backend"]["name"] == "nevm"
    assert nevm_proof["backend"]["engine_binary"] == "libnevm.dylib"
    assert nevm_proof["determinism_check"]["baseline_identical"] is True
    assert nevm_proof["determinism_check"]["eip_identical"] is True
    assert nevm_proof["mutant_control"]["control_matches_baseline"] is True
    assert nevm_proof["divergence_observed"]["diverged"] is True
    assert nevm_proof["divergence_observed"]["kind"] == "REVERT_ON_EIP"

    # Passes real-EVM backend verification AND L5 cross-backend consensus against real Foundry proof!
    backend_check = check_real_evm_backend(nevm_proof)
    assert backend_check.passed is True, backend_check.reasons

    l5_status, l5_codes, l5_reasons, _ = check_l5_mainnet_or_cross_backend(
        cand, foundry_proof, secondary_proof=nevm_proof
    )
    assert l5_status == "PASS", l5_reasons
    assert l5_codes == []

    # Cross-backend disagreement MUST fail L5
    tampered_nevm = json.loads(json.dumps(nevm_proof))
    tampered_nevm["eip_run"]["success"] = True
    tampered_nevm["eip_run"]["status"] = "SUCCESS"
    tampered_nevm["divergence_observed"]["diverged"] = False
    tampered_nevm["divergence_observed"]["kind"] = None
    tampered_nevm["proof_hash"] = compute_proof_hash(tampered_nevm)

    l5_bad_status, l5_bad_codes, _, _ = check_l5_mainnet_or_cross_backend(
        cand, foundry_proof, secondary_proof=tampered_nevm
    )
    assert l5_bad_status == "FAIL"
    assert "DIVERGENCE_MISMATCHES_CLAIM" in l5_bad_codes
