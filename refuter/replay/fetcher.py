"""Live mainnet RPC, Sourcify v2, local bytecode, and Solidity fixture contract fetcher.

Zero third-party dependencies (Python stdlib only). Strictly fail-closed on RPC/build errors.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .reachability import hex_to_bytes

DEFAULT_MAINNET_RPCS: tuple[str, ...] = (
    "https://ethereum-rpc.publicnode.com",
    "https://eth.drpc.org",
    "https://rpc.flashbots.net",
)

SOURCIFY_V2_BASE = "https://sourcify.dev/server/v2/contract/1"
EMPTY_CODE_HASH = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

# Keccak-256 round constants & rotation offsets (pure Python stdlib — Ethereum Keccak, NOT NIST SHA3)
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_RHO = (
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
)
_KECCAK_PI = tuple(
    y + 5 * ((2 * x + 3 * y) % 5)
    for y in range(5)
    for x in range(5)
)
_MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]
        # Rho & Pi
        b = [0] * 25
        for i in range(25):
            b[_KECCAK_PI[i]] = _rotl64(state[i], _KECCAK_RHO[i])
        # Chi
        for y in range(0, 25, 5):
            t0, t1, t2, t3, t4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            state[y] = t0 ^ ((~t1 & _MASK64) & t2)
            state[y + 1] = t1 ^ ((~t2 & _MASK64) & t3)
            state[y + 2] = t2 ^ ((~t3 & _MASK64) & t4)
            state[y + 3] = t3 ^ ((~t4 & _MASK64) & t0)
            state[y + 4] = t4 ^ ((~t0 & _MASK64) & t1)
        # Iota
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (0x01 domain separator, rate=136 bytes)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


class FetchError(RuntimeError):
    """Raised on any RPC, Sourcify, bytecode, or Solidity fixture fetch failure (fail-closed)."""


@dataclass(frozen=True)
class FetchedContract:
    source: str
    rpc_url: str | None
    pinned_block: int | None
    pinned_block_hash: str | None
    target_address: str
    runtime_bytecode: str
    onchain_code_hash: str
    sourcify_match: str | None
    abi: list[dict[str, Any]] | None = None


def normalize_address(addr: str) -> str:
    cleaned = addr.strip()
    if not cleaned.startswith(("0x", "0X")) or len(cleaned) != 42:
        raise FetchError(f"Invalid Ethereum address: {addr!r}")
    try:
        int(cleaned[2:], 16)
    except ValueError as exc:
        raise FetchError(f"Non-hex Ethereum address: {addr!r}") from exc
    return "0x" + cleaned[2:].lower()


_SAFE_FIXTURE_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def validate_rpc_url(rpc_url: str) -> str:
    """Strictly validate that an RPC URL uses http:// or https:// and is not a CLI flag or file:// URI."""
    if not isinstance(rpc_url, str):
        raise FetchError(f"Invalid rpc_url type: {type(rpc_url).__name__}")
    cleaned = rpc_url.strip()
    if not cleaned or cleaned.startswith("-"):
        raise FetchError(f"Rejected unsafe rpc_url: {rpc_url!r}")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise FetchError(f"rpc_url must use http:// or https:// with a valid host, got: {rpc_url!r}")
    return cleaned


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout_s: float = 15.0) -> Any:
    safe_url = validate_rpc_url(rpc_url)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(
        safe_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "eip-refuter-swarm/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise FetchError(f"RPC call {method} failed on {rpc_url}: {exc}") from exc

    if "error" in body and body["error"] is not None:
        raise FetchError(f"RPC error on {rpc_url} ({method}): {body['error']}")
    if "result" not in body:
        raise FetchError(f"Malformed RPC response on {rpc_url} ({method}): {body}")
    return body["result"]


def fetch_sourcify_v2(address: str, timeout_s: float = 10.0) -> tuple[str | None, list[dict[str, Any]] | None]:
    """Query Sourcify API v2 for verification match status and ABI (mainnet chainId=1)."""
    url = f"{SOURCIFY_V2_BASE}/{address}?fields=runtimeBytecode,abi,compilation"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "eip-refuter-swarm/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "none", None
        return None, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None, None

    match = data.get("match")
    if match not in ("exact_match", "match", "partial_match"):
        match = "none" if match is None else str(match)
    abi = data.get("abi") if isinstance(data.get("abi"), list) else None
    return match, abi


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _find_forge_binary() -> str:
    found = shutil.which("forge")
    if found:
        return found
    fallback = Path.home() / ".foundry" / "bin" / "forge"
    if fallback.is_file():
        return str(fallback)
    raise FetchError("Foundry `forge` binary not found in PATH or $HOME/.foundry/bin/forge")


def load_solidity_fixture_bytecode(
    contract_spec: str,
    *,
    project_root: Path | None = None,
) -> tuple[str, list[dict[str, Any]] | None]:
    """Load compiled runtime bytecode from Foundry artifacts, building if needed (strictly contained in contracts/out)."""
    root = (project_root or _project_root()).resolve()
    spec = contract_spec.strip()
    if not spec or "/" in spec or "\\" in spec or ".." in spec or "\x00" in spec:
        raise FetchError(f"Rejected unsafe fixture_contract specifier: {contract_spec!r}")

    if ":" in spec:
        sol_file, contract_name = spec.split(":", 1)
    else:
        sol_file, contract_name = "SyntheticTargets.sol", spec

    if (
        not _SAFE_FIXTURE_PART_RE.match(sol_file)
        or not _SAFE_FIXTURE_PART_RE.match(contract_name)
        or ".." in sol_file
        or ".." in contract_name
    ):
        raise FetchError(f"Invalid fixture_contract components: {contract_spec!r}")

    out_root = (root / "contracts" / "out").resolve()
    artifact_path = (out_root / sol_file / f"{contract_name}.json").resolve()
    try:
        artifact_path.relative_to(out_root)
    except ValueError as exc:
        raise FetchError(f"Fixture artifact escapes contracts/out: {contract_spec!r}") from exc

    if not artifact_path.exists():
        forge_bin = _find_forge_binary()
        try:
            proc = subprocess.run(
                [forge_bin, "build"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FetchError(f"forge build failed while loading {contract_spec}: {exc}") from exc
        if proc.returncode != 0:
            raise FetchError(f"forge build failed while loading {contract_spec}: {proc.stderr.strip()}")
    if not artifact_path.exists():
        raise FetchError(f"Compiled Solidity fixture artifact not found: {artifact_path}")

    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    deployed_obj = data.get("deployedBytecode", {}).get("object", "")
    if not isinstance(deployed_obj, str) or not deployed_obj.startswith("0x") or len(deployed_obj) <= 2:
        raise FetchError(f"Empty deployedBytecode for fixture {contract_spec}")
    abi = data.get("abi") if isinstance(data.get("abi"), list) else None
    return deployed_obj.lower(), abi


def fetch_contract(
    target: dict[str, Any],
    *,
    rpc_url: str | None = None,
    project_root: Path | None = None,
    query_sourcify: bool = True,
) -> FetchedContract:
    """Fetch contract runtime bytecode and live binding metadata for mainnet, local_bytecode, or solidity_fixture."""
    source = target.get("source")
    if source not in ("mainnet", "local_bytecode", "solidity_fixture"):
        raise FetchError(f"Unsupported target.source: {source!r}")

    address = normalize_address(target.get("address", "0x0000000000000000000000000000000000001000"))

    if source == "local_bytecode":
        raw_hex = target.get("runtime_bytecode")
        if not isinstance(raw_hex, str) or not raw_hex.startswith(("0x", "0X")) or len(raw_hex) <= 2:
            raise FetchError("local_bytecode target requires non-empty 0x-prefixed runtime_bytecode")
        raw_bytes = hex_to_bytes(raw_hex)
        code_hash = keccak256_hex(raw_bytes)
        return FetchedContract(
            source="local_bytecode",
            rpc_url=None,
            pinned_block=target.get("pinned_block") or 0,
            pinned_block_hash=target.get("pinned_block_hash"),
            target_address=address,
            runtime_bytecode="0x" + raw_bytes.hex(),
            onchain_code_hash=code_hash,
            sourcify_match=None,
        )

    if source == "solidity_fixture":
        fixture_contract = target.get("fixture_contract") or target.get("contract_name")
        if not isinstance(fixture_contract, str) or not fixture_contract.strip():
            raise FetchError("solidity_fixture target requires target.fixture_contract or target.contract_name")
        runtime_hex, abi = load_solidity_fixture_bytecode(fixture_contract.strip(), project_root=project_root)
        raw_bytes = hex_to_bytes(runtime_hex)
        code_hash = keccak256_hex(raw_bytes)
        return FetchedContract(
            source="solidity_fixture",
            rpc_url=None,
            pinned_block=target.get("pinned_block") or 0,
            pinned_block_hash=target.get("pinned_block_hash"),
            target_address=address,
            runtime_bytecode="0x" + raw_bytes.hex(),
            onchain_code_hash=code_hash,
            sourcify_match=None,
            abi=abi,
        )

    # source == "mainnet" — strictly fail-closed on pinned_block and RPC availability
    pinned_block = target.get("pinned_block")
    if not isinstance(pinned_block, int) or isinstance(pinned_block, bool) or pinned_block <= 0:
        raise FetchError(f"Mainnet target requires positive integer pinned_block, got: {pinned_block!r}")

    rpcs = (rpc_url,) if rpc_url else DEFAULT_MAINNET_RPCS
    block_tag = hex(pinned_block)
    last_err: Exception | None = None
    selected_rpc: str | None = None
    block_hash: str | None = None
    runtime_hex: str | None = None

    for candidate_rpc in rpcs:
        try:
            blk = _rpc_call(candidate_rpc, "eth_getBlockByNumber", [block_tag, False])
            if not isinstance(blk, dict) or not blk.get("hash"):
                raise FetchError(f"Block {pinned_block} not found on {candidate_rpc}")
            code = _rpc_call(candidate_rpc, "eth_getCode", [address, block_tag])
            if not isinstance(code, str) or not code.startswith("0x"):
                raise FetchError(f"Invalid eth_getCode response on {candidate_rpc}: {code!r}")
            selected_rpc = candidate_rpc
            block_hash = str(blk["hash"]).lower()
            runtime_hex = code.lower()
            break
        except FetchError as exc:
            last_err = exc
            continue

    if selected_rpc is None or block_hash is None or runtime_hex is None:
        raise FetchError(f"All mainnet RPC endpoints failed for block {pinned_block}: {last_err}")

    expected_block_hash = target.get("pinned_block_hash")
    if expected_block_hash and expected_block_hash.lower() != block_hash:
        raise FetchError(
            f"Pinned block hash mismatch at block {pinned_block}: "
            f"expected {expected_block_hash.lower()}, got {block_hash}"
        )

    raw_bytes = hex_to_bytes(runtime_hex)
    code_hash = keccak256_hex(raw_bytes)
    sourcify_match, abi = fetch_sourcify_v2(address) if query_sourcify else (None, None)

    return FetchedContract(
        source="mainnet",
        rpc_url=selected_rpc,
        pinned_block=pinned_block,
        pinned_block_hash=block_hash,
        target_address=address,
        runtime_bytecode="0x" + raw_bytes.hex(),
        onchain_code_hash=code_hash,
        sourcify_match=sourcify_match,
        abi=abi,
    )
