"""Deterministic real-EVM differential replay package (`refuter.replay`)."""

from .backend_foundry import FoundryBackend, FoundryExecutionError
from .backend_nevm import NevmBackend, NevmUnavailableError, probe_nevm_environment
from .engine import ReplayError, compute_proof_hash, run_replay
from .fetcher import FetchError, FetchedContract, fetch_contract, keccak256_hex
from .reachability import analyze_bytecode, analyze_bytecode_detailed, strip_cbor_metadata

__all__ = [
    "FetchError",
    "FetchedContract",
    "FoundryBackend",
    "FoundryExecutionError",
    "NevmBackend",
    "NevmUnavailableError",
    "ReplayError",
    "analyze_bytecode",
    "analyze_bytecode_detailed",
    "compute_proof_hash",
    "fetch_contract",
    "keccak256_hex",
    "probe_nevm_environment",
    "run_replay",
    "strip_cbor_metadata",
]
