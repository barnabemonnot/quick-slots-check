# Execution-backed adversarial refuter and gate

Fail-closed refutation engine and triage gate for candidate EVM breakage claims. Built to address the triage bottleneck
described in [HUNTING.md](../HUNTING.md): static scanners surface unreachable code and CBOR metadata bytes, and unbacked
`BREAKS` calls spend human review capacity before being refuted.

Runtime dependencies: Python 3.10+ standard library only (zero third-party packages). Local real-EVM differential replay
uses Foundry (`anvil` / `forge`), with a pluggable Nethermind `nevm` ABI v2 backend adapter
(`NethermindEth/nethermind#16632`) for optional L5 cross-backend consensus.

## What it adds

- **CBOR-stripped CFG reachability (`refuter/replay/reachability.py`):** Strips Solidity/Vyper CBOR metadata trailers,
  disassembles runtime bytecode skipping `PUSH1`–`PUSH32` immediates, and computes reachability from `PC=0`. Eliminates
  metadata false positives (e.g., `0x32` / `ORIGIN` inside `USDC_Proxy`'s CBOR tail) and dead-code hits.
- **Real-EVM differential replay (`refuter/replay/`):** Executes baseline vs post-EIP rule toggles on real Foundry
  `anvil` (`--hardfork osaka --steps-tracing`) for **EIP-8037**, **EIP-8141**, and **EIP-8298**, with 2x cross-process
  determinism, mutant control re-execution, and canonical SHA-256 `proof_hash`.
- **L0–L5 fail-closed verification ladder (`refuter/verifier/`):** Emits `SURVIVES`, `REFUTED`, or `INCONCLUSIVE`. Every
  non-`SURVIVES` outcome maps to `gate_action: AUTO_REJECT`.
- **Fail-closed `OPEN_WORK.md` gate (`refuter/verifier/open_work.py`):** Cryptographically checks every `Verified Queue`
  row against its verdict JSON and `ReplayProof` artifact before human triage.
- **`quick-slots-check` bridge (`refuter/bridge.py`):** Audits `notes/*.md` against `schema/note.json`, `RATING.md`, and
  `HUNTING.md`'s mechanical bar, converts notes to `CandidateFinding` JSON, and cross-checks `check/scan.py` Solidity
  leads against CBOR-stripped `PC=0` reachable bytecode.

## L0–L5 verification ladder

| Level | Gate | What is checked |
|---|---|---|
| L0 | `L0_schema_hygiene` | Strict JSON Schema (`additionalProperties: false`), EIP/class pairing, selector/calldata match, `pinned_block > 0` for mainnet. |
| L1 | `L1_live_binding_reachability` | Canonical SHA-256 `proof_hash`, candidate-to-proof binding, non-empty/matching code hash, CBOR stripping, `PC=0` CFG reachability, selector presence. |
| L2 | `L2_real_evm_trace` | Approved real EVM backend (`foundry` or `nevm`), `is_real_evm == true`, `trace_step_count > 0`, `gas_used >= 21000`, target & selector reached, expected EIP opcode executed. |
| L3 | `L3_differential_eip_toggle` | Independent check that `baseline_run != eip_run` (including trace digest) and observed divergence matches `expected_divergence`. |
| L4 | `L4_determinism_and_mutant` | `repeat_runs >= 2` with identical baseline and post-EIP digests, plus mutant control restoring baseline trace digest. |
| L5 | `L5_mainnet_or_cross_backend` | Required (`PASS`) for mainnet targets (pinned block + non-zero block hash + RPC provenance). Optional (`SKIPPED`) for synthetic fixtures unless confirmed by a second distinct backend (`nevm` ABI v2). |

## Commands

All commands are read-only on live networks (rule 2 of [AGENTS.md](../AGENTS.md)).

```sh
# Zero-dependency offline self-test (no pytest or network required)
python3 -B refuter/cli.py --self-test

# Cross-check check/scan.py leads on Solidity files against CBOR-stripped CFG reachability
python3 -B refuter/cli.py audit-scan check/fixtures/Synthetic12s.sol

# Audit compatibility notes against schema/note.json and HUNTING.md mechanical bar
python3 -B refuter/cli.py audit-notes schema/examples/valid-ON1-001.md

# Audit raw runtime bytecode or a pinned-block mainnet contract (read-only)
python3 -B refuter/cli.py audit-bytecode 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 --block 26578305 --opcode ORIGIN

# Run real Foundry differential replay and L0-L5 verification on a candidate finding
python3 -B refuter/cli.py verify --finding refuter/fixtures/replay/eip8141_origin_guarded_vault.json --backend foundry

# Batch verify findings, render OPEN_WORK.md, and enforce the fail-closed board gate
python3 -B refuter/cli.py batch \
  --finding refuter/fixtures/replay/eip8141_origin_guarded_vault.json \
  --finding refuter/fixtures/replay/benign_counter_negative_control.json \
  --out-dir out-artifacts \
  --open-work out-artifacts/OPEN_WORK.md
python3 -B refuter/cli.py gate-open-work \
  --check out-artifacts/OPEN_WORK.md \
  --verdicts-dir out-artifacts \
  --require-proof-files
```

## Running the full test suite

```sh
# Foundry Solidity harness tests
forge test --root refuter -vv

# Offline Python test suite (unit + full-stack Anvil EVM + quick-slots-check bridge)
PYTHONDONTWRITEBYTECODE=1 pytest -v -m "not live" refuter/tests

# Live read-only Ethereum mainnet tests (requires archive RPC access)
PYTHONDONTWRITEBYTECODE=1 pytest -v -m "live" refuter/tests
```

Origin: adapted from [`stdevMac/eip-refuter-swarm`](https://github.com/stdevMac/eip-refuter-swarm) under the MIT license.
