"""Tests for CBOR metadata stripping, EVM disassembly, CFG reachability, and pure-Python keccak256."""

from __future__ import annotations

import subprocess

import pytest

from refuter.replay.fetcher import EMPTY_CODE_HASH, keccak256_hex
from refuter.replay.reachability import (
    analyze_bytecode,
    analyze_bytecode_detailed,
    disassemble,
    strip_cbor_metadata,
)


def _append_solidity_cbor(code: bytes, payload_bytes: bytes) -> bytes:
    """Append a valid Solidity-style CBOR metadata trailer containing `payload_bytes`."""
    # CBOR map(1): {"ipfs": bstr(payload_bytes)}
    assert len(payload_bytes) < 256
    cbor = b"\xa1\x64ipfs\x58" + bytes([len(payload_bytes)]) + payload_bytes
    return code + cbor + len(cbor).to_bytes(2, "big")


def test_keccak256_matches_cast_keccak() -> None:
    samples = [
        b"",
        b"a",
        b"hello",
        bytes.fromhex("6080604052"),
        b"x" * 134,
        b"x" * 135,
        b"x" * 136,
        b"x" * 137,
        b"x" * 200,
        b"y" * 271,
        b"y" * 272,
    ]
    for data in samples:
        ours = keccak256_hex(data)
        expected = subprocess.check_output(
            ["cast", "keccak", "0x" + data.hex()],
            text=True,
        ).strip()
        assert ours == expected, f"keccak256 mismatch at len={len(data)}"
    assert keccak256_hex(b"") == EMPTY_CODE_HASH


def test_cbor_stripper_detects_origin_only_in_metadata() -> None:
    # Executable code: PUSH1 0x01; PUSH1 0x00; MSTORE; PUSH1 0x20; PUSH1 0x00; RETURN (no ORIGIN 0x32)
    exec_code = bytes.fromhex("600160005260206000f3")
    # Metadata hash contains byte 0x32 (ORIGIN)
    raw = _append_solidity_cbor(exec_code, b"\x12\x20" + b"\x32" * 32)

    stripped, was_stripped = strip_cbor_metadata(raw)
    assert was_stripped is True
    assert stripped == exec_code

    res = analyze_bytecode(raw, target_opcode="ORIGIN")
    assert res["cbor_metadata_stripped"] is True
    assert res["opcode_in_raw_bytes"] is True
    assert res["opcode_in_executable_code"] is False
    assert res["opcode_reachable_from_pc0"] is False
    assert res["opcode_pcs"] == []
    assert res["dead_code_suspected"] is True


def test_push_immediate_bytes_are_not_misread_as_opcodes() -> None:
    # PUSH4 0x32323232; POP; STOP  -> raw bytes contain 0x32, executable instructions do NOT have ORIGIN!
    code = bytes.fromhex("63323232325000")
    ins = disassemble(code)
    assert [i.mnemonic for i in ins] == ["PUSH4", "POP", "STOP"]

    res = analyze_bytecode(code, target_opcode="ORIGIN")
    assert res["opcode_in_raw_bytes"] is True
    assert res["opcode_in_executable_code"] is False
    assert res["opcode_reachable_from_pc0"] is False
    assert res["dead_code_suspected"] is True


def test_cfg_detects_dead_unreachable_origin_after_stop() -> None:
    # PC=0: STOP (0x00)
    # PC=1: JUMPDEST (0x5b) -> never pushed or jumped to!
    # PC=2: ORIGIN (0x32)
    # PC=3: POP (0x50)
    # PC=4: STOP (0x00)
    code = bytes.fromhex("005b325000")
    res = analyze_bytecode(code, target_opcode="ORIGIN")
    assert res["opcode_in_raw_bytes"] is True
    assert res["opcode_in_executable_code"] is True
    assert res["opcode_reachable_from_pc0"] is False
    assert res["reachable_block_count"] == 1
    assert res["dead_code_suspected"] is True


def test_cfg_marks_reachable_jumpdest_origin_live() -> None:
    # PC=0: PUSH1 0x04 (60 04)
    # PC=2: JUMP       (56)
    # PC=3: INVALID    (fe)
    # PC=4: JUMPDEST   (5b)
    # PC=5: ORIGIN     (32)
    # PC=6: POP        (50)
    # PC=7: STOP       (00)
    code = bytes.fromhex("600456fe5b325000")
    res = analyze_bytecode(code, target_opcode="ORIGIN")
    assert res["opcode_in_executable_code"] is True
    assert res["opcode_reachable_from_pc0"] is True
    assert res["opcode_pcs"] == [5]
    assert res["reachable_block_count"] == 2
    assert res["dead_code_suspected"] is False


def test_selector_matching_including_leading_zero_push3() -> None:
    # Selector 0x00123456 optimized as PUSH3 0x123456, EQ, PUSH1 0x0c, JUMPI, STOP, JUMPDEST, STOP
    # PC 0: PUSH3 123456 (62 12 34 56) -> 4 bytes
    # PC 4: EQ (14)
    # PC 5: PUSH1 0x09 (60 09) -> 2 bytes
    # PC 7: JUMPI (57)
    # PC 8: STOP (00)
    # PC 9: JUMPDEST (5b)
    # PC 10: STOP (00)
    code = bytes.fromhex("6212345614600957005b00")
    det = analyze_bytecode_detailed(code, selector="0x00123456")
    assert det["reachability"]["selector_present_in_code"] is True
    assert det["selector_handler_pcs"] == [9]

    det_bogus = analyze_bytecode_detailed(code, selector="0xdeadbeef")
    assert det_bogus["reachability"]["selector_present_in_code"] is False
    assert det_bogus["selector_handler_pcs"] == []


def test_non_cbor_tail_is_not_falsely_stripped() -> None:
    # Ends with 0x0004 but preceding bytes are NOT a valid CBOR map
    code = bytes.fromhex("6001600201500004")
    stripped, was_stripped = strip_cbor_metadata(code)
    assert was_stripped is False
    assert stripped == code


def test_unknown_opcode_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Unknown EVM opcode"):
        analyze_bytecode("0x00", target_opcode="NOT_AN_OPCODE")


def test_malformed_cbor_map_with_unhashable_key_does_not_crash() -> None:
    # Trailing CBOR map with array key (unhashable list) must NOT raise TypeError
    malformed = bytes.fromhex("600150a180000003")
    stripped, was_stripped = strip_cbor_metadata(malformed)
    assert was_stripped is False
    assert stripped == malformed
    res = analyze_bytecode(malformed, target_opcode="ORIGIN")
    assert res["cbor_metadata_stripped"] is True
    assert res["opcode_in_executable_code"] is False


def test_non_cbor_local_bytecode_sets_stripper_executed_flag() -> None:
    # Valid non-CBOR local_bytecode: ORIGIN CALLER EQ PUSH1 0x09 JUMPI PUSH0 PUSH0 REVERT JUMPDEST STOP
    code = bytes.fromhex("3233146009575f5ffd5b00")
    det = analyze_bytecode_detailed(code, target_opcode="ORIGIN")
    assert det["cbor_trailer_found"] is False
    assert det["reachability"]["cbor_metadata_stripped"] is True
    assert det["reachability"]["opcode_reachable_from_pc0"] is True
    assert det["reachability"]["opcode_pcs"] == [0]


def test_cancun_osaka_opcodes_push0_tload_tstore_mcopy_clz() -> None:
    # PUSH0 (5f), TLOAD (5c), PUSH0 (5f), TSTORE (5d), PUSH0, PUSH0, PUSH0, MCOPY (5e), PUSH0, CLZ (1e), POP (50), STOP (00)
    code = bytes.fromhex("5f5c5f5d5f5f5f5e5f1e5000")
    ins = disassemble(code)
    assert [i.mnemonic for i in ins] == [
        "PUSH0",
        "TLOAD",
        "PUSH0",
        "TSTORE",
        "PUSH0",
        "PUSH0",
        "PUSH0",
        "MCOPY",
        "PUSH0",
        "CLZ",
        "POP",
        "STOP",
    ]
    assert ins[0].immediate_int == 0
    for op in ("PUSH0", "TLOAD", "TSTORE", "MCOPY", "CLZ"):
        res = analyze_bytecode(code, target_opcode=op)
        assert res["opcode_in_executable_code"] is True
        assert res["opcode_reachable_from_pc0"] is True
        assert res["dead_code_suspected"] is False


def test_indirect_jump_and_indirect_jumpi_reachability() -> None:
    # Indirect JUMP: dest 0x08 pushed before DUP1/POP/etc., not immediately preceding JUMP
    # PC 0: PUSH1 0x08 (60 08)
    # PC 2: PUSH1 0x01 (60 01)
    # PC 4: POP        (50)
    # PC 5: JUMP       (56) -> indirect jump (prev ins is POP, not PUSH)
    # PC 6: INVALID    (fe)
    # PC 7: INVALID    (fe)
    # PC 8: JUMPDEST   (5b)
    # PC 9: ORIGIN     (32)
    # PC 10: STOP      (00)
    indirect_jump_code = bytes.fromhex("600860015056fefe5b3200")
    res_jump = analyze_bytecode(indirect_jump_code, target_opcode="ORIGIN")
    assert res_jump["opcode_reachable_from_pc0"] is True
    assert res_jump["opcode_pcs"] == [9]
    assert res_jump["reachable_block_count"] == 2

    # Indirect JUMPI: dest 0x0a pushed, then cond pushed via SWAP1 -> JUMPI
    # PC 0: PUSH1 0x01 (60 01)  [cond]
    # PC 2: PUSH1 0x0a (60 0a)  [dest]
    # PC 4: SWAP1      (90)     -> stack top is cond? (doesn't matter for CFG: prev ins is SWAP1)
    # PC 5: JUMPI      (57)     -> indirect JUMPI; fallthrough is PC 6
    # PC 6: STOP       (00)
    # PC 7..9: INVALID (fe fe fe)
    # PC 10 (0x0a): JUMPDEST (5b)
    # PC 11: GASPRICE  (3a)
    # PC 12: STOP      (00)
    indirect_jumpi_code = bytes.fromhex("6001600a905700fefefe5b3a00")
    res_jumpi = analyze_bytecode(indirect_jumpi_code, target_opcode="GASPRICE")
    assert res_jumpi["opcode_reachable_from_pc0"] is True
    assert res_jumpi["opcode_pcs"] == [11]
    assert res_jumpi["reachable_block_count"] == 3


def test_truncated_push_at_eof_right_zero_padded_per_yellow_paper() -> None:
    # PUSH2 with only 1 trailing byte 0x12 -> Yellow Paper pads right with 0x00 -> 0x1200
    ins_push2 = disassemble(bytes.fromhex("6112"))
    assert len(ins_push2) == 1
    assert ins_push2[0].mnemonic == "PUSH2"
    assert ins_push2[0].immediate == b"\x12\x00"
    assert ins_push2[0].immediate_int == 0x1200

    # PUSH1 with 0 trailing bytes at EOF -> padded to b"\x00" -> 0
    ins_push1 = disassemble(bytes.fromhex("60"))
    assert len(ins_push1) == 1
    assert ins_push1[0].mnemonic == "PUSH1"
    assert ins_push1[0].immediate == b"\x00"
    assert ins_push1[0].immediate_int == 0

    # PUSH4 with 2 trailing bytes 0xab 0xcd -> 0xabcd0000
    ins_push4 = disassemble(bytes.fromhex("63abcd"))
    assert ins_push4[0].immediate == b"\xab\xcd\x00\x00"
    assert ins_push4[0].immediate_int == 0xABCD0000


def test_solc_only_cbor_metadata_stripped() -> None:
    # CBOR map(1): {"solc": b"\x00\x08\x21"} (no ipfs/bzzr key; contains 0x32 inside version byte for trap)
    exec_code = bytes.fromhex("600160005260206000f3")
    cbor = b"\xa1\x64solc\x43\x00\x08\x32"
    raw = exec_code + cbor + len(cbor).to_bytes(2, "big")

    stripped, was_stripped = strip_cbor_metadata(raw)
    assert was_stripped is True
    assert stripped == exec_code

    res = analyze_bytecode(raw, target_opcode="ORIGIN")
    assert res["opcode_in_raw_bytes"] is True
    assert res["opcode_in_executable_code"] is False
    assert res["opcode_reachable_from_pc0"] is False
    assert res["dead_code_suspected"] is True


def test_multi_segment_factory_bytecode_does_not_treat_embedded_child_as_reachable() -> None:
    # Factory runtime:
    # PC 0: PUSH1 0x05; PUSH1 0x0c; PUSH1 0x00; CODECOPY; PUSH1 0x05; PUSH1 0x00; RETURN  (14 bytes: 0..13)
    # Wait: let's build exact PCs:
    # 60 04 (2) 60 0d (2) 60 00 (2) 39 (1) 60 04 (2) 60 00 (2) f3 (1) -> 12 bytes (PC 0..11)
    # Embedded child contract segment starts at PC 12 (0x0c): JUMPDEST (5b) ORIGIN (32) POP (50) STOP (00)
    # Child has its own CBOR trailer, and outer factory has its own CBOR trailer!
    factory_exec = bytes.fromhex("6004600c60003960046000f3")
    embedded_child = bytes.fromhex("5b325000")
    raw = _append_solidity_cbor(factory_exec + embedded_child, b"\x12\x20" + b"\xaa" * 32)

    det = analyze_bytecode_detailed(raw, target_opcode="ORIGIN")
    assert det["cbor_trailer_found"] is True
    # PC 12 (0x0c) is pushed as CODECOPY offset, NOT via JUMP/JUMPI — factory has NO jump instructions!
    assert det["reachability"]["opcode_in_executable_code"] is True
    assert det["reachability"]["opcode_reachable_from_pc0"] is False
    assert det["reachability"]["dead_code_suspected"] is True
    assert det["reachability"]["reachable_block_count"] == 1
