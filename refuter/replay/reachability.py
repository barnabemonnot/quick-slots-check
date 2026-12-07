"""CBOR metadata stripper, EVM bytecode disassembler, and CFG reachability analyzer.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

from dataclasses import dataclass

# Complete EVM opcode table (Cancun/Prague/Osaka + EIP-8298/8141 draft opcodes)
OPCODES: dict[int, str] = {
    0x00: "STOP",
    0x01: "ADD",
    0x02: "MUL",
    0x03: "SUB",
    0x04: "DIV",
    0x05: "SDIV",
    0x06: "MOD",
    0x07: "SMOD",
    0x08: "ADDMOD",
    0x09: "MULMOD",
    0x0A: "EXP",
    0x0B: "SIGNEXTEND",
    0x10: "LT",
    0x11: "GT",
    0x12: "SLT",
    0x13: "SGT",
    0x14: "EQ",
    0x15: "ISZERO",
    0x16: "AND",
    0x17: "OR",
    0x18: "XOR",
    0x19: "NOT",
    0x1A: "BYTE",
    0x1B: "SHL",
    0x1C: "SHR",
    0x1D: "SAR",
    0x1E: "CLZ",
    0x20: "KECCAK256",
    0x30: "ADDRESS",
    0x31: "BALANCE",
    0x32: "ORIGIN",
    0x33: "CALLER",
    0x34: "CALLVALUE",
    0x35: "CALLDATALOAD",
    0x36: "CALLDATASIZE",
    0x37: "CALLDATACOPY",
    0x38: "CODESIZE",
    0x39: "CODECOPY",
    0x3A: "GASPRICE",
    0x3B: "EXTCODESIZE",
    0x3C: "EXTCODECOPY",
    0x3D: "RETURNDATASIZE",
    0x3E: "RETURNDATACOPY",
    0x3F: "EXTCODEHASH",
    0x40: "BLOCKHASH",
    0x41: "COINBASE",
    0x42: "TIMESTAMP",
    0x43: "NUMBER",
    0x44: "PREVRANDAO",
    0x45: "GASLIMIT",
    0x46: "CHAINID",
    0x47: "SELFBALANCE",
    0x48: "BASEFEE",
    0x49: "BLOBHASH",
    0x4A: "BLOBBASEFEE",
    0x50: "POP",
    0x51: "MLOAD",
    0x52: "MSTORE",
    0x53: "MSTORE8",
    0x54: "SLOAD",
    0x55: "SSTORE",
    0x56: "JUMP",
    0x57: "JUMPI",
    0x58: "PC",
    0x59: "MSIZE",
    0x5A: "GAS",
    0x5B: "JUMPDEST",
    0x5C: "TLOAD",
    0x5D: "TSTORE",
    0x5E: "MCOPY",
    0x5F: "PUSH0",
    **{0x60 + i: f"PUSH{i + 1}" for i in range(32)},
    **{0x80 + i: f"DUP{i + 1}" for i in range(16)},
    **{0x90 + i: f"SWAP{i + 1}" for i in range(16)},
    0xA0: "LOG0",
    0xA1: "LOG1",
    0xA2: "LOG2",
    0xA3: "LOG3",
    0xA4: "LOG4",
    0xA7: "SETCODEFROM",
    0xAA: "APPROVE",
    0xB0: "TXPARAMLOAD",
    0xB1: "TXPARAMSIZE",
    0xB2: "TXPARAMCOPY",
    0xF0: "CREATE",
    0xF1: "CALL",
    0xF2: "CALLCODE",
    0xF3: "RETURN",
    0xF4: "DELEGATECALL",
    0xF5: "CREATE2",
    0xFA: "STATICCALL",
    0xFD: "REVERT",
    0xFE: "INVALID",
    0xFF: "SELFDESTRUCT",
}

NAME_TO_OPCODE: dict[str, int] = {name: op for op, name in OPCODES.items()}
NAME_TO_OPCODE["SHA3"] = 0x20
NAME_TO_OPCODE["DIFFICULTY"] = 0x44

TERMINATING_OPCODES = {0x00, 0x56, 0x57, 0xF3, 0xFD, 0xFE, 0xFF}
UNCONDITIONAL_TERMINATORS = {0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF}
KNOWN_CBOR_KEYS = {"ipfs", "bzzr0", "bzzr1", "solc", "experimental", "vyper"}


@dataclass(frozen=True)
class Instruction:
    pc: int
    opcode: int
    mnemonic: str
    immediate: bytes = b""

    @property
    def size(self) -> int:
        return 1 + len(self.immediate)

    @property
    def immediate_int(self) -> int | None:
        if self.opcode == 0x5F:
            return 0
        if 0x60 <= self.opcode <= 0x7F:
            push_len = self.opcode - 0x5F
            padded = self.immediate.ljust(push_len, b"\x00")
            return int.from_bytes(padded, "big")
        return None


def hex_to_bytes(hex_str: str) -> bytes:
    cleaned = hex_str.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned:
        return b""
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Odd-length hex string (len={len(cleaned)})")
    return bytes.fromhex(cleaned)


def _decode_cbor_uint(data: bytes, offset: int, addl: int) -> tuple[int, int]:
    if addl < 24:
        return addl, offset
    if addl == 24:
        if offset + 1 > len(data):
            raise ValueError("Truncated CBOR uint8")
        return data[offset], offset + 1
    if addl == 25:
        if offset + 2 > len(data):
            raise ValueError("Truncated CBOR uint16")
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if addl == 26:
        if offset + 4 > len(data):
            raise ValueError("Truncated CBOR uint32")
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if addl == 27:
        if offset + 8 > len(data):
            raise ValueError("Truncated CBOR uint64")
        return int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    raise ValueError(f"Unsupported CBOR additional info: {addl}")


def _parse_cbor_item(data: bytes, offset: int, depth: int = 0) -> tuple[object, int]:
    if depth > 8 or offset >= len(data):
        raise ValueError("Invalid CBOR depth or EOF")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F

    if major in (0, 1):
        val, offset = _decode_cbor_uint(data, offset, addl)
        return (val if major == 0 else -1 - val), offset
    if major == 2:
        length, offset = _decode_cbor_uint(data, offset, addl)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR bytes")
        return data[offset : offset + length], offset + length
    if major == 3:
        length, offset = _decode_cbor_uint(data, offset, addl)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR text")
        return data[offset : offset + length].decode("utf-8"), offset + length
    if major == 4:
        count, offset = _decode_cbor_uint(data, offset, addl)
        items = []
        for _ in range(count):
            item, offset = _parse_cbor_item(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        count, offset = _decode_cbor_uint(data, offset, addl)
        mapping = {}
        for _ in range(count):
            k, offset = _parse_cbor_item(data, offset, depth + 1)
            if not isinstance(k, (str, int, bytes, bool, type(None))):
                raise ValueError(f"Unhashable CBOR map key type: {type(k).__name__}")
            v, offset = _parse_cbor_item(data, offset, depth + 1)
            mapping[k] = v
        return mapping, offset
    if major == 6:
        _, offset = _decode_cbor_uint(data, offset, addl)
        return _parse_cbor_item(data, offset, depth + 1)
    if major == 7:
        if addl in (20, 21):
            return addl == 21, offset
        if addl in (22, 23):
            return None, offset
        if addl == 24:
            if offset + 1 > len(data):
                raise ValueError("Truncated CBOR simple")
            return data[offset], offset + 1
        raise ValueError(f"Unsupported CBOR simple/float: {addl}")
    raise ValueError(f"Unknown CBOR major type: {major}")


def _is_valid_solidity_cbor(blob: bytes) -> bool:
    if not blob or (blob[0] >> 5) != 5:
        return False
    try:
        parsed, end = _parse_cbor_item(blob, 0)
    except (ValueError, TypeError, UnicodeDecodeError):
        return False
    if end != len(blob) or not isinstance(parsed, dict) or not parsed:
        return False
    return any(isinstance(k, str) and k in KNOWN_CBOR_KEYS for k in parsed)


def strip_cbor_metadata(bytecode: bytes) -> tuple[bytes, bool]:
    """Strip Solidity/Vyper CBOR metadata trailer if present and valid.

    Returns (stripped_bytecode, was_stripped).
    """
    if len(bytecode) < 4:
        return bytecode, False
    cbor_len = int.from_bytes(bytecode[-2:], "big")
    if cbor_len < 2 or cbor_len > 1024 or cbor_len + 2 > len(bytecode):
        return bytecode, False
    cbor_blob = bytecode[-(cbor_len + 2) : -2]
    if _is_valid_solidity_cbor(cbor_blob):
        return bytecode[: -(cbor_len + 2)], True
    return bytecode, False


def disassemble(code: bytes) -> list[Instruction]:
    """Disassemble EVM runtime bytecode, skipping PUSH1..PUSH32 immediates and right-zero-padding EOF per Yellow Paper."""
    instructions: list[Instruction] = []
    pc = 0
    n = len(code)
    while pc < n:
        op = code[pc]
        mnemonic = OPCODES.get(op, f"UNKNOWN_0x{op:02x}")
        if 0x60 <= op <= 0x7F:
            push_len = op - 0x5F
            imm = code[pc + 1 : pc + 1 + push_len].ljust(push_len, b"\x00")
            instructions.append(Instruction(pc=pc, opcode=op, mnemonic=mnemonic, immediate=imm))
            pc += 1 + push_len
        else:
            instructions.append(Instruction(pc=pc, opcode=op, mnemonic=mnemonic))
            pc += 1
    return instructions


@dataclass
class BasicBlock:
    start_pc: int
    instructions: list[Instruction]
    direct_successors: set[int]
    has_indirect_jump: bool = False
    pushed_constants: set[int] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.pushed_constants is None:
            self.pushed_constants = set()


def build_cfg(instructions: list[Instruction]) -> tuple[dict[int, BasicBlock], set[int]]:
    """Build basic-block CFG and return (blocks_by_start_pc, valid_jumpdests)."""
    if not instructions:
        return {}, set()

    jumpdests = {ins.pc for ins in instructions if ins.opcode == 0x5B}
    block_starts: set[int] = {instructions[0].pc}
    for idx, ins in enumerate(instructions):
        if ins.opcode == 0x5B:
            block_starts.add(ins.pc)
        if ins.opcode in TERMINATING_OPCODES and idx + 1 < len(instructions):
            block_starts.add(instructions[idx + 1].pc)

    blocks: dict[int, BasicBlock] = {}
    current_start = instructions[0].pc
    current_ins: list[Instruction] = []

    def _flush(next_pc: int | None) -> None:
        if not current_ins:
            return
        succs: set[int] = set()
        indirect = False
        pushed_consts: set[int] = set()
        for ins in current_ins:
            val = ins.immediate_int
            if val is not None and val in jumpdests:
                pushed_consts.add(val)

        last = current_ins[-1]
        if last.opcode in (0x56, 0x57):  # JUMP / JUMPI
            if len(current_ins) >= 2 and (
                current_ins[-2].opcode == 0x5F or 0x60 <= current_ins[-2].opcode <= 0x7F
            ):
                dest = current_ins[-2].immediate_int
                if dest is not None and dest in jumpdests:
                    succs.add(dest)
            else:
                indirect = True
            if last.opcode == 0x57 and next_pc is not None:
                succs.add(next_pc)
        elif last.opcode not in UNCONDITIONAL_TERMINATORS:
            if next_pc is not None:
                succs.add(next_pc)

        blocks[current_start] = BasicBlock(
            start_pc=current_start,
            instructions=list(current_ins),
            direct_successors=succs,
            has_indirect_jump=indirect,
            pushed_constants=pushed_consts,
        )

    for ins in instructions:
        if ins.pc in block_starts and current_ins:
            _flush(ins.pc)
            current_start = ins.pc
            current_ins = []
        current_ins.append(ins)
    _flush(None)

    return blocks, jumpdests


def compute_reachable_blocks(blocks: dict[int, BasicBlock]) -> set[int]:
    """Fixpoint reachability from PC=0, resolving indirect jumps to JUMPDESTs pushed by reachable blocks."""
    if 0 not in blocks:
        return set()

    reachable: set[int] = {0}
    pushed_jumpdests: set[int] = set(blocks[0].pushed_constants)
    worklist: list[int] = [0]
    indirect_blocks: set[int] = set()

    changed = True
    while changed:
        changed = False
        while worklist:
            bpc = worklist.pop()
            blk = blocks[bpc]
            if blk.has_indirect_jump:
                indirect_blocks.add(bpc)
            for c in blk.pushed_constants:
                if c not in pushed_jumpdests:
                    pushed_jumpdests.add(c)
                    changed = True
            for succ in blk.direct_successors:
                if succ in blocks and succ not in reachable:
                    reachable.add(succ)
                    worklist.append(succ)
                    changed = True

        if indirect_blocks:
            for dest in list(pushed_jumpdests):
                if dest in blocks and dest not in reachable:
                    reachable.add(dest)
                    worklist.append(dest)
                    changed = True

    return reachable


def find_selector_presence(
    instructions: list[Instruction],
    reachable_pcs: set[int],
    selector: str | None,
) -> tuple[bool, list[int]]:
    """Check if a 4-byte function selector exists in reachable executable code and locate its handler JUMPDEST(s)."""
    if not selector or selector in ("0x", "0X"):
        return True, []

    sel_bytes = hex_to_bytes(selector)
    if len(sel_bytes) != 4:
        return False, []
    sel_int = int.from_bytes(sel_bytes, "big")

    found_in_code = False
    handler_pcs: list[int] = []
    for idx, ins in enumerate(instructions):
        if ins.pc not in reachable_pcs:
            continue
        # Match PUSH4 <sel> OR PUSH1..PUSH3 when leading selector bytes are 0x00
        if 0x60 <= ins.opcode <= 0x63 and ins.immediate_int == sel_int:
            found_in_code = True
            # Inspect up to 6 following instructions for EQ -> PUSHn <dest> -> JUMPI
            saw_eq = False
            last_push_dest: int | None = None
            for look in instructions[idx + 1 : idx + 7]:
                if look.opcode == 0x14:  # EQ
                    saw_eq = True
                elif saw_eq and (look.opcode == 0x5F or 0x60 <= look.opcode <= 0x7F):
                    last_push_dest = look.immediate_int
                elif saw_eq and look.opcode == 0x57 and last_push_dest is not None:  # JUMPI
                    handler_pcs.append(last_push_dest)
                    break
    return found_in_code, sorted(set(handler_pcs))


def _normalize_opcode(target_opcode: str | None) -> tuple[str | None, int | None]:
    if not target_opcode:
        return None, None
    key = target_opcode.strip().upper()
    if key in NAME_TO_OPCODE:
        return key, NAME_TO_OPCODE[key]
    raise ValueError(f"Unknown EVM opcode: {target_opcode}")


def analyze_bytecode(
    raw_bytecode: str | bytes,
    *,
    target_opcode: str | None = None,
    selector: str | None = None,
) -> dict:
    """Analyze runtime bytecode with CBOR metadata stripping and PC=0 CFG reachability.

    Returns the canonical `reachability` dict matching ReplayProof Section 3.2 plus
    auxiliary `_meta` fields stripped before proof serialization (or returned cleanly via
    `analyze_bytecode_detailed`).
    """
    detailed = analyze_bytecode_detailed(
        raw_bytecode,
        target_opcode=target_opcode,
        selector=selector,
    )
    return detailed["reachability"]


def analyze_bytecode_detailed(
    raw_bytecode: str | bytes,
    *,
    target_opcode: str | None = None,
    selector: str | None = None,
) -> dict:
    """Detailed bytecode analysis returning `reachability` plus CBOR lengths & selector jumpdests."""
    raw = hex_to_bytes(raw_bytecode) if isinstance(raw_bytecode, str) else bytes(raw_bytecode)
    stripped, cbor_stripped = strip_cbor_metadata(raw)
    instructions = disassemble(stripped)
    blocks, jumpdests = build_cfg(instructions)
    reachable_block_starts = compute_reachable_blocks(blocks)

    reachable_pcs: set[int] = set()
    for start_pc in reachable_block_starts:
        for ins in blocks[start_pc].instructions:
            reachable_pcs.add(ins.pc)

    op_name, op_byte = _normalize_opcode(target_opcode)
    opcode_in_raw_bytes = (op_byte in raw) if op_byte is not None else False
    exec_opcode_pcs = (
        [ins.pc for ins in instructions if ins.opcode == op_byte]
        if op_byte is not None
        else []
    )
    reachable_opcode_pcs = [pc for pc in exec_opcode_pcs if pc in reachable_pcs]

    opcode_in_exec = len(exec_opcode_pcs) > 0
    opcode_reachable = len(reachable_opcode_pcs) > 0

    selector_present, selector_handlers = find_selector_presence(
        instructions, reachable_pcs, selector
    )

    dead_code_suspected = False
    if op_byte is not None:
        if not opcode_reachable:
            # Either only in raw bytes/CBOR metadata, absent, or only in unreachable dead blocks
            dead_code_suspected = True

    reachability = {
        # True indicates the CBOR metadata stripping pass was executed on the bytecode.
        # Whether a CBOR trailer was present is visible from raw_bytecode_len > cbor_stripped_bytecode_len
        # (and `cbor_trailer_found` in `analyze_bytecode_detailed`).
        "cbor_metadata_stripped": True,
        "selector_present_in_code": selector_present,
        "target_opcode": op_name,
        "opcode_in_raw_bytes": opcode_in_raw_bytes,
        "opcode_in_executable_code": opcode_in_exec,
        "opcode_reachable_from_pc0": opcode_reachable,
        "opcode_pcs": reachable_opcode_pcs if reachable_opcode_pcs else exec_opcode_pcs,
        "reachable_block_count": len(reachable_block_starts),
        "dead_code_suspected": dead_code_suspected,
    }

    return {
        "reachability": reachability,
        "cbor_trailer_found": cbor_stripped,
        "raw_bytecode_len": len(raw),
        "cbor_stripped_bytecode_len": len(stripped),
        "selector_handler_pcs": selector_handlers,
        "jumpdest_count": len(jumpdests),
        "instruction_count": len(instructions),
    }


def list_executable_opcodes(raw_bytecode: str | bytes) -> dict[str, int]:
    """Count opcode occurrences in CBOR-stripped executable bytecode (helper for audits/tests)."""
    raw = hex_to_bytes(raw_bytecode) if isinstance(raw_bytecode, str) else bytes(raw_bytecode)
    stripped, _ = strip_cbor_metadata(raw)
    counts: dict[str, int] = {}
    for ins in disassemble(stripped):
        counts[ins.mnemonic] = counts.get(ins.mnemonic, 0) + 1
    return counts


def opcode_name(op: int) -> str:
    return OPCODES.get(op, f"UNKNOWN_0x{op:02x}")
