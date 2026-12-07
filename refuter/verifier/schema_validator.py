"""Zero-dependency JSON Schema validator and L0 semantic invariant checks."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

SCHEMAS_DIR = Path(__file__).resolve().parents[1] / "schemas"

VALID_EIPS = frozenset({"EIP-8141", "EIP-8298", "EIP-8037"})

EIP_BREAKAGE_CLASSES: dict[str, frozenset[str]] = {
    "EIP-8141": frozenset(
        {
            "ORIGIN_SEMANTICS",
            "VERIFY_STATICCALL",
            "VERIFY_GAS_CAP",
            "GASPRICE_LOWER_BOUND",
        }
    ),
    "EIP-8298": frozenset(
        {
            "EXTCODEHASH_MUTATION",
            "DEFERRED_CODEHASH_READ",
            "EOA_KEY_RETIREMENT_EIP3607",
            "ETH_RECEIVE_HOOK_BREAK",
        }
    ),
    "EIP-8037": frozenset(
        {
            "STATE_CREATION_OOG",
            "GASLEFT_UNDERFLOW_REFILL",
            "INNER_OOG_OUTER_RESERVOIR",
        }
    ),
}

HEX_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
HEX_BYTES_RE = re.compile(r"^0x([0-9a-fA-F]{2})*$")
HEX_SELECTOR_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")


def normalize_hex(value: str | None) -> str | None:
    """Normalize a 0x-prefixed hex string (including EIP-55 addresses) to lowercase."""
    if value is None:
        return None
    return value.lower()


@lru_cache(maxsize=8)
def load_schema(schema_filename: str) -> dict[str, Any]:
    """Load a JSON schema from the repository schemas/ directory."""
    schema_path = SCHEMAS_DIR / schema_filename
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema file not found: {schema_path}")
    with schema_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return _is_int(value)
    if expected_type == "number":
        return (isinstance(value, (int, float)) and not isinstance(value, bool))
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def _resolve_ref(ref: str, root_schema: dict[str, Any]) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported external $ref: {ref}")
    node: Any = root_schema
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            raise ValueError(f"Unresolvable $ref: {ref}")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"$ref target is not a schema object: {ref}")
    return node


def validate_against_schema(
    instance: Any,
    schema: dict[str, Any],
    *,
    root_schema: dict[str, Any] | None = None,
    path: str = "$",
) -> list[str]:
    """Validate a Python object against a JSON Schema subset with zero third-party deps."""
    root = root_schema if root_schema is not None else schema
    errors: list[str] = []

    if "$ref" in schema:
        resolved = _resolve_ref(schema["$ref"], root)
        return validate_against_schema(instance, resolved, root_schema=root, path=path)

    if "type" in schema:
        allowed_types = (
            schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        )
        if not any(_matches_type(instance, t) for t in allowed_types):
            errors.append(
                f"{path}: expected type {allowed_types}, got {type(instance).__name__}"
            )
            return errors

    if "const" in schema:
        if instance != schema["const"] or type(instance) is not type(schema["const"]):
            errors.append(f"{path}: must equal {schema['const']!r}, got {instance!r}")

    if "enum" in schema:
        if not any(
            instance == candidate and type(instance) is type(candidate)
            for candidate in schema["enum"]
        ):
            errors.append(
                f"{path}: value {instance!r} not in allowed enum {schema['enum']!r}"
            )

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                f"{path}: string length {len(instance)} < minLength {schema['minLength']}"
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(
                f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}"
            )
        if "pattern" in schema:
            # Anchor $ strictly to end-of-string (\Z) so Python never accepts trailing \n
            strict_pattern = schema["pattern"]
            if strict_pattern.endswith("$") and not strict_pattern.endswith(r"\$"):
                strict_pattern = strict_pattern[:-1] + r"\Z"
            if re.search(strict_pattern, instance) is None:
                errors.append(
                    f"{path}: value {instance!r} does not match pattern {schema['pattern']!r}"
                )

    if _is_int(instance) or (isinstance(instance, float) and not isinstance(instance, bool)):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    validate_against_schema(
                        item, item_schema, root_schema=root, path=f"{path}[{idx}]"
                    )
                )

    if isinstance(instance, dict):
        required = schema.get("required", [])
        for req_key in required:
            if req_key not in instance:
                errors.append(f"{path}: missing required property {req_key!r}")

        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, val in instance.items():
            child_path = f"{path}.{key}"
            if key in properties:
                errors.extend(
                    validate_against_schema(
                        val, properties[key], root_schema=root, path=child_path
                    )
                )
            elif additional is False:
                errors.append(f"{path}: unexpected additional property {key!r}")
            elif isinstance(additional, dict):
                errors.extend(
                    validate_against_schema(
                        val, additional, root_schema=root, path=child_path
                    )
                )

    return errors


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def validate_candidate_finding(candidate: Any) -> tuple[bool, list[str], list[str]]:
    """Validate CandidateFinding schema AND L0 semantic invariants.

    Returns (is_valid, error_messages, refutation_codes).
    Distinguishes UNPINNED_BLOCK from INVALID_SCHEMA so mainnet unpinned-block
    attacks always receive the exact UNPINNED_BLOCK refutation code.
    """
    errors: list[str] = []
    codes: list[str] = []

    if not isinstance(candidate, dict):
        return (
            False,
            [f"$: CandidateFinding must be an object, got {type(candidate).__name__}"],
            ["INVALID_SCHEMA"],
        )

    # Pre-check unpinned mainnet block even if pinned_block is a string like "latest"
    target = candidate.get("target")
    if isinstance(target, dict) and target.get("source") == "mainnet":
        pinned_block = target.get("pinned_block")
        if not _is_int(pinned_block) or pinned_block <= 0:
            errors.append(
                f"$.target.pinned_block: mainnet target requires integer pinned_block > 0, got {pinned_block!r}"
            )
            codes.append("UNPINNED_BLOCK")

    schema = load_schema("candidate_finding.schema.json")
    schema_errors = validate_against_schema(candidate, schema)
    if schema_errors:
        errors.extend(schema_errors)
        # Only add INVALID_SCHEMA if there is an error beyond pinned_block being unpinned
        non_pinned_errors = [
            e for e in schema_errors if not e.startswith("$.target.pinned_block:")
        ]
        if non_pinned_errors or "UNPINNED_BLOCK" not in codes:
            codes.append("INVALID_SCHEMA")

    # Semantic invariants (run whenever structure is dict-like enough to inspect)
    finding_id = candidate.get("finding_id")
    if isinstance(finding_id, str):
        if finding_id in {".", ".."} or ".." in finding_id or "/" in finding_id or "\\" in finding_id:
            errors.append(
                f"$.finding_id: unsafe path component in finding_id {finding_id!r}"
            )
            codes.append("INVALID_SCHEMA")

    eip = candidate.get("eip")
    bclass = candidate.get("breakage_class")
    if isinstance(eip, str) and eip in EIP_BREAKAGE_CLASSES and isinstance(bclass, str):
        if bclass not in EIP_BREAKAGE_CLASSES[eip]:
            errors.append(
                f"$.breakage_class: {bclass!r} is not valid for {eip} "
                f"(allowed: {sorted(EIP_BREAKAGE_CLASSES[eip])})"
            )
            codes.append("INVALID_SCHEMA")

    if isinstance(target, dict):
        source = target.get("source")
        if source == "mainnet":
            addr = target.get("address")
            if not isinstance(addr, str) or not HEX_ADDR_RE.match(addr):
                errors.append(
                    "$.target.address: mainnet target requires valid 20-byte hex address"
                )
                codes.append("INVALID_SCHEMA")
        elif source == "local_bytecode":
            bytecode = target.get("runtime_bytecode")
            if (
                not isinstance(bytecode, str)
                or not HEX_BYTES_RE.match(bytecode)
                or len(bytecode) <= 2
            ):
                errors.append(
                    "$.target.runtime_bytecode: local_bytecode target requires non-empty hex runtime_bytecode"
                )
                codes.append("INVALID_SCHEMA")
        elif source == "solidity_fixture":
            fixture_name = target.get("fixture_contract") or target.get("contract_name")
            bytecode = target.get("runtime_bytecode")
            if not (isinstance(fixture_name, str) and fixture_name.strip()) and not (
                isinstance(bytecode, str) and len(bytecode) > 2
            ):
                errors.append(
                    "$.target: solidity_fixture target requires non-empty fixture_contract/contract_name or runtime_bytecode"
                )
                codes.append("INVALID_SCHEMA")

    call_spec = candidate.get("call_spec")
    if isinstance(call_spec, dict):
        selector = call_spec.get("selector")
        calldata = call_spec.get("calldata")
        if (
            isinstance(selector, str)
            and HEX_SELECTOR_RE.match(selector)
            and isinstance(calldata, str)
        ):
            if bclass != "ETH_RECEIVE_HOOK_BREAK" and not calldata.lower().startswith(
                selector.lower()
            ):
                errors.append(
                    f"$.call_spec.calldata: calldata {calldata[:18]!r} does not start with selector {selector!r}"
                )
                codes.append("INVALID_SCHEMA")

    expected_div = candidate.get("expected_divergence")
    if isinstance(expected_div, dict):
        kind = expected_div.get("kind")
        base_ok = expected_div.get("baseline_expect_success")
        eip_ok = expected_div.get("eip_expect_success")
        if kind == "REVERT_ON_EIP" and (base_ok is not True or eip_ok is not False):
            errors.append(
                "$.expected_divergence: REVERT_ON_EIP requires baseline_expect_success=true and eip_expect_success=false"
            )
            codes.append("INVALID_SCHEMA")
        elif kind == "SUCCEED_ON_EIP" and (base_ok is not False or eip_ok is not True):
            errors.append(
                "$.expected_divergence: SUCCEED_ON_EIP requires baseline_expect_success=false and eip_expect_success=true"
            )
            codes.append("INVALID_SCHEMA")

    deduped_codes = _dedupe(codes)
    return (len(errors) == 0, errors, deduped_codes)


def validate_replay_proof_schema(proof: Any) -> tuple[bool, list[str]]:
    """Validate a ReplayProof dict against replay_proof.schema.json."""
    if not isinstance(proof, dict):
        return (False, [f"$: ReplayProof must be an object, got {type(proof).__name__}"])
    schema = load_schema("replay_proof.schema.json")
    errors = validate_against_schema(proof, schema)
    return (len(errors) == 0, errors)


def validate_verdict_schema(verdict: Any) -> tuple[bool, list[str]]:
    """Validate a RefutationVerdict dict against refutation_verdict.schema.json."""
    if not isinstance(verdict, dict):
        return (
            False,
            [f"$: RefutationVerdict must be an object, got {type(verdict).__name__}"],
        )
    schema = load_schema("refutation_verdict.schema.json")
    errors = validate_against_schema(verdict, schema)
    return (len(errors) == 0, errors)
