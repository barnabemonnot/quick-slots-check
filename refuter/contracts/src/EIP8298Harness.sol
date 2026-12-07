// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmConst} from "../lib/Vm.sol";

/// @title EIP-8298 SETCODEFROM (0xA7) Real-EVM Harness
/// @notice Enforces EIP-8298 source validation & deferred end-of-tx code adoption preserving
/// storage, balance, and nonce, plus EIP-3607 EOA key retirement semantics.
contract EIP8298Harness {
    Vm internal constant vm = VmConst.VM;

    bytes32 public constant EMPTY_CODE_HASH =
        0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

    /// @notice Validate EIP-8298 SETCODEFROM source rules:
    /// - Target must not be a precompile/system address (<= 0x0a)
    /// - Source code must be non-empty
    /// - Source code must NOT start with 0xEF (rejects EIP-3541 / EIP-7702 delegation indicators)
    /// - Source codehash != EMPTY_CODE_HASH
    function validateSource(address adoptTarget, bytes memory sourceCode) public pure {
        require(uint160(adoptTarget) > 0x0a, "EIP-8298: system or precompile target");
        require(sourceCode.length > 0, "EIP-8298: empty source bytecode");
        require(sourceCode[0] != 0xef, "EIP-8298: 0xEF prefix rejected (EIP-3541/7702)");
        require(keccak256(sourceCode) != EMPTY_CODE_HASH, "EIP-8298: empty source codehash");
    }

    /// @notice Commit deferred end-of-tx code adoption on `adoptTarget` via vm.etch,
    /// preserving storage, balance, and nonce identically to EIP-8298 end-of-tx commit.
    function commitDeferredAdoption(address adoptTarget, bytes memory sourceCode)
        external
        returns (bytes32 oldHash, bytes32 newHash)
    {
        validateSource(adoptTarget, sourceCode);
        oldHash = adoptTarget.codehash;
        uint256 balBefore = adoptTarget.balance;
        uint64 nonceBefore = vm.getNonce(adoptTarget);

        vm.etch(adoptTarget, sourceCode);

        // Assert invariants: balance & nonce strictly preserved
        require(adoptTarget.balance == balBefore, "EIP-8298: balance not preserved");
        require(vm.getNonce(adoptTarget) == nonceBefore, "EIP-8298: nonce not preserved");
        newHash = adoptTarget.codehash;
    }

    /// @notice Execute a real EVM call, optionally enforcing EIP-3607 EOA key retirement
    /// (rejects legacy EOA-originated transaction if `origin` now holds non-empty adopted code).
    function executeCall(
        address target,
        address caller,
        address origin,
        bytes memory data,
        uint256 valueWei,
        uint256 gasLimit,
        uint256 gasPriceWei,
        bool enforceEip3607
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
        if (enforceEip3607 && origin.code.length > 0) {
            return (
                false,
                abi.encodeWithSignature("Error(string)", "EIP-3607: origin has adopted code"),
                21_000
            );
        }
        if (valueWei > 0) {
            vm.deal(caller, caller.balance + valueWei);
        }
        vm.txGasPrice(gasPriceWei);
        vm.prank(caller, origin);
        uint256 g0 = gasleft();
        (success, returnData) = target.call{value: valueWei, gas: gasLimit}(data);
        uint256 g1 = gasleft();
        execGasUsed = g0 > g1 ? g0 - g1 : 0;
    }
}

/// @title Pure-EVM EIP-3607 Origin Gate for Real Anvil Execution
/// @notice Enforces EIP-3607 (origin with non-empty adopted code cannot originate legacy txs)
/// on-chain via EXTCODESIZE without cheatcodes.
contract EIP8298OriginGate {
    function executeWithEip3607Check(
        address target,
        address originAccount,
        bytes calldata data
    ) external payable {
        require(originAccount.code.length == 0, "EIP-3607: origin has adopted code");
        (bool ok, bytes memory ret) = target.call{value: msg.value}(data);
        assembly {
            if ok {
                return(add(ret, 32), mload(ret))
            }
            revert(add(ret, 32), mload(ret))
        }
    }
}
