// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmConst} from "../lib/Vm.sol";

/// @title EIP-8141 Frame Transactions Real-EVM Harness
/// @notice Enforces EIP-8141 semantics on real revm execution:
/// - ORIGIN_SEMANTICS: ORIGIN (0x32) returns frame caller (ENTRY_POINT 0x..00aa or tx.sender)
/// - VERIFY_STATICCALL: VERIFY frames execute under STATICCALL write protection
/// - VERIFY_GAS_CAP: Public mempool enforces MAX_VERIFY_GAS = 100_000 on VERIFY frames
/// - GASPRICE_LOWER_BOUND: GASPRICE returns lower bound under partial priority fee coverage
contract EIP8141Harness {
    Vm internal constant vm = VmConst.VM;

    address public constant ENTRY_POINT = address(0x00000000000000000000000000000000000000AA);
    uint256 public constant MAX_VERIFY_GAS = 100_000;

    function executeBaseline(
        address target,
        address caller,
        address origin,
        bytes memory data,
        uint256 valueWei,
        uint256 gasLimit,
        uint256 gasPriceWei
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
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

    function executeOriginSemantics(
        address target,
        address caller,
        address frameCaller,
        bytes memory data,
        uint256 valueWei,
        uint256 gasLimit,
        uint256 gasPriceWei
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
        address effectiveOrigin = frameCaller == address(0) ? ENTRY_POINT : frameCaller;
        if (valueWei > 0) {
            vm.deal(caller, caller.balance + valueWei);
        }
        vm.txGasPrice(gasPriceWei);
        vm.prank(caller, effectiveOrigin);
        uint256 g0 = gasleft();
        (success, returnData) = target.call{value: valueWei, gas: gasLimit}(data);
        uint256 g1 = gasleft();
        execGasUsed = g0 > g1 ? g0 - g1 : 0;
    }

    function executeVerifyFrame(
        address target,
        address caller,
        address frameCaller,
        bytes memory data,
        uint256 gasLimit,
        uint256 gasPriceWei,
        bool enforceStaticCall,
        bool enforceGasCap
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
        address effectiveOrigin = frameCaller == address(0) ? ENTRY_POINT : frameCaller;
        uint256 effectiveGas = gasLimit;
        if (enforceGasCap && effectiveGas > MAX_VERIFY_GAS) {
            effectiveGas = MAX_VERIFY_GAS;
        }
        vm.txGasPrice(gasPriceWei);
        vm.prank(caller, effectiveOrigin);
        uint256 g0 = gasleft();
        if (enforceStaticCall) {
            (success, returnData) = target.staticcall{gas: effectiveGas}(data);
        } else {
            (success, returnData) = target.call{gas: effectiveGas}(data);
        }
        uint256 g1 = gasleft();
        execGasUsed = g0 > g1 ? g0 - g1 : 0;
    }

    function executeGasPriceLowerBound(
        address target,
        address caller,
        address origin,
        bytes memory data,
        uint256 valueWei,
        uint256 gasLimit,
        uint256 lowerBoundGasPriceWei
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
        if (valueWei > 0) {
            vm.deal(caller, caller.balance + valueWei);
        }
        vm.txGasPrice(lowerBoundGasPriceWei);
        vm.prank(caller, origin);
        uint256 g0 = gasleft();
        (success, returnData) = target.call{value: valueWei, gas: gasLimit}(data);
        uint256 g1 = gasleft();
        execGasUsed = g0 > g1 ? g0 - g1 : 0;
    }
}

/// @title Minimal EIP-8141 Frame Forwarder for Real Anvil EVM Execution
/// @notice Etched at `caller` when `tx.origin` (frame caller, e.g. ENTRY_POINT 0x..00aa) differs
/// from `msg.sender`, or when executing a VERIFY frame under real EVM STATICCALL / gas cap.
/// Bubbles up exact target return data or revert bytes verbatim.
contract EIP8141FrameForwarder {
    function forward(
        address target,
        bytes calldata data,
        uint256 gasCap,
        bool isStatic
    ) external payable {
        uint256 fwdGas = gasCap > 0 ? gasCap : gasleft();
        bool ok;
        bytes memory ret;
        if (isStatic) {
            (ok, ret) = target.staticcall{gas: fwdGas}(data);
        } else {
            (ok, ret) = target.call{value: msg.value, gas: fwdGas}(data);
        }
        assembly {
            if ok {
                return(add(ret, 32), mload(ret))
            }
            revert(add(ret, 32), mload(ret))
        }
    }
}
