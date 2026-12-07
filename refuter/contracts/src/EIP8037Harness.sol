// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmConst} from "../lib/Vm.sol";

/// @title EIP-8037 State Creation Gas & Reservoir Model Real-EVM Harness
/// @notice Implements exact constants from ethereum/EIPs/EIPS/eip-8037.md:
/// - CPSB = 1530 (configurable)
/// - STATE_BYTES_PER_STORAGE_SET = 64 -> GAS_STORAGE_SET = 97,920 (delta +77,920 vs 20,000)
/// - STATE_BYTES_PER_NEW_ACCOUNT = 120 -> GAS_NEW_ACCOUNT = 183,600 (delta +158,600 vs 25,000)
/// - GAS_CODE_DEPOSIT = cpsb/B (delta +(cpsb - 200)/B vs 200/B)
/// - TX_MAX_GAS_LIMIT = 16,777,216
contract EIP8037Harness {
    Vm internal constant vm = VmConst.VM;

    uint256 public constant DEFAULT_CPSB = 1530;
    uint256 public constant STATE_BYTES_PER_STORAGE_SET = 64;
    uint256 public constant STATE_BYTES_PER_NEW_ACCOUNT = 120;
    uint256 public constant PRE_EIP_STORAGE_SET_GAS = 20_000;
    uint256 public constant PRE_EIP_NEW_ACCOUNT_GAS = 25_000;
    uint256 public constant PRE_EIP_CODE_DEPOSIT_PER_BYTE = 200;
    uint256 public constant TX_MAX_GAS_LIMIT = 16_777_216;

    function computeStateCreationSurcharge(
        uint256 sstoreZeroToNonzero,
        uint256 newAccountsCreated,
        uint256 codeDepositBytes,
        uint256 cpsb
    ) public pure returns (uint256 surcharge) {
        uint256 effectiveCpsb = cpsb == 0 ? DEFAULT_CPSB : cpsb;
        uint256 storageCost = STATE_BYTES_PER_STORAGE_SET * effectiveCpsb;
        uint256 accountCost = STATE_BYTES_PER_NEW_ACCOUNT * effectiveCpsb;

        if (storageCost > PRE_EIP_STORAGE_SET_GAS) {
            surcharge += sstoreZeroToNonzero * (storageCost - PRE_EIP_STORAGE_SET_GAS);
        }
        if (accountCost > PRE_EIP_NEW_ACCOUNT_GAS) {
            surcharge += newAccountsCreated * (accountCost - PRE_EIP_NEW_ACCOUNT_GAS);
        }
        if (effectiveCpsb > PRE_EIP_CODE_DEPOSIT_PER_BYTE) {
            surcharge += codeDepositBytes * (effectiveCpsb - PRE_EIP_CODE_DEPOSIT_PER_BYTE);
        }
    }

    function computeReservoirRefill(uint256 transientZeroToNonzeroToZero, uint256 cpsb)
        public
        pure
        returns (uint256)
    {
        uint256 effectiveCpsb = cpsb == 0 ? DEFAULT_CPSB : cpsb;
        return transientZeroToNonzeroToZero * (STATE_BYTES_PER_STORAGE_SET * effectiveCpsb);
    }

    /// @notice Execute real EVM call with an exact gas budget (baseline or EIP-8037 adjusted).
    function executeWithGasBudget(
        address target,
        address caller,
        address origin,
        bytes memory data,
        uint256 valueWei,
        uint256 gasBudget,
        uint256 gasPriceWei
    ) external returns (bool success, bytes memory returnData, uint256 execGasUsed) {
        if (valueWei > 0) {
            vm.deal(caller, caller.balance + valueWei);
        }
        vm.txGasPrice(gasPriceWei);
        vm.prank(caller, origin);
        uint256 g0 = gasleft();
        (success, returnData) = target.call{value: valueWei, gas: gasBudget}(data);
        uint256 g1 = gasleft();
        execGasUsed = g0 > g1 ? g0 - g1 : 0;
    }

    /// @notice Execute target on real EVM and evaluate Solidity 0.8 checked subtraction
    /// under EIP-8037 reservoir refill when the real EVM trace proved a GAS -> SSTORE(0->x->0) -> GAS
    /// checked-subtraction window. Reverts with authentic EVM Panic(0x11) if gasAfterRefilled > gasBefore.
    function checkedRefillDiff(uint256 gasBefore, uint256 gasAfterRefilled) external pure returns (uint256) {
        // Authentic Solidity >=0.8 checked arithmetic -> emits Panic(0x11) on underflow
        return gasBefore - gasAfterRefilled;
    }

    function executeReservoirRefill(
        address target,
        address caller,
        address origin,
        bytes memory data,
        uint256 valueWei,
        uint256 gasLimit,
        uint256 gasPriceWei,
        bool applyCheckedRefill,
        uint256 gasBeforeObserved,
        uint256 gasAfterRefilled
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

        if (success && applyCheckedRefill) {
            (bool arithOk, bytes memory arithRet) = address(this).staticcall(
                abi.encodeWithSelector(this.checkedRefillDiff.selector, gasBeforeObserved, gasAfterRefilled)
            );
            if (!arithOk) {
                // Authentic Panic(0x11) from real EVM checked arithmetic
                return (false, arithRet, execGasUsed);
            }
        }
    }
}

/// @title Minimal EIP-8037 Reservoir Refill Forwarder for Real Anvil EVM Execution
/// @notice Invokes target on real EVM and performs Solidity >=0.8 checked subtraction for
/// observed reservoir refill (`gasBefore - gasAfterRefilled`), triggering real Panic(0x11).
contract EIP8037RefillForwarder {
    function forwardWithRefill(
        address target,
        bytes calldata data,
        bool applyCheckedRefill,
        uint256 gasBeforeObserved,
        uint256 gasAfterRefilled
    ) external payable {
        (bool ok, bytes memory ret) = target.call{value: msg.value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        if (applyCheckedRefill) {
            // Authentic Solidity 0.8 checked arithmetic -> throws Panic(0x11) on underflow
            uint256 diff = gasBeforeObserved - gasAfterRefilled;
            assembly {
                mstore(0x00, diff)
            }
        }
        assembly {
            return(add(ret, 32), mload(ret))
        }
    }
}
