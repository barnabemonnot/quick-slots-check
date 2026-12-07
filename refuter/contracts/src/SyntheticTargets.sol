// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Synthetic EIP-8141 target: relies on `tx.origin == msg.sender` anti-contract guard.
/// Breaks under EIP-8141 when frame caller (e.g. ENTRY_POINT 0x..00aa) becomes `tx.origin`.
contract OriginGuardedVault {
    uint256 public totalWithdrawn;
    address public lastOrigin;

    function withdraw(uint256 amount) external returns (uint256) {
        require(tx.origin == msg.sender, "only EOA origin");
        lastOrigin = tx.origin;
        totalWithdrawn += amount;
        return totalWithdrawn;
    }

    function refundRelayer() external returns (address) {
        address recipient = tx.origin;
        lastOrigin = recipient;
        return recipient;
    }
}

/// @notice Synthetic EIP-8141 target for VERIFY_STATICCALL and VERIFY_GAS_CAP.
/// Performs state write (reverts in STATICCALL) and optional gas loop.
contract VerifyStatefulAccount {
    uint256 public nonce;
    mapping(uint256 => uint256) public auditLog;

    function validateUserOp(uint256 iterations) external returns (uint256) {
        nonce += 1;
        for (uint256 i = 0; i < iterations; i++) {
            auditLog[i] = nonce + i;
        }
        return nonce;
    }
}

/// @notice Synthetic EIP-8141 target for GASPRICE_LOWER_BOUND.
/// Computes relayer reimbursement using tx.gasprice and requires minimum fee coverage.
contract GasPriceRefundVault {
    uint256 public lastReimbursement;

    function settle(uint256 minReimbursement) external returns (uint256) {
        uint256 reimbursement = 50_000 * tx.gasprice;
        require(reimbursement >= minReimbursement, "gasprice too low");
        lastReimbursement = reimbursement;
        return reimbursement;
    }
}

/// @notice Synthetic dead-code false positive: contains tx.origin only behind an unexecuted branch.
/// Calling `ping()` never executes ORIGIN -> must be REFUTED (EIP_SURFACE_NOT_EXECUTED / NO_DIVERGENCE).
contract DeadCodeOriginContract {
    uint256 public counter;

    function ping() external returns (uint256) {
        if (block.chainid == 0) {
            require(tx.origin == msg.sender, "dead origin check");
        }
        counter += 1;
        return counter;
    }
}

/// @notice Adoptable subject V1 for EIP-8298 SETCODEFROM tests.
contract AdoptableSubjectV1 {
    uint256 public value;

    function tag() external pure returns (uint256) {
        return 1;
    }

    function bump() external returns (uint256) {
        value += 1;
        return value;
    }
}

/// @notice Adoptable subject V2 for EIP-8298 SETCODEFROM tests (distinct valid runtime bytecode, non-0xEF).
contract AdoptableSubjectV2 {
    uint256 public value;

    function tag() external pure returns (uint256) {
        return 2;
    }

    function bump() external returns (uint256) {
        value += 100;
        return value;
    }
}

/// @notice Synthetic EIP-8298 target: pins `subject.codehash` in Tx 1 and trusts it in Tx 2.
/// Breaks under EIP-8298 when `subject` adopts new code via SETCODEFROM between Tx 1 and Tx 2.
contract CodeHashPinnedRegistry {
    mapping(address => bytes32) public pinnedCodeHash;
    mapping(address => uint256) public executions;

    function pin(address subject) external returns (bytes32) {
        bytes32 h = subject.codehash;
        require(h != bytes32(0), "empty code");
        pinnedCodeHash[subject] = h;
        return h;
    }

    function executeIfPinned(address subject) external returns (uint256) {
        bytes32 expected = pinnedCodeHash[subject];
        require(expected != bytes32(0), "not pinned");
        require(subject.codehash == expected, "codehash mutated");
        executions[subject] += 1;
        return executions[subject];
    }
}

/// @notice Synthetic EIP-8298 target for DEFERRED_CODEHASH_READ.
/// Records the expected post-adoption codehash (e.g. V2) and verifies `subject.codehash`
/// within the same transaction. Under EIP-8298 deferred end-of-tx commit semantics,
/// same-tx EXTCODEHASH still observes the pre-adoption (V1) codehash until tx completion.
contract DeferredCodeHashChecker {
    bytes32 public expectedAdoptedHash;
    bytes32 public lastObservedHash;
    uint256 public verifiedCount;

    function configureExpectedHash(address sourceContract) external returns (bytes32) {
        bytes32 h = sourceContract.codehash;
        require(h != bytes32(0), "empty source code");
        expectedAdoptedHash = h;
        return h;
    }

    function verifySameTxCodeHash(address subject) external returns (bytes32) {
        bytes32 observed = subject.codehash;
        lastObservedHash = observed;
        require(expectedAdoptedHash != bytes32(0), "expected hash not set");
        require(observed == expectedAdoptedHash, "deferred codehash not yet committed");
        verifiedCount += 1;
        return observed;
    }
}

/// @notice Synthetic EIP-8298 target with NO receive() / fallback() for ETH_RECEIVE_HOOK_BREAK.
contract NoReceiveAdoptedCode {
    function version() external pure returns (uint256) {
        return 8298;
    }
}

/// @notice Pushes plain ETH to a recipient (succeeds for EOA, reverts once EOA adopts NoReceiveAdoptedCode).
contract EthPushCaller {
    uint256 public totalPushed;

    function pushEth(address payable recipient) external payable returns (uint256) {
        (bool ok, ) = recipient.call{value: msg.value}("");
        require(ok, "eth push reverted");
        totalPushed += msg.value;
        return totalPushed;
    }
}

/// @notice Synthetic EIP-8037 target: uses fixed 45,000 gas stipend for a fresh SSTORE 0 -> 1.
/// Succeeds pre-EIP-8037 (~22.5k gas), halts OOG post-EIP-8037 (97,920 gas > 45,000).
contract FixedStipendWriter {
    mapping(uint256 => uint256) public slots;

    function writeFreshSlot(uint256 key, uint256 val) external {
        slots[key] = val;
    }

    function writeWithFixedStipend(uint256 key, uint256 val) external returns (bool) {
        (bool ok, ) = address(this).call{gas: 45_000}(
            abi.encodeWithSelector(this.writeFreshSlot.selector, key, val)
        );
        require(ok, "fixed stipend oog");
        return true;
    }
}

/// @notice Synthetic EIP-8037 target: meters gasleft() across transient SSTORE 0 -> 1 -> 0.
/// Under EIP-8037 reservoir refill (+97,920), gasAfter > gasBefore -> Solidity 0.8 Panic(0x11) underflow.
contract GasMeteredTransientWriter {
    uint256 public transientSlot;
    uint256 public lastMeasuredGas;

    function meteredWriteAndClear() external returns (uint256) {
        uint256 gasBefore = gasleft();
        // Realistic reentrancy-lock pattern: acquire slot (0 -> 1), perform subcall, clear slot (1 -> 0).
        transientSlot = 1;
        (bool ok, ) = address(this).staticcall(abi.encodeWithSelector(this.transientSlot.selector));
        require(ok, "read failed");
        transientSlot = 0;
        uint256 gasAfter = gasleft();
        uint256 used = gasBefore - gasAfter;
        lastMeasuredGas = used;
        return used;
    }
}

/// @notice Synthetic EIP-8037 target for INNER_OOG_OUTER_RESERVOIR.
/// Inner call runs OOG on fresh SSTORE writes; outer tries recovery write after catching failure.
contract OuterReservoirCaller {
    mapping(uint256 => uint256) public data;
    uint256 public recoveryCount;

    function heavyInnerWrite(uint256 startKey, uint256 count) external {
        for (uint256 i = 0; i < count; i++) {
            data[startKey + i] = i + 1;
        }
    }

    function callAndRecover(uint256 startKey, uint256 count) external returns (uint256) {
        (bool ok, ) = address(this).call(
            abi.encodeWithSelector(this.heavyInnerWrite.selector, startKey, count)
        );
        if (!ok) {
            // Recovery path: succeeds if outer retains reservoir gas, OOGs if only 1/64 remains
            recoveryCount += 1;
            data[999_999] = recoveryCount;
            return recoveryCount;
        }
        return 0;
    }
}

/// @notice Benign negative control: simple counter increment with no EIP-8141/8298/8037 breakage.
contract BenignCounter {
    uint256 public count;

    function increment() external returns (uint256) {
        count += 1;
        return count;
    }
}
