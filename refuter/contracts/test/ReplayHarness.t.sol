// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmConst} from "../lib/Vm.sol";
import {EIP8141Harness, EIP8141FrameForwarder} from "../src/EIP8141Harness.sol";
import {EIP8298Harness, EIP8298OriginGate} from "../src/EIP8298Harness.sol";
import {EIP8037Harness, EIP8037RefillForwarder} from "../src/EIP8037Harness.sol";
import {
    OriginGuardedVault,
    VerifyStatefulAccount,
    GasPriceRefundVault,
    CodeHashPinnedRegistry,
    DeferredCodeHashChecker,
    AdoptableSubjectV1,
    AdoptableSubjectV2,
    NoReceiveAdoptedCode,
    EthPushCaller,
    FixedStipendWriter,
    GasMeteredTransientWriter,
    OuterReservoirCaller,
    BenignCounter
} from "../src/SyntheticTargets.sol";

/// @title Parameterized Real-EVM Differential Replay Driver
/// @notice Driven by `refuter/replay/backend_foundry.py` via REPLAY_CONFIG_PATH and REPLAY_OUTPUT_PATH.
/// Loads config & setup in `setUp()` so `test_replay()` traces stay minimal, fast (<100ms),
/// and focused strictly on the target EVM execution.
contract ReplayHarnessTest {
    Vm internal constant vm = VmConst.VM;

    EIP8141Harness internal eip8141;
    EIP8298Harness internal eip8298;
    EIP8037Harness internal eip8037;

    struct ReplayConfig {
        string lane;
        string eip;
        string breakageClass;
        address target;
        bytes targetRuntimeBytecode;
        address caller;
        address origin;
        bytes callData;
        uint256 valueWei;
        uint256 gasLimit;
        uint256 txGasPriceWei;
        address frameCaller;
        uint256 eipGasPriceWei;
        address adoptTarget;
        bytes adoptSourceBytecode;
        uint256 eipGasBudget;
        bool applyCheckedRefill;
        uint256 gasBeforeObserved;
        uint256 gasAfterRefilled;
        uint256 warpTimestamp;
        uint256 rollBlock;
    }

    bool internal hasConfig;
    string internal outputPath;
    string internal diffPath;
    ReplayConfig internal cfg;

    function _loadConfig(string memory json) internal pure returns (ReplayConfig memory c) {
        c.lane = vm.parseJsonString(json, ".lane");
        c.eip = vm.parseJsonString(json, ".eip");
        c.breakageClass = vm.parseJsonString(json, ".breakageClass");
        c.target = vm.parseJsonAddress(json, ".target");
        c.targetRuntimeBytecode = vm.parseJsonBytes(json, ".targetRuntimeBytecode");
        c.caller = vm.parseJsonAddress(json, ".caller");
        c.origin = vm.parseJsonAddress(json, ".origin");
        c.callData = vm.parseJsonBytes(json, ".callData");
        c.valueWei = vm.parseJsonUint(json, ".valueWei");
        c.gasLimit = vm.parseJsonUint(json, ".gasLimit");
        c.txGasPriceWei = vm.parseJsonUint(json, ".txGasPriceWei");
        c.frameCaller = vm.parseJsonAddress(json, ".frameCaller");
        c.eipGasPriceWei = vm.parseJsonUint(json, ".eipGasPriceWei");
        c.adoptTarget = vm.parseJsonAddress(json, ".adoptTarget");
        c.adoptSourceBytecode = vm.parseJsonBytes(json, ".adoptSourceBytecode");
        c.eipGasBudget = vm.parseJsonUint(json, ".eipGasBudget");
        c.applyCheckedRefill = vm.parseJsonBool(json, ".applyCheckedRefill");
        c.gasBeforeObserved = vm.parseJsonUint(json, ".gasBeforeObserved");
        c.gasAfterRefilled = vm.parseJsonUint(json, ".gasAfterRefilled");
        c.warpTimestamp = vm.parseJsonUint(json, ".warpTimestamp");
        c.rollBlock = vm.parseJsonUint(json, ".rollBlock");
    }

    function _applyOverrides(string memory json) internal {
        address[] memory addrs = vm.parseJsonAddressArray(json, ".overrideAddrs");
        uint256[] memory bals = vm.parseJsonUintArray(json, ".overrideBalances");
        uint256[] memory nonces = vm.parseJsonUintArray(json, ".overrideNonces");
        bytes[] memory codes = vm.parseJsonBytesArray(json, ".overrideCodes");

        for (uint256 i = 0; i < addrs.length; i++) {
            if (bals[i] > 0) {
                vm.deal(addrs[i], bals[i]);
            }
            if (nonces[i] > 0) {
                vm.setNonce(addrs[i], uint64(nonces[i]));
            }
            if (codes[i].length > 0) {
                vm.etch(addrs[i], codes[i]);
            }
        }

        address[] memory sAddrs = vm.parseJsonAddressArray(json, ".storageAddrs");
        bytes32[] memory sSlots = vm.parseJsonBytes32Array(json, ".storageSlots");
        bytes32[] memory sVals = vm.parseJsonBytes32Array(json, ".storageValues");
        for (uint256 i = 0; i < sAddrs.length; i++) {
            vm.store(sAddrs[i], sSlots[i], sVals[i]);
        }
    }

    function _runSetupCalls(string memory json, uint256 txGasPriceWei) internal {
        address[] memory tos = vm.parseJsonAddressArray(json, ".setupTos");
        address[] memory callers = vm.parseJsonAddressArray(json, ".setupCallers");
        address[] memory origins = vm.parseJsonAddressArray(json, ".setupOrigins");
        bytes[] memory datas = vm.parseJsonBytesArray(json, ".setupCalldatas");
        uint256[] memory vals = vm.parseJsonUintArray(json, ".setupValues");
        uint256[] memory gases = vm.parseJsonUintArray(json, ".setupGasLimits");

        vm.txGasPrice(txGasPriceWei);
        for (uint256 i = 0; i < tos.length; i++) {
            if (vals[i] > 0) {
                vm.deal(callers[i], callers[i].balance + vals[i]);
            }
            vm.prank(callers[i], origins[i]);
            (bool ok, ) = tos[i].call{value: vals[i], gas: gases[i]}(datas[i]);
            require(ok, "setup call failed");
        }
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function setUp() public {
        eip8141 = new EIP8141Harness();
        eip8298 = new EIP8298Harness();
        eip8037 = new EIP8037Harness();

        string memory configPath = vm.envOr("REPLAY_CONFIG_PATH", string(""));
        if (bytes(configPath).length == 0) {
            return;
        }
        hasConfig = true;
        outputPath = vm.envString("REPLAY_OUTPUT_PATH");
        diffPath = vm.envString("REPLAY_DIFF_PATH");
        string memory json = vm.readFile(configPath);
        cfg = _loadConfig(json);

        if (cfg.warpTimestamp > 0) {
            vm.warp(cfg.warpTimestamp);
        }
        if (cfg.rollBlock > 0) {
            vm.roll(cfg.rollBlock);
        }

        if (cfg.targetRuntimeBytecode.length > 0) {
            vm.etch(cfg.target, cfg.targetRuntimeBytecode);
        }
        _applyOverrides(json);
        _runSetupCalls(json, cfg.txGasPriceWei);

        // EIP-8298 deferred end-of-tx code adoption commits between Tx 1 (setup) and Tx 2 (main call)
        if (_eq(cfg.eip, "EIP-8298") && _eq(cfg.lane, "eip") && cfg.adoptSourceBytecode.length > 0) {
            address adoptAddr = cfg.adoptTarget == address(0) ? cfg.target : cfg.adoptTarget;
            eip8298.commitDeferredAdoption(adoptAddr, cfg.adoptSourceBytecode);
        }
    }

    function _execute(ReplayConfig memory c)
        internal
        returns (bool success, bytes memory returnData, uint256 execGasUsed)
    {
        bool isEipLane = _eq(c.lane, "eip");

        if (_eq(c.eip, "EIP-8141")) {
            if (!isEipLane) {
                return eip8141.executeBaseline(
                    c.target,
                    c.caller,
                    c.origin,
                    c.callData,
                    c.valueWei,
                    c.gasLimit,
                    c.txGasPriceWei
                );
            }
            if (_eq(c.breakageClass, "ORIGIN_SEMANTICS")) {
                return eip8141.executeOriginSemantics(
                    c.target,
                    c.caller,
                    c.frameCaller,
                    c.callData,
                    c.valueWei,
                    c.gasLimit,
                    c.txGasPriceWei
                );
            }
            if (_eq(c.breakageClass, "VERIFY_STATICCALL")) {
                return eip8141.executeVerifyFrame(
                    c.target,
                    c.caller,
                    c.frameCaller,
                    c.callData,
                    c.gasLimit,
                    c.txGasPriceWei,
                    true,
                    false
                );
            }
            if (_eq(c.breakageClass, "VERIFY_GAS_CAP")) {
                return eip8141.executeVerifyFrame(
                    c.target,
                    c.caller,
                    c.frameCaller,
                    c.callData,
                    c.gasLimit,
                    c.txGasPriceWei,
                    false,
                    true
                );
            }
            if (_eq(c.breakageClass, "GASPRICE_LOWER_BOUND")) {
                return eip8141.executeGasPriceLowerBound(
                    c.target,
                    c.caller,
                    c.origin,
                    c.callData,
                    c.valueWei,
                    c.gasLimit,
                    c.eipGasPriceWei
                );
            }
            revert("unsupported EIP-8141 breakage class");
        }

        if (_eq(c.eip, "EIP-8298")) {
            bool enforce3607 = isEipLane && _eq(c.breakageClass, "EOA_KEY_RETIREMENT_EIP3607");
            return eip8298.executeCall(
                c.target,
                c.caller,
                c.origin,
                c.callData,
                c.valueWei,
                c.gasLimit,
                c.txGasPriceWei,
                enforce3607
            );
        }

        if (_eq(c.eip, "EIP-8037")) {
            if (!isEipLane) {
                return eip8037.executeWithGasBudget(
                    c.target,
                    c.caller,
                    c.origin,
                    c.callData,
                    c.valueWei,
                    c.gasLimit,
                    c.txGasPriceWei
                );
            }
            if (_eq(c.breakageClass, "GASLEFT_UNDERFLOW_REFILL")) {
                return eip8037.executeReservoirRefill(
                    c.target,
                    c.caller,
                    c.origin,
                    c.callData,
                    c.valueWei,
                    c.gasLimit,
                    c.txGasPriceWei,
                    c.applyCheckedRefill,
                    c.gasBeforeObserved,
                    c.gasAfterRefilled
                );
            }
            uint256 budget = c.eipGasBudget > 0 ? c.eipGasBudget : c.gasLimit;
            return eip8037.executeWithGasBudget(
                c.target,
                c.caller,
                c.origin,
                c.callData,
                c.valueWei,
                budget,
                c.txGasPriceWei
            );
        }

        revert("unsupported EIP");
    }

    function test_replay() public {
        if (!hasConfig) {
            return;
        }
        ReplayConfig memory c = cfg;

        vm.startStateDiffRecording();
        (bool success, bytes memory returnData, uint256 execGasUsed) = _execute(c);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();

        // Compact ABI-encoded state diff (single native encode, zero string loops -> tiny fast traces)
        vm.writeFile(diffPath, vm.toString(abi.encode(accesses)));

        string memory outJson = string(
            abi.encodePacked(
                '{"success":',
                success ? "true" : "false",
                ',"execGasUsed":',
                vm.toString(execGasUsed),
                ',"returnData":"',
                vm.toString(returnData),
                '","targetCodeHash":"',
                vm.toString(c.target.codehash),
                '","harness8141":"',
                vm.toString(address(eip8141)),
                '","harness8298":"',
                vm.toString(address(eip8298)),
                '","harness8037":"',
                vm.toString(address(eip8037)),
                '"}'
            )
        );
        vm.writeFile(outputPath, outJson);
    }

    /// @notice Direct Foundry verification of EIP-8141 ORIGIN_SEMANTICS differential divergence.
    function test_eip8141_origin_semantics_differential() public {
        OriginGuardedVault vault = new OriginGuardedVault();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(vault.withdraw.selector, uint256(100));

        (bool baseOk, , ) = eip8141.executeBaseline(address(vault), eoa, eoa, cd, 0, 500_000, 20 gwei);
        require(baseOk, "baseline should succeed");

        (bool eipOk, , ) = eip8141.executeOriginSemantics(
            address(vault),
            eoa,
            eip8141.ENTRY_POINT(),
            cd,
            0,
            500_000,
            20 gwei
        );
        require(!eipOk, "EIP-8141 frame origin should revert OriginGuardedVault");
    }

    /// @notice Direct Foundry verification of EIP-8298 SETCODEFROM codehash mutation + 0xEF rejection.
    function test_eip8298_codehash_mutation_and_0xef_rejection() public {
        CodeHashPinnedRegistry reg = new CodeHashPinnedRegistry();
        AdoptableSubjectV1 v1 = new AdoptableSubjectV1();
        AdoptableSubjectV2 v2 = new AdoptableSubjectV2();

        reg.pin(address(v1));
        uint256 beforeCount = reg.executeIfPinned(address(v1));
        require(beforeCount == 1, "baseline pinned execution should succeed");

        // Reject EIP-3541 / EIP-7702 0xEF prefix
        bytes memory badDelegation = hex"ef01001111111111111111111111111111111111111111";
        (bool badOk, ) = address(eip8298).call(
            abi.encodeWithSelector(eip8298.validateSource.selector, address(v1), badDelegation)
        );
        require(!badOk, "0xEF source must be rejected");

        // Valid deferred adoption mutates codehash while preserving address
        eip8298.commitDeferredAdoption(address(v1), address(v2).code);
        (bool afterOk, ) = address(reg).call(
            abi.encodeWithSelector(reg.executeIfPinned.selector, address(v1))
        );
        require(!afterOk, "post-SETCODEFROM codehash check should revert");
    }

    /// @notice Direct Foundry verification of EIP-8037 surcharge calculation & Panic(0x11) refill underflow.
    function test_eip8037_surcharge_and_refill_panic() public {
        uint256 surcharge = eip8037.computeStateCreationSurcharge(1, 0, 0, 1530);
        require(surcharge == 77_920, "expected exact +77,920 storage delta at CPSB=1530");

        uint256 refill = eip8037.computeReservoirRefill(1, 1530);
        require(refill == 97_920, "expected exact 97,920 reservoir refill");

        GasMeteredTransientWriter writer = new GasMeteredTransientWriter();
        bytes memory cd = abi.encodeWithSelector(writer.meteredWriteAndClear.selector);
        (bool eipOk, bytes memory ret, ) = eip8037.executeReservoirRefill(
            address(writer),
            address(0x1111),
            address(0x1111),
            cd,
            0,
            500_000,
            20 gwei,
            true,
            400_000,
            400_000 + refill
        );
        require(!eipOk, "checked refill underflow must revert");
        require(ret.length == 36, "Panic(uint256) must be 36 bytes");
        bytes4 sel;
        assembly {
            sel := mload(add(ret, 32))
        }
        require(sel == bytes4(0x4e487b71), "must emit Panic(0x11)");
    }

    /// @notice Direct Foundry verification of EIP-8141 VERIFY_STATICCALL differential divergence.
    function test_eip8141_verify_staticcall_differential() public {
        VerifyStatefulAccount acct = new VerifyStatefulAccount();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(acct.validateUserOp.selector, uint256(1));

        (bool baseOk, , ) = eip8141.executeBaseline(address(acct), eoa, eoa, cd, 0, 500_000, 20 gwei);
        require(baseOk, "baseline validateUserOp should succeed");

        (bool eipOk, , ) = eip8141.executeVerifyFrame(
            address(acct),
            eoa,
            eip8141.ENTRY_POINT(),
            cd,
            500_000,
            20 gwei,
            true,
            false
        );
        require(!eipOk, "EIP-8141 VERIFY STATICCALL must revert on SSTORE");
    }

    /// @notice Direct Foundry verification of EIP-8141 VERIFY_GAS_CAP differential divergence.
    function test_eip8141_verify_gas_cap_differential() public {
        VerifyStatefulAccount acct = new VerifyStatefulAccount();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(acct.validateUserOp.selector, uint256(6));

        (bool baseOk, , ) = eip8141.executeBaseline(address(acct), eoa, eoa, cd, 0, 500_000, 20 gwei);
        require(baseOk, "baseline validateUserOp(6) should succeed under 500k gas");

        VerifyStatefulAccount acct2 = new VerifyStatefulAccount();
        (bool eipOk, , ) = eip8141.executeVerifyFrame(
            address(acct2),
            eoa,
            eip8141.ENTRY_POINT(),
            cd,
            500_000,
            20 gwei,
            false,
            true
        );
        require(!eipOk, "EIP-8141 VERIFY_GAS_CAP (100k) must OOG on 6 fresh SSTOREs");
    }

    /// @notice Direct Foundry verification of EIP-8141 GASPRICE_LOWER_BOUND differential divergence.
    function test_eip8141_gasprice_lower_bound_differential() public {
        GasPriceRefundVault vault = new GasPriceRefundVault();
        address eoa = address(0x1111111111111111111111111111111111111111);
        // Requires 50_000 * tx.gasprice >= 50_000 * 15 gwei
        bytes memory cd = abi.encodeWithSelector(vault.settle.selector, uint256(50_000 * 15 gwei));

        (bool baseOk, , ) = eip8141.executeBaseline(address(vault), eoa, eoa, cd, 0, 500_000, 20 gwei);
        require(baseOk, "baseline at 20 gwei should succeed");

        (bool eipOk, , ) = eip8141.executeGasPriceLowerBound(
            address(vault),
            eoa,
            eoa,
            cd,
            0,
            500_000,
            5 gwei
        );
        require(!eipOk, "EIP-8141 lower bound gasprice (5 gwei) should revert");
    }

    /// @notice Direct Foundry verification of EIP-8298 DEFERRED_CODEHASH_READ differential divergence.
    function test_eip8298_deferred_codehash_read_differential() public {
        DeferredCodeHashChecker checker = new DeferredCodeHashChecker();
        AdoptableSubjectV1 subject = new AdoptableSubjectV1();
        AdoptableSubjectV2 v2Source = new AdoptableSubjectV2();
        address eoa = address(0x1111111111111111111111111111111111111111);

        checker.configureExpectedHash(address(v2Source));
        bytes memory cd = abi.encodeWithSelector(checker.verifySameTxCodeHash.selector, address(subject));

        // Under EIP-8298 deferred end-of-tx commit, same-tx EXTCODEHASH still sees pre-adoption V1 codehash -> reverts
        (bool deferredOk, , ) = eip8298.executeCall(address(checker), eoa, eoa, cd, 0, 500_000, 20 gwei, false);
        require(!deferredOk, "same-tx read before deferred commit must revert");

        // Once end-of-tx commit lands (or under immediate adoption), EXTCODEHASH sees V2 codehash -> succeeds
        eip8298.commitDeferredAdoption(address(subject), address(v2Source).code);
        (bool afterCommitOk, , ) = eip8298.executeCall(address(checker), eoa, eoa, cd, 0, 500_000, 20 gwei, false);
        require(afterCommitOk, "post-commit EXTCODEHASH should match V2");
    }

    /// @notice Direct Foundry verification of EIP-8298 EOA_KEY_RETIREMENT_EIP3607 + invalid source negative controls.
    function test_eip8298_eoa_key_retirement_eip3607_and_negative_controls() public {
        BenignCounter counter = new BenignCounter();
        AdoptableSubjectV1 v1 = new AdoptableSubjectV1();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(counter.increment.selector);

        // Negative controls on validateSource: empty bytecode & precompile target <= 0x0a
        (bool emptyOk, ) = address(eip8298).call(
            abi.encodeWithSelector(eip8298.validateSource.selector, eoa, bytes(""))
        );
        require(!emptyOk, "empty source bytecode must be rejected");

        (bool precompileOk, ) = address(eip8298).call(
            abi.encodeWithSelector(eip8298.validateSource.selector, address(0x0a), address(v1).code)
        );
        require(!precompileOk, "precompile target <= 0x0a must be rejected");

        // Baseline: pure EOA originates tx cleanly
        (bool baseOk, , ) = eip8298.executeCall(address(counter), eoa, eoa, cd, 0, 500_000, 20 gwei, false);
        require(baseOk, "baseline EOA tx should succeed");

        // Post-EIP-8298: EOA adopts code, then EIP-3607 rejects legacy EOA-originated tx
        eip8298.commitDeferredAdoption(eoa, address(v1).code);
        (bool eipOk, , ) = eip8298.executeCall(address(counter), eoa, eoa, cd, 0, 500_000, 20 gwei, true);
        require(!eipOk, "EIP-3607 must reject origin with adopted code");
    }

    /// @notice Direct Foundry verification of EIP-8298 ETH_RECEIVE_HOOK_BREAK differential divergence.
    function test_eip8298_eth_receive_hook_break_differential() public {
        EthPushCaller pusher = new EthPushCaller();
        NoReceiveAdoptedCode noRecv = new NoReceiveAdoptedCode();
        address caller = address(0x1111111111111111111111111111111111111111);
        address payable recipient = payable(address(0x2222222222222222222222222222222222222222));
        bytes memory cd = abi.encodeWithSelector(pusher.pushEth.selector, recipient);

        (bool baseOk, , ) = eip8298.executeCall(address(pusher), caller, caller, cd, 1 ether, 500_000, 20 gwei, false);
        require(baseOk, "baseline ETH push to EOA should succeed");

        eip8298.commitDeferredAdoption(recipient, address(noRecv).code);
        (bool eipOk, , ) = eip8298.executeCall(address(pusher), caller, caller, cd, 1 ether, 500_000, 20 gwei, false);
        require(!eipOk, "ETH push to recipient with NoReceiveAdoptedCode must revert");
    }

    /// @notice Direct Foundry verification of EIP-8037 STATE_CREATION_OOG differential divergence.
    function test_eip8037_state_creation_oog_differential() public {
        FixedStipendWriter writer = new FixedStipendWriter();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(writer.writeWithFixedStipend.selector, uint256(1), uint256(42));

        (bool baseOk, , ) = eip8037.executeWithGasBudget(address(writer), eoa, eoa, cd, 0, 500_000, 20 gwei);
        require(baseOk, "baseline fixed-stipend writer should succeed");

        FixedStipendWriter writer2 = new FixedStipendWriter();
        // Reduced EIP-8037 budget reflecting +77,920 storage surcharge overflows 45k stipend -> HALT/REVERT
        (bool eipOk, , ) = eip8037.executeWithGasBudget(address(writer2), eoa, eoa, cd, 0, 10_000, 20 gwei);
        require(!eipOk, "EIP-8037 reduced budget must fail fresh SSTORE");
    }

    /// @notice Direct Foundry verification of EIP-8037 INNER_OOG_OUTER_RESERVOIR differential divergence.
    function test_eip8037_inner_oog_outer_reservoir_differential() public {
        OuterReservoirCaller callerContract = new OuterReservoirCaller();
        address eoa = address(0x1111111111111111111111111111111111111111);
        bytes memory cd = abi.encodeWithSelector(callerContract.callAndRecover.selector, uint256(1), uint256(220));

        // Baseline: 600k gas -> inner OOGs, outer left with 1/64 (~9k) -> recovery SSTORE OOGs
        (bool baseOk, , ) = eip8037.executeWithGasBudget(address(callerContract), eoa, eoa, cd, 0, 600_000, 20 gwei);
        require(!baseOk, "baseline outer recovery must OOG with only 1/64 remaining");

        // Post-EIP-8037: reservoir rollback restores ~2.5M gas -> inner still OOGs (<4.8M), outer recovery succeeds!
        OuterReservoirCaller callerContract2 = new OuterReservoirCaller();
        (bool eipOk, bytes memory ret, ) = eip8037.executeWithGasBudget(
            address(callerContract2),
            eoa,
            eoa,
            cd,
            0,
            3_100_000,
            20 gwei
        );
        require(eipOk, "post-EIP-8037 reservoir rollback must let outer recovery succeed");
        uint256 recCount = abi.decode(ret, (uint256));
        require(recCount == 1, "outer recoveryCount must equal 1");
    }

    /// @notice Direct unit test for EIP8141FrameForwarder (call, staticcall, gasCap, revert passthrough).
    function test_direct_eip8141_frame_forwarder() public {
        EIP8141FrameForwarder fwd = new EIP8141FrameForwarder();
        BenignCounter counter = new BenignCounter();
        VerifyStatefulAccount acct = new VerifyStatefulAccount();

        // Normal forwarded call succeeds and returns exact ABI-encoded uint256(1)
        (bool ok, bytes memory ret) = address(fwd).call(
            abi.encodeWithSelector(
                fwd.forward.selector,
                address(counter),
                abi.encodeWithSelector(counter.increment.selector),
                uint256(200_000),
                false
            )
        );
        require(ok && abi.decode(ret, (uint256)) == 1, "normal forward must succeed");

        // Staticcall forward reverts on state write
        (bool staticOk, ) = address(fwd).call(
            abi.encodeWithSelector(
                fwd.forward.selector,
                address(acct),
                abi.encodeWithSelector(acct.validateUserOp.selector, uint256(1)),
                uint256(200_000),
                true
            )
        );
        require(!staticOk, "staticcall forward must revert on SSTORE");

        // Gas cap forward OOGs when cap is below required execution gas
        (bool capOk, ) = address(fwd).call(
            abi.encodeWithSelector(
                fwd.forward.selector,
                address(acct),
                abi.encodeWithSelector(acct.validateUserOp.selector, uint256(6)),
                uint256(50_000),
                false
            )
        );
        require(!capOk, "gas-capped forward must OOG");
    }

    /// @notice Direct unit test for EIP8298OriginGate (EOA passes, adopted-code origin reverts EIP-3607).
    function test_direct_eip8298_origin_gate() public {
        EIP8298OriginGate gate = new EIP8298OriginGate();
        BenignCounter counter = new BenignCounter();
        AdoptableSubjectV1 v1 = new AdoptableSubjectV1();
        address eoa = address(0x3333333333333333333333333333333333333333);
        bytes memory cd = abi.encodeWithSelector(counter.increment.selector);

        // EOA with empty code passes through gate
        (bool ok, bytes memory ret) = address(gate).call(
            abi.encodeWithSelector(gate.executeWithEip3607Check.selector, address(counter), eoa, cd)
        );
        require(ok && abi.decode(ret, (uint256)) == 1, "EOA origin must pass EIP8298OriginGate");

        // Once EOA adopts code, gate reverts with EIP-3607 error
        vm.etch(eoa, address(v1).code);
        (bool blockedOk, ) = address(gate).call(
            abi.encodeWithSelector(gate.executeWithEip3607Check.selector, address(counter), eoa, cd)
        );
        require(!blockedOk, "adopted-code origin must be blocked by EIP8298OriginGate");
    }

    /// @notice Direct unit test for EIP8037RefillForwarder (pass-through vs Panic(0x11) underflow).
    function test_direct_eip8037_refill_forwarder() public {
        EIP8037RefillForwarder fwd = new EIP8037RefillForwarder();
        GasMeteredTransientWriter writer = new GasMeteredTransientWriter();
        bytes memory cd = abi.encodeWithSelector(writer.meteredWriteAndClear.selector);

        // applyCheckedRefill=false returns target result untouched
        (bool ok, bytes memory ret) = address(fwd).call(
            abi.encodeWithSelector(fwd.forwardWithRefill.selector, address(writer), cd, false, uint256(0), uint256(0))
        );
        require(ok && abi.decode(ret, (uint256)) > 0, "refill forwarder pass-through must succeed");

        // applyCheckedRefill=true with gasAfterRefilled > gasBeforeObserved reverts Panic(0x11)
        (bool underflowOk, bytes memory panicRet) = address(fwd).call(
            abi.encodeWithSelector(
                fwd.forwardWithRefill.selector,
                address(writer),
                cd,
                true,
                uint256(300_000),
                uint256(397_920)
            )
        );
        require(!underflowOk, "refill forwarder must revert on underflow");
        require(panicRet.length == 36, "must return 36-byte Panic(0x11)");
        bytes4 panicSel;
        assembly {
            panicSel := mload(add(panicRet, 32))
        }
        require(panicSel == bytes4(0x4e487b71), "must emit Panic selector 0x4e487b71");
    }
}
