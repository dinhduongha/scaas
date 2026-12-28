// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {localChainCall, localChainOn} from "../helpers/ZetherLocalChain.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {PoolTaxEntryBase} from "./harness/PoolTaxEntryFixture.t.sol";

/// @notice ZPX-0014, spec §7: what each form of a taxed payment from the pool costs on a token of kind 10, on the cheapest
///         (8) and the dearest (15: `CREATOR` with a delivery record, association, the auditor link) of the hidden circuits;
///         auditor `FULL` with the copies, a public relayer fee, every credit a first credit. Each call is one isolated
///         transaction; its regular gas (EIP-7825's cap of 2^24, which forge does not enforce) and its state gas (EIP-8037) are
///         logged and asserted apart. The entry holds no such limit (`PoolWithdrawTax.t.sol` `test_noGasCondition_inEntry`).
///         UNAUDITED.
contract PoolWithdrawTaxGasTest is PoolTaxEntryBase {
    uint256 internal constant CAP = 1 << 24;
    uint256 internal constant BLOCK = 60_000_000; // spec §7's example limit: regular + state of one transaction

    function setUp() public {
        _gasScenario();
        _kemRecords();
    }

    /// The row `name` lands: its regular gas (intrinsic and calldata included) and its state gas against each limit and the pin.
    function _row(string memory name, uint256 reg, uint256 st) internal {
        uint256 snap = vm.snapshotState();
        TCall memory c = _ready(name);
        _pay(c);
        Vm.Gas memory g = vm.lastCallGas();
        (uint256 r, uint256 s) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        console2.log(string.concat("ZPTAX ", name, " | regular ", vm.toString(r), " | state ", vm.toString(s)));
        assertLe(r, CAP, "regular within the transaction cap");
        assertLe(r + s, BLOCK, "regular and state within the block");
        assertApproxEqRel(r, reg, 0.01e18, "the regular pin");
        assertApproxEqRel(s, st, 0.01e18, "the state pin");
        vm.revertToState(snap);
    }

    function test_twoLimits_perForm() public {
        _row("c8_t3", 6_244_050, 5_570_730);
        _row("c8_t3_c", 6_996_753, 7_822_890);
        _row("c8_t3_d", 8_733_836, 7_822_890);
        _row("c8_t2", 7_965_590, 5_570_730);
        _row("c8_t2_c", 8_733_511, 7_822_890);
        _row("c8_t2_d", 9_417_357, 7_822_890);
        _row("c8_t1", 7_118_591, 5_570_730);
        _row("c8_t1_c", 7_877_702, 7_822_890);
        _row("c8_t1_d", 9_639_049, 7_822_890);
        _row("c8_t2_bounds", 8_645_273, 5_570_730);
        _row("c8_t2_bounds_c", 9_417_141, 7_822_890);
        _row("c8_t2_bounds_d", 10_104_499, 7_822_890);
        _row("c8_t1_env1", 7_176_379, 8_436_420);
        _row("c8_t1_c_env1", 7_935_759, 10_688_580);
        _row("c8_t2_bounds_d_env2", 10_198_059, 13_271_220);
        _row("c15_t3", 6_636_411, 9_391_140);
        _row("c15_t3_c", 7_388_692, 11_643_300);
        _row("c15_t3_d", 9_125_243, 11_643_300);
        _row("c15_t2", 8_357_229, 9_391_140);
        _row("c15_t2_c", 9_124_846, 11_643_300);
        _row("c15_t2_d", 9_808_460, 11_643_300);
        _row("c15_t1", 7_510_023, 9_391_140);
        _row("c15_t1_c", 8_268_734, 11_643_300);
        _row("c15_t1_d", 10_029_591, 11_643_300);
        _row("c15_t2_bounds", 9_036_697, 9_391_140);
        _row("c15_t2_bounds_c", 9_808_052, 11_643_300);
        _row("c15_t2_bounds_d", 10_495_085, 11_643_300);
        _row("c15_t1_env1", 7_567_952, 12_256_830);
        _row("c15_t1_c_env1", 8_326_789, 14_508_990);
        _row("c15_t2_bounds_d_env2", 10_588_932, 17_091_630);
    }

    /// P18: the calls `runs/2026-12-22-zether-tax-local-chain.py` sends on a chain that enforces the transaction cap, the
    /// dearest circuit and tax mode with each fee mode. Opt-in: the script sets `ZTAX_LOCAL_CHAIN` (CI: contract-evm-pins).
    function test_localChain_publicFee() public {
        _localChain("pool_public_fee", "c15_t2_bounds");
    }

    function test_localChain_hiddenFeeFloor() public {
        _localChain("pool_hidden_fee_floor", "c15_t2_bounds_c");
    }

    function test_localChain_hiddenFeeRate() public {
        _localChain("pool_hidden_fee_rate", "c15_t2_bounds_d");
    }

    function _localChain(string memory name, string memory row) internal {
        vm.skip(!localChainOn());
        TCall memory c = _ready(row);
        localChainCall(name, RELAYER, c.t, _data(c));
    }

    /// The SDK's rows (`sdk_gas/ZetherToken.json`): two and three legs on each circuit, and the dearest form with both envelopes.
    function test_sdkGas_payWithTax() public {
        string[5] memory names = ["c8_t1", "c8_t1_c", "c15_t1", "c15_t1_c", "c15_t2_bounds_d_env2"];
        for (uint256 i; i < 5; ++i) {
            _sdkRow(names[i]);
        }
    }

    /// The SDK's rows of every form a payment takes on each circuit (`_sdkForms`), 39 each after the 30 above, 13 a number of
    /// envelopes.
    function test_sdkGas_payWithTax_c8_env0() public {
        _sdkRows(0, "c8_t3_ref0");
    }

    function test_sdkGas_payWithTax_c8_env1() public {
        _sdkRows(1, "c8_t3_ref1");
    }

    function test_sdkGas_payWithTax_c8_env2() public {
        _sdkRows(2, "c8_t3_ref2");
    }

    function test_sdkGas_payWithTax_c15_env0() public {
        _sdkRows(3, "c15_t3_ref0");
    }

    function test_sdkGas_payWithTax_c15_env1() public {
        _sdkRows(4, "c15_t3_ref1");
    }

    function test_sdkGas_payWithTax_c15_env2() public {
        _sdkRows(5, "c15_t3_ref2");
    }

    function _sdkRows(uint256 group, string memory first) internal {
        assertEq(trows.length, 30 + 6 * 13, "the scenario's rows");
        uint256 from = 30 + group * 13;
        assertEq(trows[from].name, first, "the group's rows");
        for (uint256 i = from; i < from + 13; ++i) {
            _sdkRow(trows[i].name);
        }
    }

    function _sdkRow(string memory name) internal {
        uint256 snap = vm.snapshotState();
        TCall memory c = _ready(name);
        _pay(c);
        poolGasRow(string.concat("zether_mtxPoolPayWithTax_fresh_", name), _data(c));
        vm.revertToState(snap);
    }
}
