// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm, console} from "forge-std/Test.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {TokenCall} from "../../src/dex/TokenCall.sol";
import {SigCheck} from "../../src/common/SigCheck.sol";
import {UAStore} from "../../src/ua/UAStore.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {SdkGasLedger} from "../gas/SdkGasLedger.sol";
import {SdkGasRegFix} from "../gas/SdkGasFixtures.sol";
import {Gas8037Probe} from "./Gas8037Probe.sol";

/// gas-8037 T1 (ARCH-POS-0033 "Checked first"): the site patterns of `src/` under EIP-8037 in forge (Foundry 1.9.0, revm,
/// Amsterdam, `isolate = true`, `gas_limit` 2^33). forge applies no EIP-7825 budget by default: `GAS` sees the whole
/// `tx.gas` and there is no state-gas reservoir, so state gas is drawn from `gas_left`, as on a chain when `tx.gas` is at
/// most 2^24 + intrinsic (the empty-reservoir regime). `--enable-tx-gas-limit` caps the test function's own frame at 2^24
/// and its isolated calls draw from it (measured 2026-11-30: a probe then got 63/64 of it and no reservoir), so it models
/// neither regime: the full reservoir is reached only by real transactions, on anvil and Nethermind
/// (runs/2026-11-30-gas8037-sites.py), where the broken C6-1 bound is the red case.
contract Gas8037SitesTest is Test {
    uint256 internal constant CPSB_SLOT = 97_920; // 64 x CPSB 1530
    Gas8037Probe internal p;

    function setUp() public {
        p = new Gas8037Probe();
    }

    function _log(bytes32 topic) internal returns (bytes memory data) {
        Vm.Log[] memory l = vm.getRecordedLogs();
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] == topic) return l[i].data;
        }
        revert("no log");
    }

    /// The regime these tests run in: forge's default gives `GAS` the whole `tx.gas` (no EIP-7825 budget, no reservoir).
    /// On a chain `GAS` returns at most 2^24 less the intrinsic gas (the anvil / Nethermind run's `entry` case).
    function test_forgeDefault_noTxBudget() public {
        vm.recordLogs();
        p.entry();
        uint256 g = abi.decode(_log(Gas8037Probe.Entry.selector), (uint256));
        console.log("gas at entry (gas_limit 2^33)", g);
        assertGt(g, 2 ** 32, "forge default: the whole tx.gas");
    }

    function _floor(uint256 cap, uint256 margin, uint256 k) internal {
        vm.recordLogs();
        p.floor(cap, margin, uint256(keccak256(abi.encode(cap, k))), k);
        (uint256 left,, uint256 ref, uint256 got) =
            abi.decode(_log(Gas8037Probe.Floor.selector), (uint256, uint256, uint256, uint256));
        console.log("floor cap", cap, "left", left);
        console.log("  ref / got", ref, got);
        assertGe(left, cap + cap / 63 + margin, "the check passed");
        assertEq(got, ref, "a call past the floor got its whole cap");
    }

    /// The floor rule at its boundary, a cold callee (EIP-8038: 3,000), with and without state written before in the frame.
    function test_floor_erc1271() public {
        _floor(SigCheck.ERC1271_GAS, SigCheck.GAS_MARGIN, 0);
        _floor(SigCheck.ERC1271_GAS, SigCheck.GAS_MARGIN, 5);
    }

    function test_floor_smartKey1271() public {
        _floor(UAStore.SMART_KEY_1271_GAS, SigCheck.GAS_MARGIN, 0);
        _floor(UAStore.SMART_KEY_1271_GAS, SigCheck.GAS_MARGIN, 5);
    }

    function test_floor_pairing() public {
        _floor(UAKinds.PAIRING_GAS, 5_000, 0);
        _floor(UAKinds.PAIRING_GAS, 5_000, 5);
    }

    /// `OpenFactory._supports`, `ZetherLib._answers`: `_PROBE_GAS * 64 / 63 + margin` is the same floor as `cap + cap / 63
    /// + margin` up to rounding; `RegulatedBase._regCall` likewise at `COMPLIANCE_REGISTRY_GAS` 50,000.
    function test_floor_probe() public {
        _floor(30_000, 5_000, 0);
        _floor(30_000, 5_000, 5);
    }

    /// The 63/64 inference: starved exactly for a callee out of gas, a state-writing `CALL` included.
    function test_infer() public {
        bool[4] memory want = [true, false, true, false];
        for (uint256 m; m < 4; ++m) {
            vm.recordLogs();
            p.infer(m, uint256(keccak256(abi.encode("infer", m))));
            (, bool ok, bool starved) = abi.decode(_log(Gas8037Probe.Infer.selector), (uint256, bool, bool));
            assertFalse(ok);
            assertEq(starved, want[m], "the 63/64 inference");
        }
    }

    /// `TokenCall.ok` into a callee writing 4 or 5 new slots (391,680 / 489,600 state gas) at 500,000 without a reservoir:
    /// the state gas comes out of the cap, so 4 fit and 5 do not (with a reservoir 5 fit: the anvil / Nethermind run).
    function test_tokenCall_emptyReservoir_stateFromTheCap() public {
        for (uint256 n = 4; n <= 5; ++n) {
            vm.recordLogs();
            p.capped(TokenCall.TOKEN_GAS, n, uint256(keccak256(abi.encode("capped", n))));
            (,, bool ok) = abi.decode(_log(Gas8037Probe.Capped.selector), (uint256, uint256, bool));
            assertEq(ok, n == 4, "the capped call");
        }
    }

    /// C6-1 without a reservoir: one token call costs at most `TOKEN_GAS`, its state gas included.
    function test_tokenCall_emptyReservoir_capBoundsOneCallsWholeGas() public {
        vm.recordLogs();
        p.cappedDrain(TokenCall.TOKEN_GAS, uint256(keccak256("drain")));
        (, uint256 slots) = abi.decode(_log(Gas8037Probe.Drained.selector), (uint256, uint256));
        console.log("slots written by one capped call", slots);
        assertGt(slots, 0, "the hostile callee wrote");
        assertLe(slots * CPSB_SLOT, TokenCall.TOKEN_GAS, "one token call cost more than TOKEN_GAS");
    }
}

/// `TokenCall.TOKEN_GAS` against the SCaaS tokens' own `transfer` into a fresh account: execution + state gas of the call
/// frame, what the cap must hold when the reservoir is empty (`tx.gas` at most 2^24 + intrinsic).
abstract contract Gas8037TokenBase {
    /// The last isolated call `transfer(to, v)`: its frame's execution (the regular gas less the 15,000 intrinsic and the
    /// calldata's standard gas) plus its state gas.
    function _fits(Vm vm_, string memory what, address to, uint256 v) internal view returns (uint256 total) {
        Vm.Gas memory u = vm_.lastFrameGas();
        uint256 state = uint256(int256(u.gasStateUsed));
        bytes memory cd = abi.encodeWithSelector(0xa9059cbb, to, v);
        uint256 cdg;
        for (uint256 i; i < cd.length; ++i) {
            cdg += cd[i] == 0 ? 4 : 16;
        }
        uint256 exec = u.gasTotalUsed - 15_000 - cdg;
        total = exec + state;
        console.log(what);
        console.log("  exec, state", exec, state);
        console.log("  total", total);
    }
}

contract Gas8037TokenTransferTest is SdkGasLedger, Gas8037TokenBase {
    function setUp() public override {
        super.setUp();
        _sgVerifiers();
        _wrapFor(alice, 2_000);
    }

    function test_tokenTransfer_freshAccount_fitsTokenGas() public {
        uint256 s = vm.snapshotState();
        vm.prank(alice);
        tok.transfer(address(0xF0E5), 1);
        assertLe(_fits(vm, "normal", address(0xF0E5), 1), TokenCall.TOKEN_GAS);
        vm.revertToState(s);
        vm.prank(alice);
        wrp.transfer(address(0xF0E5), 1);
        assertLe(_fits(vm, "wrapped", address(0xF0E5), 1), TokenCall.TOKEN_GAS);
    }
}

contract Gas8037RegulatedTransferTest is SdkGasRegFix, Gas8037TokenBase {
    address internal constant TAX_TO = address(0x7A0);
    address internal constant FRESH = address(0xF0E5);
    address internal t8k;
    address internal t9k;

    function _cfg(IFactoryToken.TokenConfig memory c) internal view returns (IFactoryToken.TokenConfig memory) {
        c.features |= (1 << GovernanceBits.KYC) | (1 << GovernanceBits.TAX);
        (c.reg.complianceRegistry, c.reg.requiredFlags, c.reg.taxRecipient) = (address(creg), KYC, nid(TAX_TO));
        return c;
    }

    function _reg(bool wrapped, IFactoryToken.TokenConfig memory c, bytes32 salt) internal returns (address t) {
        IOpenFactory.TokenKind k =
            wrapped ? IOpenFactory.TokenKind.WRAPPED_REGULATED : IOpenFactory.TokenKind.NORMAL_REGULATED;
        t = f.createToken(k, 1, abi.encode(_cfg(c)), salt);
        vm.prank(issuer);
        IRegulatedToken(t).setTaxRate(100_000, EnvKit.codeUidOf(t));
    }

    function setUp() public override {
        super.setUp();
        address[3] memory parties = [alice, FRESH, TAX_TO];
        for (uint256 i; i < parties.length; ++i) {
            _attest(nid(parties[i]), KYC, type(uint64).max);
        }
        t8k = _reg(false, _cfg8(), "g8");
        t9k = _reg(true, _cfg9(), "g9");
        _wrapFor(t9k, alice, SUPPLY);
    }

    /// KYC and TAX at 10 %: the recipient and the tax recipient both fresh.
    function test_regulatedTransfer_freshAccounts_fitsTokenGas() public {
        uint256 s = vm.snapshotState();
        vm.prank(alice);
        WrappedToken(payable(t8k)).transfer(FRESH, 1_000);
        assertLe(_fits(vm, "normal_reg", FRESH, 1_000), TokenCall.TOKEN_GAS);
        vm.revertToState(s);
        vm.prank(alice);
        WrappedToken(payable(t9k)).transfer(FRESH, 1_000);
        assertLe(_fits(vm, "wrapped_reg", FRESH, 1_000), TokenCall.TOKEN_GAS);
    }
}
