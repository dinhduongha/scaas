// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {RegFixture} from "../as/helpers/RegFixture.sol";
import {LegacyDiff} from "./LegacyDiff.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";

/// T66b §10: the differential per entry on the regulated kinds 8 and 9 (the regulated fixture's tokens).
contract DiffRegulatedTest is RegFixture, LegacyDiff {
    function setUp() public override {
        super.setUp();
        vm.etch(address(0xB0B), hex"00"); // the rows' sample address: a contract (the allowance rule, CTR-TOK-0001)
    }

    function _callers() internal view returns (address[] memory c) {
        c = new address[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) = (alice, ownerA, issuer, compliance, relayer, address(0x5757));
    }

    function test_diff_normalRegulated() public {
        _diffRows(t8, _callers());
    }

    function test_diff_wrappedRegulated() public {
        _diffRows(t9, _callers());
    }

    function testFuzz_diff_regulated(bool wrapped, uint256 which, bytes calldata tail) public {
        _diffFuzz(wrapped ? t9 : t8, alice, which, tail);
    }

    /// @dev A fuzz counterexample (seed 0xa87355a3..., run 40): `which` 10742 is the row `wrap(uint256)` of kind 9, the
    ///      amount (word 0) 0. The new side refuses `WrapTooSmall` before any transfer (CTR-TOK-0004, Change of
    ///      2026-12-04); the old side pulls 0 of the underlying (`balanceOf`, `transferFrom`, `balanceOf`), then refuses
    ///      `WrapTooSmall`. `LegacyDiff._intendedWrapTooSmall` expects the refusal before the pull.
    function test_diff_wrapZero() public {
        _diffFuzz(
            t9,
            alice,
            10742,
            hex"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001e496e083e77000010c52fc01c3e00001b9c8c079e72000002104e9d0e4500000c37dcd2ad1d000007f7cdaf6e0f0000077e89e17fdc000003607b91152b00002607c7227a820000250d67c69e7f0000253feeebe50c000000667aa7f51b00001d04b7843360000021ac0b3d5ea3000022845c77d1520000362ee041a456000032f4c2676a6500001d8a317284bd000015a7619f9e620000271bb7fbcdbf000029cb32a08cfb000024818665863600001d816284f25c00000b273e97e03600001b972033f31800002cb95d12e8f000000b24e3361063000021478d29870c00002fa2a9fb780900000aa8b168f62d0000063d673de0110000205e31ef8f71000037077e37b5af000011aa6062fe0c00002624212f2083000014e93da34e620000174c2cd817f9000024387d3c29a30000201d0f4d97fc0000263c500548fb00002825b2cf4903000000acc0721986000026e13c1954f100001ae4e3ff4d1d00000dae35dad1ad0000203bb3b707f60000071eeeffa89100003531dd057a9800002390f7c63b2400002f3a9f2f81e700002bb68ea15eb700002e5be40d8323000002f0e6a9207300001190b9ac05e5000035606de9f93f00003378f558e62e000006b647390678000025f95e753b0f00002ed5869a8f0500000de90f9d4439000007d75192b54b00002b2e56070be300002428a25fe20b000033de155f2cff00001ca4cd436ca0000024528cda1ea200001a60a9e128ea000009586974a6d000000f62b79f179f000016de379233b600001fdfb603f1c3000016526c25e27a000016955163a9d80000076b60090f0a00003599a40d0c220000110cbc281305000009d3ac13867f00001127f4a5359a00001c5e0bbf3bd800002619ea87b78d00002390e7ba97dd000026ac6e540d4100003755bc7380460000090c8f9bdb4a000021e66fc41ae600001c543b37ef4d000014b7aaa9f9a30000089a06b54e2600001fa4cec17d060000249c83f65d2600001691b6da7fcf00000f02d032961c00002622f9af5c3200003096c7ae908300001926df1e3d5500002c161791d6ea00002880c8c979fe00000417102a2ee50000028ebfce5206000006cce1f8b2e0000020302864cf390000343f0ac958470000236a9f4a9296000011acc6ccde2200000cf5c4ed1cfe00002e2837cdf7d4000027880ff2140e00001d2831cee7ee0000183858ba025800002ff097b7287900002fe4217713fe0000157662460ed2000005506eb449400000220ba3691e9000001456bc616a0000001e981cb0df6400001a7960fc52ba000007ef2e2289e800002fec0003f7010000370ab22a1fd7000009c5a5b13ae700001fa920d3155300001b6960e4bf2500001a48570f36f30000334928e7cee800001eeeebcf72f10000324058415edb00001b45f782833d00001e34c0453cbc0000230bf19a9a35000031387fa121e200000315244f4ca60000069c61878e2d00003100758eac540000251aaee39ddc00001cba3eabf98400000f376a297f1b000003480a7b2da500001afa20926d1800002fa6dadf00a500000f40e6411cee000029e49b840aaa0000195abe9e89ef0000225b4596c641000026429815d8e400001c1b4d5778f4000002e32dbb1470000025915ae217920000200e32cb3aac000001632f414dac0000095af12b76aa0000116fa30cb93400000aad1ec43922000022d5768b5e71000000b0c5d0965c00001dd37a9714f500001c3dd267d370000012f5e7df82a10000101b7d1beb0800001958891e8eec000002001786498300002881c75a483500000b888e2edcf6000020fc68e95f8f000025f2deee69ba000001f5cf78469100001144157993a8000022870959d449000002b7e7e6d9450000184710e060570000017a396096a300000159a376380800000f400bac512c000022d2225d4448000027b7e80bc682000032b022d63bff0000286ceb8fcd24000037304b48a9e700000ca2e8a465850000005065870e1e000015c7a18908e0000019105992fbaa00000215b88799be00000ca92c20c0af0000300dab1cfaaa000000b54a909f9900002ac4a67f6f680000177bb3f62d8200002eeb46c534f800000852c686754d0000151a0023111700000d3e8b37ffaf00000f0ff766d39500003632954f185800003773cadd7a4400000876a2063fe1000017d78841b66c0000363934c9481400002ccacc382a07000007fe852a7a8e00000136cb6561950000120e5d45f46b000034a1390a6a63000020cf5a8dd2d500000653e5f14009000022e37f07329a00001a60593822b800002524c793a28700000a1451ec4c800000211917164fac00002c57808f9fe4000030fee113dbdd0000011909ec2642000019295585d0a300001d64c4f6e0e60000159c8043b27200000fcff721db8c00002500d19a88b7000031792b2edd19000028a5246f537f00001dabf73f6be100000e04f57366e100001424fa5e4c2700001386934be42200002d3cfbbbb20500002183dd4a04e4000023f320ce4700000007112f6dc62a000034e9561a32f4000002d62358eb34000000cf7deea22c000023c486ea023b00000c47920d2a440000081ee0b65ac600000a01624f7184000012af5f95ce3a00002549cef7d0f2000015a0e2e385c400002974de99b050000013ed1648d58d000030a332345d8f000002e09cda8dda00000e5d9b20982300003410f0edea4500002cb7b91b2ac0000021942187fd080000092435a17fbb0000256709c19f63000036dbd72aa17d00001696e20a16b600000bdfe50fa7fa00000f848b93441700001d9f0ec147f800002b324e04c02f00000812a5210b2000002e4a30440a0e"
        );
    }

    /// @dev `_intendedWrapTooSmall` changes the expected side only where its rule applies: the applying run (the old error
    ///      and the old calls from the first one to the underlying on replaced, on both wrap forms), then each guard by one
    ///      change, the expected side unchanged.
    function test_intendedWrapTooSmall_narrow() public view {
        address u = IWrappedToken(t9).underlying();
        bytes memory small = abi.encodeWithSelector(IWrappedToken.WrapTooSmall.selector);
        bytes memory zero = abi.encodeWithSignature("wrap(uint256)", 0);
        assertTrue(_applies(zero, false, small, false, u), "wrap(uint256), 0");
        assertTrue(_applies(abi.encodeWithSignature("wrap(address,uint256)", u, 0), false, small, false, u), "leg form");
        assertFalse(_applies(zero, false, small, true, u), "old side succeeded");
        assertFalse(_applies(zero, true, small, false, u), "new side succeeded");
        assertFalse(_applies(zero, false, abi.encodeWithSignature("Other()"), false, u), "another new error");
        assertFalse(_applies(abi.encodeWithSignature("wrap(uint256)", 1), false, small, false, u), "a non-zero mint");
        assertFalse(_applies(abi.encodeWithSignature("unwrap(uint256,address)", 0, u), false, small, false, u), "entry");
        assertFalse(
            _applies(abi.encodeWithSignature("wrap(address,uint256)", address(0xB0B), 0), false, small, false, u),
            "no leg"
        );
    }

    /// @dev The old run: `ReserveShortfall`, the call under test, then two calls to the underlying.
    function _applies(bytes memory data, bool nOk, bytes memory nRet, bool oOk, address u)
        internal
        view
        returns (bool)
    {
        Run memory n;
        (n.ok, n.ret) = (nOk, nRet);
        Run memory o;
        (o.ok, o.ret) = (oOk, abi.encodeWithSelector(IWrappedToken.ReserveShortfall.selector, u, 0, 1));
        o.calls = new bytes[](3);
        o.calls[0] = abi.encode(VmSafe.AccountAccessKind.Call, t9, uint256(0), data, true);
        o.calls[1] = abi.encode(VmSafe.AccountAccessKind.StaticCall, u, uint256(0), hex"70a08231", false);
        o.calls[2] = abi.encode(VmSafe.AccountAccessKind.Call, u, uint256(0), hex"23b872dd", true);
        bytes memory before = abi.encode(o.ret, o.calls);
        _intendedWrapTooSmall(t9, data, n, o);
        if (keccak256(abi.encode(o.ret, o.calls)) == keccak256(before)) return false;
        assertEq(o.ret, abi.encodeWithSelector(IWrappedToken.WrapTooSmall.selector), "expected: the error");
        assertEq(o.calls.length, 1, "expected: the calls before the underlying");
        return true;
    }
}
