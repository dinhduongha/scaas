// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";

/// ZTX-0030, spec §8: what each form of a taxed payment costs on a token of kind 10, through the signed entry (the dearest
/// path), auditor on, a public outer fee, every credit a first credit. Each call is one isolated transaction; its regular
/// gas (EIP-7825's cap of 2^24, which forge does not enforce) and its state gas (EIP-8037) are asserted apart. The token
/// itself holds no such limit (`test_noGasCondition_inEntry`).
contract ZetherTaxGasTest is ZetherTaxFixture {
    uint256 internal constant CAP = 1 << 24;
    uint256 internal constant BLOCK = 60_000_000; // spec §8's example limit: regular + state of one transaction

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        _public(tok, payer, 1000);
        _kemRecords();
    }

    /// Tax mode `m` (T3 above a floor, T2 without a maximum, T1, T2 within bounds), fee `f` (a public fee, a hidden fee above a
    /// floor, a hidden fee above a rate), `n` envelopes.
    function _form(uint256 m, uint256 f, uint256 n) internal returns (uint256 reg, uint256 st) {
        uint256 snap = vm.snapshotState();
        if (m == 0) _class(1, 3, 0, 0, false, 5);
        else if (m == 1) _class(1, 2, 80_000, 0, false, 0);
        else if (m == 3) _class(1, 2, 80_000, 120_000, true, 0);
        if (f == 1) _floors(0, 5);
        else if (f == 2) _floors(5000, 0);
        Pay memory p = f == 0 ? _pay(1000, 100) : _payFee(1000, 100, 5);
        if (f == 0) p.ben = cId;
        if (n != 0) (p.payId, p.env[0], p.version[0]) = (keccak256("invoice"), _env1680(1), 3);
        if (n == 2) (p.env[1], p.version[1]) = (_env1680(2), 4);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory cd = _named(e, t, _proof(t, p, BAL, _uaBindingOf(tok, e)));
        vm.prank(relayer);
        (bool ok,) = address(tok).call{gas: CAP + 40_000_000}(cd);
        Vm.Gas memory g = vm.lastCallGas();
        (reg, st) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        assertTrue(ok, "lands");
        vm.revertToState(snap);
    }

    function _row(uint256 m, uint256 f, uint256 n, uint256 reg, uint256 st) internal {
        (uint256 r, uint256 s) = _form(m, f, n);
        string[4] memory ms = ["T3 above a floor", "T2 without a maximum", "T1", "T2 within bounds"];
        string[3] memory fs = [" | public fee, M=2 | ", " | hidden fee, floor, M=3 | ", " | hidden fee, rate, M=3 | "];
        console2.log(
            string.concat(
                "ZTAX ",
                ms[m],
                fs[f],
                vm.toString(n),
                " envelopes | regular ",
                vm.toString(r),
                " | state ",
                vm.toString(s)
            )
        );
        assertLe(r, CAP, "regular within the transaction cap");
        assertLe(r + s, BLOCK, "regular and state within the block");
        assertApproxEqRel(r, reg, 0.01e18, "the regular pin");
        assertApproxEqRel(s, st, 0.01e18, "the state pin");
    }

    function test_twoLimits_perForm() public {
        _row(0, 0, 0, 3_583_003, 5_791_050);
        _row(0, 1, 0, 4_234_404, 7_749_450);
        _row(0, 2, 0, 5_988_395, 7_749_450);
        _row(1, 0, 0, 5_321_430, 5_791_050);
        _row(1, 1, 0, 5_988_272, 7_749_450);
        _row(1, 2, 0, 6_679_902, 7_749_450);
        _row(2, 0, 0, 4_470_365, 5_791_050);
        _row(2, 1, 0, 5_128_431, 7_749_450);
        _row(2, 2, 0, 6_907_195, 7_749_450);
        _row(3, 0, 0, 6_008_726, 5_791_050);
        _row(3, 1, 0, 6_679_434, 7_749_450);
        _row(3, 2, 0, 7_374_657, 7_749_450);
    }

    function test_twoLimits_envelopes() public {
        _row(2, 0, 1, 4_533_025, 8_656_740);
        _row(2, 1, 1, 5_191_378, 10_615_140);
        _row(3, 2, 2, 7_476_787, 13_197_780);
    }
}
