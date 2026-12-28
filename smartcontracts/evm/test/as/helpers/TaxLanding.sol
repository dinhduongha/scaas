// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";

/// PFS-0011 (spec 2026-12-27-payment-from-state.md) on one form of taxed payment: whatever was changed around its landing and
/// after it, the numbers its record holds lead through PFS-0010's views to the seven words its call carried. Class 1, `minAmt`
/// and the fee floors move together between the words of the payment, lower ones and higher ones. UNAUDITED.
abstract contract TaxLanding is Test {
    uint64 private constant WAIT = 3 days;

    enum Words {
        PAID, // the words every payment here is made at
        LOWER, // in force at once; `minAmt` stays when it is 0
        HIGHER // after the notice period
    }

    /// Sets the three subjects of `_landingToken()`; `retire`: retires class 1 instead.
    function _landingWords(Words w, bool retire) internal virtual;
    function _landingToken() internal view virtual returns (address token, address factory);
    /// The `i`-th payment at the words `PAID` lands, with or without a fee leg: its entry and its call's seven words.
    function _landTaxed(uint256 i, bool feeLeg) internal virtual returns (bytes32 ref, bytes memory words);
    /// The class's, `minAmt`'s and the floors' numbers in the record of `ref`.
    function _landingOf(bytes32 ref) internal view virtual returns (uint16[3] memory);

    function test_landingVersions_leadToTheCallsWords() public {
        _notice(0);
        _landingWords(Words.PAID, false);
        uint16[3] memory a = _inForce();
        uint16[3] memory b = _twoOn(a); // the numbers after a change and the change back
        uint256 snap = vm.snapshotState();

        _is(0, true, a, "before a change");
        vm.revertToState(snap);

        _landingWords(Words.LOWER, false); // at once, and back after the notice, with no call in between
        _notice(WAIT);
        _landingWords(Words.PAID, false);
        vm.warp(block.timestamp + WAIT);
        uint64 min = _minAt(a[1]);
        _is(0, true, [b[0], min == 0 ? a[1] : b[1], b[2]], "after a waiting change's time");
        vm.revertToState(snap);

        _notice(WAIT);
        _landingWords(Words.HIGHER, false);
        vm.warp(block.timestamp + WAIT - 1);
        _is(0, true, a, "before a waiting change's time");
        vm.revertToState(snap);

        _notice(WAIT);
        _landingWords(Words.HIGHER, false);
        vm.warp(block.timestamp + WAIT);
        _notice(0); // a fixed rate's change waits both ways; the two others go down at once under any notice
        _landingWords(Words.PAID, false);
        _is(0, true, b, "after a change that applied at once");
        vm.revertToState(snap);

        _notice(0);
        (bytes32 r, bytes memory w) = _landTaxed(0, true);
        _landingWords(Words.HIGHER, false);
        _landingWords(Words.PAID, false);
        (bytes32 s, bytes memory x) = _landTaxed(1, true);
        _later();
        _reads(r, w, a, "one block, before the setters");
        _reads(s, x, b, "one block, after them");
        vm.revertToState(snap);

        _is(0, false, [a[0], a[1], 0], "without a fee leg");
    }

    /// The numbers in force after one change and one back, undone.
    function _twoOn(uint16[3] memory a) private returns (uint16[3] memory b) {
        uint256 snap = vm.snapshotState();
        _landingWords(Words.HIGHER, false);
        _landingWords(Words.PAID, false);
        b = _inForce();
        for (uint256 i; i < 3; ++i) {
            assertEq(b[i], a[i] + 2, "a change and one back");
        }
        vm.revertToState(snap);
    }

    function _is(uint256 i, bool feeLeg, uint16[3] memory want, string memory when) private {
        (bytes32 ref, bytes memory words) = _landTaxed(i, feeLeg);
        _later();
        _reads(ref, words, want, when);
    }

    /// Two more changes of each subject, then the class's retirement.
    function _later() private {
        _notice(0);
        _landingWords(Words.HIGHER, false);
        _landingWords(Words.LOWER, false);
        _landingWords(Words.PAID, true);
    }

    function _reads(bytes32 ref, bytes memory words, uint16[3] memory want, string memory when) private view {
        uint16[3] memory n = _landingOf(ref);
        assertEq(n[0], want[0], string.concat("the class's number, ", when));
        assertEq(n[1], want[1], string.concat("minAmt's number, ", when));
        assertEq(n[2], want[2], string.concat("the floors' number, ", when));
        (address t,) = _landingToken();
        (IConfidentialTax.TaxTerms memory c,) = IConfidentialTax(t).confTaxClassAt(1, n[0]);
        uint64 min = _minAt(n[1]);
        (uint32 rate, uint64 floor,) = IConfidentialTax(t).confFeeFloorsAt(n[2]);
        assertEq(
            abi.encode(c.taxRateLo, c.taxFloor, c.taxRateHi, c.taxCap, min, rate, floor),
            words,
            string.concat("the call's words, ", when)
        );
    }

    function _minAt(uint16 version) private view returns (uint64 min) {
        (address t,) = _landingToken();
        (min,) = IConfidentialTax(t).confMinAmtAt(version);
    }

    function _inForce() private view returns (uint16[3] memory n) {
        (address t,) = _landingToken();
        n[0] = IConfidentialTax(t).confTaxClass(1).version;
        (,,, n[1]) = IConfidentialTax(t).confMinAmt();
        (,,,,, n[2]) = IConfidentialTax(t).confFeeFloors();
    }

    function _notice(uint64 n) private {
        (, address f) = _landingToken();
        vm.mockCall(f, abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(n));
    }
}
