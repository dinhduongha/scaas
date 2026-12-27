// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IRegulatedToken, IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {RegulatedLib} from "../../../src/regulated/RegulatedLib.sol";
import {Versions} from "../../../src/common/Versions.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";

/// PFS-0010, PFS-0014 (spec 2026-12-27-payment-from-state.md) on one regulated token of any kind: every version of a tax
/// setting that was in force is read back with its words and its time. One script over four subjects, each set by one number
/// `v`: a higher one waits the notice period, any other is in force at once. UNAUDITED.
abstract contract TaxVersions is Test {
    enum What {
        CLASS, // class 1, mode 3 with the floor `v`
        MIN_AMT,
        FEE_FLOORS, // the floor `v`, no rate
        RATE // the public rate
    }

    uint64 private constant WAIT = 3 days;
    /// `scaas.regulated` (RegulatedLib._STORAGE)
    uint256 private constant REG = 0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00;

    address private vt;
    address private vf;
    address private vh;
    /// What was in force, `values[i]` from `times[i]` on as version `i + 1`.
    uint64[] private values;
    uint64[] private times;

    /// `t` of `factory`, whose holder of the subject's bit is `h`.
    function _versionsOf(address t, address factory, address h, What s) internal {
        (vt, vf, vh) = (t, factory, h);
        delete values;
        delete times;
        _wait(WAIT);
        _never(s, 0);
        _never(s, 1);
        uint64 now_ = uint64(block.timestamp);

        _put(s, 0); // a class's first words, at once; the others' words in force already: no version
        if (s == What.CLASS) _began(0, now_);
        _shown(s, 0, 0);

        vm.warp(now_ += 1 hours);
        _put(s, 5);
        _shown(s, 5, now_ + WAIT);
        vm.warp(now_ += 1 hours);
        _put(s, 7); // replaced before its time
        uint64 eta = now_ + WAIT;
        _shown(s, 7, eta);
        vm.warp(eta - 1);
        _shown(s, 7, eta);

        vm.warp(now_ = eta); // matured, no call in between
        _began(7, eta);
        _shown(s, 0, 0);
        vm.warp(now_ += 1 hours);
        _shown(s, 0, 0);

        _put(s, 9); // over a matured change: another one waits
        eta = now_ + WAIT;
        _shown(s, 9, eta);
        vm.warp(now_ += 1 hours);
        _put(s, 6); // at once, which cancels it
        _began(6, now_);
        _shown(s, 0, 0);
        vm.warp(now_ = eta + 1);
        _shown(s, 0, 0);

        _put(s, 5); // and the same words again
        _began(5, now_);
        _put(s, 5);
        _shown(s, 0, 0);
        _put(s, 4); // two versions in one block
        _began(4, now_);
        _shown(s, 0, 0);

        _put(s, 9); // the words in force over a waiting change: it is cancelled, no version
        eta = now_ + WAIT;
        vm.warp(now_ += 1 hours);
        _put(s, 4);
        _shown(s, 0, 0);
        vm.warp(now_ = eta + 1);
        _shown(s, 0, 0);

        _put(s, 7); // the words of a matured change again: its version stays
        vm.warp(now_ += WAIT);
        _began(7, now_);
        vm.warp(now_ += 1 hours);
        _put(s, 7);
        _shown(s, 0, 0);

        _wait(0); // a notice period of 0: a raise is in force for the next call
        _put(s, 8);
        _began(8, now_);
        _put(s, 9);
        _began(9, now_);
        _shown(s, 0, 0);
    }

    /// The change that would need version 65,536 is refused, up and down; what was written stands.
    function _versionsEnd(address t, address factory, address h, What s) internal {
        (vt, vf, vh) = (t, factory, h);
        _wait(WAIT);
        _put(s, 3);
        vm.warp(block.timestamp + WAIT);
        _put(s, 2);
        (bytes memory first, uint64 from) = _at(s, 1);
        _storeVersion(s, type(uint16).max - 1);

        uint256 snap = vm.snapshotState();
        _put(s, 1); // the last number, at once
        _ended(s, 1, uint64(block.timestamp));
        vm.revertToState(snap);

        uint64 eta = uint64(block.timestamp) + WAIT;
        _put(s, 4); // the last number, waiting: it can still be replaced
        _put(s, 5);
        vm.warp(eta);
        _ended(s, 5, eta);
        (bytes memory again, uint64 from_) = _at(s, 1);
        assertEq(again, first, "the first row stands");
        assertEq(from_, from);
    }

    function _ended(What s, uint64 v, uint64 from) private {
        _put(s, v); // the words in force need no number
        for (uint64 w = v - 1; w <= v + 1; w += 2) {
            try this.putVersion(s, w) {
                fail("version 65,536");
            } catch (bytes memory e) {
                assertEq(e, abi.encodeWithSelector(Versions.VersionsExhausted.selector));
            }
        }
        (bytes memory w_,, uint64 eta, uint16 version) = _view(s);
        assertEq(w_, _words(s, v), "still in force");
        assertEq(version, type(uint16).max);
        assertEq(eta, 0);
        (bytes memory row, uint64 at) = _at(s, type(uint16).max);
        assertEq(row, w_);
        assertEq(at, from);
    }

    /// `_put` as a call of its own.
    function putVersion(What s, uint64 v) external {
        _put(s, v);
    }

    function _began(uint64 v, uint64 from) private {
        values.push(v);
        times.push(from);
    }

    /// The built view shows the last version that began, with `pending` waiting until `eta` (0: none); every version that began
    /// has its words and time; the waiting one and those after it have none.
    function _shown(What s, uint64 pending, uint64 eta) private view {
        uint16 n = uint16(values.length);
        (bytes memory w, bytes memory p, uint64 eta_, uint16 version) = _view(s);
        assertEq(version, n, "the version in force");
        assertEq(w, _words(s, n == 0 ? 0 : values[n - 1]), "the words in force");
        assertEq(p, eta == 0 ? _none(s) : _words(s, pending), "the waiting words");
        assertEq(eta_, eta, "their time");
        for (uint16 i; i < n; ++i) {
            (bytes memory row, uint64 from) = _at(s, i + 1);
            assertEq(row, _words(s, values[i]), "the words of a version");
            assertEq(from, times[i], "the time of a version");
        }
        _never(s, 0);
        _never(s, n + 1);
        _never(s, n + 2);
        _never(s, type(uint16).max);
    }

    function _never(What s, uint16 version) private view {
        (bytes memory row, uint64 from) = _at(s, version);
        assertEq(row, _none(s), "no words");
        assertEq(from, 0, "no time");
    }

    function _wait(uint64 n) private {
        vm.mockCall(vf, abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(n));
    }

    function _put(What s, uint64 v) private {
        bytes32 c = EnvKit.codeUidOf(vt);
        vm.prank(vh);
        if (s == What.CLASS) IConfidentialTax(vt).setConfTaxClass(1, 3, 0, 0, false, v, c);
        else if (s == What.MIN_AMT) IConfidentialTax(vt).setConfMinAmt(v, c);
        else if (s == What.FEE_FLOORS) IConfidentialTax(vt).setConfFeeFloors(0, v, c);
        else IRegulatedToken(vt).setTaxRate(uint32(v), c);
    }

    function _words(What s, uint64 v) private pure returns (bytes memory) {
        if (s == What.CLASS) return abi.encode(IConfidentialTax.TaxTerms(3, 0, v, 1_000_000, type(uint64).max));
        return s == What.FEE_FLOORS ? abi.encode(uint32(0), v) : abi.encode(v);
    }

    /// The words of a version that never was in force.
    function _none(What s) private pure returns (bytes memory) {
        return s == What.CLASS ? abi.encode(IConfidentialTax.TaxTerms(0, 0, 0, 0, 0)) : _words(s, 0);
    }

    function _at(What s, uint16 version) private view returns (bytes memory, uint64) {
        if (s == What.CLASS) {
            (IConfidentialTax.TaxTerms memory t, uint64 at) = IConfidentialTax(vt).confTaxClassAt(1, version);
            return (abi.encode(t), at);
        }
        if (s == What.FEE_FLOORS) {
            (uint32 r, uint64 f, uint64 at) = IConfidentialTax(vt).confFeeFloorsAt(version);
            return (abi.encode(r, f), at);
        }
        if (s == What.MIN_AMT) {
            (uint64 m, uint64 at) = IConfidentialTax(vt).confMinAmtAt(version);
            return (abi.encode(m), at);
        }
        (uint32 rate, uint64 from) = IRegulatedToken(vt).taxRateAt(version);
        return (abi.encode(rate), from);
    }

    /// The built view: the words in force, the waiting ones, their time, the version.
    function _view(What s) private view returns (bytes memory, bytes memory, uint64, uint16) {
        if (s == What.CLASS) {
            IConfidentialTax.ConfTaxClass memory c = IConfidentialTax(vt).confTaxClass(1);
            assertEq(abi.encode(IConfidentialTax(vt).confTaxClasses()[0]), abi.encode(c), "the list");
            return (abi.encode(c.terms), abi.encode(c.pending), c.eta, c.version);
        }
        if (s == What.FEE_FLOORS) {
            (uint32 r, uint64 f, uint32 pr, uint64 pf, uint64 e, uint16 n) = IConfidentialTax(vt).confFeeFloors();
            return (abi.encode(r, f), abi.encode(pr, pf), e, n);
        }
        if (s == What.MIN_AMT) {
            (uint64 m, uint64 p, uint64 e, uint16 n) = IConfidentialTax(vt).confMinAmt();
            return (abi.encode(m), abi.encode(p), e, n);
        }
        IRegulatedToken.TaxConfig memory t = IRegulatedToken(vt).taxConfig();
        bool matured = t.eta != 0 && block.timestamp >= t.eta; // `taxConfig` shows the stored words; `effectivePpm` folds
        return (abi.encode(t.effectivePpm), abi.encode(matured ? 0 : t.pendingPpm), matured ? 0 : t.eta, t.rateVersion);
    }

    /// The stored version number (PFS-0013), its two bytes alone.
    function _storeVersion(What s, uint16 version) private {
        (uint256 slot, uint256 shift) = (REG + 6, 128);
        if (s == What.CLASS) slot = uint256(keccak256(abi.encode(uint256(1), REG + 8))) + 2;
        else if (s == What.MIN_AMT) (slot, shift) = (REG + 10, 224);
        else if (s == What.FEE_FLOORS) (slot, shift) = (REG + 10, 240);
        uint256 w = uint256(vm.load(vt, bytes32(slot)));
        assertEq(uint16(w >> shift), 2, "the number's place");
        w = w & ~(uint256(type(uint16).max) << shift) | uint256(version) << shift;
        vm.store(vt, bytes32(slot), bytes32(w));
    }
}
