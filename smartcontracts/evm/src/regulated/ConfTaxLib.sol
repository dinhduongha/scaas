// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzTaxedPayment} from "../pqz/IPqzTaxedPayment.sol";
import {IConfidentialTax} from "./IRegulatedToken.sol";
import {IRegulatedToken} from "./IRegulatedToken.sol";
import {RegulatedLib} from "./RegulatedLib.sol";
import {Versions} from "../common/Versions.sol";
import {GovernanceUse} from "../governance/GovernanceBase.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";

/// @title The configuration of the taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §3.3, PTX-0005 to PTX-0008,
///        PTX-0014; CTR-GOV-0035, CTR-GOV-0036): the tax classes, `minAmt`, the floors of a hidden relayer fee, the default tax
///        account and the mapping per seller, in `scaas.regulated` (`RegulatedLib.RegulatedStorage`, appended). Reached by
///        `DELEGATECALL` from the bodies of `RegulatedBase`; the token passes the subject, its `FACTORY` and its
///        `maxShielded`; whether a UA holds a current key of the token is the kind's own check, in `RegulatedBase`.
/// @notice **UNAUDITED.** In the link closure of the kinds that offer the taxed confidential payment (10 to 13); it links
///         `GovernanceLib` (`GovernanceUse.use`'s `useLimited`). One rule for every change (CTR-AS-0019, generalised): a
///         matured pending value folds in first; a change that tightens nothing applies at once and clears the pending one;
///         any other waits the factory's `noticePeriod()`. The views fold too, whatever the features say, so a change
///         announced before its feature was disabled still matures (PTX-0014). Every change writes the row of its version, which
///         no payment writes and no later change once it was in force; a call with the words in force takes none (PFS-0010).
library ConfTaxLib {
    /// @dev PTX-0006: the ids 1 to 16 for the life of the token, used or retired.
    uint8 internal constant MAX_TAX_CLASSES = 16;
    uint32 internal constant PPM = 1_000_000;

    /// @dev `setConfTaxClass`'s named parameters.
    struct ClassParams {
        uint8 mode;
        uint32 rateMinPpm;
        uint32 rateMaxPpm;
        bool capped;
        uint64 floor;
    }

    // ------------------------------------------------------------------ the tax classes (PTX-0006, bit 23)

    /// @notice Adds class `id` (at once; it needs a default tax account) or changes a live one, which also cancels its
    ///         retirement. The four words are derived by PTX-0003's table (`_terms`), so no other setting is reachable.
    function setClass(uint8 id, ClassParams memory p, uint256 maxShielded, address factory, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.TAX, subject, 0);
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        if (id == 0 || id > MAX_TAX_CLASSES) revert IConfidentialTax.ConfTaxClassUnknown(id);
        RegulatedLib.TaxClassState storage c = r.taxClasses[id];
        if (_retired(c)) revert IConfidentialTax.ConfTaxClassRetired(id);
        IConfidentialTax.TaxTerms memory next = _terms(p, maxShielded);
        (IConfidentialTax.TaxTerms memory cur,,) = _inForce(c);
        IConfidentialTax.TaxTerms memory none;
        uint64 eta;
        if (r.usedTaxClasses & _bit(id) == 0) {
            if (r.defaultTaxAccount == 0) revert IConfidentialTax.ConfTaxTermsInvalid();
            r.usedTaxClasses |= _bit(id);
            c.terms = next;
        } else if (
            next.taxRateLo <= cur.taxRateLo && next.taxFloor <= cur.taxFloor && next.taxRateHi >= cur.taxRateHi
                && next.taxCap >= cur.taxCap
        ) {
            (c.terms, c.pending) = (next, none);
        } else {
            eta = uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();
            (c.terms, c.pending) = (cur, next);
        }
        _classRow(id, c, cur, next, eta);
        (c.eta, c.retiresAt) = (eta, 0);
        emit IConfidentialTax.ConfTaxClassSet(id, cur, next, eta);
    }

    /// @dev PFS-0010: the version of the change from `cur` to `next` and its row, before `c.eta` is written.
    function _classRow(
        uint8 id,
        RegulatedLib.TaxClassState storage c,
        IConfidentialTax.TaxTerms memory cur,
        IConfidentialTax.TaxTerms memory next,
        uint64 eta
    ) private {
        bool same = keccak256(abi.encode(next)) == keccak256(abi.encode(cur));
        (uint16 version, uint16 row, uint64 from) = Versions.next(c.version, c.eta, eta, same);
        c.version = version;
        if (row == 0) return;
        // a block's time and a notice period of at most 30 days: 48 bits hold it
        RegulatedLib.$().taxClassRows[id][row] =
            RegulatedLib.ClassRow(next.mode, next.taxRateLo, next.taxFloor, next.taxRateHi, next.taxCap, uint48(from));
    }

    /// @notice Class `id` is retired once the notice period passed, for good: no later class takes its id.
    function retireClass(uint8 id, address factory, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.TAX, subject, 0);
        RegulatedLib.TaxClassState storage c = _class(id);
        if (_retired(c)) revert IConfidentialTax.ConfTaxClassRetired(id);
        uint64 previous = c.retiresAt;
        uint64 at = uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();
        c.retiresAt = at;
        emit IConfidentialTax.ConfTaxClassRetirementSet(id, previous, at);
    }

    /// @notice Every used id in order: its terms in force, the pending ones with their `eta`, its retirement time (0 none).
    function classes() public view returns (IConfidentialTax.ConfTaxClass[] memory out) {
        uint32 used = RegulatedLib.$().usedTaxClasses;
        uint256 n;
        for (uint8 id = 1; id <= MAX_TAX_CLASSES; ++id) {
            if (used & _bit(id) != 0) ++n;
        }
        out = new IConfidentialTax.ConfTaxClass[](n);
        n = 0;
        for (uint8 id = 1; id <= MAX_TAX_CLASSES; ++id) {
            if (used & _bit(id) != 0) out[n++] = class_(id);
        }
    }

    /// @notice One used id (`ConfTaxClassUnknown` otherwise).
    function class_(uint8 id) public view returns (IConfidentialTax.ConfTaxClass memory o) {
        RegulatedLib.TaxClassState storage c = _class(id);
        (o.terms, o.pending, o.eta) = _inForce(c);
        (o.taxClass, o.retiresAt, o.version) = (id, c.retiresAt, Versions.inForce(c.version, c.eta));
    }

    /// @notice PFS-0010: the terms of `version` of class `id`, a retired one too, and the time from which they are in force; all 0
    ///         for a version that never was.
    function classAt(uint8 id, uint16 version)
        public
        view
        returns (IConfidentialTax.TaxTerms memory t, uint64 inForceFrom)
    {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        RegulatedLib.TaxClassState storage c = r.taxClasses[id];
        if (version > Versions.inForce(c.version, c.eta)) return (t, 0);
        RegulatedLib.ClassRow storage w = r.taxClassRows[id][version];
        (t.mode, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap) =
        (w.mode, w.taxRateLo, w.taxFloor, w.taxRateHi, w.taxCap);
        inForceFrom = w.inForceFrom;
    }

    /// @notice How many classes are used and not retired now.
    function liveCount() public view returns (uint256 n) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        uint32 used = r.usedTaxClasses;
        for (uint8 id = 1; id <= MAX_TAX_CLASSES; ++id) {
            if (used & _bit(id) != 0 && !_retired(r.taxClasses[id])) ++n;
        }
    }

    /// @dev PTX-0003's table; a parameter the mode does not use is 0 or false (T1's rate is `rateMinPpm`).
    function _terms(ClassParams memory p, uint256 maxShielded)
        private
        pure
        returns (IConfidentialTax.TaxTerms memory t)
    {
        (t.mode, t.taxRateLo) = (p.mode, p.rateMinPpm);
        bool ok;
        if (p.mode == 1) {
            t.taxRateHi = p.rateMinPpm;
            ok = p.rateMinPpm <= PPM && p.rateMaxPpm == 0 && !p.capped && p.floor == 0;
        } else if (p.mode == 2) {
            (t.taxRateHi, t.taxCap) = p.capped ? (p.rateMaxPpm, 0) : (PPM, type(uint64).max);
            ok = p.rateMinPpm <= PPM && p.floor == 0
                && (p.capped ? p.rateMinPpm <= p.rateMaxPpm && p.rateMaxPpm <= PPM : p.rateMaxPpm == 0);
        } else if (p.mode == 3) {
            (t.taxFloor, t.taxRateHi, t.taxCap) = (p.floor, PPM, type(uint64).max);
            ok = p.rateMinPpm == 0 && p.rateMaxPpm == 0 && !p.capped && p.floor <= maxShielded;
        }
        if (!ok) revert IConfidentialTax.ConfTaxTermsInvalid();
    }

    function _bit(uint8 id) private pure returns (uint32) {
        return uint32(1) << id;
    }

    function _class(uint8 id) private view returns (RegulatedLib.TaxClassState storage) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        if (id > MAX_TAX_CLASSES || r.usedTaxClasses & _bit(id) == 0) revert IConfidentialTax.ConfTaxClassUnknown(id);
        return r.taxClasses[id];
    }

    function _retired(RegulatedLib.TaxClassState storage c) private view returns (bool) {
        uint64 at = c.retiresAt;
        return at != 0 && block.timestamp >= at;
    }

    /// @dev The terms in force (the pending ones once their `eta` passed), what is still pending and its `eta`.
    function _inForce(RegulatedLib.TaxClassState storage c)
        private
        view
        returns (IConfidentialTax.TaxTerms memory t, IConfidentialTax.TaxTerms memory pending, uint64 eta)
    {
        eta = c.eta;
        if (eta == 0) t = c.terms;
        else if (block.timestamp >= eta) (t, eta) = (c.pending, 0);
        else (t, pending) = (c.terms, c.pending);
    }

    // ------------------------------------------------------------------ a payment against the terms in force (PTX-0009)

    /// @dev The rule words a taxed payment carries, by name; the fee words are read with `feeLeg` only.
    struct PaymentTerms {
        uint8 taxClass;
        bytes32 payee;
        bytes32 taxAccount;
        uint32 taxRateLo;
        uint64 taxFloor;
        uint32 taxRateHi;
        uint64 taxCap;
        uint64 minAmt;
        bool feeLeg;
        uint32 feeRateLo;
        uint64 feeFloor;
    }

    /// @notice PTX-0033 step 1: some class is live. The payment's own is read first, so a payment that lands reads one.
    function requireLive(uint8 id) public view {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        bool live = id <= MAX_TAX_CLASSES && r.usedTaxClasses & _bit(id) != 0 && !_retired(r.taxClasses[id]);
        if (!live && liveCount() == 0) revert IConfidentialTax.ConfTaxNotConfigured();
    }

    /// @notice PTX-0009, PTX-0033 step 2: the class is used and not retired, and every word equals the value in force now (a
    ///         pending one counts from its `eta`); no grace window. A fee leg is held to the floors whatever feature 33 says.
    function requireTerms(PaymentTerms memory p) public view {
        RegulatedLib.TaxClassState storage c = _class(p.taxClass);
        if (_retired(c)) revert IConfidentialTax.ConfTaxClassRetired(p.taxClass);
        bytes32 account = accountOf(p.payee);
        if (p.taxAccount != account) revert IConfidentialTax.TaxAccountMismatch(account, p.taxAccount);
        (IConfidentialTax.TaxTerms memory t,,) = _inForce(c);
        (uint64 min,,) = minAmt();
        if (
            p.taxRateLo != t.taxRateLo || p.taxFloor != t.taxFloor || p.taxRateHi != t.taxRateHi || p.taxCap != t.taxCap
                || p.minAmt != min
        ) {
            revert IConfidentialTax.TaxTermsMismatch();
        }
        if (!p.feeLeg) return;
        (uint32 rate, uint64 floor,,,) = feeFloors();
        if (p.feeRateLo != rate || p.feeFloor != floor) revert IConfidentialTax.FeeFloorMismatch();
    }

    /// @notice PFS-0011: the versions of the words `requireTerms` compares, those in force now: class `id`'s terms, `minAmt` and, with a
    ///         fee leg, the fee floors (0 without one).
    function versionsNow(uint8 id, bool feeLeg)
        public
        view
        returns (uint16 termsVersion, uint16 minAmtVersion, uint16 feeFloorsVersion)
    {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        RegulatedLib.TaxClassState storage c = r.taxClasses[id];
        termsVersion = Versions.inForce(c.version, c.eta);
        minAmtVersion = Versions.inForce(r.minAmtVersion, r.minAmtEta);
        if (feeLeg) feeFloorsVersion = Versions.inForce(r.feeFloorsVersion, r.feeFloorsEta);
    }

    /// @notice PTX-0009: every rule word of the call against the value in force.
    function requirePqzTerms(IPqzTaxedPayment.PqzPayWithTaxArgs calldata t) public view {
        PaymentTerms memory p;
        (p.taxClass, p.payee, p.taxAccount) = (t.taxClass, t.payee, t.taxAccount);
        (p.taxRateLo, p.taxFloor, p.taxRateHi, p.taxCap) = (t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap);
        (p.minAmt, p.feeLeg, p.feeRateLo, p.feeFloor) = (t.minAmt, t.feePayee != 0, t.feeRateLo, t.feeFloor);
        requireTerms(p);
    }

    // ------------------------------------------------------------------ `minAmt` (PTX-0005, bit 23)

    /// @notice The least net amount of every taxed payment: a value not above the one in force at once, a raise after the
    ///         notice period.
    function setMinAmt(uint64 next, uint256 maxShielded, address factory, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.TAX, subject, 0);
        if (next > maxShielded) revert IConfidentialTax.ConfTaxTermsInvalid();
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        (uint64 cur,,) = minAmt();
        uint64 eta;
        if (next <= cur) {
            (r.minAmt, r.pendingMinAmt) = (next, 0);
        } else {
            eta = uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();
            (r.minAmt, r.pendingMinAmt) = (cur, next);
        }
        (uint16 version, uint16 row, uint64 from) = Versions.next(r.minAmtVersion, r.minAmtEta, eta, next == cur);
        if (row != 0) r.minAmtRows[row] = RegulatedLib.MinAmtRow(next, from);
        (r.minAmtVersion, r.minAmtEta) = (version, eta);
        emit IConfidentialTax.ConfMinAmtSet(cur, next, eta);
    }

    /// @notice The value in force, the pending one and its `eta` (0, 0 when none waits).
    function minAmt() public view returns (uint64 value, uint64 pending, uint64 eta) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        (value, pending, eta) = (r.minAmt, r.pendingMinAmt, r.minAmtEta);
        if (eta != 0 && block.timestamp >= eta) (value, pending, eta) = (pending, 0, 0);
    }

    /// @notice PFS-0010, as `classAt`.
    function minAmtAt(uint16 version) public view returns (uint64 value, uint64 inForceFrom) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        if (version > Versions.inForce(r.minAmtVersion, r.minAmtEta)) return (0, 0);
        RegulatedLib.MinAmtRow storage w = r.minAmtRows[version];
        return (w.minAmt, w.inForceFrom);
    }

    // ------------------------------------------------------------------ the floors of a hidden relayer fee (PTX-0007, bit 33)

    /// @notice Both floors at once, at most one of them non-zero: a change that raises neither at once, any other after the
    ///         notice period.
    function setFeeFloors(uint32 ratePpm, uint64 floor, uint256 maxShielded, address factory, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.RELAY_FEE_MIN, subject, 0);
        if (ratePpm > PPM || floor > maxShielded || (ratePpm != 0 && floor != 0)) {
            revert IConfidentialTax.FeeFloorInvalid();
        }
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        (uint32 rate_, uint64 floor_,,,) = feeFloors();
        uint64 eta;
        if (ratePpm <= rate_ && floor <= floor_) {
            (r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor) = (ratePpm, floor, 0, 0);
        } else {
            eta = uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();
            (r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor) = (rate_, floor_, ratePpm, floor);
        }
        _feeFloorsRow(r, ratePpm, floor, eta, ratePpm == rate_ && floor == floor_);
        r.feeFloorsEta = eta;
        emit IConfidentialTax.ConfFeeFloorsSet(rate_, floor_, ratePpm, floor, eta);
    }

    /// @dev PFS-0010, as `_classRow`: before `r.feeFloorsEta` is written.
    function _feeFloorsRow(RegulatedLib.RegulatedStorage storage r, uint32 ratePpm, uint64 floor, uint64 eta, bool same)
        private
    {
        (uint16 version, uint16 row, uint64 from) = Versions.next(r.feeFloorsVersion, r.feeFloorsEta, eta, same);
        r.feeFloorsVersion = version;
        if (row != 0) r.feeFloorsRows[row] = RegulatedLib.FeeFloorsRow(ratePpm, floor, from);
    }

    /// @notice PFS-0010, as `classAt`.
    function feeFloorsAt(uint16 version) public view returns (uint32 feeRateLo, uint64 feeFloor, uint64 inForceFrom) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        if (version > Versions.inForce(r.feeFloorsVersion, r.feeFloorsEta)) return (0, 0, 0);
        RegulatedLib.FeeFloorsRow storage w = r.feeFloorsRows[version];
        return (w.feeRateLo, w.feeFloor, w.inForceFrom);
    }

    /// @notice The pair in force, the pending pair and its `eta` (0 when none waits).
    function feeFloors()
        public
        view
        returns (uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta)
    {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        (feeRateLo, feeFloor, pendingFeeRateLo, pendingFeeFloor, eta) =
        (r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor, r.feeFloorsEta);
        if (eta != 0 && block.timestamp >= eta) {
            (feeRateLo, feeFloor, pendingFeeRateLo, pendingFeeFloor, eta) = (pendingFeeRateLo, pendingFeeFloor, 0, 0, 0);
        }
    }

    // ------------------------------------------------------------------ the tax account (PTX-0008)

    /// @notice Bit 23, at once: the account of every seller without an entry. 0 only while no class was ever added.
    function setDefaultAccount(bytes32 account, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.TAX, subject, 0);
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        if (account != 0) _account(account);
        else if (r.usedTaxClasses != 0) revert IConfidentialTax.TaxAccountInvalid(0);
        bytes32 previous = r.defaultTaxAccount;
        r.defaultTaxAccount = account;
        emit IConfidentialTax.ConfTaxAccountSet(previous, account);
    }

    /// @notice Bit 34, at once: `seller`'s own tax account, never `seller` itself; 0 returns it to the default.
    function setAccountOf(bytes32 seller, bytes32 account, bytes32 subject) public {
        GovernanceUse.use(GovernanceBits.TAX_ACCOUNT, subject, 0);
        if (account != 0) {
            if (account == seller) revert IConfidentialTax.TaxAccountInvalid(account);
            _account(account);
        }
        mapping(bytes32 => bytes32) storage m = RegulatedLib.$().taxAccounts;
        bytes32 previous = m[seller];
        m[seller] = account;
        emit IConfidentialTax.TaxAccountOfSet(seller, previous, account);
    }

    /// @notice The tax account of a payment to `seller`: its entry when set, else the default.
    function accountOf(bytes32 seller) internal view returns (bytes32 a) {
        a = RegulatedLib.$().taxAccounts[seller];
        if (a == 0) a = RegulatedLib.$().defaultTaxAccount;
    }

    /// @dev A valid account at set time: no pool and not the token (`TaxAccountInvalid`), not frozen (`Frozen`). The token
    ///      checks the kind's key and `R` after it (`RegulatedBase._confTaxAccountChecks`), as `R` for `setTaxRecipient`.
    function _account(bytes32 a) private view {
        if (RegulatedLib._pool(a)) revert IConfidentialTax.TaxAccountInvalid(a);
        if (RegulatedLib.frozen(a)) revert IRegulatedToken.Frozen(a);
    }
}
