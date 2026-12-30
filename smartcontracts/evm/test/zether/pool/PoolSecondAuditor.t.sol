// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IConfidentialTax, IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolTax} from "../../../src/zether/pool/IZetherPoolTax.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolSecondHiddenBase, PoolSecondTaxBase} from "./harness/PoolSecondAuditorFixture.t.sol";

/// @notice The pool's hidden withdraw with a second auditor C (spec 2026-12-27-second-auditor, plan Task Z8; SAU-0080 rows 5, 7, 8, 9,
///         19, 23) on the rows of `aud2-hidden-entries.json`, the pool crate's proofs, each row's digest the token's own
///         statement view's. UNAUDITED.
contract PoolSecondHiddenTest is PoolSecondHiddenBase {
    uint256 private constant R = ZetherPoolTypes.R;

    function setUp() public {
        _secondScenario();
        hrows = vm.readFile(_path(SECONDS));
    }

    function _err(bytes4 s) private pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    /// `s` is refused with `err`; nothing is written.
    function _no(SRow memory s, bytes memory err) private {
        vm.record();
        vm.expectRevert(err);
        _send(s);
        (, bytes32[] memory w) = vm.accesses(s.r.t);
        assertEq(w.length, 0, "no state written");
    }

    function _reads(uint256 x, IZetherToken.G1 memory c, IZetherToken.G1 memory d, uint256 v)
        private
        view
        returns (bool)
    {
        return keccak256(ver.g1Sub(abi.encode(c), ver.g1Mul(abi.encode(d), x))) == keccak256(ver.g1MulBase(v));
    }

    /// Rows 8, 9, 19: each auditor mode with and without the copy, both stored forms, the auditor link on kind 2, then kinds 3 and
    /// 11: what state keeps, read by C from its list alone; the built readers answer kind 5 with an empty credit.
    function test_lands_everyMode() public {
        for (uint256 i; i < SROWS; i = i == 4 ? 8 : i + 1) {
            SRow memory s = _srow(i);
            (NormalZetherToken t, bytes32 nf) = (NormalZetherToken(s.r.t), s.r.w.nullifier);
            uint64 seq = t.accountState(alice.ua).pendingSeq + 1;
            uint256 shielded = t.totalShielded();
            uint64 at = i == 3 ? 1 : 0; // row 3 is C's second entry on row 2's token
            vm.expectEmit(true, true, true, true, s.r.t);
            emit IZetherSecondAuditor.SecondAuditorNamed(s.a.secondAuditorUA, nf, at, true);
            _send(s);
            bool copy = keccak256(abi.encode(s.r.credit.cWa)) != keccak256(new bytes(128));
            assertEq(copy, i != 1 && i != 3, "control: the copy as the row says");
            assertEq(
                abi.encode(IZetherSecondAuditor(s.r.t).secondAuditorOf(nf)),
                abi.encode(s.a.secondAuditorUA, at, copy, true, 1, 4, block.number, s.a.payId)
            );
            bytes32 found = IZetherSecondAuditor(s.r.t).secondAuditorEntryAt(s.a.secondAuditorUA, at);
            assertEq(found, nf, "found from C's list");
            _credited(s, IZetherSecondAuditor(s.r.t).poolCreditSecondAuditor(found), copy, _amountOf(i));
            ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(s.r.t).poolNullifier(nf);
            assertEq(n.kind, 5);
            assertEq(n.fee, s.r.w.fee);
            assertEq(n.withdrawMemo, s.r.w.wMemo);
            ZetherPoolTypes.ZetherPoolCreditRecord memory none;
            assertEq(abi.encode(IZetherPool(s.r.t).poolCredit(nf)), abi.encode(none), "the built credit view: empty");
            assertEq(t.creditAt(alice.ua, seq), nf);
            assertEq(shielded - t.totalShielded(), s.r.w.fee, "the fee alone leaves");
        }
    }

    function _amountOf(uint256 i) private view returns (uint256) {
        return vm.parseJsonUint(vm.readFile(_path(SFIX)), string.concat(".rows[", vm.toString(i), "].amount"));
    }

    function _credited(
        SRow memory s,
        IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord memory c,
        bool copy,
        uint256 v
    ) private view {
        assertEq(abi.encode(c.yRcpt), alice.y);
        assertEq(
            abi.encode(c.cW, c.dW, c.cWa, c.dWa),
            abi.encode(s.r.credit.cW, s.r.credit.dW, s.r.credit.cWa, s.r.credit.dWa)
        );
        assertTrue(_reads(X_C, c.cWa2, c.dWa, v), "C reads the amount");
        assertEq(_reads(X_AUD, c.cWa, c.dWa, v), copy, "the token's auditor with its copy alone");
        assertEq(c.auditorKey, copy ? NormalZetherToken(s.r.t).auditorKey() : bytes(""));
        (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory page, uint64 n) =
            IZetherSecondAuditor(s.r.t).poolCreditSecondAuditorSpends(0, 100);
        assertEq(n, page.length);
        for (uint256 k; k < n; ++k) {
            (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp,) = IZetherPool(s.r.t).poolSpends(uint32(k), 1);
            bytes32 nf = sp[0].nullifier; // row 3's token holds row 2's credit too
            assertEq(
                abi.encode(page[k]),
                abi.encode(nf == s.r.w.nullifier ? c : IZetherSecondAuditor(s.r.t).poolCreditSecondAuditor(nf)),
                "at its own position"
            );
        }
    }

    function test_page_bounds() public {
        SRow memory s = _srow(0);
        _send(s);
        (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory page, uint64 n) =
            IZetherSecondAuditor(s.r.t).poolCreditSecondAuditorSpends(1, 100);
        assertEq(page.length, 0);
        assertEq(n, 1);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        IZetherSecondAuditor(s.r.t).poolCreditSecondAuditorSpends(0, 101);
    }

    /// Row 7: another amount for C, and without the token's auditor's copy another randomness beside C's: each statement holds the
    /// wrong point and every response is honest.
    function test_wrongCopy_refused() public {
        _no(_srow(5), _err(IZetherPool.BadCreditSigma.selector));
        _no(_srow(6), _err(IZetherPool.BadCreditSigma.selector));
        _send(_srow(0));
        _send(_srow(3));
    }

    /// Row 6: the shared auditor is C where it has no copy of its own; with one it is refused.
    function test_sharedAuditorAsC() public {
        SRow memory s = _srow(7);
        SRow memory both = _srow(2);
        both.a.secondAuditorUA = s.a.secondAuditorUA;
        _no(both, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorAsParty.selector, s.a.secondAuditorUA));
        _send(s);
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(s.r.t).poolNullifier(s.r.w.nullifier);
        assertEq(n.kind, 5);
    }

    /// Rows 5, 7: C and its key; the payee neither C nor the token's auditor with its copy.
    function test_c_refusals() public {
        SRow memory s = _srow(0);
        bytes32 c = s.a.secondAuditorUA;
        s.a.secondAuditorUA = 0;
        _no(s, _err(IZetherSecondAuditor.SecondAuditorRequired.selector));
        s.a.secondAuditorUA = _uaOfKey(0x115ED);
        _no(s, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorKeyMissing.selector, _uaOfKey(0x115ED)));
        s.a.secondAuditorUA = s.r.w.recipient;
        _no(s, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorAsParty.selector, s.r.w.recipient));
        s.a.secondAuditorUA = c;
        bytes32 alice_ = s.r.w.recipient;
        _user(X_AUD, address(0xA0D)); // the auditor's key registered as an account's
        s.r.w.recipient = _uaOfKey(X_AUD);
        _no(s, _err(IZetherToken.AuditorKeyAsParty.selector));
        s.r.w.recipient = alice_;
        _send(s);
    }

    /// SAU-0004: the copy's presence from `cWa` by the auditor mode; `dW`, `cCpW`, `dWa` and `cWa2` never `O`.
    function test_credit_refusals() public {
        IZetherToken.G1 memory o;
        SRow memory s = _srow(0);
        s.r.credit.cWa = o; // FULL
        _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        SRow memory b = _srow(1);
        b.r.credit.cWa = b.a.cWa2; // NONE
        _no(b, _err(IZetherPool.PoolAuditorCopy.selector));
        for (uint256 k; k < 4; ++k) {
            s = _srow(3); // OPTIONAL without the copy: `dWa` alone tells nothing
            if (k == 0) s.r.credit.dW = o;
            else if (k == 1) s.r.credit.cCpW = o;
            else if (k == 2) s.r.credit.dWa = o;
            else s.a.cWa2 = o;
            _no(s, _err(IZetherPool.BadCredit.selector));
        }
        _send(_srow(3));
    }

    /// Row 23: the twin's own checks, in this entry.
    function test_twinChecks() public {
        for (uint256 k; k < 11; ++k) {
            SRow memory s = _srow(k == 10 ? 4 : 0);
            bytes4 e = _broken(s, k);
            vm.record();
            (bool ok, bytes memory ret) = s.r.t.call(_dataOf(s));
            assertFalse(ok);
            assertEq(bytes4(ret), e, vm.toString(k));
            (bool twin, bytes memory own) = s.r.t
                .call(
                    abi.encodeCall(
                        IZetherPool.mtxPoolWithdrawHidden,
                        (s.r.w, s.r.credit, s.r.sigma, s.r.delivery, s.r.link, s.r.proof)
                    )
                );
            assertFalse(twin);
            assertEq(ret, own, "as the twin");
            (, bytes32[] memory w) = vm.accesses(s.r.t);
            assertEq(w.length, 0);
        }
        SRow memory g = _srow(0);
        _send(g);
        _no(g, _err(IZetherPool.NullifierSpent.selector));
    }

    function _dataOf(SRow memory s) private pure returns (bytes memory) {
        return abi.encodeCall(
            IZetherSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor,
            (s.r.w, s.r.credit, s.a, s.r.sigma, s.r.delivery, s.r.link, s.r.proof)
        );
    }

    function _broken(SRow memory s, uint256 k) private view returns (bytes4) {
        if (k == 0) {
            s.r.w.chainUid = FOREIGN;
            return bytes4(keccak256("ChainUidMismatch(bytes32,bytes32)"));
        }
        if (k == 1) {
            s.r.w.validUntilBlock = 0;
            return IZetherPool.Expired.selector;
        }
        if (k == 2) {
            s.r.w.recipient = MetaTxLib.pad(RCPT);
            return IZetherToken.AccountNotRegistered.selector;
        }
        if (k == 3) {
            s.r.w.relayer = 0;
            return IZetherPool.FeeWithoutRelayer.selector;
        }
        if (k == 4) {
            s.r.w.relayer = MetaTxLib.pad(s.r.t);
            return IZetherPool.PoolPayee.selector;
        }
        if (k == 5) {
            s.r.w.wMemo = bytes32(R);
            return IZetherPool.NotAField.selector;
        }
        if (k == 6) {
            s.r.w.nullifier = 0;
            return IZetherPool.NullifierZero.selector;
        }
        if (k == 7) {
            s.r.w.root = bytes32(uint256(0x1234));
            return IZetherPool.UnknownRoot.selector;
        }
        if (k == 8) {
            s.r.w.aspRoot = bytes32(uint256(1));
            return IZetherPool.AspRootForbidden.selector;
        }
        if (k == 9) {
            s.r.delivery.kemScheme = 1;
            return IZetherPool.DeliveryForbidden.selector;
        }
        delete s.r.link;
        return IZetherPool.AuditorLinkRequired.selector;
    }

    /// Row 7: the ctx holds C and the reference's commitment; another of either and the proof is another call's. C's point in the
    /// link and the link's scalars are the link's own.
    function test_changedField_refused() public {
        _user(0xC4A, address(0xC5));
        SRow memory s = _srow(0);
        s.a.secondAuditorUA = _uaOfKey(0xC4A);
        _no(s, _err(IZetherPoolVerifier.BadProof.selector));
        s = _srow(0);
        s.a.payId = keccak256("another");
        _no(s, _err(IZetherPoolVerifier.BadProof.selector));
        s = _srow(0);
        s.a.cWa2 = s.r.credit.cW;
        _no(s, _err(IZetherPoolVerifier.BadProof.selector));
        s = _srow(0);
        s.a.a6 = s.r.sigma.a1;
        _no(s, _err(IZetherPool.BadCreditSigma.selector));
        s = _srow(0);
        s.r.sigma.zR0 = addmod(s.r.sigma.zR0, 1, R);
        _no(s, _err(IZetherPool.BadCreditSigma.selector));
        s = _srow(0);
        s.r.sigma.pok.zV = addmod(s.r.sigma.pok.zV, 1, R);
        _no(s, _err(IZetherPool.BadOpeningPok.selector));
        s = _srow(4);
        s.r.link.zL = addmod(s.r.link.zL, 1, R);
        _no(s, _err(IZetherPool.BadAuditorLink.selector));
        _send(_srow(0));
        _send(_srow(4));
    }

    /// A built call's proof is refused here and this form's by the built entry; one nullifier across both.
    function test_twinProof_refusedBothWays() public {
        SRow memory s = _srow(0);
        hrows = vm.readFile(_path("/../vectors/zether-pool/hidden-entries.json"));
        HRow memory b = _hrow(0);
        assertEq(b.w.nullifier, s.r.w.nullifier, "control: the same note");
        SRow memory x = SRow(b, s.a);
        _no(x, _err(IZetherPoolVerifier.BadProof.selector));
        vm.expectRevert(_err(IZetherPoolVerifier.BadProof.selector));
        _send(s.r);
        uint256 snap = vm.snapshotState();
        _send(b);
        _no(s, _err(IZetherPool.NullifierSpent.selector));
        vm.revertToState(snap);
        _send(s);
        vm.expectRevert(_err(IZetherPool.NullifierSpent.selector));
        _send(b);
    }

    /// The view refuses what the entry refuses before the proof.
    function test_statementView_checks() public {
        SRow memory s = _srow(0);
        s.r.w.validUntilBlock = 0;
        vm.expectRevert(abi.encodeWithSelector(IZetherPool.Expired.selector, 0));
        this.statementOf(s);
        s = _srow(0);
        s.a.secondAuditorUA = 0;
        vm.expectRevert(IZetherSecondAuditor.SecondAuditorRequired.selector);
        this.statementOf(s);
    }

    function statementOf(SRow calldata s) external view returns (bytes32) {
        return _statementOf(s);
    }
}

/// @notice The taxed payment from the pool with C (Task Z8t; SAU-0080 rows 5, 7, 8, 9, 23, 26 to 30), and the regulated hooks of
///         the hidden withdraw with C, on kinds 10 and 11. UNAUDITED.
contract PoolSecondTaxTest is PoolSecondTaxBase {
    uint256 private constant R = ZetherPoolTypes.R;

    function setUp() public {
        _secondTaxScenario();
        _kemRecords();
    }

    function _err(bytes4 s) private pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _copyOf(STCall memory c) private pure returns (STCall memory) {
        return abi.decode(abi.encode(c), (STCall));
    }

    function _no(STCall memory s, bytes memory err) private {
        vm.record();
        vm.expectRevert(err);
        this.pay(s);
        (, bytes32[] memory w) = vm.accesses(s.c.t);
        assertEq(w.length, 0, "no state written");
    }

    function pay(STCall calldata s) external {
        _paySecond(s);
    }

    function _view(address t) private pure returns (IZetherSecondAuditorTax) {
        return IZetherSecondAuditorTax(t);
    }

    /// Rows 8, 9, 28: every honest row; the credits, C's record and list, the records whole and by position, the envelopes, read
    /// from state; the built readers answer such a spend empty.
    function test_lands_perForm() public {
        uint256 seen;
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < trows.length; ++i) {
            if (bytes(trows[i].forge).length != 0) continue;
            STCall memory s = _readySecond(trows[i].name);
            _laterVersions(s.c.t, trows[i]);
            uint256 shielded = NormalZetherToken(s.c.t).totalShielded();
            vm.expectEmit(true, true, true, true, s.c.t);
            emit IZetherSecondAuditor.SecondAuditorNamed(s.a.secondAuditorUA, s.c.p.nullifier, 0, true);
            _paySecond(s);
            assertEq(shielded - NormalZetherToken(s.c.t).totalShielded(), s.c.p.fee);
            assertTrue(_holds(NormalZetherToken(s.c.t), bob, NET, false), "the payee");
            assertTrue(_holds(NormalZetherToken(s.c.t), taxU, _tax(trows[i]), false), "the tax account");
            assertTrue(_holds(NormalZetherToken(s.c.t), dave, _hiddenFee(trows[i]), false), "the fee's payee");
            _landed(s, trows[i], _xOf(i));
            ++seen;
            vm.revertToState(snap);
        }
        assertEq(seen, 9);
    }

    /// The row's words changed and back, so that the three versions differ (PFS-0010).
    function _laterVersions(address t, TRow memory r) private {
        _class(t, r.class, 1, 90_000, 0, false, 0);
        _class(t, r.class, 1, 70_000, 0, false, 0);
        for (uint64 v = 2; v > 0; --v) {
            bytes32 w = _word(t);
            vm.prank(issuer);
            IConfidentialTax(t).setConfMinAmt(v - 1, w);
        }
        if (r.f != 0) _floors(t, 0, 9);
        _form(t, r.class, r.m, r.f);
    }

    /// The record names the versions its proof was made against, and no two of them are equal.
    function _versions(address t, TRow memory r, ZetherPoolTypes.ZetherPoolTaxRecord memory x) private view {
        uint16 terms = IConfidentialTax(t).confTaxClass(r.class).version;
        (,,, uint16 least) = IConfidentialTax(t).confMinAmt();
        uint16 floors;
        if (r.f != 0) (,,,,, floors) = IConfidentialTax(t).confFeeFloors();
        assertTrue(terms > 1 && least > 1 && terms != least && least != floors && floors != terms, "control: apart");
        assertEq(x.termsVersion, terms);
        assertEq(x.minAmtVersion, least);
        assertEq(x.feeFloorsVersion, floors);
    }

    function _landed(STCall memory s, TRow memory r, uint256 x) private view {
        bytes32 nf = s.c.p.nullifier;
        uint256 legs = r.f == 0 ? 2 : 3;
        assertEq(
            abi.encode(IZetherSecondAuditor(s.c.t).secondAuditorOf(nf)),
            abi.encode(s.a.secondAuditorUA, 0, r.copies, true, legs, 5, block.number, s.c.p.payId)
        );
        assertEq(IZetherSecondAuditor(s.c.t).secondAuditorEntryAt(s.a.secondAuditorUA, 0), nf);
        assertEq(IZetherPool(s.c.t).poolNullifier(nf).kind, 6);
        ZetherPoolTypes.ZetherPoolTaxedSpend memory t = _view(s.c.t).poolTaxedSecondAuditor(nf);
        assertEq(t.creditRecord.length, 768 + 640 * (legs - 1));
        assertTrue(_opens(t.creditRecord, 5, 4, x, NET), "C: the payee's amount");
        assertEq(_opens(t.creditRecord, 3, 4, X_AUD, NET), r.copies);
        assertEq(t.auditorKey, r.copies ? NormalZetherToken(s.c.t).auditorKey() : bytes(""));
        assertEq(t.tax.taxClass, r.class);
        assertEq(t.tax.auditorOn, r.copies);
        assertEq(t.tax.feeLeg, r.f != 0);
        assertEq(t.tax.payee, _id(bob));
        assertEq(t.tax.taxAccount, _id(taxU));
        assertEq(t.tax.feePayee, r.f == 0 ? bytes32(0) : _id(dave));
        assertEq(t.tax.payId, s.c.p.payId);
        assertEq(abi.encodePacked(t.tax.splitMemo), s.a.splitMemo);
        _versions(s.c.t, r, t.tax);
        bytes memory env;
        if (r.env & 1 != 0) env = bytes.concat(s.a.envelopePayee, bytes8(s.c.p.kemVersionPayee));
        if (r.env & 2 != 0) env = bytes.concat(env, s.a.envelopeTax, bytes8(s.c.p.kemVersionTax));
        assertEq(t.envelopes, env);
        ZetherPoolTypes.ZetherPoolTaxedSpend memory none;
        assertEq(abi.encode(IZetherPoolTax(s.c.t).poolTaxed(nf)), abi.encode(none), "the built view: empty");
        ZetherPoolTypes.ZetherPoolCreditRecord memory c;
        assertEq(abi.encode(IZetherPool(s.c.t).poolCredit(nf)), abi.encode(c));
    }

    function _opens(bytes memory b, uint256 c, uint256 d, uint256 x, uint256 v) private view returns (bool) {
        return keccak256(ver.g1Sub(_word128(b, c), ver.g1Mul(_word128(b, d), x))) == keccak256(ver.g1MulBase(v));
    }

    function _word128(bytes memory b, uint256 i) private pure returns (bytes memory) {
        return abi.encode(_zPoint(b, 128 * i));
    }

    /// Row 28: a page gives each record at its own spend's position, the other kind's empty, on both readers.
    function test_pages_byPosition() public {
        STCall memory one = _readySecond("second_optional_with");
        _paySecond(one);
        one = _readySecond("second_optional_without");
        _paySecond(one);
        (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory p, uint64 n) = _view(tOpt).poolTaxedSecondAuditorSpends(0, 100);
        assertEq(n, 2);
        assertEq(abi.encode(p[1]), abi.encode(_view(tOpt).poolTaxedSecondAuditor(one.c.p.nullifier)));
        assertTrue(keccak256(p[0].creditRecord) != keccak256(p[1].creditRecord));
        (p,) = _view(tOpt).poolTaxedSecondAuditorSpends(1, 1);
        assertEq(p.length, 1);
        assertEq(abi.encode(p[0]), abi.encode(_view(tOpt).poolTaxedSecondAuditor(one.c.p.nullifier)));
        ZetherPoolTypes.ZetherPoolTaxedSpend memory none;
        (p, n) = IZetherPoolTax(tOpt).poolTaxedSpends(0, 100);
        assertEq(n, 2);
        for (uint256 i; i < 2; ++i) {
            assertEq(abi.encode(p[i]), abi.encode(none));
        }
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, 101));
        _view(tOpt).poolTaxedSecondAuditorSpends(0, 101);
    }

    /// The landing's auditor key, after a replacement too.
    function test_auditorKey_ofTheLanding() public {
        STCall memory s = _readySecond("second_t1");
        _paySecond(s);
        bytes memory key = NormalZetherToken(t10).auditorKey();
        _auditorIs(t10, 0xB0D1E5, 1);
        ZetherPoolTypes.ZetherPoolTaxedSpend memory t = _view(t10).poolTaxedSecondAuditor(s.c.p.nullifier);
        assertEq(t.auditorKey, key);
        assertEq(t.keyEpoch, 0);
        assertTrue(keccak256(NormalZetherToken(t10).auditorKey()) != keccak256(key), "control: rotated");
    }

    /// Row 7, 27: C's copy of another amount, and without the token's auditor's copies on another randomness.
    function test_wrongCopy_refused() public {
        _no(_readySecond("second_other_amount"), _err(IZetherPoolTax.BadTaxSigma.selector));
        _no(_readySecond("second_other_randomness"), _err(IZetherPoolTax.BadTaxSigma.selector));
        _paySecond(_readySecond("second_t1"));
        _paySecond(_readySecond("second_optional_without"));
    }

    /// Rows 5, 26: who C may not be, the tax account and the hidden fee's payee among them.
    function test_c_refusals() public {
        STCall memory s = _readySecond("second_optional_with");
        bytes32 c = s.a.secondAuditorUA;
        bytes32[4] memory who = [_id(bob), _id(taxU), _id(dave), _uaOfKey(X_AUD)];
        for (uint256 i; i < 4; ++i) {
            s.a.secondAuditorUA = who[i];
            _no(s, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorAsParty.selector, who[i]));
        }
        s.a.secondAuditorUA = 0;
        _no(s, _err(IZetherSecondAuditor.SecondAuditorRequired.selector));
        s.a.secondAuditorUA = _uaOfKey(0x115ED);
        _no(s, abi.encodeWithSelector(IZetherSecondAuditor.SecondAuditorKeyMissing.selector, _uaOfKey(0x115ED)));
        s.a.secondAuditorUA = c;
        _paySecond(s);
    }

    /// The verifier leaves this refusal to the entry: the token's auditor key is a party's (payee, tax account, fee payee), its
    /// copies there and left out.
    function test_stateAuditorAsParty_refused() public {
        uint256[4] memory xs = [bob.x, taxU.x, dave.x, 0xB0D1E5]; // the last one, no party's, the control
        for (uint256 i; i < 8; ++i) {
            STCall memory s = _readySecond(i < 4 ? "second_optional_with" : "second_optional_without");
            uint256 snap = vm.snapshotState();
            s.c.proof = "";
            _auditorIs(s.c.t, xs[i % 4], 1);
            _no(s, _err(i % 4 == 3 ? IZetherPoolVerifier.BadProof.selector : IZetherToken.AuditorKeyAsParty.selector));
            vm.revertToState(snap);
        }
    }

    /// The copies by the auditor mode, and the points C's copy stands on.
    function test_credit_refusals() public {
        STCall memory good = _readySecond("second_t1_c_both"); // FULL
        STCall memory s = _copyOf(good);
        delete s.c.credit.net.cA;
        delete s.c.credit.tax.cA;
        delete s.c.credit.tax.dA;
        delete s.c.credit.relayFee.cA;
        delete s.c.credit.relayFee.dA;
        _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        for (uint256 k; k < 5; ++k) {
            s = _copyOf(good);
            if (k == 0) delete s.c.credit.net.cA;
            else if (k == 1) delete s.c.credit.tax.cA;
            else if (k == 2) delete s.c.credit.tax.dA;
            else if (k == 3) delete s.c.credit.relayFee.cA;
            else delete s.c.credit.relayFee.dA;
            _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        }
        for (uint256 k; k < 4; ++k) {
            s = _copyOf(good);
            if (k == 0) delete s.c.credit.dW;
            else if (k == 1) delete s.c.credit.cCpW;
            else if (k == 2) delete s.c.credit.net.dA;
            else delete s.a.cA2;
            _no(s, _err(IZetherPool.BadCredit.selector));
        }
        _paySecond(good);
        _noFeeLeg();
        s = _readySecond("second_none");
        s.c.credit.net.cA = s.a.cA2;
        _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        good = _readySecond("second_optional_without"); // `dA_0` alone is no copy
        _paySecond(good);
    }

    /// A payment without a hidden fee has nothing in the fee leg's place, of the credit and of its link.
    function _noFeeLeg() private {
        STCall memory good = _readySecond("second_t1");
        STCall memory s = _copyOf(good);
        s.c.credit.relayFee.v = s.c.credit.net.v;
        _no(s, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0));
        s = _copyOf(good);
        s.c.sigma.relayFee.zV = 1;
        _no(s, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0));
        _paySecond(good);
    }

    /// `OPTIONAL`: the token's auditor's copies are all there or none.
    function test_optionalCopies_allOrNone() public {
        STCall memory good = _readySecond("second_optional_with");
        STCall memory s = _copyOf(good);
        delete s.c.credit.tax.cA;
        _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        s = _copyOf(good);
        delete s.c.credit.net.cA;
        _no(s, _err(IZetherPool.PoolAuditorCopy.selector));
        _paySecond(good);
    }

    /// Row 7, 28: each word of this form in the ctx, and the reference and the split of the twin.
    function test_changedField_refused() public {
        _user(0xC4A, address(0xC5));
        STCall memory good = _readySecond("second_t1_c_both");
        for (uint256 k; k < 9; ++k) {
            STCall memory s = _copyOf(good);
            bytes4 e = IZetherPoolVerifier.BadProof.selector;
            if (k == 0) s.a.secondAuditorUA = _uaOfKey(0xC4A);
            else if (k == 1) s.a.cA2 = s.c.credit.net.c;
            else if (k == 2) s.a.splitMemo[3] ^= 0x01;
            else if (k == 3) s.c.p.payId = keccak256("another");
            else if (k == 4) s.a.envelopePayee[9] ^= 0x01;
            else if (k == 5) s.a.envelopeTax[9] ^= 0x01;
            else if (k == 6) (s.a.a7, e) = (s.c.sigma.a1, IZetherPoolTax.BadTaxSigma.selector);
            else if (k == 8) s.c.sigma.pok.zR0 = addmod(s.c.sigma.pok.zR0, 1, R);
            if (k == 7) {
                s.c.ranges[2207] ^= 0x01;
                e = IZetherPoolTax.BadTaxSigma.selector;
            } else if (k == 8) {
                e = IZetherPool.BadOpeningPok.selector;
            }
            _no(s, _err(e));
        }
        _paySecond(good);
    }

    /// The twin's proof is refused here and this form's there, and one nullifier serves both.
    function test_twinEntry() public {
        STCall memory s = _readySecond("second_dear");
        vm.prank(RELAYER);
        vm.expectRevert(_err(IZetherPoolVerifier.BadProof.selector));
        IZetherPoolTax(s.c.t)
            .mtxPoolPayWithTax(
                s.c.p,
                s.c.credit,
                s.c.sigma,
                s.c.ranges,
                s.a.envelopePayee,
                s.a.envelopeTax,
                s.a.splitMemo,
                s.c.delivery,
                s.c.link,
                s.c.proof
            );
        _paySecond(s);
        _no(s, _err(IZetherPool.NullifierSpent.selector));
        vm.expectRevert(_err(IZetherPool.NullifierSpent.selector));
        IZetherPoolTax(s.c.t)
            .mtxPoolPayWithTax(
                s.c.p,
                s.c.credit,
                s.c.sigma,
                s.c.ranges,
                s.a.envelopePayee,
                s.a.envelopeTax,
                s.a.splitMemo,
                s.c.delivery,
                s.c.link,
                s.c.proof
            );
    }

    // ------------------------------------------------------------------ the twin's hooks (row 23)

    function _freeze(address t, bytes32 a) private {
        bytes32 w = _word(t);
        vm.prank(issuer);
        IRegulatedToken(t).freeze(a, bytes32(uint256(1)), 0, w);
    }

    /// Changes `k` of the token's state or of the call that the twin refuses.
    function _hook(STCall memory s, uint256 k) private returns (bytes4) {
        bytes32 w = _word(s.c.t);
        if (k == 0) {
            vm.prank(issuer);
            IRegulatedToken(s.c.t).pause(bytes32(uint256(1)), uint64(block.timestamp + 1 days), w);
            return IRegulatedToken.TokenPaused.selector;
        }
        if (k == 1) {
            vm.prank(address(0x0A11));
            IGovernance(s.c.t).disableFeature(GovernanceBits.TAX, w);
            return IGovernance.FeatureNotSet.selector;
        }
        if (k == 2) {
            vm.prank(issuer);
            IConfidentialTax(s.c.t).retireConfTaxClass(1, w);
            return IConfidentialTax.ConfTaxNotConfigured.selector;
        }
        if (k == 3) {
            s.c.p.taxRateLo += 1;
            return IConfidentialTax.TaxTermsMismatch.selector;
        }
        if (k == 4) {
            s.c.p.taxAccount = _id(alice);
            return IConfidentialTax.TaxAccountMismatch.selector;
        }
        if (k == 5) {
            s.c.p.feeFloor += 1;
            return IConfidentialTax.FeeFloorMismatch.selector;
        }
        if (k == 6) {
            s.c.p.payee = keccak256("nobody");
            return IZetherToken.AccountNotRegistered.selector;
        }
        if (k == 7) {
            s.c.p.relayer = MetaTxLib.pad(s.c.t);
            return IZetherPool.PoolPayee.selector;
        }
        if (k == 8) {
            s.c.p.root = bytes32(uint256(0xBAD));
            return IZetherPool.UnknownRoot.selector;
        }
        if (k == 9) {
            s.a.splitMemo = new bytes(23);
            return IZetherToken.BadPayload.selector;
        }
        if (k == 10) {
            s.a.envelopePayee = new bytes(1679);
            return IZetherTaxToken.PayEnvelopeLength.selector;
        }
        if (k == 14) {
            s.c.p.taxClass = 17; // the verifier leaves its range to the entry
            return IConfidentialTax.ConfTaxClassUnknown.selector;
        }
        if (k > 14) return IZetherPoolVerifier.BadProof.selector; // control
        _freeze(s.c.t, k == 11 ? s.c.p.relayer : k == 12 ? _id(taxU) : _id(dave));
        return IRegulatedToken.FeeRecipientFrozen.selector;
    }

    /// One change at a time, on both entries: the same refusal, before any proof is read.
    function test_twinHooks() public {
        STCall memory good = _readySecond("second_long");
        good.c.proof = "";
        uint256 snap = vm.snapshotState();
        for (uint256 k; k < 16; ++k) {
            STCall memory s = _copyOf(good);
            bytes4 e = _hook(s, k);
            (bool ok, bytes memory mine) = s.c.t.call(_sdata(s));
            assertFalse(ok);
            assertEq(bytes4(mine), e, vm.toString(k));
            (s.c.envelopePayee, s.c.envelopeTax, s.c.splitMemo) = (s.a.envelopePayee, s.a.envelopeTax, s.a.splitMemo);
            bytes memory twin;
            (ok, twin) = s.c.t.call(_data(s.c));
            assertFalse(ok);
            assertEq(mine, twin, "the twin's own refusal");
            vm.revertToState(snap);
        }
    }

    /// The hidden withdraw with C on a regulated token: pause, the relayer's and the payee's seats as the twin's.
    function test_hiddenWithdraw_regulatedHooks() public {
        STCall memory s = _readySecond("second_t1");
        ZetherPoolTypes.ZetherPoolWithdrawHidden memory w = ZetherPoolTypes.ZetherPoolWithdrawHidden({
            chainUid: s.c.p.chainUid,
            root: s.c.p.root,
            aspRoot: s.c.p.aspRoot,
            nullifier: s.c.p.nullifier,
            changeLeaf: s.c.p.changeLeaf,
            recipient: _id(bob),
            wMemo: s.c.p.wMemo,
            relayer: s.c.p.relayer,
            fee: s.c.p.fee,
            validUntilBlock: s.c.p.validUntilBlock
        });
        ZetherPoolTypes.ZetherPoolCredit memory c;
        (c.cW, c.dW, c.cWa, c.dWa, c.cCpW) =
        (s.c.credit.net.c, s.c.credit.dW, s.c.credit.net.cA, s.c.credit.net.dA, s.c.credit.cCpW);
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs memory a;
        (a.secondAuditorUA, a.cWa2) = (s.a.secondAuditorUA, s.a.cA2);
        ZetherPoolTypes.ZetherPoolCreditSigma memory z;
        bytes memory mine = abi.encodeCall(
            IZetherSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor, (w, c, a, z, s.c.delivery, s.c.link, "")
        );
        bytes memory twin = abi.encodeCall(IZetherPool.mtxPoolWithdrawHidden, (w, c, z, s.c.delivery, s.c.link, ""));
        bytes4[4] memory e = [
            IRegulatedToken.TokenPaused.selector,
            IRegulatedToken.FeeRecipientFrozen.selector,
            IZetherPoolVerifier.BadProof.selector, // a frozen payee takes the shielded credit, as the twin
            IZetherPoolVerifier.BadProof.selector // control
        ];
        uint256 snap = vm.snapshotState();
        for (uint256 k; k < 4; ++k) {
            if (k == 0) _hook(s, 0);
            else if (k < 3) _freeze(t10, k == 1 ? w.relayer : w.recipient);
            (bool ok, bytes memory r) = t10.call(mine);
            assertTrue(!ok && bytes4(r) == e[k], vm.toString(k));
            (, bytes memory q) = t10.call(twin);
            assertEq(r, q, "the twin's");
            vm.revertToState(snap);
        }
    }

    // ------------------------------------------------------------------ gas (row 30)

    /// The longest form with C (three legs, both envelopes) on the cheapest and the dearest circuit, cold and alone: regular and
    /// state gas apart, each within the reference limits of SAU-0060.
    /// forge-config: default.isolate = true
    function test_gas_longestForms() public {
        string[2] memory names = ["second_long", "second_dear"];
        for (uint256 i; i < 2; ++i) {
            STCall memory s = _readySecond(names[i]);
            bytes memory d = _sdata(s);
            vm.prank(RELAYER);
            (bool ok,) = s.c.t.call(d);
            assertTrue(ok);
            Vm.Gas memory g = vm.lastCallGas();
            emit log_named_string("mtxPoolPayWithTaxSecondAuditor", names[i]);
            emit log_named_uint("  calldata bytes", d.length);
            emit log_named_uint("  regular gas", g.gasTotalUsed);
            emit log_named_int("  state gas", g.gasStateUsed);
            assertLe(g.gasTotalUsed, 1 << 24, "a transaction's regular gas");
            assertLe(int256(uint256(g.gasTotalUsed)) + g.gasStateUsed, 60_000_000, "the reference block");
        }
    }
}
