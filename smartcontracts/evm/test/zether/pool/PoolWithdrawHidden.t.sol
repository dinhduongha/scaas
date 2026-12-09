// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolHiddenBase} from "./harness/PoolHiddenFixture.t.sol";

/// @notice zether-pool L2 Task 22 (anonymity contract spec ZAP-0061 to ZAP-0063, ZAP-0013's credit record): the
///         hidden-amount withdraw on the rows of `hidden-entries.json` (the pool crate's proofs under keys 8 and 9 of the
///         test string, each row's token and statement digest asserted first). Accepted per auditor mode (`FULL` with
///         the copy, `NONE` without, `OPTIONAL` both ways) with its records, memo, credit and counters read back from
///         state in both disclosure modes; with the auditor link both columns and both PoKs; ZAP-0062's checks; the
///         credit over another value and a credit under a key that is not the recipient's registered one refused by
///         the credit's Σ. UNAUDITED.
contract PoolWithdrawHiddenTest is PoolHiddenBase {
    uint256 constant R = ZetherPoolTypes.R;
    /// Row 0's whole call (`gasTotalUsed`; `FULL` with the copy, `BUNDLE`, a relayer fee), measured.
    uint256 constant GAS_HIDDEN = 4_124_996;

    string hrows;

    struct HRow {
        address t;
        ZetherPoolTypes.ZetherPoolWithdrawHidden w;
        ZetherPoolTypes.ZetherPoolCredit credit;
        ZetherPoolTypes.ZetherPoolCreditSigma sigma;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    function setUp() public {
        _hiddenScenario();
        hrows = vm.readFile(_path(HIDDENS));
    }

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    function _b(uint256 i, string memory f) internal view returns (bytes32) {
        return vm.parseJsonBytes32(hrows, _k(i, f));
    }

    function _n(uint256 i, string memory f) internal view returns (uint256) {
        return vm.parseJsonUint(hrows, _k(i, f));
    }

    function _pt(uint256 i, string memory f) internal view returns (IZetherToken.G1 memory) {
        return abi.decode(vm.parseJsonBytes(hrows, _k(i, f)), (IZetherToken.G1));
    }

    function _wh(uint256 i) internal view returns (ZetherPoolTypes.ZetherPoolWithdrawHidden memory w) {
        (w.chainUid, w.root, w.aspRoot, w.nullifier, w.changeLeaf) =
        (_b(i, "w.chainUid"), _b(i, "w.root"), _b(i, "w.aspRoot"), _b(i, "w.nullifier"), _b(i, "w.changeLeaf"));
        (w.recipient, w.wMemo, w.relayer) = (_b(i, "w.recipient"), _b(i, "w.wMemo"), _b(i, "w.relayer"));
        (w.fee, w.validUntilBlock) = (uint64(_n(i, "w.fee")), uint64(_n(i, "w.validUntilBlock")));
    }

    function _pok(uint256 i, string memory p) internal view returns (ZetherPoolTypes.ZetherPoolOpeningPok memory k) {
        k.a = _pt(i, string.concat(p, ".pok.a"));
        (k.zV, k.zR0, k.zR1) =
        (_n(i, string.concat(p, ".pok.zV")), _n(i, string.concat(p, ".pok.zR0")), _n(i, string.concat(p, ".pok.zR1")));
    }

    /// Row `i` of `hidden-entries.json`: its token, its name the case's, its `ctx` the library's (ZAP-0061).
    function _hrow(uint256 i) internal view returns (HRow memory r) {
        HCase memory c = _hcase(i);
        r.t = htok[c.tokenIx];
        assertEq(vm.parseJsonAddress(hrows, _k(i, "token")), r.t, "the row's token");
        assertEq(vm.parseJsonString(hrows, _k(i, "name")), c.name, "row order");
        r.w = _wh(i);
        r.credit = ZetherPoolTypes.ZetherPoolCredit(
            _pt(i, "credit.cW"), _pt(i, "credit.dW"), _pt(i, "credit.cWa"), _pt(i, "credit.dWa"), _pt(i, "credit.cCpW")
        );
        ZetherPoolTypes.ZetherPoolCreditSigma memory s;
        (s.a1, s.a2, s.a3, s.a4, s.a5) =
        (_pt(i, "sigma.a1"), _pt(i, "sigma.a2"), _pt(i, "sigma.a3"), _pt(i, "sigma.a4"), _pt(i, "sigma.a5"));
        (s.zW, s.zS, s.zT, s.zR0, s.zR1) =
        (_n(i, "sigma.zW"), _n(i, "sigma.zS"), _n(i, "sigma.zT"), _n(i, "sigma.zR0"), _n(i, "sigma.zR1"));
        s.pok = _pok(i, "sigma");
        r.sigma = s;
        bool on = c.tokenIx == 3;
        if (on) {
            ZetherPoolTypes.ZetherPoolAuditorLink memory l;
            (l.cA, l.dA, l.cCp) = (_pt(i, "link.cA"), _pt(i, "link.dA"), _pt(i, "link.cCp"));
            (l.a1, l.a2, l.a3) = (_pt(i, "link.a1"), _pt(i, "link.a2"), _pt(i, "link.a3"));
            (l.zL, l.zT, l.zR0, l.zR1) = (_n(i, "link.zL"), _n(i, "link.zT"), _n(i, "link.zR0"), _n(i, "link.zR1"));
            l.pok = _pok(i, "link");
            r.link = l;
        }
        r.proof = vm.parseJsonBytes(hrows, _k(i, "proof"));
        (bytes32 sep,) = _separator(r.t);
        assertEq(
            uint256(th.withdrawHiddenCtx(sep, r.w, r.credit, r.delivery, r.link, on)) % R,
            uint256(_b(i, "ctx")),
            "the row's ctx is the library's (ZAP-0061)"
        );
    }

    function _send(HRow memory r) internal {
        IZetherPool(r.t).mtxPoolWithdrawHidden(r.w, r.credit, r.sigma, r.delivery, r.link, r.proof);
    }

    function _expect(HRow memory r, bytes memory err) internal {
        vm.expectRevert(err);
        _send(r);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _eq(IZetherToken.G1 memory a, IZetherToken.G1 memory b, string memory m) internal pure {
        assertEq(keccak256(abi.encode(a)), keccak256(abi.encode(b)), m);
    }

    function _shielded(address t) internal view returns (uint256) {
        return NormalZetherToken(t).totalShielded();
    }

    // ------------------------------------------------------------------ accepted (ZAP-0063)

    /// Rows 0 to 3: `FULL` with the copy (`BUNDLE`), `NONE` without (`COMPACT`), `OPTIONAL` with and without. Each: the
    /// record `(3, changeIndex, 0, fee)` with `withdrawMemos[nf] = wMemo`; `R_w` read back (inline or by its pointer)
    /// with `keyEpoch` and the auditor key; `(cW, dW)` into alice's pending (`pendingSeq + 1`); `totalShielded` down by
    /// `fee` only; the relayer paid `fee · scale`; the change leaf inserted.
    function test_acceptedPerAuditorMode() public {
        for (uint256 i; i < 4; ++i) {
            HRow memory r = _hrow(i);
            (uint256 s0, uint256 f0) = (_shielded(r.t), NormalZetherToken(r.t).balanceOf(RELAYER));
            uint64 n0 = IZetherPool(r.t).poolNextIndex();
            IZetherToken.AccountState memory a0 = NormalZetherToken(r.t).accountState(alice.ua);
            if (i == 0) {
                vm.expectEmit(true, true, false, true, r.t);
                emit IZetherPool.PoolWithdrawnHidden(r.w.nullifier, r.w.recipient, r.w.relayer, 5, uint32(n0));
            }
            _send(r);
            ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(r.t).poolNullifier(r.w.nullifier);
            assertEq(n.kind, ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN, "kind 3");
            assertEq(n.changeIndex, n0, "changeIndex");
            assertEq(n.amount, 0, "no public amount");
            assertEq(n.fee, 5, "fee");
            assertEq(n.withdrawMemo, r.w.wMemo, "withdrawMemos[nf] = wMemo");
            assertEq(IZetherPool(r.t).poolLeaves(uint32(n0), 1)[0], r.w.changeLeaf, "the change leaf");
            ZetherPoolTypes.ZetherPoolCreditRecord memory c = IZetherPool(r.t).poolCredit(r.w.nullifier);
            assertEq(abi.encode(c.yRcpt), _aliceKey(), "Y_rcpt the registry's");
            _eq(c.cW, r.credit.cW, "cW");
            _eq(c.dW, r.credit.dW, "dW");
            _eq(c.cWa, r.credit.cWa, "cWa");
            _eq(c.dWa, r.credit.dWa, "dWa");
            assertEq(c.keyEpoch, 0, "keyEpoch, the token's auditorEpoch");
            assertEq(c.auditorKey, NormalZetherToken(r.t).auditorKey(), "that epoch's auditor key");
            IZetherToken.AccountState memory a1 = NormalZetherToken(r.t).accountState(alice.ua);
            assertEq(a1.pendingSeq, a0.pendingSeq + 1, "pendingSeq + 1");
            assertEq(a1.pendingC, ver.g1Add(a0.pendingC, abi.encode(r.credit.cW)), "pending += cW");
            assertEq(a1.pendingD, ver.g1Add(a0.pendingD, abi.encode(r.credit.dW)), "pending += dW");
            assertEq(_shielded(r.t), s0 - 5, "totalShielded down by fee only");
            assertEq(NormalZetherToken(r.t).balanceOf(RELAYER) - f0, 5 * SCALE, "the relayer's fee");
        }
        ZetherPoolTypes.ZetherPoolCreditRecord memory none = IZetherPool(htok[0]).poolCredit(bytes32(uint256(1)));
        assertEq(none.keyEpoch, 0, "no record for an unspent nf");
        _eq(none.cW, IZetherToken.G1(0, 0, 0, 0), "no record for an unspent nf");
    }

    /// Row 4: the auditor link on (circuit 9): the proof takes `cCpW` then `link.cCp`, both Σ links and both PoKs hold;
    /// the link record and the credit record (`COMPACT`) read back.
    function test_linkedHiddenWithdraw() public {
        HRow memory r = _hrow(4);
        _send(r);
        ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory a = IZetherPool(r.t).poolAuditorLink(r.w.nullifier);
        _eq(a.cA, r.link.cA, "cA");
        _eq(a.cCp, r.link.cCp, "cCp");
        _eq(IZetherPool(r.t).poolCredit(r.w.nullifier).cWa, r.credit.cWa, "cWa");
        assertEq(IZetherPool(r.t).poolNullifier(r.w.nullifier).kind, 3, "spent");
    }

    /// Row 4 with each PoK broken in turn: the credit's (`cCpW`, role 2) and the link's (`link.cCp`, role 3).
    function test_linkedBothPoks() public {
        HRow memory r = _hrow(4);
        r.sigma.pok.zV = addmod(r.sigma.pok.zV, 1, R);
        _expect(r, _sel(IZetherPool.BadOpeningPok.selector));
        r = _hrow(4);
        r.link.pok.zV = addmod(r.link.pok.zV, 1, R);
        _expect(r, _sel(IZetherPool.BadOpeningPok.selector));
    }

    /// Row 0's whole call, measured (new pin).
    function test_gasPin() public {
        HRow memory r = _hrow(0);
        _send(r);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolWithdrawHidden transaction gas (row 0)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_HIDDEN, "hidden withdraw gas pin");
    }

    // ------------------------------------------------------------------ the credit's Σ (ZAP-0062 (9))

    /// `cp_value_mismatch_credit`: the credit encrypts another value than `cCpW` commits (the proof and the PoK hold):
    /// `BadCreditSigma` alone, the reference verifier's refusal too.
    function test_valueMismatch_BadCreditSigma() public {
        HRow memory r = _hrow(5);
        assertEq(vm.parseJsonString(hrows, _k(5, "refusedBy")), "BadCreditSigma", "the reference verifier's refusal");
        _expect(r, _sel(IZetherPool.BadCreditSigma.selector));
    }

    /// ZAP-0062 (2): `Y_rcpt` is the registry's `keyOf(recipient)`, never another key: row 6's credit is made under the
    /// token's auditor key for alice (the reference verifier refuses it before any proof): `BadCreditSigma`.
    function test_recipientKeyFromRegistry() public {
        HRow memory r = _hrow(6);
        assertEq(
            vm.parseJsonString(hrows, _k(6, "refusedBy")),
            'Input("recipient: not the UA of Y_rcpt")',
            "the reference verifier's refusal"
        );
        _expect(r, _sel(IZetherPool.BadCreditSigma.selector));
    }

    /// ZAP-0067: the credit's opening PoK of `cCpW` (`pok.zV + 1`): `BadOpeningPok`.
    function test_creditPok_BadOpeningPok() public {
        HRow memory r = _hrow(0);
        r.sigma.pok.zV = addmod(r.sigma.pok.zV, 1, R);
        _expect(r, _sel(IZetherPool.BadOpeningPok.selector));
    }

    // ------------------------------------------------------------------ ZAP-0062 (7)

    /// The auditor copy by the token's `auditorMode`: `FULL` without it, `NONE` with it, `OPTIONAL` with one half
    /// (either half): `PoolAuditorCopy`, before the verify.
    function test_auditorCopyRules() public {
        HRow memory r = _hrow(0);
        IZetherToken.G1 memory o;
        (r.credit.cWa, r.credit.dWa) = (o, o);
        _expect(r, _sel(IZetherPool.PoolAuditorCopy.selector));
        HRow memory full = _hrow(0);
        r = _hrow(1);
        (r.credit.cWa, r.credit.dWa) = (full.credit.cWa, full.credit.dWa);
        _expect(r, _sel(IZetherPool.PoolAuditorCopy.selector));
        r = _hrow(2);
        r.credit.dWa = o;
        _expect(r, _sel(IZetherPool.PoolAuditorCopy.selector));
        r = _hrow(2);
        r.credit.cWa = o;
        _expect(r, _sel(IZetherPool.PoolAuditorCopy.selector));
    }

    /// `dW = O` or `cCpW = O`: `BadCredit`, before the verify.
    function test_dWAndCcpWNotIdentity() public {
        IZetherToken.G1 memory o;
        HRow memory r = _hrow(0);
        r.credit.dW = o;
        _expect(r, _sel(IZetherPool.BadCredit.selector));
        r = _hrow(0);
        r.credit.cCpW = o;
        _expect(r, _sel(IZetherPool.BadCredit.selector));
    }

    // ------------------------------------------------------------------ ZAP-0062 (1) to (6)

    /// Each check on row 0, one change at a time, in ZAP-0062's order; the row itself is accepted after them and
    /// refused once spent.
    function test_checksInOrder() public {
        HRow memory r = _hrow(0);
        (, bytes32 uid) = _separator(r.t);
        r.w.chainUid = FOREIGN;
        _expect(r, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, FOREIGN));
        r = _hrow(0);
        vm.roll(VUB + 1);
        _expect(r, abi.encodeWithSelector(IZetherPool.Expired.selector, VUB));
        vm.roll(1);
        r.w.recipient = MetaTxLib.pad(RCPT);
        _expect(
            r, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.UA.wrap(r.w.recipient))
        );
        r = _hrow(0);
        r.w.relayer = 0;
        _expect(r, _sel(IZetherPool.FeeWithoutRelayer.selector));
        r.w.relayer = MetaTxLib.pad(r.t);
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
        r.w.relayer = MetaTxLib.pad(MetaTxLib.SHIELD_POOL);
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
        r = _hrow(0);
        r.w.wMemo = bytes32(R);
        _expect(r, _sel(IZetherPool.NotAField.selector));
        r = _hrow(0);
        r.w.root = bytes32(uint256(0x1234));
        _expect(r, _sel(IZetherPool.UnknownRoot.selector));
        r = _hrow(0);
        r.w.aspRoot = bytes32(uint256(1));
        _expect(r, _sel(IZetherPool.AspRootForbidden.selector));
        r = _hrow(0);
        r.delivery.kemScheme = 1;
        _expect(r, _sel(IZetherPool.DeliveryForbidden.selector));
        r = _hrow(0);
        r.link.zL = 1;
        _expect(r, _sel(IZetherPool.AuditorLinkForbidden.selector));
        r = _hrow(4);
        ZetherPoolTypes.ZetherPoolAuditorLink memory none;
        r.link = none;
        _expect(r, _sel(IZetherPool.AuditorLinkRequired.selector));
        r = _hrow(0);
        _send(r);
        _expect(r, _sel(IZetherPool.NullifierSpent.selector));
    }
}
