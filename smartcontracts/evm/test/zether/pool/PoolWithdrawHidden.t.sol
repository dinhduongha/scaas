// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {
    poolAuditorReplaced,
    poolGasOf,
    poolGasRow,
    poolGasRowInUse,
    poolStandIns
} from "../../gas/SdkGasConfZetherPool.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolHiddenBase} from "./harness/PoolHiddenFixture.t.sol";

/// The rows of the hidden withdraw's gas (ZAP-0080), for the two tests below. UNAUDITED.
abstract contract PoolHiddenGasKit is PoolHiddenBase {
    /// Alice's `pendC` and `pendD` on `t` populated as `c` and `d` say (an unpopulated point reads as an untouched
    /// account's).
    function _pendingIs(address t, bool c, bool d) internal view {
        IZetherToken.AccountState memory a = NormalZetherToken(t).accountState(alice.ua);
        IZetherToken.AccountState memory o = NormalZetherToken(t).accountState(ZetherTypes.UA.wrap(bytes32(uint256(1))));
        assertEq(keccak256(a.pendingC) != keccak256(o.pendingC), c, "pendC before the credit");
        assertEq(keccak256(a.pendingD) != keccak256(o.pendingD), d, "pendD before the credit");
    }

    function _gasRow(string memory key, uint256 i) internal {
        HRow memory r = _hrow(i);
        _send(r);
        poolGasRow(key, _data(r));
    }

    function _data(HRow memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(IZetherPool.mtxPoolWithdrawHidden, (r.w, r.credit, r.sigma, r.delivery, r.link, r.proof));
    }

    /// `_gasRow` of a `BUNDLE` credit on a token whose auditor was replaced once: its `keyEpoch` has a slot of its own there. The
    /// rows prove epoch 0, so what the word adds is the difference of the same call with the pool's proof and G1MSM (the credit's
    /// Σ and PoK) answered by stand-ins, at epoch 1 and at epoch 0.
    function _gasRowEpoch(string memory key, uint256 i) internal {
        _gasRowEpoch(key, _hrow(i), 97_920);
    }

    /// `word`: the state gas of the epoch's word, 0 where a `COMPACT` record's pointer shares it.
    function _gasRowEpoch(string memory key, HRow memory r, uint256 word) internal {
        bytes memory cd = _data(r);
        uint256 s = vm.snapshotState();
        poolStandIns(sets[SET_OK]);
        _send(r);
        (uint256 regular, uint256 state) = poolGasOf(cd);
        vm.revertToState(s);
        poolStandIns(sets[SET_OK]);
        poolAuditorReplaced(r.t);
        _send(r);
        (uint256 regular1, uint256 state1) = poolGasOf(cd);
        assertEq(IZetherPool(r.t).poolCredit(r.w.nullifier).keyEpoch, 1, "the credit at epoch 1");
        vm.clearMockedCalls();
        vm.revertToState(s);
        assertEq(state1 - state, word, "the epoch's slot (EIP-8037)");
        _send(r);
        poolGasRowInUse(key, cd, [regular1 - regular, state1 - state]);
    }
}

/// The SDK's rows of the two forms `hidden-entries.json` has no proof of, to an account whose pending is untouched: `BUNDLE` with the
/// auditor link, and `COMPACT` with the auditor copy and without the link (`hidden-gas-entries.json`). UNAUDITED.
contract PoolWithdrawHiddenGasTest is PoolHiddenGasKit {
    function setUp() public {
        _hiddenScenario();
        _rotatedToken();
        _gasTokens();
        hrows = vm.readFile(_path(HGASES));
    }

    function _row(string memory key, uint256 i, uint256 word) private {
        HCase memory c = _hcase(10 + i);
        assertEq(vm.parseJsonString(hrows, _k(i, "name")), c.name, "row order");
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        HRow memory r = _hrowAt(i, _tokenOf(c), _linked(c), none);
        _pendingIs(r.t, false, false);
        _gasRowEpoch(key, r, word);
    }

    function test_sdkGas_withdrawHidden_bundleLink() public {
        _row("zether_mtxPoolWithdrawHidden_fresh_bundle_link", 0, 97_920);
    }

    function test_sdkGas_withdrawHidden_compactCopy() public {
        _row("zether_mtxPoolWithdrawHidden_fresh_compact_copy", 1, 0);
    }
}

/// @notice zether-pool L2 Task 22 (anonymity contract spec ZAP-0061 to ZAP-0063, ZAP-0013's credit record): the
///         hidden-amount withdraw on the rows of `hidden-entries.json` (the pool crate's proofs under keys 8 and 9 of the
///         test string, each row's token and statement digest asserted first). Accepted per auditor mode (`FULL` with
///         the copy, `NONE` without, `OPTIONAL` both ways) with its records, memo, credit and counters read back from
///         state in both disclosure modes; with the auditor link both columns and both PoKs; ZAP-0062's checks; the
///         credit over another value and a credit under a key that is not the recipient's registered one refused by
///         the credit's Σ. UNAUDITED.
contract PoolWithdrawHiddenTest is PoolHiddenGasKit {
    uint256 constant R = ZetherPoolTypes.R;
    /// Row 0's whole call (`gasTotalUsed`; `FULL` with the copy, `BUNDLE`, a relayer fee), measured.
    // 4,123,945 -> 4,123,857 (the registry's dispatch with CTR-UA-0078's views, four reads)
    /// ABS-0001 to ABS-0012 (the token's dispatch and auditor checks with the auditor list): 4,123,857 -> 4,123,922.
    /// The role-holder level's entries in the token's dispatch (CTR-GOV-0038): 4,123,922 -> 4,123,900.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the row left behind then: 4,136,709 -> 4,136,883. The
    /// credit statement's running state in memory, for the via-IR build (`ZetherPoolLib._creditState`): 4,136,883 -> 4,137,579.
    uint256 constant GAS_HIDDEN = 4_137_579;

    function setUp() public {
        _hiddenScenario();
        _rotatedToken();
        _hLoad();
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

    /// Rows 0 to 3 and 7: `FULL` with the copy (`BUNDLE`), `NONE` without (`COMPACT`), `OPTIONAL` with and without, and
    /// without at a replaced auditor key (epoch 1, which the statement names with no copy either). Each: the
    /// record `(3, changeIndex, 0, fee)` with `withdrawMemos[nf] = wMemo`; `R_w` read back (inline or by its pointer)
    /// with `keyEpoch` and the auditor key; `(cW, dW)` into alice's pending (`pendingSeq + 1`); `totalShielded` down by
    /// `fee` only; the relayer paid `fee · scale`; the change leaf inserted.
    function test_acceptedPerAuditorMode() public {
        for (uint256 k; k < 5; ++k) {
            uint256 i = k == 4 ? 7 : k;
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
            assertEq(
                NormalZetherToken(r.t).creditAt(alice.ua, a0.pendingSeq + 1), r.w.nullifier, "the credit's nullifier"
            );
            _noShield(r.t, alice.ua, a0.pendingSeq + 1);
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
            assertEq(c.keyEpoch, i == 7 ? 1 : 0, "keyEpoch, the token's auditorEpoch");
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

    /// ABS-0009: the hidden-amount withdraw (its credit's auditor copy; row 4 with the link too) and the public deposit read no
    /// word of the list or of an assignment.
    function test_listAndAssignments_notRead() public {
        bytes32[] memory uas = new bytes32[](2);
        (uas[0], uas[1]) = (ZetherTypes.UA.unwrap(alice.ua), MetaTxLib.pad(dAddr));
        for (uint256 i; i < 2; ++i) {
            HRow memory r = _hrow(i * 4);
            _assignAll(r.t, uas);
            vm.record();
            _send(r);
            _noListRead(r.t, uas);
            vm.record();
            _deposit(r.t, 0xF00 + i);
            _noListRead(r.t, uas);
        }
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

    /// zether-pool L2 Task 32 (ZAP-0080's hidden-amount withdraw rows): regular and state apart (`poolGasRow`), each
    /// from setUp's state: `ALL` (row 0, `circuitId` 8), COMPACT (row 1) and, COMPACT too, the auditor link (row 4, `circuitId` 9). Row 0's
    /// credit is `BUNDLE`'s, whose epoch word no pointer shares (`_gasRowEpoch`).
    function test_sdkGas_withdrawHidden() public {
        uint256 s = vm.snapshotState();
        _gasRowEpoch("zether_mtxPoolWithdrawHidden_fresh_all", 0);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolWithdrawHidden_fresh_compact", 1);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolWithdrawHidden_fresh_link", 4);
    }

    /// zether-pool L2 Task 32 (ZAP-0048, Codex R2-5): row 2 (H2, `OPTIONAL` with the auditor's copy, which the key does not
    /// name) as a hidden credit to alice's `pending` in three states, each from setUp's state: untouched (a first credit); `pendC` only (after a
    /// public-amount credit, a shield of one unit: the credit makes the `pendD` slots); both points populated (after row
    /// 3's hidden credit). The epoch's word beside each (`_gasRowEpoch`).
    function test_sdkGas_withdrawHiddenPending() public {
        uint256 s = vm.snapshotState();
        _pendingIs(htok[2], false, false);
        _gasRowEpoch("zether_mtxPoolWithdrawHidden_fresh_pending_first", 2);
        vm.revertToState(s);
        vm.prank(dAddr);
        NormalZetherToken(htok[2]).mtxShield(ZetherTypes.UA.unwrap(alice.ua), 1);
        _pendingIs(htok[2], true, false);
        _gasRowEpoch("zether_mtxPoolWithdrawHidden_fresh_pendc_only", 2);
        vm.revertToState(s);
        _send(_hrow(3));
        _pendingIs(htok[2], true, true);
        _gasRowEpoch("zether_mtxPoolWithdrawHidden_fresh_pending_full", 2);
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
        r.w.nullifier = 0;
        _expect(r, _sel(IZetherPool.NullifierZero.selector));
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
