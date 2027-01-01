// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasOf, poolGasRow, poolGasRowInUse, poolStandIns} from "../../gas/SdkGasConfZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PoolWithdrawBase} from "./harness/PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 19 (anonymity contract spec §5.3, ZAP-0019 to ZAP-0021, ZAP-0008, ZAP-0047, ZAP-0069): the
///         withdraw of a public amount under `associationMode = ALL`, the auditor link off, on the rows of
///         `withdraw-entries.json` (the pool crate's proofs under keys 0 and 4 of the test string, each row's token and
///         statement digest asserted first). Both legs accepted, read back from state; the change leaf (a zero change
///         too); a zero-value withdraw; each check of ZAP-0020 in its order with a two-fault row per neighbouring pair;
///         the root scan and the nullifier read before any verify; the payee vectors; the alias nullifier; any sender,
///         no signature; kinds 10 / 11's hooks; the delivery under `CREATOR`; the root window. UNAUDITED.
contract PoolWithdrawTest is PoolWithdrawBase {
    /// Row 0's whole call (`gasTotalUsed`; `PUBLIC`, a relayer fee, under `ALL`), measured. §10's estimate beside it:
    /// ≈ 3.26 M regular + ≈ 0.30 M state ≈ 3.56 M.
    /// ABS-0001 to ABS-0012 (the token's dispatch and auditor checks with the auditor list): 3,352,806 -> 3,352,828.
    /// The role-holder level's entries in the token's dispatch (CTR-GOV-0038): 3,352,828 -> 3,352,806.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the SDK's row moved then and this one left behind: 3,353,086 -> 3,353,108.
    uint256 constant GAS_WITHDRAW = 3_353_108;
    /// a refused withdraw's whole call before the verify, measured (the calldata alone is ≈ 3.4 KB)
    uint256 constant CHEAP = 200_000;
    uint256 constant R = ZetherPoolTypes.R;
    /// `ZetherPoolStore.Layout`'s word of the four counters (`nextIndex`, `rootCount`, `spendCount`, `deliveryCount`)
    /// and of the `spends` mapping
    uint256 constant COUNTERS = 5;
    uint256 constant SPENDS = 71;

    string rows;

    struct Row {
        Case c;
        address t;
        ZetherPoolTypes.ZetherPoolWithdraw w;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    function setUp() public {
        _scenario();
        rows = vm.readFile(_path(WITHDRAWS));
    }

    // ------------------------------------------------------------------ the rows

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    function _b(uint256 i, string memory f) internal view returns (bytes32) {
        return vm.parseJsonBytes32(rows, _k(i, f));
    }

    function _n(uint256 i, string memory f) internal view returns (uint256) {
        return vm.parseJsonUint(rows, _k(i, f));
    }

    /// Row `i` of `withdraw-entries.json`: its token this scenario's, its fields the case's, its `ctx` the library's.
    function _row(uint256 i) internal view returns (Row memory r) {
        r.c = _case(i);
        r.t = wtok[r.c.tokenIx];
        assertEq(vm.parseJsonAddress(rows, _k(i, "token")), r.t, "the row's token is this scenario's");
        assertEq(vm.parseJsonString(rows, _k(i, "name")), r.c.name, "row order");
        ZetherPoolTypes.ZetherPoolWithdraw memory w;
        (w.chainUid, w.root, w.aspRoot, w.nullifier, w.changeLeaf) =
        (_b(i, "w.chainUid"), _b(i, "w.root"), _b(i, "w.aspRoot"), _b(i, "w.nullifier"), _b(i, "w.changeLeaf"));
        (w.leg, w.recipient, w.amount) = (uint8(_n(i, "w.leg")), _b(i, "w.recipient"), uint64(_n(i, "w.amount")));
        (w.relayer, w.fee, w.validUntilBlock) =
        (_b(i, "w.relayer"), uint64(_n(i, "w.fee")), uint64(_n(i, "w.validUntilBlock")));
        assertEq(w.leg, r.c.leg);
        assertEq(w.recipient, r.c.recipient);
        assertEq(w.amount, r.c.amount);
        assertEq(w.relayer, r.c.relayer);
        assertEq(w.fee, r.c.fee);
        assertEq(w.validUntilBlock, VUB);
        r.w = w;
        r.delivery = _delivery(r.c.delivery);
        r.proof = vm.parseJsonBytes(rows, _k(i, "proof"));
        if (!r.c.foreign) assertEq(_ctxOf(r), uint256(_b(i, "ctx")), "the row's ctx is the library's (ZAP-0019)");
    }

    /// `ctx` of `r` as it stands, by the library's own typed builder (the link off).
    function _ctxOf(Row memory r) internal view returns (uint256) {
        (bytes32 sep,) = _separator(r.t);
        return uint256(th.withdrawCtx(sep, r.w, r.delivery, r.link, false)) % R;
    }

    function _send(Row memory r) internal {
        IZetherPool(r.t).mtxPoolWithdraw(r.w, r.delivery, r.link, r.proof);
    }

    function _expect(Row memory r, bytes memory err) internal {
        vm.expectRevert(err);
        _send(r);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _shielded(address t) internal view returns (uint256) {
        return NormalZetherToken(t).totalShielded();
    }

    function _bal(address t, address a) internal view returns (uint256) {
        return NormalZetherToken(t).balanceOf(a);
    }

    function _counters(address t) internal view returns (uint64 nextIndex, uint64 rootCount, uint64 spendCount) {
        uint256 x = uint256(vm.load(t, bytes32(uint256(ZetherPoolStore.SLOT) + COUNTERS)));
        (nextIndex, rootCount, spendCount) = (uint64(x), uint64(x >> 64), uint64(x >> 128));
    }

    function _spend(address t, uint256 i) internal view returns (bytes32) {
        return vm.load(t, keccak256(abi.encode(i, uint256(ZetherPoolStore.SLOT) + SPENDS)));
    }

    /// The record of `nf` read back: `(kind, changeIndex, amount, fee)`.
    function _record(address t, bytes32 nf, uint8 kind, uint32 ci, uint64 amount, uint64 fee) internal view {
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(t).poolNullifier(nf);
        assertEq(n.kind, kind, "kind");
        assertEq(n.changeIndex, ci, "changeIndex");
        assertEq(n.amount, amount, "amount");
        assertEq(n.fee, fee, "fee");
        assertEq(n.withdrawMemo, 0, "memo");
    }

    /// An unspent nullifier below `r` and a known root (the latest), for the checks that never reach the verify.
    function _fresh(address t) internal view returns (Row memory r) {
        r.t = t;
        (bytes32[30] memory ring, uint64 n) = IZetherPool(t).poolRoots();
        (, bytes32 uid) = _separator(t);
        r.w = ZetherPoolTypes.ZetherPoolWithdraw(
            uid,
            ring[(n - 1) % 30],
            0,
            bytes32(uint256(0x5eed)),
            bytes32(uint256(0xc4a9)),
            ZetherPoolTypes.LEG_PUBLIC,
            MetaTxLib.pad(RCPT),
            1,
            MetaTxLib.pad(RELAYER),
            1,
            VUB
        );
        r.proof = new bytes(1984);
    }

    // ------------------------------------------------------------------ the accepted withdraw (ZAP-0021)

    /// Rows 0 and 1: `PUBLIC` moves `amount · scale` out of `SHIELD_POOL` to the recipient and lowers `totalShielded` by
    /// `amount + fee`; `ZETHER` adds `[amount]G` to the recipient's pending (`pendingSeq + 1`) and lowers it by `fee`
    /// only; the relayer paid `fee · scale` on both; the records, the spend log and the change leaf read back.
    function test_bothLegsAccepted() public {
        Row memory r = _row(0);
        (uint256 s0, uint256 p0) = (_shielded(r.t), _bal(r.t, MetaTxLib.SHIELD_POOL));
        vm.expectEmit(true, true, false, true, r.t);
        emit IZetherPool.PoolWithdrawn(r.w.nullifier, 1, r.w.recipient, 600, r.w.relayer, 5, 4);
        _send(r);
        assertEq(_shielded(r.t), s0 - 605, "PUBLIC: totalShielded down by amount + fee");
        assertEq(_bal(r.t, MetaTxLib.SHIELD_POOL), p0 - 605 * SCALE, "SHIELD_POOL");
        assertEq(_bal(r.t, RCPT), 600 * SCALE, "recipient");
        assertEq(_bal(r.t, RELAYER), 5 * SCALE, "relayer");
        _record(r.t, r.w.nullifier, 1, 4, 600, 5);
        (uint64 next,, uint64 spends) = _counters(r.t);
        assertEq(next, 5);
        assertEq(spends, 1);
        assertEq(_spend(r.t, 0), r.w.nullifier);
        assertEq(IZetherPool(r.t).poolLeaves(4, 1)[0], r.w.changeLeaf, "the change leaf");

        Row memory z = _row(1);
        IZetherToken.AccountState memory a0 = NormalZetherToken(z.t).accountState(alice.ua);
        s0 = _shielded(z.t);
        _send(z);
        IZetherToken.AccountState memory a1 = NormalZetherToken(z.t).accountState(alice.ua);
        assertEq(_shielded(z.t), s0 - 5, "ZETHER: totalShielded down by fee only");
        assertEq(a1.pendingSeq, a0.pendingSeq + 1, "pendingSeq + 1");
        assertEq(NormalZetherToken(z.t).creditAt(alice.ua, a1.pendingSeq), z.w.nullifier, "the credit's nullifier");
        _noShield(z.t, alice.ua, a1.pendingSeq);
        assertEq(NormalZetherToken(z.t).creditAt(ZetherTypes.UA.wrap(r.w.recipient), 1), 0, "PUBLIC: no word");
        assertEq(a1.pendingC, ver.g1MulBase(300), "pending += [amount]G (alice's was empty)");
        assertEq(_bal(z.t, RELAYER), 10 * SCALE, "relayer, twice");
        assertEq(_bal(z.t, RCPT), 600 * SCALE, "no public unit for the ZETHER leg");
        _record(z.t, z.w.nullifier, 1, 5, 300, 5);
        (next,, spends) = _counters(z.t);
        assertEq(next, 6);
        assertEq(spends, 2);
        assertEq(_spend(z.t, 1), z.w.nullifier);
    }

    /// Row 2: the whole value out; its change leaf (value 0) is inserted like any other (ZAP-0021).
    function test_zeroChangeInserted() public {
        Row memory r = _row(2);
        (uint64 n0, uint64 rc0,) = _counters(r.t);
        _send(r);
        (uint64 n1, uint64 rc1,) = _counters(r.t);
        assertEq(n1, n0 + 1, "one leaf");
        assertEq(rc1, rc0 + 1, "one root");
        assertEq(IZetherPool(r.t).poolLeaves(uint32(n0), 1)[0], r.w.changeLeaf, "the zero change's leaf");
        (bytes32[30] memory ring,) = IZetherPool(r.t).poolRoots();
        assertTrue(ring[rc0 % 30] != 0, "its root pushed");
        _record(r.t, r.w.nullifier, 1, uint32(n0), 995, 5);
    }

    /// Row 3: `amount = fee = 0`, no relayer: accepted, nothing moves, the note refreshed.
    function test_zeroValueWithdraw() public {
        Row memory r = _row(3);
        (uint256 s0, uint256 p0) = (_shielded(r.t), _bal(r.t, MetaTxLib.SHIELD_POOL));
        _send(r);
        assertEq(_shielded(r.t), s0);
        assertEq(_bal(r.t, MetaTxLib.SHIELD_POOL), p0);
        assertEq(_bal(r.t, RCPT), 0);
        _record(r.t, r.w.nullifier, 1, 4, 0, 0);
    }

    /// Row 5: under `CREATOR` the delivery of the change is accepted and stored for the change's position.
    function test_creatorDeliveryStored() public {
        Row memory r = _row(5);
        uint64 n0 = IZetherPool(r.t).poolDeliveryCount();
        _send(r);
        assertEq(IZetherPool(r.t).poolDeliveryCount(), n0 + 1);
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory d = IZetherPool(r.t).poolDeliveries(uint32(n0), 1);
        assertEq(d[0].leafIndex, 1, "the change's position");
        assertEq(keccak256(abi.encode(d[0].delivery)), keccak256(abi.encode(r.delivery)), "the delivery read back");
    }

    /// Any sender: `relayer` names the fee's payee only (ruling 5).
    function test_relayerDoesNotBindSender() public {
        Row memory r = _row(0);
        vm.prank(address(0xD00D), address(0xD00D));
        _send(r);
        assertEq(_bal(r.t, RELAYER), 5 * SCALE, "the named relayer is paid, not the sender");
        assertEq(_bal(r.t, address(0xD00D)), 0);
    }

    /// No signature: the entry takes none (its selector has no `UASig`), and a sender no registry knows is accepted.
    function test_noSignatureNeeded() public {
        assertEq(IZetherPool.mtxPoolWithdraw.selector, bytes4(0xf69aeb82), "the unsigned shape");
        Row memory r = _row(1);
        address anon = vm.addr(0xA11);
        assertEq(reg.kindOf(bytes32(uint256(uint160(anon)))), 0, "unregistered");
        vm.prank(anon, anon);
        _send(r);
        _record(r.t, r.w.nullifier, 1, 4, 300, 5);
    }

    /// The kind of `test_p_twoCallsAfterAForwardedEntry`: after the entry reverted, then after it returned, a second
    /// state-writing call into the token in the same transaction is not refused by the guard.
    function test_twoCallsAfterTheEntry() public {
        Row memory r = _row(0);
        Row memory bad = _row(0);
        bad.w.nullifier = bytes32(R);
        _expect(bad, _sel(IZetherPool.NotAField.selector));
        _send(r);
        _fund(NormalZetherToken(r.t), alice, 1);
    }

    /// zether-pool L2 Task 32 (ZAP-0080's withdraw rows): regular and state apart (`poolGasRow`), each from setUp's
    /// state: the `PUBLIC` leg (row 0, `circuitId` 0), the `ZETHER` leg's first credit (row 1) and the `CREATOR` in-pool
    /// transfer with a delivery (row 5, `circuitId` 4). Row 0 pays a native address: what a derived UA is more, the dearer payee, is
    /// measured beside it (`_toUA`).
    function test_sdkGas_withdraw() public {
        uint256 s = vm.snapshotState();
        uint256[2] memory more = _toUA();
        Row memory r = _row(0);
        _send(r);
        poolGasRowInUse("zether_mtxPoolWithdraw_fresh_public", _data(r), more);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolWithdraw_fresh_zether_first_credit", 1);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolWithdraw_fresh_creator_delivery", 5);
    }

    function _gasRow(string memory key, uint256 i) internal {
        Row memory r = _row(i);
        _send(r);
        poolGasRow(key, _data(r));
    }

    function _data(Row memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(IZetherPool.mtxPoolWithdraw, (r.w, r.delivery, r.link, r.proof));
    }

    /// Row 0 paid to a derived UA holding nothing on a ledger whose pool holds nothing, less row 0 as it is, both under stand-ins: its
    /// ledger entry and the pool's first credit where a native address has one.
    function _toUA() internal returns (uint256[2] memory more) {
        uint256 s = vm.snapshotState();
        uint256[2][2] memory g;
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(0);
            if (i == 1) r.w.recipient = ZetherTypes.UA.unwrap(alice.ua);
            assertEq(NormalZetherToken(r.t).balanceOf(MetaTxLib.UA_POOL), 0, "the ledger's pool");
            poolStandIns(_set(SET_OK));
            _send(r);
            (g[i][0], g[i][1]) = poolGasOf(_data(r));
            vm.clearMockedCalls();
            vm.revertToState(s);
        }
        more = [g[1][0] - g[0][0], g[1][1] - g[0][1]];
    }

    function test_gasPin() public {
        Row memory r = _row(0);
        _send(r);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolWithdraw transaction gas (row 0)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_WITHDRAW, "withdraw gas pin");
    }

    // ------------------------------------------------------------------ the nullifier, the chain word, the window

    /// ZAP-0008: a spent nullifier is refused (`NullifierSpent`), and its alias `nf + r` is not a field element
    /// (`NotAField`, before any read).
    function test_aliasNullifierCannotDoubleSpend() public {
        Row memory r = _row(0);
        _send(r);
        _expect(r, _sel(IZetherPool.NullifierSpent.selector));
        r.w.nullifier = bytes32(uint256(r.w.nullifier) + R);
        _expect(r, _sel(IZetherPool.NotAField.selector));
    }

    /// Row 4, proved under another chain word: as sent `IAdmin.ChainUidMismatch(token's, sent)`; with the token's word
    /// the proof is refused (`BadProof`); row 0 accepted (the control).
    function test_foreignChainUid() public {
        Row memory r = _row(4);
        (, bytes32 uid) = _separator(r.t);
        assertEq(r.w.chainUid, FOREIGN);
        _expect(r, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, FOREIGN));
        r.w.chainUid = uid;
        _expect(r, _sel(IZetherPoolVerifier.BadProof.selector));
        _send(_row(0));
    }

    /// ZAP-0007: the row's root with 29 newer roots pushed is accepted; after the 30th it is `UnknownRoot`.
    function test_rootWindow() public {
        Row memory r = _row(0);
        for (uint256 i; i < 29; ++i) {
            _deposit(r.t, 0x1000 + i);
        }
        uint256 snap = vm.snapshotState();
        _send(r);
        vm.revertToState(snap);
        _deposit(r.t, 0x2000);
        _expect(r, _sel(IZetherPool.UnknownRoot.selector));
    }

    /// The root scan and the nullifier read revert before any precompile call: a stale root and a spent nullifier cost
    /// no verify.
    function test_staleRootCostsNoVerify() public {
        Row memory r = _row(0);
        r.w.root = bytes32(uint256(r.w.root) ^ 1);
        _cheap(r, _sel(IZetherPool.UnknownRoot.selector));
        r = _row(0);
        _send(r);
        _cheap(r, _sel(IZetherPool.NullifierSpent.selector));
    }

    function _cheap(Row memory r, bytes memory err) internal {
        vm.expectRevert(err);
        _send(r);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("stale withdraw revert gas", used);
        assertLt(used, CHEAP, "no verify ran");
    }

    // ------------------------------------------------------------------ the payees (ZAP-0020 (2))

    /// Recipient or relayer `SHIELD_POOL`, `UA_POOL` or the token: `PoolPayee`, `totalShielded` unchanged (spec review
    /// A-3, B-7); a zero recipient too.
    function test_payeeVectors() public {
        Row memory r = _row(0);
        uint256 s0 = _shielded(r.t);
        bytes32[3] memory bad =
            [MetaTxLib.pad(MetaTxLib.SHIELD_POOL), MetaTxLib.pad(MetaTxLib.UA_POOL), MetaTxLib.pad(r.t)];
        for (uint256 i; i < 3; ++i) {
            Row memory x = _row(0);
            x.w.recipient = bad[i];
            _expect(x, _sel(IZetherPool.PoolPayee.selector));
            x = _row(0);
            x.w.relayer = bad[i];
            _expect(x, _sel(IZetherPool.PoolPayee.selector));
        }
        r.w.recipient = 0;
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
        assertEq(_shielded(r.t), s0, "totalShielded unchanged");
    }

    // ------------------------------------------------------------------ ZAP-0020, check by check (two faults per row)

    /// (1) the pool off: `PoolDisabled`, before the chain word.
    function test_check1_PoolDisabled() public {
        address off = factory.createToken(
            IOpenFactory.TokenKind(2), _release(2, SET_NONE), abi.encode(_pcfg(2, false, _zp(0))), bytes32(++saltN)
        );
        Row memory r = _row(0);
        r.t = off;
        r.w.chainUid = FOREIGN;
        _expect(r, _sel(IZetherPool.PoolDisabled.selector));
    }

    /// (1) `IAdmin.ChainUidMismatch(expected, got)`, before the expiry.
    function test_check1_ChainUidMismatch() public {
        Row memory r = _row(0);
        (, bytes32 uid) = _separator(r.t);
        r.w.chainUid = FOREIGN;
        r.w.validUntilBlock = 0;
        _expect(r, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, uid, FOREIGN));
    }

    /// (1) `Expired`, before `PAUSE` (kinds 10 / 11).
    function test_check1_Expired() public {
        Row memory r = _row(6);
        _pause(r.t);
        r.w.validUntilBlock = 0;
        _expect(r, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(0)));
    }

    function _pause(address t) internal returns (uint64 until) {
        until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(bytes32(uint256(0x5EF)), until, EnvKit.codeUidOf(t));
    }

    /// (1) `PAUSE` on kinds 10 / 11, before the leg.
    function test_check1_Pause() public {
        for (uint8 k = 10; k <= 11; ++k) {
            Row memory r = _fresh(k == 10 ? wtok[2] : _wtoken(11, false));
            uint64 until = _pause(r.t);
            r.w.leg = 3;
            _expect(r, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        }
    }

    /// (2) `PoolLeg` (0 and 3), before the recipient.
    function test_check2_PoolLeg() public {
        Row memory r = _row(0);
        r.w.recipient = 0;
        r.w.leg = 0;
        _expect(r, _sel(IZetherPool.PoolLeg.selector));
        r.w.leg = 3;
        _expect(r, _sel(IZetherPool.PoolLeg.selector));
    }

    /// (2) a zero recipient `PoolPayee`, before the fee rule.
    function test_check2_PoolPayee_zeroRecipient() public {
        Row memory r = _row(0);
        (r.w.recipient, r.w.relayer) = (0, 0);
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
    }

    /// (2) a `PUBLIC` recipient under `mtxUnshield`'s rule: an unregistered derived id refused with that rule's error.
    function test_check2_PublicRecipientRule() public {
        Row memory r = _row(0);
        bytes32 derived = bytes32(uint256(0xD0) << 248 | 0x1234);
        r.w.recipient = derived;
        r.w.relayer = 0;
        _expect(r, abi.encodeWithSelector(IUALedger.UANotRegistered.selector, derived));
    }

    /// (2) a `ZETHER` recipient a registered Zether UA (`AccountNotRegistered`), before the token check on the relayer.
    function test_check2_ZetherRecipientRegistered() public {
        Row memory r = _row(1);
        r.w.recipient = MetaTxLib.pad(RCPT);
        r.w.relayer = MetaTxLib.pad(r.t);
        _expect(
            r,
            abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.UA.wrap(MetaTxLib.pad(RCPT)))
        );
    }

    /// (2) the token as recipient `PoolPayee`, before `FeeWithoutRelayer`.
    function test_check2_TokenRecipient_beforeFeeRule() public {
        Row memory r = _row(0);
        (r.w.recipient, r.w.relayer) = (MetaTxLib.pad(r.t), 0);
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
    }

    /// (2) `FeeWithoutRelayer`, before the field checks.
    function test_check2_FeeWithoutRelayer() public {
        Row memory r = _row(0);
        r.w.relayer = 0;
        r.w.nullifier = bytes32(R);
        _expect(r, _sel(IZetherPool.FeeWithoutRelayer.selector));
    }

    /// (2) a relayer under the `PUBLIC` recipient's rule: a pool id `PoolPayee`, an unregistered derived id that rule's
    /// error; both before the field checks.
    function test_check2_RelayerRule() public {
        Row memory r = _row(0);
        r.w.nullifier = bytes32(R);
        r.w.relayer = MetaTxLib.pad(MetaTxLib.UA_POOL);
        _expect(r, _sel(IZetherPool.PoolPayee.selector));
        bytes32 derived = bytes32(uint256(0xD0) << 248 | 0x4321);
        r.w.relayer = derived;
        _expect(r, abi.encodeWithSelector(IUALedger.UANotRegistered.selector, derived));
    }

    /// (3) `NotAField` on the nullifier and on the change leaf, before `TreeFull`.
    function test_check3_NotAField() public {
        Row memory r = _row(0);
        _treeFull(r.t);
        r.w.nullifier = bytes32(R);
        _expect(r, _sel(IZetherPool.NotAField.selector));
        r = _row(0);
        r.w.changeLeaf = bytes32(R + 1);
        _expect(r, _sel(IZetherPool.NotAField.selector));
    }

    /// PFS-0007: the nullifier 0, also before `TreeFull`.
    function test_nullifierZero_refused() public {
        Row memory r = _row(0);
        _treeFull(r.t);
        r.w.nullifier = 0;
        _expect(r, _sel(IZetherPool.NullifierZero.selector));
    }

    /// `nextIndex = 2^32` (ZAP-0069), the rest of the counters word kept.
    function _treeFull(address t) internal {
        bytes32 at = bytes32(uint256(ZetherPoolStore.SLOT) + COUNTERS);
        uint256 x = uint256(vm.load(t, at));
        vm.store(t, at, bytes32((x & ~uint256(type(uint64).max)) | (uint256(1) << 32)));
    }

    /// (3) `TreeFull` (ZAP-0069: no slot for the change), before the root.
    function test_check3_TreeFull() public {
        Row memory r = _row(0);
        _treeFull(r.t);
        r.w.root = bytes32(uint256(0xBAD));
        _expect(r, _sel(IZetherPool.TreeFull.selector));
    }

    /// (4) `UnknownRoot`, before the `aspRoot` rule; a slot never written is never known (`root = 0`).
    function test_check4_UnknownRoot() public {
        Row memory r = _row(0);
        r.w.root = bytes32(uint256(0xBAD));
        r.w.aspRoot = bytes32(uint256(1));
        _expect(r, _sel(IZetherPool.UnknownRoot.selector));
        r.w.root = 0;
        _expect(r, _sel(IZetherPool.UnknownRoot.selector));
    }

    /// (4) under `ALL` a non-zero `aspRoot` `AspRootForbidden`, before the nullifier.
    function test_check4_AspRootForbidden() public {
        Row memory r = _row(0);
        _send(r);
        r.w.aspRoot = bytes32(uint256(1));
        _expect(r, _sel(IZetherPool.AspRootForbidden.selector));
    }

    /// (4) under `NAMED_ASP` (no root posted: a slot never written) and `CHAIN_DERIVED` (`aspRoot = 0` not in the
    /// window) `UnknownAspRoot`.
    function test_check4_UnknownAspRoot() public {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.associationMode, z.aspUA) = (2, ZetherTypes.UA.unwrap(alice.ua));
        Row memory r = _fresh(_wtokenWith(2, z));
        _expect(r, _sel(IZetherPool.UnknownAspRoot.selector));
        z = _zp(1);
        (z.associationMode, z.ragequitMode) = (1, 1);
        r = _fresh(_wtokenWith(10, z));
        _expect(r, _sel(IZetherPool.UnknownAspRoot.selector));
    }

    /// (5) `NullifierSpent`, before the delivery rule.
    function test_check5_NullifierSpent() public {
        Row memory r = _row(0);
        _send(r);
        r.delivery = _delivery(true);
        _expect(r, _sel(IZetherPool.NullifierSpent.selector));
    }

    /// (6) a delivery under `LINEAGE` `DeliveryForbidden`, before the link.
    function test_check6_DeliveryForbidden() public {
        Row memory r = _row(0);
        r.delivery = _delivery(true);
        r.delivery.creatorMemo = "";
        r.link.zL = 1;
        _expect(r, _sel(IZetherPool.DeliveryForbidden.selector));
    }

    /// (6) under `CREATOR` a malformed delivery `DeliveryMalformed`, before the link.
    function test_check6_DeliveryMalformed() public {
        Row memory r = _row(5);
        r.delivery.creatorMemo = "";
        r.link.zL = 1;
        _expect(r, _sel(IZetherPool.DeliveryMalformed.selector));
    }

    /// (6) any non-zero word of the link `AuditorLinkForbidden` (Task 19 refuses every link), before the hooks.
    function test_check6_AuditorLinkForbidden() public {
        Row memory r = _row(6);
        _deny(r.t, r.w.recipient);
        r.link.pok.zR1 = 1;
        _expect(r, _sel(IZetherPool.AuditorLinkForbidden.selector));
        r.link.pok.zR1 = 0;
        r.link.cA.x0 = bytes32(uint256(1));
        _expect(r, _sel(IZetherPool.AuditorLinkForbidden.selector));
    }

    function _deny(address t, bytes32 a) internal {
        bytes32[] memory l = new bytes32[](1);
        l[0] = a;
        vm.prank(issuer);
        IRegulatedToken(t).setDenied(l, true, EnvKit.codeUidOf(t));
    }

    function _freeze(address t, bytes32 a) internal {
        vm.prank(issuer);
        IRegulatedToken(t).freeze(a, bytes32(uint256(0x5EF)), 0, EnvKit.codeUidOf(t));
    }

    /// (7) `_regReceiver` on a `PUBLIC` recipient (`Denied`), before the relayer's hook.
    function test_check7_regReceiver() public {
        Row memory r = _row(6);
        _deny(r.t, r.w.recipient);
        _freeze(r.t, r.w.relayer);
        _expect(r, abi.encodeWithSelector(IRegulatedToken.Denied.selector, r.w.recipient));
    }

    /// (8) the proof under `ctx`: one changed field (`fee`) `BadProof`.
    function test_check8_BadProof() public {
        Row memory r = _row(0);
        r.w.fee = 4;
        _expect(r, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    // ------------------------------------------------------------------ kinds 10 / 11 (ZAP-0047)

    /// `_regFeeTo` on a paid relayer: frozen `FeeRecipientFrozen`, denied `Denied`, on 10 and 11, before the verify.
    function test_frozenRelayerRefused() public {
        Row memory r = _row(6);
        _freeze(r.t, r.w.relayer);
        _expect(r, abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, r.w.relayer));
        Row memory x = _fresh(_wtoken(11, false));
        _freeze(x.t, x.w.relayer);
        _expect(x, abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, x.w.relayer));
        x = _fresh(_wtoken(11, false));
        _deny(x.t, x.w.relayer);
        _expect(x, abi.encodeWithSelector(IRegulatedToken.Denied.selector, x.w.relayer));
    }

    /// A frozen `PUBLIC` recipient still credited (a credit is never refused for a freeze).
    function test_reg_frozenRecipientCredited() public {
        Row memory r = _row(6);
        _freeze(r.t, r.w.recipient);
        _send(r);
        assertEq(_bal(r.t, RCPT_REG), 600 * SCALE);
        assertEq(_bal(r.t, RELAYER), 5 * SCALE);
    }

    /// The `ZETHER` leg is unchecked: a denied and frozen recipient credited (CTR-GOV-0017).
    function test_reg_zetherLegUnchecked() public {
        Row memory r = _row(7);
        _deny(r.t, r.w.recipient);
        _freeze(r.t, r.w.recipient);
        uint64 seq = NormalZetherToken(r.t).accountState(alice.ua).pendingSeq;
        _send(r);
        assertEq(NormalZetherToken(r.t).accountState(alice.ua).pendingSeq, seq + 1);
    }

    /// `_regReceiver` on kind 11's `PUBLIC` recipient, before the verify.
    function test_reg_receiverHookKind11() public {
        Row memory r = _fresh(_wtoken(11, false));
        _deny(r.t, r.w.recipient);
        _expect(r, abi.encodeWithSelector(IRegulatedToken.Denied.selector, r.w.recipient));
    }
}
