// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasOf, poolGasRow, poolGasRowInUse, poolStandIns} from "../../gas/SdkGasConfZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolRagequitBase} from "./harness/PoolRagequitFixture.t.sol";

/// @notice zether-pool L2 Task 20 (anonymity contract spec §5.4, ZAP-0022, ZAP-0023, ZAP-0046's exit, ZAP-0069): the
///         ragequit on the rows of `ragequit-entries.json` (the pool crate's proofs under keys 16 and 17 of the test
///         string, each row's token, leaf and statement digest asserted first), signed by the label's depositor. Both
///         sources, read back from state; a change note at its spend's `changeIndex`; each check of ZAP-0022 in order with
///         a two-fault row per neighbouring pair; open under `PAUSE`, for a frozen or denied depositor, for an excluded
///         label, at a full tree; the cooperative ragequit; nothing inserted. UNAUDITED.
contract PoolRagequitTest is PoolRagequitBase {
    /// Row 0's whole call (`gasTotalUsed`; public source, kind 2, a native depositor's ECDSA signature), measured. §10's
    /// estimate beside it: verify ≈ 0.49 + payout ≈ 0.05 + spend slot ≈ 0.01 M regular + ≈ 0.2 M state, ≈ 0.9 M with a
    /// Schnorr signature (≈ 0.7 M regular with it).
    /// 673,601 -> 673,579 (the registry's dispatch with CTR-UA-0078's views)
    /// The role-holder level's entries in the token's dispatch (CTR-GOV-0038): 673,579 -> 673,557.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the SDK's row moved then and this one left behind: 673,956 -> 674,042.
    uint256 constant GAS_RAGEQUIT = 674_042;
    uint256 constant R = ZetherPoolTypes.R;
    /// `ZetherPoolStore.Layout`'s word of the four counters and the `deposits` mapping
    uint256 constant COUNTERS = 5;
    uint256 constant DEPOSITS = 72;
    uint256 constant OTHER_KEY = 0xBAD5;

    string rqRows;
    string wdRows;

    struct Rq {
        RqCase c;
        address t;
        bytes32 label;
        uint32 leafIndex;
        uint64 amount;
        bytes32 nullifier;
        uint64 vub;
        bytes proof;
        IUARegistry.UASig auth;
    }

    function setUp() public {
        _scenario();
        rqRows = vm.readFile(_path(RAGEQUITS));
        wdRows = vm.readFile(_path(WITHDRAWS));
    }

    // ------------------------------------------------------------------ the rows

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    /// Row `i` of `ragequit-entries.json`: its token this scenario's, its label the deposit's, its `ctx` the library's;
    /// signed by the native depositor.
    function _row(uint256 i) internal view returns (Rq memory r) {
        r.c = _rq(i);
        r.t = wtok[r.c.tokenIx];
        assertEq(vm.parseJsonAddress(rqRows, _k(i, "token")), r.t, "the row's token is this scenario's");
        assertEq(vm.parseJsonString(rqRows, _k(i, "name")), r.c.name, "row order");
        r.label = vm.parseJsonBytes32(rqRows, _k(i, "label"));
        assertEq(r.label, _labelOf(r.t, r.c.labelNonce), "the deposit's label");
        r.leafIndex = uint32(vm.parseJsonUint(rqRows, _k(i, "leafIndex")));
        r.amount = uint64(vm.parseJsonUint(rqRows, _k(i, "amount")));
        assertEq(r.leafIndex, r.c.leafIndex);
        assertEq(r.amount, r.c.amount);
        r.nullifier = vm.parseJsonBytes32(rqRows, _k(i, "nullifier"));
        r.vub = uint64(vm.parseJsonUint(rqRows, _k(i, "validUntilBlock")));
        r.proof = vm.parseJsonBytes(rqRows, _k(i, "proof"));
        (, bytes32 d) = _statement(r);
        assertEq(uint256(d) % R, vm.parseJsonUint(rqRows, _k(i, "ctx")), "the row's ctx is the library's (ZAP-0022)");
        _signNative(r, DK);
    }

    /// The row's leaf as the proof states it.
    function _leaf(uint256 i) internal view returns (bytes32) {
        return vm.parseJsonBytes32(rqRows, _k(i, "leaf"));
    }

    function _statement(Rq memory r) internal view returns (bytes32 sh, bytes32 digest) {
        (bytes32 sep, bytes32 uid) = _separator(r.t);
        return th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), r.label, r.leafIndex, r.amount, r.nullifier, r.vub);
    }

    function _signed(Rq memory r) internal view returns (bytes32) {
        (bytes32 sep,) = _separator(r.t);
        (bytes32 sh,) = _statement(r);
        return th.ragequitSigned(sep, sh, r.proof);
    }

    /// The native id of key `k` signs `r` as it stands.
    function _signNative(Rq memory r, uint256 k) internal view {
        bytes32 ua = MetaTxLib.pad(vm.addr(k));
        (uint8 v, bytes32 rr, bytes32 s) =
            vm.sign(k, reg.uaAuthDigest(ua, ZetherPoolTypes.PURPOSE_ZETHER_POOL, _signed(r)));
        r.auth.signature = abi.encodePacked(rr, s, v);
    }

    /// Alice's Zether key signs `r` as it stands.
    function _signAlice(Rq memory r) internal view {
        r.auth.signature =
            ZetherKeys.schnorr(alice.x, reg.uaMessage(_zkind(), ZetherPoolTypes.PURPOSE_ZETHER_POOL, _signed(r)), bls);
    }

    function _send(Rq memory r) internal {
        IZetherPool(r.t).mtxPoolRagequit(r.label, r.leafIndex, r.amount, r.nullifier, r.vub, r.proof, r.auth);
    }

    function _expect(Rq memory r, bytes memory err) internal {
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

    /// The slot of `deposits[label]`'s field `w` (0 depositor, 1 ref, 2 the packed word).
    function _depositSlot(bytes32 label, uint256 w) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + DEPOSITS))) + w);
    }

    function _record(address t, bytes32 nf, uint64 amount) internal view {
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(t).poolNullifier(nf);
        assertEq(n.kind, ZetherPoolTypes.SPEND_RAGEQUIT, "kind 2");
        assertEq(n.changeIndex, 0, "changeIndex 0");
        assertEq(n.withdrawMemo, 0, "no memo");
        assertEq(n.amount, amount, "amount");
        assertEq(n.fee, 0, "fee 0");
    }

    /// Withdraw row `i` of `withdraw-entries.json`, sent as is (Task 19's rows, the same scenario).
    function _withdraw(uint256 i) internal {
        Case memory c = _case(i);
        ZetherPoolTypes.ZetherPoolWithdraw memory w;
        string memory p = string.concat(".rows[", vm.toString(i), "].w.");
        (w.chainUid, w.root, w.aspRoot) =
        (
            vm.parseJsonBytes32(wdRows, string.concat(p, "chainUid")),
            vm.parseJsonBytes32(wdRows, string.concat(p, "root")),
            vm.parseJsonBytes32(wdRows, string.concat(p, "aspRoot"))
        );
        (w.nullifier, w.changeLeaf) =
        (
            vm.parseJsonBytes32(wdRows, string.concat(p, "nullifier")),
            vm.parseJsonBytes32(wdRows, string.concat(p, "changeLeaf"))
        );
        (w.leg, w.recipient, w.amount, w.relayer, w.fee, w.validUntilBlock) =
        (c.leg, c.recipient, c.amount, c.relayer, c.fee, VUB);
        ZetherPoolTypes.ZetherPoolAuditorLink memory link;
        IZetherPool(wtok[c.tokenIx])
            .mtxPoolWithdraw(w, _delivery(c.delivery), link, vm.parseJsonBytes(wdRows, _k(i, "proof")));
    }

    // ------------------------------------------------------------------ the accepted ragequit (ZAP-0023)

    /// Public source (row 0): `totalShielded − amount`, `amount · scale` `SHIELD_POOL → depositor`, the record `(2, 0,
    /// amount, 0)`, the spend log, `PoolRagequit`. Hidden source (row 2, its record set to source 1 and alice's Zether UA):
    /// `[amount]G` into alice's pending (`pendingSeq + 1`), `totalShielded` and `SHIELD_POOL` unchanged; alice signs.
    function test_bothSources() public {
        Rq memory r = _row(0);
        assertEq(_leaf(0), IZetherPool(r.t).poolLeaves(0, 1)[0], "the row's leaf is the state's");
        (uint256 s0, uint256 p0, uint256 d0) = (_shielded(r.t), _bal(r.t, MetaTxLib.SHIELD_POOL), _bal(r.t, dAddr));
        vm.expectEmit(true, true, true, true, r.t);
        emit IZetherPool.PoolRagequit(r.label, dep, r.nullifier, V);
        _send(r);
        assertEq(_shielded(r.t), s0 - V, "public: totalShielded down by amount");
        assertEq(NormalZetherToken(r.t).creditAt(ZetherTypes.UA.wrap(dep), 1), 0, "a payout in public units: no word");
        assertEq(_bal(r.t, MetaTxLib.SHIELD_POOL), p0 - V * SCALE, "SHIELD_POOL");
        assertEq(_bal(r.t, dAddr), d0 + V * SCALE, "the depositor paid");
        _record(r.t, r.nullifier, V);
        (,, uint64 spends) = _counters(r.t);
        assertEq(spends, 1);

        Rq memory h = _row(2);
        bytes32 a = ZetherTypes.UA.unwrap(alice.ua);
        vm.store(h.t, _depositSlot(h.label, 0), a);
        bytes32 w2 = vm.load(h.t, _depositSlot(h.label, 2));
        vm.store(h.t, _depositSlot(h.label, 2), bytes32((uint256(w2) & ~(uint256(0xff) << 64)) | (uint256(1) << 64)));
        assertEq(IZetherPool(h.t).poolDeposit(h.label).source, ZetherPoolTypes.SOURCE_HIDDEN);
        _signAlice(h);
        IZetherToken.AccountState memory a0 = NormalZetherToken(h.t).accountState(alice.ua);
        (s0, p0) = (_shielded(h.t), _bal(h.t, MetaTxLib.SHIELD_POOL));
        vm.expectEmit(true, true, true, true, h.t);
        emit IZetherPool.PoolRagequit(h.label, a, h.nullifier, V);
        _send(h);
        IZetherToken.AccountState memory a1 = NormalZetherToken(h.t).accountState(alice.ua);
        assertEq(a1.pendingSeq, a0.pendingSeq + 1, "pendingSeq + 1");
        assertEq(NormalZetherToken(h.t).creditAt(alice.ua, a1.pendingSeq), h.nullifier, "the credit's nullifier");
        _noShield(h.t, alice.ua, a1.pendingSeq);
        assertEq(a1.pendingC, ver.g1MulBase(V), "pending += [amount]G (alice's was empty)");
        assertEq(_shielded(h.t), s0, "hidden: totalShielded unchanged");
        assertEq(_bal(h.t, MetaTxLib.SHIELD_POOL), p0, "no public unit moves");
        _record(h.t, h.nullifier, V);
    }

    /// PFS-0007: a ragequit's record leads to its deposit: behind a change leaf the deposit's leaf index is one more than its
    /// place in the list, and the record names the place. The pool's proof is mocked here, since no row has such a deposit.
    function test_record_namesItsDeposit() public {
        _withdraw(0);
        Rq memory r = _row(0);
        r.label = _deposit(r.t, 0x77);
        ZetherPoolTypes.ZetherPoolDepositRecord memory d = IZetherPool(r.t).poolDeposit(r.label);
        assertEq(d.leafIndex, d.depositIndex + 1, "control: they differ");
        (r.leafIndex, r.nullifier) = (d.leafIndex, bytes32(uint256(0x77)));
        _signNative(r, DK);
        vm.mockCall(_set(SET_OK), abi.encodeWithSelector(IZetherPoolVerifier.verify.selector), "");
        _send(r);
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(r.t).poolNullifier(r.nullifier);
        assertEq(n.depositIndex, d.depositIndex, "the deposit's place");
        (bytes32[] memory labels,) = IZetherPool(r.t).poolDeposits(n.depositIndex, 1);
        assertEq(labels[0], r.label, "its label");
        _record(r.t, r.nullifier, V);
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory s,) = IZetherPool(r.t).poolSpends(1, 1);
        assertEq(abi.encode(s[0].record), abi.encode(n), "the page's record");
    }

    /// PFS-0007: a ragequit with the nullifier 0 is refused by name, whatever its proof says.
    function test_nullifierZero_refused() public {
        Rq memory r = _row(0);
        r.nullifier = 0;
        _signNative(r, DK);
        vm.mockCall(_set(SET_OK), abi.encodeWithSelector(IZetherPoolVerifier.verify.selector), "");
        _expect(r, _sel(IZetherPool.NullifierZero.selector));
        r.nullifier = bytes32(uint256(1));
        _signNative(r, DK);
        _send(r); // the control
    }

    /// ABS-0009: the ragequit of either source reads no word of the list or of an assignment.
    function test_listAndAssignments_notRead() public {
        bytes32[] memory uas = new bytes32[](2);
        (uas[0], uas[1]) = (ZetherTypes.UA.unwrap(alice.ua), MetaTxLib.pad(dAddr));
        Rq memory r = _row(0);
        _assignAll(r.t, uas);
        vm.record();
        _send(r);
        _noListRead(r.t, uas);
        Rq memory h = _row(2);
        vm.store(h.t, _depositSlot(h.label, 0), uas[0]);
        bytes32 w2 = vm.load(h.t, _depositSlot(h.label, 2));
        vm.store(h.t, _depositSlot(h.label, 2), bytes32((uint256(w2) & ~(uint256(0xff) << 64)) | (uint256(1) << 64)));
        _signAlice(h);
        vm.record();
        _send(h);
        _noListRead(h.t, uas);
    }

    /// Row 1: the change note of withdraw row 0, at its spend's `changeIndex` (4), not the record's `leafIndex` (0).
    function test_changeNoteRagequit() public {
        _withdraw(0);
        Rq memory r = _row(1);
        assertEq(IZetherPool(r.t).poolNullifier(vm.parseJsonBytes32(wdRows, ".rows[0].w.nullifier")).changeIndex, 4);
        assertEq(IZetherPool(r.t).poolDeposit(r.label).leafIndex, 0, "the record's leaf");
        assertEq(_leaf(1), IZetherPool(r.t).poolLeaves(4, 1)[0], "the change leaf");
        uint256 d0 = _bal(r.t, dAddr);
        _send(r);
        assertEq(_bal(r.t, dAddr), d0 + 395 * SCALE);
        _record(r.t, r.nullifier, 395);
    }

    /// The cooperative ragequit (ZAP-0022, ZAP-0046's exit): the note owner's proof, the depositor's signature, sent by a
    /// third party; the payout goes to the depositor, never the sender.
    function test_cooperativeRagequit() public {
        Rq memory r = _row(0);
        uint256 d0 = _bal(r.t, dAddr);
        vm.prank(address(0xD00D), address(0xD00D));
        _send(r);
        assertEq(_bal(r.t, dAddr), d0 + V * SCALE, "the depositor paid");
        assertEq(_bal(r.t, address(0xD00D)), 0, "the sender not");
    }

    /// Only the recorded depositor signs: another native key's signature `UAUnauthorized(depositor)`; the depositor's
    /// accepted (the control).
    function test_onlyRecordedDepositorSigns() public {
        Rq memory r = _row(0);
        _signNative(r, OTHER_KEY);
        _expect(r, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, dep));
        _signNative(r, DK);
        _send(r);
    }

    /// Under `CREATOR` a withdraw and a ragequit of one note share its nullifier: after withdraw row 5, ragequit row 3
    /// (the same note) is `NullifierSpent`; row 3 alone is accepted (the control).
    function test_sameNullifierAsWithdrawUnderCreator() public {
        Rq memory r = _row(3);
        assertEq(r.nullifier, vm.parseJsonBytes32(wdRows, ".rows[5].w.nullifier"), "one nullifier");
        uint256 snap = vm.snapshotState();
        _send(r);
        _record(r.t, r.nullifier, V);
        vm.revertToState(snap);
        _withdraw(5);
        _expect(r, _sel(IZetherPool.NullifierSpent.selector));
    }

    /// Nothing is inserted (ZAP-0023): `nextIndex`, the roots and the deliveries unchanged.
    function test_nothingInserted() public {
        Rq memory r = _row(0);
        (uint64 n0, uint64 rc0,) = _counters(r.t);
        uint64 dc0 = IZetherPool(r.t).poolDeliveryCount();
        _send(r);
        (uint64 n1, uint64 rc1,) = _counters(r.t);
        assertEq(n1, n0, "nextIndex");
        assertEq(rc1, rc0, "rootCount");
        assertEq(IZetherPool(r.t).poolDeliveryCount(), dc0, "deliveries");
    }

    /// ZAP-0069: at a full tree (`nextIndex = 2^32` by `vm.store`) the ragequit stays open.
    function test_openAtFullTree() public {
        Rq memory r = _row(0);
        bytes32 at = bytes32(uint256(ZetherPoolStore.SLOT) + COUNTERS);
        uint256 x = uint256(vm.load(r.t, at));
        vm.store(r.t, at, bytes32((x & ~uint256(type(uint64).max)) | (uint256(1) << 32)));
        assertEq(IZetherPool(r.t).poolNextIndex(), uint64(1) << 32);
        _send(r);
        _record(r.t, r.nullifier, V);
    }

    /// A proof for another leaf at the same index (a note never inserted): `BadProof`, the leaf read from state; row 0
    /// accepted (the control).
    function test_leafReadFromState() public {
        Rq memory r = _row(5);
        assertTrue(_leaf(5) != IZetherPool(r.t).poolLeaves(0, 1)[0], "not the state's leaf");
        _expect(r, _sel(IZetherPoolVerifier.BadProof.selector));
        _send(_row(0));
    }

    /// `excluded` is not read: a label marked excluded (by `vm.store`; Task 24 brings `poolExclude`) ragequits.
    function test_excludedLabelAccepted() public {
        Rq memory r = _row(0);
        bytes32 w2 = vm.load(r.t, _depositSlot(r.label, 2));
        vm.store(r.t, _depositSlot(r.label, 2), bytes32(uint256(w2) | (uint256(1) << 72)));
        assertTrue(IZetherPool(r.t).poolDeposit(r.label).excluded);
        _send(r);
        _record(r.t, r.nullifier, V);
    }

    /// zether-pool L2 Task 32 (ZAP-0080's ragequit rows): regular and state apart (`poolGasRow`), each from setUp's
    /// state: a public lineage (row 0, `circuitId` 16), a hidden source (row 2) and `CREATOR` (row 3, `circuitId` 17). The two that pay a
    /// public depositor pay a native one: what a derived UA is more, the dearer payee, is measured beside them (`_toUA`).
    function test_sdkGas_ragequit() public {
        uint256 s = vm.snapshotState();
        uint256[2] memory more = _toUA();
        _gasRow("zether_mtxPoolRagequit_fresh_public", 0, more);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolRagequit_fresh_hidden_source", 2, [uint256(0), 0]);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolRagequit_fresh_creator", 3, more);
    }

    function _gasRow(string memory key, uint256 i, uint256[2] memory more) internal {
        Rq memory r = _row(i);
        _send(r);
        poolGasRowInUse(key, _data(r), more);
    }

    function _data(Rq memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZetherPool.mtxPoolRagequit, (r.label, r.leafIndex, r.amount, r.nullifier, r.vub, r.proof, r.auth)
        );
    }

    /// Row 0 with a derived UA as the recorded depositor, holding nothing on a ledger whose pool holds nothing, less row 0 as it is, both
    /// under stand-ins and with any signature taken (its check is the depositor's own kind's): the UA's ledger entry and the pool's first
    /// credit where a native address has one.
    function _toUA() internal returns (uint256[2] memory more) {
        uint256 s = vm.snapshotState();
        uint256[2][2] memory g;
        for (uint256 i; i < 2; ++i) {
            Rq memory r = _row(0);
            if (i == 1) vm.store(r.t, _depositSlot(r.label, 0), ZetherTypes.UA.unwrap(alice.ua));
            assertEq(NormalZetherToken(r.t).balanceOf(MetaTxLib.UA_POOL), 0, "the ledger's pool");
            vm.mockCall(address(reg), abi.encodeWithSelector(reg.requireAuthorized.selector), "");
            poolStandIns(_set(SET_OK));
            _send(r);
            (g[i][0], g[i][1]) = poolGasOf(_data(r));
            vm.clearMockedCalls();
            vm.revertToState(s);
        }
        more = [g[1][0] - g[0][0], g[1][1] - g[0][1]];
    }

    function test_gasPin() public {
        Rq memory r = _row(0);
        _send(r);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolRagequit transaction gas (row 0)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_RAGEQUIT, "ragequit gas pin");
    }

    // ------------------------------------------------------------------ kinds 10 / 11: no PAUSE, no hook (ZAP-0022)

    function _pause(address t) internal returns (uint64 until) {
        until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(bytes32(uint256(0x5EF)), until, EnvKit.codeUidOf(t));
    }

    /// Open under `PAUSE` (ruling 9 and 10): a public deposit is refused `TokenPaused` (the control), the ragequit paid.
    function test_openUnderPause() public {
        Rq memory r = _row(4);
        uint64 until = _pause(r.t);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        this.depositOn(r.t, 0x1234);
        uint256 d0 = _bal(r.t, dAddr);
        _send(r);
        assertEq(_bal(r.t, dAddr), d0 + V * SCALE);
    }

    function depositOn(address t, uint256 rho) external {
        _deposit(t, rho);
    }

    /// A frozen depositor ragequits (ruling 9): paid, still frozen.
    function test_frozenDepositorRagequits() public {
        Rq memory r = _row(4);
        vm.prank(issuer);
        IRegulatedToken(r.t).freeze(dep, bytes32(uint256(0x5EF)), 0, EnvKit.codeUidOf(r.t));
        uint256 d0 = _bal(r.t, dAddr);
        _send(r);
        assertEq(_bal(r.t, dAddr), d0 + V * SCALE, "paid");
        assertTrue(IRegulatedToken(r.t).isFrozen(dep), "still frozen");
    }

    /// No receiver check `R` on the payout: a denied depositor paid.
    function test_noReceiverCheck() public {
        Rq memory r = _row(4);
        bytes32[] memory l = new bytes32[](1);
        l[0] = dep;
        vm.prank(issuer);
        IRegulatedToken(r.t).setDenied(l, true, EnvKit.codeUidOf(r.t));
        uint256 d0 = _bal(r.t, dAddr);
        _send(r);
        assertEq(_bal(r.t, dAddr), d0 + V * SCALE, "paid");
    }

    // ------------------------------------------------------------------ ZAP-0022, check by check (two faults per row)

    /// `PoolDisabled`, before the expiry.
    function test_check_PoolDisabled() public {
        address off = factory.createToken(
            IOpenFactory.TokenKind(2), _release(2, SET_NONE), abi.encode(_pcfg(2, false, _zp(0))), bytes32(++saltN)
        );
        Rq memory r = _row(0);
        (r.t, r.vub) = (off, 0);
        _expect(r, _sel(IZetherPool.PoolDisabled.selector));
    }

    /// `Expired`, before the label.
    function test_check_Expired() public {
        Rq memory r = _row(0);
        (r.vub, r.label) = (0, bytes32(uint256(0xBAD)));
        _expect(r, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(0)));
    }

    /// `LabelUnknown`, before the leaf.
    function test_check_LabelUnknown() public {
        Rq memory r = _row(0);
        (r.label, r.leafIndex) = (bytes32(uint256(0xBAD)), 999);
        _expect(r, _sel(IZetherPool.LabelUnknown.selector));
    }

    /// `LeafUnknown` (`leafIndex = nextIndex`), before the field check.
    function test_check_LeafUnknown() public {
        Rq memory r = _row(0);
        (r.leafIndex, r.nullifier) = (uint32(IZetherPool(r.t).poolNextIndex()), bytes32(R));
        _expect(r, _sel(IZetherPool.LeafUnknown.selector));
    }

    /// `NotAField` (`nf + r` of a spent `nf`), before the spent check.
    function test_check_NotAField() public {
        Rq memory r = _row(0);
        _send(r);
        r.nullifier = bytes32(uint256(r.nullifier) + R);
        _expect(r, _sel(IZetherPool.NotAField.selector));
    }

    /// `NullifierSpent`, before the signature.
    function test_check_NullifierSpent() public {
        Rq memory r = _row(0);
        _send(r);
        _signNative(r, OTHER_KEY);
        _expect(r, _sel(IZetherPool.NullifierSpent.selector));
    }

    /// The signature (`UAUnauthorized`), before the proof: a proof byte changed after signing.
    function test_check_Signature() public {
        Rq memory r = _row(0);
        r.proof[5] ^= 0x01;
        _expect(r, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, dep));
    }

    /// The proof under `ctx`: one changed field (`amount`), signed again, `BadProof`.
    function test_check_BadProof() public {
        Rq memory r = _row(0);
        r.amount = V - 1;
        _signNative(r, DK);
        _expect(r, _sel(IZetherPoolVerifier.BadProof.selector));
    }
}
