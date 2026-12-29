// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PoolNotCanonical,
    PqzPoolAspRoot,
    PqzPoolDelivery,
    PqzPoolDeliveryRecord,
    PqzPoolDepositRecord,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolLinkRecord,
    PqzPoolNullifierRecord,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolSpendRecord,
    PqzPoolStepARecord,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolAssocBase} from "./PqzPoolAssoc.t.sol";

/// @notice pqz-pool L2 Task 21 (PQP-0042, PQP-0039, PQP-0009): the views of the records and the ordered pages, read against
///         the records a scripted history wrote. The history (controller call T21-1) runs on four tokens: an `OFFCHAIN` link
///         token `L` (two public deposits, two hidden deposits whose step 2s land out of order, a public withdraw with the
///         link, a step A with its link and step B, a hidden ragequit at auditor epoch 3), a `PRECOMPILE` `CREATOR` token
///         `M` where the set merges (a merged hidden payout at epoch 3), a `CHAIN_DERIVED` kind-12 token `X` (two public
///         deposits, an exclusion) and a `NAMED_ASP` token `N` (two ASP posts). Every entry of the history asserts its
///         PQP-0042 event once. UNAUDITED.
contract PqzPoolViewsTest is PqzPoolAssocBase {
    uint64 internal constant FEEL = 3;
    uint64 internal constant FEEB = 7;
    uint32 internal constant NO_LEAF = type(uint32).max;
    uint64 internal constant NO_DEPOSIT = type(uint64).max;

    // the history's records (state: the history is longer than a stack frame holds)
    address internal L;
    address internal M;
    address internal X;
    address internal N;
    PqzPoolPublicDeposit internal p0;
    PqzPoolDelivery internal d0;
    PqzPoolDelivery internal d2;
    bytes32 internal ref2;
    bytes32 internal ref3;
    PqzPoolWithdraw internal wL;
    PqzPoolWithdrawStepA internal aL;
    PqzPoolLink internal kL;
    PqzPoolRagequit internal rL;
    PqzPoolWithdrawHidden internal hM;
    PqzPoolDigest internal asp0;
    PqzPoolDigest internal asp1;

    // ------------------------------------------------------------------ the history

    /// `L`'s history; `reserved` is `poolReservedLeaves()` read after both step 1s, before the step 2s.
    function _histL() internal returns (uint64 reserved) {
        vm.recordLogs();
        L = _make(V(4, true, 0, ALL, false, true, true));
        _logs();
        // deposit 0: public, with a delivery (record 0, its leaf 0); deposit 1: public, the empty delivery (leaf 1)
        (d0, d2) = (_dFull(11), _dFull(21));
        PqzPoolPublicDeposit memory p = _pub(L, D1, 0, 1001);
        p.delivery = d0;
        p0 = p;
        _landPub(L, p);
        _once(IPqzPool.PoolDelivery.selector, 1, "public deposit 0");
        _landPub(L, _pub(L, D1, 0, 1002));
        _once(IPqzPool.PoolDeposited.selector, 1, "public deposit 1");
        // deposits 2 (a delivery: record 1) and 3 (the empty one): step 1 each; their step 2s land 3 first, then 2
        ref2 = _land(L, _sinkArgs(L, 1003, true), _c(1003), d2);
        _once(IPqzPool.PoolDepositPending.selector, 1, "step 1 of 2");
        ref3 = _land(L, _sinkArgs(L, 1004, true), _c(1004), _dEmpty());
        _once(IPqzPool.PoolDelivery.selector, 0, "step 1 of 3: no delivery");
        reserved = IPqzPool(L).poolReservedLeaves();
        _complete(L, _n(L, 3, _c(1013)));
        _once(IPqzPool.PoolDeposited.selector, 1, "step 2 of 3");
        _complete(L, _n(L, 2, _c(1012)));
        _once(IPqzPool.PoolDeposited.selector, 1, "step 2 of 2");
        // a public withdraw with the link (spend 0; its change leaf 4)
        PqzPoolWithdraw memory w = _w(L, 1020);
        (w.linkCommit, w.feeL) = (_c(1025), FEEL);
        wL = w;
        _withdraw(L, w);
        _once(IPqzPool.PoolWithdrawn.selector, 1, "withdraw");
        // a step A with the link (spend 1; change leaf 5), its link (spend 2), step B (spend 3)
        _stepA(1030);
        _once(IPqzPool.PoolStepA.selector, 1, "step A");
        _link(1040);
        _once(IPqzPool.PoolLinked.selector, 1, "link");
        _stepB(1050);
        _twice(IPqzPool.PoolStepB.selector, "step B");
        // a hidden ragequit of deposit 0 at auditor epoch 3 (spend 4)
        _epoch3(L);
        rL = _rq(L, 0, 0, 2, 1060);
        _land(L, rL, _outR(1061, true).o);
        _twice(IPqzPool.PoolRagequit.selector, "ragequit");
    }

    function _stepA(uint256 s) internal {
        PqzPoolWithdrawStepA memory w;
        (w.chainUid, w.token, w.root) = (EnvKit.codeUidOf(L), L, _root(L));
        (w.nullifier, w.changeLeaf, w.salt) = (_c(s), _c(s + 1), bytes16(uint128(s)));
        (w.recipient, w.cw, w.wMemo) = (bob, _c(s + 2), bytes8(uint64(s)));
        (w.fee, w.feeRecipient, w.feeB) = (WFEE, _feeTo(), FEEB);
        (w.linkCommit, w.feeL, w.validUntilBlock) = (_c(s + 5), FEEL, uint64(_vub()));
        aL = w;
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(L, IPqzPool(L).poolStepAStatement(w), P);
        IPqzPool(L).mtxPoolWithdrawStepA(w, P, v);
    }

    function _link(uint256 s) internal {
        PqzPoolLink memory k = PqzPoolLink(PqzCt.packMem(_blob(s, PqzCt.PK)), PqzCt.packMem(_blob(s + 1, PqzCt.V)));
        kL = k;
        PqzPoolLinkOpen memory o;
        (o.chainUid, o.token, o.nullifier, o.linkHash) =
        (EnvKit.codeUidOf(L), L, aL.nullifier, keccak256(abi.encode(k)));
        (o.feeRecipient, o.validUntilBlock) = (nid(address(0xFEE1)), uint64(_vub()));
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(L, IPqzPool(L).poolLinkStatement(o, k), P);
        IPqzPool(L).mtxPoolLink(o, k, P, v);
    }

    function _stepB(uint256 s) internal {
        PqzPoolWithdrawStepB memory b;
        (b.chainUid, b.token, b.nullifier) = (EnvKit.codeUidOf(L), L, aL.nullifier);
        (b.feeRecipient, b.validUntilBlock) = (_feeTo(), uint64(_vub()));
        PqzPoolOutput memory o = _outR(s, true).o;
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(L, IPqzPool(L).poolStepBStatement(b, o), P);
        IPqzPool(L).mtxPoolWithdrawStepB(b, o, P, v);
    }

    /// `M`'s merged hidden payout at auditor epoch 3, where the set merges (the change `append-seq-0`, its op 13 row loaded).
    function _histM() internal {
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        M = _make(V(4, false, 0, ALL, true, false, true));
        _epoch3(M);
        MerkleRow memory row = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(row.input, row.output);
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root, w.nullifier) = (EnvKit.codeUidOf(M), M, _root(M), _c(2001));
        (w.changeLeaf.w0, w.changeLeaf.w1) =
        (uint256(bytes32(_slice(row.input, 32, 32))), uint256(bytes32(_slice(row.input, 64, 32))));
        (w.salt, w.recipient, w.fee, w.feeRecipient) = (bytes16(uint128(2001)), bob, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
        hM = w;
        PqzPoolOutput memory o = _outR(2010, true).o;
        bytes memory st = IPqzPool(M).poolWithdrawHiddenStatement(w, o);
        pq.accept(abi.encodePacked(uint8(10), uint32(st.length), st, P));
        vm.recordLogs();
        IPqzPool(M).mtxPoolWithdrawHidden(w, o, P, noVerdict());
        Vm.Log[] memory g = vm.getRecordedLogs();
        assertEq(_count(g, IPqzPool.PoolWithdrawHidden.selector), 1, "merged: PoolWithdrawHidden once");
        assertEq(_count(g, IPqzToken.Credited.selector), 1, "merged: Credited once");
    }

    /// `X`: two public deposits on a `CHAIN_DERIVED` token, deposit 0 excluded.
    function _histX() internal {
        X = _chain(0);
        _pubDep(X, 3001);
        _pubDep(X, 3002);
        vm.recordLogs();
        _excl(X, 0);
        _once(IPqzPool.PoolExcluded.selector, 1, "exclusion");
    }

    /// `N`: two ASP posts on a `NAMED_ASP` token.
    function _histN() internal {
        N = _make(V(4, true, 0, NAMED, false, false, false));
        (asp0, asp1) = (_c(4001), _c(4002));
        vm.recordLogs();
        _post(asp0);
        _once(IPqzPool.PoolAspRoot.selector, 1, "post 1");
        _post(asp1);
        _once(IPqzPool.PoolAspRoot.selector, 1, "post 2");
    }

    function _post(PqzPoolDigest memory root) internal {
        PqzPoolAspRoot memory a =
            PqzPoolAspRoot(EnvKit.codeUidOf(N), N, root, 0, NormalPqzToken(N).mtxNonce(carol, 0), uint64(_vub()));
        _allow(carol, MessageHashUtils.toTypedDataHash(_sep(N), PqzPoolTyped.ctxOfAspRoot(a)));
        IPqzPool(N).mtxPoolPostAspRoot(a, _pqAuth());
    }

    /// the auditor epoch of `t` set to 3 (slot 0 of `scaas.pqz`, byte 26)
    function _epoch3(address t) internal {
        uint256 s0 = uint256(vm.load(t, bytes32(PQZ_ROOT)));
        vm.store(t, bytes32(PQZ_ROOT), bytes32((s0 & ~(uint256(type(uint32).max) << 208)) | (uint256(3) << 208)));
    }

    /// `entryAuditorEpoch[ref]` of `t`
    function _entryEpoch(address t, bytes32 ref) internal view returns (uint32) {
        return uint32(uint256(vm.load(t, keccak256(abi.encode(ref, PQZ_ROOT + 26)))));
    }

    function _count(Vm.Log[] memory g, bytes32 topic) internal pure returns (uint256 k) {
        for (uint256 i; i < g.length; ++i) {
            if (g[i].topics.length > 0 && g[i].topics[0] == topic) ++k;
        }
    }

    /// the logs since the last read hold `topic` exactly `n` times
    function _once(bytes32 topic, uint256 n, string memory what) internal {
        assertEq(_count(vm.getRecordedLogs(), topic), n, what);
    }

    /// the logs since the last read hold `topic` once and op 1's `Credited` once (a hidden payout)
    function _twice(bytes32 topic, string memory what) internal {
        Vm.Log[] memory g = vm.getRecordedLogs();
        assertEq(_count(g, topic), 1, what);
        assertEq(_count(g, IPqzToken.Credited.selector), 1, string.concat(what, ": Credited"));
    }

    function _logs() internal {
        vm.getRecordedLogs();
    }

    function _key(PqzPoolDigest memory nf) internal pure returns (bytes32) {
        return keccak256(abi.encode(nf));
    }

    function _eqD(PqzPoolDelivery memory a, PqzPoolDelivery memory b, string memory m) internal pure {
        assertEq(a.kemScheme, b.kemScheme, m);
        assertEq(a.kemCt, b.kemCt, m);
        assertEq(a.sealedNote, b.sealedNote, m);
        assertEq(a.creatorMemo, b.creatorMemo, m);
    }

    // ------------------------------------------------------------------ one test per view

    function test_view_poolRoots() public {
        _histL();
        (PqzPoolDigest[30] memory roots, uint64 rootCount) = IPqzPool(L).poolRoots();
        assertEq(rootCount, uint64(_pw(L, 0) >> 128), "rootCount");
        assertEq(rootCount, 7, "creation's z_32 and six inserts");
        _eq(roots[(rootCount - 1) % 30], _root(L), "the current root");
        for (uint256 j; j < 30; ++j) {
            assertEq(roots[j].w0, _pw(L, S_RING + 2 * j), "ring w0");
            assertEq(roots[j].w1, _pw(L, S_RING + 2 * j + 1), "ring w1");
        }
    }

    function test_view_poolLeaves() public {
        _histL();
        PqzPoolDigest[] memory lv = IPqzPool(L).poolLeaves(0, 100);
        assertEq(lv.length, 6, "six leaves");
        _eq(lv[0], _leafOf(L, 0, p0), "public deposit 0");
        _eq(lv[2], _c(1013), "step 2 of deposit 3 first");
        _eq(lv[3], _c(1012), "then deposit 2's");
        _eq(lv[4], wL.changeLeaf, "the withdraw's change");
        _eq(lv[5], aL.changeLeaf, "step A's change");
        for (uint256 i; i < 6; ++i) {
            _eq(lv[i], _leaf(L, i), "the stored leaf");
        }
    }

    function test_view_poolNextIndex() public {
        _histL();
        assertEq(IPqzPool(L).poolNextIndex(), 6);
        assertEq(IPqzPool(L).poolNextIndex(), uint64(_pw(L, 0)), "notes.nextIndex");
    }

    function test_view_poolReservedLeaves() public {
        uint64 between = _histL();
        assertEq(between, 2, "two step 1s, no step 2 yet");
        assertEq(IPqzPool(L).poolReservedLeaves(), 0, "both consumed");
    }

    /// The nullifier record of the withdraw, step A and the hidden ragequit; the merged hidden payout's and the ragequit's
    /// `auditorEpoch` written at epoch 3, equal to `entryAuditorEpoch[entryRef]` (S-5).
    function test_view_poolNullifier() public {
        _histL();
        PqzPoolNullifierRecord memory r = IPqzPool(L).poolNullifier(wL.nullifier);
        assertEq(r.kind, 1, "withdraw");
        assertEq(r.changeIndex, 4);
        assertEq(r.w, WAMOUNT);
        assertEq(r.fee, WFEE);
        assertEq(r.salt, wL.salt);
        assertEq(r.outBlob, address(0));
        assertEq(r.auditorEpoch, 0);
        assertEq(r.recipient, _payee(), "the link's recipient");
        assertEq(r.feeRecipient, _feeTo());
        r = IPqzPool(L).poolNullifier(aL.nullifier);
        assertEq(r.kind, 3, "step A");
        assertEq(r.changeIndex, 5);
        assertEq(r.w, 0);
        assertEq(r.fee, WFEE);
        r = IPqzPool(L).poolNullifier(rL.nullifier);
        assertEq(r.kind, 2, "ragequit");
        assertTrue(r.outBlob != address(0), "the hidden payout's blob");
        assertEq(r.auditorEpoch, 3, "the ragequit's epoch");
        assertEq(r.auditorEpoch, _entryEpoch(L, _ref(rL)), "entryAuditorEpoch[entryRef]");
        assertEq(IPqzPool(L).poolNullifier(_c(9999)).kind, 0, "unspent: all zero");
        _histM();
        if (M == address(0)) return;
        r = IPqzPool(M).poolNullifier(hM.nullifier);
        assertEq(r.kind, 1, "merged");
        assertTrue(r.outBlob != address(0));
        assertEq(r.auditorEpoch, 3);
        bytes32 ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", hM.chainUid, M, hM.nullifier));
        assertEq(r.auditorEpoch, _entryEpoch(M, ref), "merged: entryAuditorEpoch[entryRef]");
    }

    function test_view_poolStepA() public {
        _histL();
        PqzPoolStepARecord memory s = IPqzPool(L).poolStepA(aL.nullifier);
        _eq(s.cw, aL.cw, "cw");
        assertEq(s.recipient, bob);
        assertEq(s.wMemo, aL.wMemo);
        assertEq(s.feeB, FEEB);
        assertEq(s.auditorEpoch, 0);
        assertTrue(s.consumed, "consumed by step B");
        assertEq(IPqzPool(L).poolStepA(wL.nullifier).recipient, 0, "no step A under the withdraw");
    }

    function test_view_poolLink() public {
        _histL();
        PqzPoolLinkRecord memory k = IPqzPool(L).poolLink(aL.nullifier);
        _eq(k.linkCommit, aL.linkCommit, "linkCommit");
        assertEq(k.feeL, FEEL);
        assertTrue(k.linked, "landed");
        assertEq(_slice(k.blob.code, 1, k.blob.code.length - 1), bytes.concat(kL.u, kL.v), "the ciphertext in state");
        k = IPqzPool(L).poolLink(wL.nullifier);
        _eq(k.linkCommit, wL.linkCommit, "pending");
        assertFalse(k.linked);
        assertEq(k.blob, address(0));
    }

    function test_view_poolDeposit() public {
        _histL();
        PqzPoolDepositRecord memory d = IPqzPool(L).poolDeposit(0);
        assertEq(d.depositor, alice);
        assertEq(d.source, 2);
        assertEq(d.status, 2);
        assertEq(d.denomination, D1);
        assertEq(d.leafIndex, 0);
        _eq(d.commitment, p0.precommitment, "p");
        assertEq(d.salt, p0.salt);
        d = IPqzPool(L).poolDeposit(2);
        assertEq(d.depositor, alice);
        assertEq(d.source, 1);
        assertEq(d.status, 2);
        assertEq(d.leafIndex, 3);
        assertEq(d.entryRef, ref2, "entryRef");
        _eq(d.commitment, _c(1003), "c");
        assertEq(d.denomination, 0);
        assertFalse(d.excluded);
        assertEq(IPqzPool(L).poolDeposit(3).leafIndex, 2, "deposit 3 completed first");
        assertEq(IPqzPool(L).poolDeposit(4).source, 0, "no record");
    }

    function test_view_poolDepositCount() public {
        _histL();
        assertEq(IPqzPool(L).poolDepositCount(), 4);
        assertEq(IPqzPool(L).poolDepositCount(alice), 4, "alice's");
        assertEq(IPqzPool(L).poolDepositCount(bob), 0, "bob's");
    }

    function test_view_poolDepositAt() public {
        _histL();
        for (uint64 i; i < 4; ++i) {
            assertEq(IPqzPool(L).poolDepositAt(alice, i), i);
        }
    }

    function test_view_poolDeliveries() public {
        _histL();
        PqzPoolDeliveryRecord[] memory r = IPqzPool(L).poolDeliveries(0, 100);
        assertEq(r.length, 2);
        assertEq(r[0].leafIndex, 0);
        assertEq(r[0].depositNo, 0);
        _eqD(r[0].delivery, d0, "public deposit 0's");
        assertEq(r[1].leafIndex, NO_LEAF);
        assertEq(r[1].depositNo, 2);
        _eqD(r[1].delivery, d2, "step 1 of 2's");
    }

    /// The count is the number of records, on the token's face: 0 on a fresh pool token, the history's non-empty deliveries
    /// (2) unlike `poolDepositCount()` (4); `poolDeliveries(0, 100)` has that length, `poolDeliveries(count, 1)` is empty and
    /// `poolDeliveries(count − 1, 1)` holds the last record.
    function test_view_poolDeliveryCount() public {
        assertEq(IPqzPool(_make(V(4, true, 0, ALL, false, false, false))).poolDeliveryCount(), 0, "fresh");
        _histL();
        uint64 c = IPqzPool(L).poolDeliveryCount();
        assertEq(c, 2, "two non-empty deliveries");
        assertTrue(c != IPqzPool(L).poolDepositCount(), "not the deposit count");
        assertEq(IPqzPool(L).poolDeliveries(0, 100).length, c);
        assertEq(IPqzPool(L).poolDeliveries(c, 1).length, 0, "nothing at the count");
        PqzPoolDeliveryRecord[] memory last = IPqzPool(L).poolDeliveries(c - 1, 1);
        assertEq(last.length, 1);
        assertEq(last[0].depositNo, 2);
        _eqD(last[0].delivery, d2, "the last record");
    }

    function test_view_poolAssocRoots() public {
        _histX();
        (PqzPoolDigest[30] memory roots, uint64 rootCount, uint64 epoch) = IPqzPool(X).poolAssocRoots();
        assertEq(epoch, 1, "one exclusion");
        assertEq(epoch, _epoch(X));
        assertEq(rootCount, _assocRootCount(X));
        _eq(roots[(rootCount - 1) % 30], _assocRoot(X), "the current root");
        _eq(roots[(rootCount - 1) % 30], _kitRoot(), "the rebuild");
    }

    function test_view_poolAspRoots() public {
        _histN();
        (PqzPoolDigest[30] memory roots, uint64 seq) = IPqzPool(N).poolAspRoots();
        assertEq(seq, 2);
        _eq(roots[0], asp0, "post 1");
        _eq(roots[1], asp1, "post 2");
        assertEq(roots[2].w0 | roots[2].w1, 0, "slot 2 empty");
    }

    /// Per position the deposit record, `excluded` and `status` included.
    function test_view_poolDeposits() public {
        _histX();
        PqzPoolDepositRecord[] memory r = IPqzPool(X).poolDeposits(0, 100);
        assertEq(r.length, 2);
        assertTrue(r[0].excluded, "deposit 0 excluded");
        assertFalse(r[1].excluded);
        assertEq(r[1].status, 2);
        _histL();
        r = IPqzPool(L).poolDeposits(1, 100);
        assertEq(r.length, 3, "from 1");
        assertEq(r[0].source, 2);
        assertEq(r[1].source, 1);
        assertEq(r[1].leafIndex, 3);
        assertEq(r[2].leafIndex, 2);
        assertEq(r[1].entryRef, ref2);
        assertEq(r[2].entryRef, ref3);
    }

    /// The completion log in landing order: deposit 3's step 2 first, then deposit 2's.
    function test_view_poolCompletions() public {
        _histL();
        (uint64[] memory n, uint64 count) = IPqzPool(L).poolCompletions(0, 100);
        assertEq(count, 2);
        assertEq(n.length, 2);
        assertEq(n[0], 3);
        assertEq(n[1], 2);
        (n, count) = IPqzPool(L).poolCompletions(1, 1);
        assertEq(count, 2);
        assertEq(n.length, 1);
        assertEq(n[0], 2, "position 1");
    }

    /// Per spend log position its full key `keccak256(abi.encode(nf))`, its event, and the records under the key as of the
    /// block read (the nullifier record's `auditorEpoch` among them, S-5); `spendCount`.
    function test_poolSpends_fullKey_andRecordsUnderIt() public {
        _histL();
        (PqzPoolSpendRecord[] memory s, uint64 count) = IPqzPool(L).poolSpends(0, 100);
        assertEq(count, 5);
        assertEq(s.length, 5);
        uint8[5] memory ev = [1, 3, 4, 5, 2];
        PqzPoolDigest[5] memory nf = [wL.nullifier, aL.nullifier, aL.nullifier, aL.nullifier, rL.nullifier];
        for (uint256 i; i < 5; ++i) {
            assertEq(s[i].key, _key(nf[i]), "the full key");
            assertEq(s[i].spendEvent, ev[i], "the event");
        }
        assertEq(s[0].nullifier.kind, 1);
        assertFalse(s[0].link.linked);
        _eq(s[0].link.linkCommit, wL.linkCommit, "l");
        for (uint256 i = 1; i < 4; ++i) {
            assertEq(s[i].nullifier.kind, 3);
            assertTrue(s[i].stepA.consumed);
            assertTrue(s[i].link.linked);
            assertEq(s[i].stepA.recipient, bob);
        }
        assertEq(s[4].nullifier.kind, 2);
        assertEq(s[4].nullifier.auditorEpoch, 3, "the ragequit's epoch");
        assertEq(s[4].nullifier.auditorEpoch, _entryEpoch(L, _ref(rL)), "entryAuditorEpoch[entryRef]");
        _histM();
        if (M == address(0)) return;
        (s, count) = IPqzPool(M).poolSpends(0, 100);
        assertEq(count, 1);
        assertEq(s[0].key, _key(hM.nullifier));
        assertEq(s[0].spendEvent, 1);
        assertEq(s[0].nullifier.auditorEpoch, 3, "the merged payout's epoch");
    }

    // ------------------------------------------------------------------ pages, the pool-off token, events, no resend

    /// `count = 101` reverts `PageTooLarge(101)` on every page (never clamps); `count = 100` the control.
    function test_pages_countAbove100_refused() public {
        _histL();
        IPqzPool t = IPqzPool(L);
        bytes memory e = abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101));
        t.poolLeaves(0, 100);
        t.poolDeliveries(0, 100);
        t.poolDeposits(0, 100);
        t.poolCompletions(0, 100);
        t.poolSpends(0, 100);
        vm.expectRevert(e);
        t.poolLeaves(0, 101);
        vm.expectRevert(e);
        t.poolDeliveries(0, 101);
        vm.expectRevert(e);
        t.poolDeposits(0, 101);
        vm.expectRevert(e);
        t.poolCompletions(0, 101);
        vm.expectRevert(e);
        t.poolSpends(0, 101);
        vm.expectRevert(e);
        t.poolSpends(type(uint64).max, 101); // past the end too: the bound first
    }

    /// A `from` at or past the end answers an empty page; a page crossing the end the records that exist.
    function test_pages_pastEnd_short() public {
        _histL();
        IPqzPool t = IPqzPool(L);
        assertEq(t.poolLeaves(6, 5).length, 0);
        assertEq(t.poolLeaves(5, 5).length, 1);
        assertEq(t.poolLeaves(99, 1).length, 0);
        assertEq(t.poolDeliveries(2, 5).length, 0);
        assertEq(t.poolDeliveries(1, 5).length, 1);
        assertEq(t.poolDeposits(4, 5).length, 0);
        assertEq(t.poolDeposits(3, 5).length, 1);
        (uint64[] memory c,) = t.poolCompletions(2, 5);
        assertEq(c.length, 0);
        (c,) = t.poolCompletions(1, 5);
        assertEq(c.length, 1);
        (PqzPoolSpendRecord[] memory s, uint64 n) = t.poolSpends(5, 5);
        assertEq(s.length, 0);
        assertEq(n, 5);
        (s,) = t.poolSpends(4, 5);
        assertEq(s.length, 1);
        assertEq(s[0].key, _key(rL.nullifier));
        assertEq(t.poolLeaves(type(uint64).max, 100).length, 0, "from at uint64's end");
    }

    /// Review F-3: the three views keyed by a nullifier refuse a lane `>= q` (each lane of both words), where an empty record
    /// would read as "unspent"; `q - 1` answers.
    function test_view_nullifierNotCanonical_refused() public {
        IPqzPool t = IPqzPool(address(tok));
        uint256 q = PqzSet.Q;
        for (uint256 s; s < 256; s += 64) {
            for (uint256 w; w < 2; ++w) {
                PqzPoolDigest memory nf = w == 0 ? PqzPoolDigest(q << s, 0) : PqzPoolDigest(0, q << s);
                vm.expectRevert(PoolNotCanonical.selector);
                t.poolNullifier(nf);
                vm.expectRevert(PoolNotCanonical.selector);
                t.poolStepA(nf);
                vm.expectRevert(PoolNotCanonical.selector);
                t.poolLink(nf);
                nf = w == 0 ? PqzPoolDigest((q - 1) << s, 0) : PqzPoolDigest(0, (q - 1) << s);
                assertEq(t.poolNullifier(nf).kind, 0);
                assertEq(t.poolStepA(nf).recipient, 0);
                assertFalse(t.poolLink(nf).linked);
            }
        }
    }

    /// The fixture's pool-off token (kind 12, its `setUp` token): `poolOn()` false; every other view answers, all zero.
    function test_viewsOnPoolOffToken() public view {
        IPqzPool t = IPqzPool(address(tok));
        assertFalse(t.poolOn());
        (PqzPoolDigest[30] memory roots, uint64 rc) = t.poolRoots();
        assertEq(rc, 0);
        assertEq(roots[0].w0, 0);
        assertEq(t.poolLeaves(0, 100).length, 0);
        assertEq(t.poolNextIndex(), 0);
        assertEq(t.poolReservedLeaves(), 0);
        assertEq(t.poolDepositCount(), 0);
        assertEq(t.poolDepositCount(alice), 0);
        assertEq(t.poolDeliveryCount(), 0);
        assertEq(t.poolNullifier(_c(1)).kind, 0);
        assertEq(t.poolStepA(_c(1)).recipient, 0);
        assertFalse(t.poolLink(_c(1)).linked);
        assertEq(t.poolDeposit(0).source, 0);
        assertEq(t.poolDeliveries(0, 100).length, 0);
        assertEq(t.poolDeposits(0, 100).length, 0);
        (, uint64 ac, uint64 ae) = t.poolAssocRoots();
        (, uint64 seq) = t.poolAspRoots();
        assertEq(ac, 0);
        assertEq(ae, 0);
        assertEq(seq, 0);
        (uint64[] memory c, uint64 cc) = t.poolCompletions(0, 100);
        (PqzPoolSpendRecord[] memory s, uint64 sc) = t.poolSpends(0, 100);
        assertEq(c.length, 0);
        assertEq(cc, 0);
        assertEq(s.length, 0);
        assertEq(sc, 0);
    }

    /// PQP-0061's statement views on a pool-off token: each `PoolDisabled` (the five forwarded to `PqzPoolStmtLib` check it
    /// in module O before the forward; T26r-1).
    function test_statementViewsOnPoolOffToken_refused() public {
        IPqzPool t = IPqzPool(address(tok));
        PqzPoolOutput memory out;
        bytes memory off = abi.encodeWithSelector(IPqzPool.PoolDisabled.selector);
        PqzPoolWithdraw memory w;
        vm.expectRevert(off);
        t.poolWithdrawStatement(w);
        PqzPoolWithdrawHidden memory wh;
        vm.expectRevert(off);
        t.poolWithdrawHiddenStatement(wh, out);
        PqzPoolWithdrawStepA memory a;
        vm.expectRevert(off);
        t.poolStepAStatement(a);
        PqzPoolWithdrawStepB memory b;
        vm.expectRevert(off);
        t.poolStepBStatement(b, out);
        PqzPoolLinkOpen memory o;
        PqzPoolLink memory k;
        vm.expectRevert(off);
        t.poolLinkStatement(o, k);
    }

    /// PQP-0042's events, each once per entry of the history (`_once` after each entry; the merged payout's
    /// `PoolWithdrawHidden` and `Credited` in `_histM`). `PoolFeeRedirected` is `PqzPoolFeeRedirect.t.sol`'s (kinds 12 / 13,
    /// a refused fee recipient; controller call T21-2).
    function test_everyEventOfPqp42_emittedOnce() public {
        _histL();
        _histM();
        _histX();
        _histN();
    }

    /// PQP-0039: no entry resends a delivery: no `mtxPoolDeliver…` (nor any `…Resend…`) on any PQZ face's ABI artifact, while
    /// the delivery views are there (the control).
    function test_noDeliverSelector() public view {
        string[4] memory f =
            ["NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"];
        for (uint256 i; i < 4; ++i) {
            string memory a = vm.readFile(
                string.concat(
                    vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/", f[i], ".sol/", f[i], ".json"
                )
            );
            string[] memory sigs = vm.parseJsonKeys(a, ".methodIdentifiers");
            bool views;
            for (uint256 k; k < sigs.length; ++k) {
                bytes memory s = bytes(sigs[k]);
                assertFalse(_has(s, "mtxPoolDeliver"), sigs[k]);
                assertFalse(_has(s, "esend"), sigs[k]);
                if (keccak256(s) == keccak256("poolDeliveries(uint64,uint64)")) views = true;
            }
            assertTrue(views, f[i]);
        }
    }

    /// A wallet rebuilds the note tree from the leaf pages alone (pages of 2): the rebuild's root is the token's current root.
    function test_walletRebuildsPathFromStateAlone() public {
        _histL();
        _kitReset(0);
        uint64 n = IPqzPool(L).poolNextIndex();
        for (uint64 from; from < n; from += 2) {
            PqzPoolDigest[] memory pg = IPqzPool(L).poolLeaves(from, 2);
            for (uint256 i; i < pg.length; ++i) {
                _kitSet(from + i, pg[i]);
            }
        }
        (PqzPoolDigest[30] memory roots, uint64 rc) = IPqzPool(L).poolRoots();
        _eq(_kitRoot(), roots[(rc - 1) % 30], "the rebuild is the current root");
    }

    function _has(bytes memory s, bytes memory w) internal pure returns (bool) {
        for (uint256 i; i + w.length <= s.length; ++i) {
            bool ok = true;
            for (uint256 k; k < w.length && ok; ++k) {
                ok = s[i + k] == w[k];
            }
            if (ok) return true;
        }
        return false;
    }
}
