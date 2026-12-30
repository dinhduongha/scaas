// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDepositRecord,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolSpendRecord,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB,
    PqzPoolTyped
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolTwoStepBase} from "./PqzPoolTwoStep.t.sol";

/// @notice pqz-pool L2 Task 24 (PQP-0060, PQP-0061 per entry): every pool-op entry (op 8 step 2, op 9 the public withdraw
///         and step A, op 11 step B, op 14 the link, op 12 the ragequit) on an `OFFCHAIN` `CUSTOM` token whose verifier
///         really signs: an EOA (`PqzPoolOffchainEoaTest`) and an `mldsa65` UA (`PqzPoolOffchainMldsaTest`, the ML-DSA
///         precompile the fixture's stand-in). Each entry lands with the verdict over exactly its statement and proof under
///         `poolPsid`, and is refused without a verdict, with a verdict over another statement (`PqzVerdictMismatch(3)`), over
///         another proof (`(4)`) and under the token's PQZL id (`(2)`). Step 1 apart (op 1's verdict keeps the token's own
///         id), the merged entry apart (`PoolWithdrawForm(2)` on every `OFFCHAIN` token), the ragequit's verdict, a verifier
///         change between the steps and a recipient's rotation around step A. UNAUDITED.
abstract contract PqzPoolOffchainCases is PqzPoolTwoStepBase {
    uint64 internal constant FEEL = 3;
    bytes internal constant OTHER_PROOF = hex"c0fff0";

    address internal L; // kind 4, OFFCHAIN, the auditor on, the link
    PqzPoolNoteIn internal n2; // a step 2 to land
    PqzPoolWithdraw internal w9; // a public withdraw to land
    PqzPoolWithdrawStepA internal a9; // a step A to land
    PqzPoolWithdrawStepB internal b11; // the step B of a step A whose link landed
    PqzPoolOutput internal o11;
    PqzPoolLinkOpen internal lo; // the link of a landed public withdraw
    PqzPoolLink internal lk;
    PqzPoolRagequit internal rq; // a payout-1 ragequit of deposit 0
    address internal R; // the rotation's token: no link (its step B waits on no link)

    /// The verifier UA the tokens are created with, and its signature of `d` (the verdict's EIP-712 digest on `t`).
    function _verifierUA() internal virtual returns (bytes32);
    function _sigOf(address t, bytes32 d) internal view virtual returns (bytes memory);

    function _offVerifier() internal virtual override returns (bytes32) {
        return vOff;
    }

    bytes32 internal vOff;

    /// `L`'s `pqzProofCarry` (CTR-PQZ-0082): `PROOF`
    function _carryOfL() internal pure virtual returns (uint8) {
        return 0;
    }

    function setUp() public virtual override {
        super.setUp();
        vOff = _verifierUA();
        pCarry = _carryOfL();
        L = _make(V(4, true, 0, ALL, false, true, true));
        pCarry = 0;
        assertEq(IPqzToken(L).pqzVerifyConfig().verifier, vOff, "the verifier");
        // the history, through the fixture's helpers (the registry answering their verdicts)
        (uint64 d0, uint32 i0) = (_depositCount(L), uint32(IPqzPool(L).poolNextIndex()));
        _landPub(L, _pub(L, D1, 0, 3001));
        _landPub(L, _pub(L, D1, 0, 3002));
        uint64 s1 = _step1(L, 3003);
        // a public withdraw with the link (its link the case), a step A with the link, its link, then its step B the case
        PqzPoolWithdraw memory w = _w(L, 3010);
        (w.linkCommit, w.feeL) = (_c(3015), FEEL);
        _withdraw(L, w);
        PqzPoolWithdrawStepA memory a = _sa(L, 3020);
        (a.linkCommit, a.feeL) = (_c(3025), FEEL);
        _stepA(L, a);
        PqzPoolLinkOpen memory o = _linkOpen(a.nullifier, 3030);
        PqzPoolLink memory k = _linkOf(3030);
        IPqzPool(L).mtxPoolLink(o, k, P, _poolVerdict(L, IPqzPool(L).poolLinkStatement(o, k), P));
        // the cases
        n2 = _n(L, s1, _c(3040));
        b11 = _sb(a);
        o11 = _outH(3050, true).o;
        (lo, lk) = (_linkOpen(w.nullifier, 3060), _linkOf(3060));
        rq = _rq(L, d0, i0, 1, 3070);
        _auth(L, rq);
        _allow(rq.depositor, _rqDigest(L, rq, keccak256(OTHER_PROOF)));
        w9 = _w(L, 3080);
        (w9.linkCommit, w9.feeL) = (_c(3085), FEEL);
        a9 = _sa(L, 3090);
        (a9.linkCommit, a9.feeL) = (_c(3095), FEEL);
    }

    function _linkOpen(PqzPoolDigest memory nf, uint256 s) internal view returns (PqzPoolLinkOpen memory o) {
        PqzPoolLink memory k = _linkOf(s);
        (o.chainUid, o.token, o.nullifier, o.linkHash) = (EnvKit.codeUidOf(L), L, nf, keccak256(abi.encode(k)));
        (o.feeRecipient, o.validUntilBlock) = (_feeTo(), uint64(_vub()));
    }

    function _linkOf(uint256 s) internal pure returns (PqzPoolLink memory) {
        return PqzPoolLink(PqzCt.packMem(_blob(s, PqzCt.PK)), PqzCt.packMem(_blob(s + 1, PqzCt.V)));
    }

    // ------------------------------------------------------------------ the verdicts

    /// The verifier's verdict on `t` with proof system `psid` over `st` and `proof` (valid ten minutes, the current epoch).
    function _signed(address t, bytes32 psid, bytes memory st, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            t,
            block.chainid,
            psid,
            keccak256(st),
            keccak256(proof),
            IPqzToken(t).pqzVerifyConfig().pqzVerifierEpoch,
            uint64(block.timestamp + 600)
        );
        sv.sig.signature = _sigOf(t, _verdictDigest(sv.pqzVerdict));
    }

    function _verdictDigest(IPqzToken.PqzVerdict memory v) internal view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(_sep(v.token), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, v)));
    }

    function _pool(address t, bytes memory st) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        return _signed(t, IPqzPool(t).poolPsid(), st, P);
    }

    function _mismatch(uint8 f) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, f);
    }

    // ------------------------------------------------------------------ the entries

    uint8 internal constant STEP2 = 0;
    uint8 internal constant WITHDRAW = 1;
    uint8 internal constant STEPA = 2;
    uint8 internal constant STEPB = 3;
    uint8 internal constant LINK = 4;
    uint8 internal constant RAGEQUIT = 5;

    function _st(uint8 e) internal view returns (bytes memory) {
        if (e == STEP2) return IPqzPool(L).poolNoteInStatement(n2);
        if (e == WITHDRAW) return IPqzPool(L).poolWithdrawStatement(w9);
        if (e == STEPA) return IPqzPool(L).poolStepAStatement(a9);
        if (e == STEPB) return IPqzPool(L).poolStepBStatement(b11, o11);
        if (e == LINK) return IPqzPool(L).poolLinkStatement(lo, lk);
        return IPqzPool(L).poolRagequitStatement(rq, _none());
    }

    function _send(uint8 e, bytes memory proof, IPqzToken.PqzSignedVerdict memory sv) internal {
        if (e == STEP2) IPqzPool(L).mtxPoolDepositComplete(n2, proof, sv);
        else if (e == WITHDRAW) IPqzPool(L).mtxPoolWithdraw(w9, proof, sv);
        else if (e == STEPA) IPqzPool(L).mtxPoolWithdrawStepA(a9, proof, sv);
        else if (e == STEPB) IPqzPool(L).mtxPoolWithdrawStepB(b11, o11, proof, sv);
        else if (e == LINK) IPqzPool(L).mtxPoolLink(lo, lk, proof, sv);
        else IPqzPool(L).mtxPoolRagequit(rq, _none(), proof, _pqAuth(), sv);
    }

    /// Entry `e` without a verdict: refused, nothing written (`PqzVerdictMismatch(0)`: the empty verdict names no token).
    function _withoutVerdict(uint8 e) internal {
        uint256 total = NormalPqzToken(L).totalShielded();
        uint256 pool = NormalPqzToken(L).balanceOf(MetaTxLib.SHIELD_POOL);
        vm.expectRevert(_mismatch(0));
        this.sendExt(e, P, noVerdict());
        assertEq(NormalPqzToken(L).totalShielded(), total, "nothing leaves the shielded total");
        assertEq(NormalPqzToken(L).balanceOf(MetaTxLib.SHIELD_POOL), pool, "nothing leaves SHIELD_POOL");
        _send(e, P, _pool(L, _st(e))); // the control
    }

    /// Entry `e`'s verdict bound: another statement `(3)`, another proof `(4)`, the token's PQZL id `(2)`; the control lands.
    function _bound(uint8 e) internal {
        bytes memory st = _st(e);
        bytes32 ps = IPqzPool(L).poolPsid();
        // each verdict built before its `expectRevert` (building one reads the token and the registry)
        IPqzToken.PqzSignedVerdict memory sv = _signed(L, ps, bytes.concat(st, hex"00"), P);
        vm.expectRevert(_mismatch(3));
        this.sendExt(e, P, sv);
        sv = _signed(L, ps, st, OTHER_PROOF);
        vm.expectRevert(_mismatch(4));
        this.sendExt(e, P, sv);
        sv = _signed(L, NormalPqzToken(L).proofSystemId(), st, P);
        vm.expectRevert(_mismatch(2));
        this.sendExt(e, P, sv);
        _send(e, P, _pool(L, st));
    }

    function sendExt(uint8 e, bytes memory proof, IPqzToken.PqzSignedVerdict memory sv) external {
        _send(e, proof, sv);
    }

    function test_mtxPoolDepositComplete_withoutVerdict_refused() public {
        _withoutVerdict(STEP2);
    }

    function test_mtxPoolDepositComplete_verdictBound() public {
        _bound(STEP2);
    }

    function test_mtxPoolWithdraw_withoutVerdict_refused() public {
        _withoutVerdict(WITHDRAW);
    }

    function test_mtxPoolWithdraw_verdictBound() public {
        _bound(WITHDRAW);
    }

    function test_mtxPoolWithdrawStepA_withoutVerdict_refused() public {
        _withoutVerdict(STEPA);
    }

    function test_mtxPoolWithdrawStepA_verdictBound() public {
        _bound(STEPA);
    }

    function test_mtxPoolWithdrawStepB_withoutVerdict_refused() public {
        _withoutVerdict(STEPB);
    }

    function test_mtxPoolWithdrawStepB_verdictBound() public {
        _bound(STEPB);
    }

    function test_mtxPoolLink_withoutVerdict_refused() public {
        _withoutVerdict(LINK);
    }

    function test_mtxPoolLink_verdictBound() public {
        _bound(LINK);
    }

    function test_mtxPoolRagequit_withoutVerdict_refused() public {
        _withoutVerdict(RAGEQUIT);
    }

    function test_mtxPoolRagequit_verdictBound() public {
        _bound(RAGEQUIT);
    }

    // ------------------------------------------------------------------ the proof's hash in state (CTR-PQZ-0083)

    /// Entry `e`'s proof hash as its record's view gives it.
    function _kept(uint8 e) internal view returns (bytes32) {
        if (e == STEP2) return IPqzPool(L).poolDeposit(n2.depositNo).proofHash;
        if (e == WITHDRAW) return IPqzPool(L).poolNullifier(w9.nullifier).proofHash;
        if (e == STEPA) return IPqzPool(L).poolNullifier(a9.nullifier).proofHash;
        if (e == STEPB) return IPqzPool(L).poolStepA(b11.nullifier).proofHash;
        if (e == LINK) return IPqzPool(L).poolLink(lo.nullifier).proofHash;
        return IPqzPool(L).poolNullifier(rq.nullifier).proofHash;
    }

    /// Entry `e` with `proof` under a verdict naming `named`'s hash, undone after: the hash its record keeps.
    function _landsAs(uint8 e, bytes memory proof, bytes memory named) internal returns (bytes32 r) {
        IPqzToken.PqzSignedVerdict memory sv = _signed(L, IPqzPool(L).poolPsid(), _st(e), named);
        assertEq(_kept(e), 0, "none before");
        uint256 snap = vm.snapshotState();
        _send(e, proof, sv);
        r = _kept(e);
        vm.revertToState(snap);
    }

    /// On this `PROOF` token every entry needs its proof, and keeps that proof's hash.
    function test_proofHash_everyEntry() public virtual {
        _allow(rq.depositor, _rqDigest(L, rq, keccak256("")));
        for (uint8 e; e < 6; ++e) {
            // the verdict over the empty bytes' hash: nothing else refuses
            IPqzToken.PqzSignedVerdict memory sv = _signed(L, IPqzPool(L).poolPsid(), _st(e), "");
            vm.expectRevert(IPqzToken.PqzProofMissing.selector);
            this.sendExt(e, "", sv);
            assertEq(_landsAs(e, P, P), keccak256(P), "the proof's");
        }
    }

    /// A hidden deposit's two steps: step 1's hash in the depositor's debit record, step 2's in the deposit's.
    function test_proofHash_depositSteps() public {
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(L, 3600, true);
        PqzPoolDigest memory c = _c(3600);
        IPqzToken.PqzSignedVerdict memory sv =
            _signed(L, NormalPqzToken(L).proofSystemId(), _stmt(L, a, c, _dEmpty()), OTHER_PROOF);
        uint64 k = NormalPqzToken(L).pqzAccount(a.fromUA, a.keyVersion).sendCounter;
        n2 = _n(L, _depositCount(L), _c(3610));
        IPqzPool(L).mtxPoolDepositHidden(a, c, _dEmpty(), OTHER_PROOF, _pqAuth(), "", sv);
        assertEq(_kept(STEP2), 0, "none before step 2");
        _send(STEP2, P, _pool(L, _st(STEP2)));
        assertEq(_kept(STEP2), keccak256(P), "step 2's");
        assertEq(NormalPqzToken(L).pqzDebitRecord(a.fromUA, k).proofHash, keccak256(OTHER_PROOF), "step 1's");
    }

    /// Step A's hash and its step B's stay apart, each under its own view; the two page views name the same fields as the
    /// record views, for a record that has its hash and for one that has none.
    function test_proofHash_stepsApart_pages() public {
        IPqzToken.PqzSignedVerdict memory sv = _signed(L, IPqzPool(L).poolPsid(), _st(STEPB), OTHER_PROOF);
        _send(STEPB, OTHER_PROOF, sv);
        assertEq(IPqzPool(L).poolStepA(b11.nullifier).proofHash, keccak256(OTHER_PROOF), "step B's");
        assertEq(IPqzPool(L).poolNullifier(b11.nullifier).proofHash, keccak256(P), "step A's, unchanged");
        _send(STEPA, P, _pool(L, _st(STEPA)));
        _send(STEP2, P, _pool(L, _st(STEP2)));
        (PqzPoolSpendRecord[] memory r,) = IPqzPool(L).poolSpends(0, 100);
        uint256 seen;
        for (uint256 i; i < r.length; ++i) {
            for (uint256 j; j < 2; ++j) {
                PqzPoolDigest memory nf = j == 0 ? a9.nullifier : b11.nullifier;
                if (r[i].key != keccak256(abi.encode(nf))) continue;
                assertEq(
                    abi.encode(r[i].nullifier, r[i].stepA, r[i].link),
                    abi.encode(IPqzPool(L).poolNullifier(nf), IPqzPool(L).poolStepA(nf), IPqzPool(L).poolLink(nf))
                );
                assertEq(r[i].stepA.proofHash, j == 0 ? bytes32(0) : keccak256(OTHER_PROOF), "none before step B");
                seen |= 1 << j;
            }
        }
        assertEq(seen, 3, "both read");
        PqzPoolDepositRecord[] memory d = IPqzPool(L).poolDeposits(0, 100);
        for (uint256 i; i < d.length; ++i) {
            assertEq(abi.encode(d[i]), abi.encode(IPqzPool(L).poolDeposit(uint64(i))));
        }
        assertEq(d[n2.depositNo].proofHash, keccak256(P), "step 2's");
        assertEq(d[0].proofHash, 0, "a public deposit has no proof");
    }

    // ------------------------------------------------------------------ apart

    /// PQP-0060: the ragequit needs the verdict like every pool op: without it nothing leaves (the depositor's UA-ledger
    /// balance, `totalShielded`, `SHIELD_POOL`), the nullifier unspent; with it payout 1 is paid.
    function test_ragequit_needsVerdict() public {
        uint256 bal = _uaBal(L, rq.depositor);
        uint256 total = NormalPqzToken(L).totalShielded();
        vm.expectRevert(_mismatch(0));
        this.sendExt(RAGEQUIT, P, noVerdict());
        assertEq(_uaBal(L, rq.depositor), bal, "nothing paid");
        assertEq(NormalPqzToken(L).totalShielded(), total, "nothing leaves");
        assertEq(_kind(L, rq.nullifier), 0, "unspent");
        _send(RAGEQUIT, P, _pool(L, _st(RAGEQUIT)));
        assertEq(_uaBal(L, rq.depositor), bal + uint256(D1) * SCALE, "the control pays");
        assertEq(_kind(L, rq.nullifier), 2, "spent");
    }

    /// PQP-0061 for step 1: its verdict keeps the token's own id (op 1's): it lands under `proofSystemId()`, and under
    /// `poolPsid` it is `PqzVerdictMismatch(2)`.
    function test_step1_offchain_ownId() public {
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(L, 3100, true);
        PqzPoolDigest memory c = _c(3100);
        bytes memory st = _stmt(L, a, c, _dEmpty());
        uint64 n = _depositCount(L);
        IPqzToken.PqzSignedVerdict memory pool = _signed(L, IPqzPool(L).poolPsid(), st, P);
        vm.expectRevert(_mismatch(2));
        IPqzPool(L).mtxPoolDepositHidden(a, c, _dEmpty(), P, _pqAuth(), "", pool);
        IPqzPool(L)
            .mtxPoolDepositHidden(
                a, c, _dEmpty(), P, _pqAuth(), "", _signed(L, NormalPqzToken(L).proofSystemId(), st, P)
            );
        assertEq(_depositCount(L), n + 1, "lands under the token's own id");
    }

    /// Every `OFFCHAIN` token is two-step (PQP-0027's form table): the merged entry is `PoolWithdrawForm(2)` whatever the
    /// verdict (none, or one over its statement as it would be).
    function test_offchain_mergedEntry_refusedByForm() public {
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root, w.nullifier) = (EnvKit.codeUidOf(L), L, _root(L), _c(3200));
        (w.changeLeaf, w.salt, w.recipient, w.fee, w.feeRecipient) =
        (_c(3201), bytes16(uint128(3200)), bob, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
        PqzPoolOutput memory o = _outH(3210, true).o;
        bytes memory form = abi.encodeWithSelector(IPqzPool.PoolWithdrawForm.selector, uint8(2));
        vm.expectRevert(form);
        IPqzPool(L).mtxPoolWithdrawHidden(w, o, P, noVerdict());
        IPqzToken.PqzSignedVerdict memory sv = _pool(L, abi.encode(w, o)); // a verdict the verifier signed for it
        vm.expectRevert(form);
        IPqzPool(L).mtxPoolWithdrawHidden(w, o, P, sv);
    }

    /// The form on `OFFCHAIN` tokens: two-step under either matrix, with or without the link, on kinds 4 and 12.
    function test_offchainForm_isTwoStep() public {
        assertEq(IPqzPool(L).poolWithdrawForm(), 2, "kind 4, the link");
        assertEq(IPqzPool(_make(V(4, true, 1, ALL, false, false, true))).poolWithdrawForm(), 2, "kind 4, p2");
        assertEq(IPqzPool(_make(V(12, true, 0, ALL, false, false, false))).poolWithdrawForm(), 2, "kind 12");
    }

    /// Contract spec §18 Q9 = (a): a verifier change after step A that the step-B verdict cannot meet (modelled by a
    /// verifier whose key nobody here holds) leaves the step-A record waiting, unconsumed, with no deadline; when the issuer
    /// sets a fitting verifier again, step B lands with that verifier's verdict, the record consumed once.
    function test_stepB_quorumRaisedAfterStepA_waits() public {
        address t = _make(V(12, true, 0, ALL, false, false, true));
        _landPub(t, _pub(t, D1, 0, 3301));
        PqzPoolWithdrawStepA memory a = _sa(t, 3310);
        _stepA(t, a);
        PqzPoolWithdrawStepB memory b = _sb(a);
        PqzPoolOutput memory o = _outH(3320, true).o;
        bytes memory st = IPqzPool(t).poolStepBStatement(b, o);
        IPqzToken.PqzSignedVerdict memory old = _pool(t, st);
        bytes32 uid = EnvKit.codeUidOf(t);
        _switch(t, nid(address(0x0DD5)), uid);
        vm.expectRevert(_mismatch(5));
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, old);
        vm.warp(block.timestamp + 365 days);
        (,,, bool c) = _rec(t, a.nullifier);
        assertFalse(c, "waits, no deadline");
        _switch(t, vOff, uid);
        b.validUntilBlock = uint64(_vub());
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, _pool(t, IPqzPool(t).poolStepBStatement(b, o)));
        (,,, c) = _rec(t, a.nullifier);
        assertTrue(c, "lands with a fitting verifier");
        IPqzToken.PqzSignedVerdict memory again = _pool(t, IPqzPool(t).poolStepBStatement(b, o));
        vm.expectRevert(IPqzPool.PoolStepAConsumed.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, again);
    }

    /// The admin's verifier transfer to `next`, confirmed after the notice when there is one.
    function _switch(address t, bytes32 next, bytes32 uid) internal {
        vm.prank(ownerA);
        IPqzToken(t).pqzSetVerifier(next, uid);
        IPqzToken.PqzVerifyConfig memory vc = IPqzToken(t).pqzVerifyConfig();
        if (vc.verifier != next) {
            vm.warp(vc.eta);
            vm.prank(ownerA);
            IPqzToken(t).pqzSetVerifier(next, uid);
        }
        assertEq(IPqzToken(t).pqzVerifyConfig().verifier, next, "switched");
    }

    /// PQP-0028, re-review R-3 / R2-2: op 9 binds no key version. (1) step A's verdict signed, the recipient rotated, step A
    /// landing with that verdict: step B at the old version `StaleKeyVersion`, the record unconsumed; at the new version,
    /// with a verdict over the new key, it lands, once. (2) a rotation after step A lands: step B at step A's landing
    /// version `StaleKeyVersion`; at the newest version it lands. The control: no rotation, step B at version 0 lands. One
    /// token, a recipient per case (bob, carol, alice).
    function test_offchain_recipientRotatesBeforeStepALands() public {
        R = _tok(true);
        _landPub(R, _pub(R, D1, 0, 3401));
        for (uint256 r; r < 3; ++r) {
            _rotationCase(r);
        }
    }

    /// Case `r` with its own recipient (a rotation is a mocked registry answer, which a state snapshot would not undo).
    function _rotationCase(uint256 r) internal {
        address t = R;
        bytes32 to = [bob, carol, alice][r];
        PqzPoolWithdrawStepA memory a = _sa(t, 3410 + 10 * r);
        a.recipient = to;
        IPqzToken.PqzSignedVerdict memory va = _pool(t, IPqzPool(t).poolStepAStatement(a));
        if (r == 0) _rotate(t, to, 3450);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, va);
        if (r == 1) _rotate(t, to, 3460);
        PqzPoolWithdrawStepB memory b = _sb(a);
        PqzPoolOutput memory o = _outH(3470 + 10 * r, true).o;
        if (r < 2) {
            IPqzToken.PqzSignedVerdict memory stale = _pool(t, IPqzPool(t).poolStepBStatement(b, o));
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, to, uint64(0), uint64(1)));
            this.stepBExt(b, o, stale);
            (,,, bool c0) = _rec(t, a.nullifier);
            assertFalse(c0, "the record waits");
            b.recipientKeyVersion = 1;
        }
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, _pool(t, IPqzPool(t).poolStepBStatement(b, o)));
        (,,, bool c) = _rec(t, a.nullifier);
        assertTrue(c, "lands");
        IPqzToken.PqzSignedVerdict memory again = _pool(t, IPqzPool(t).poolStepBStatement(b, o));
        vm.expectRevert(IPqzPool.PoolStepAConsumed.selector);
        this.stepBExt(b, o, again);
    }

    function stepBExt(PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o, IPqzToken.PqzSignedVerdict memory sv)
        external
    {
        IPqzPool(R).mtxPoolWithdrawStepB(b, o, P, sv);
    }
}

/// The EOA verifier of `VKEY_V`: a native signature over the registry's UA auth digest.
contract PqzPoolOffchainEoaTest is PqzPoolOffchainCases {
    uint256 internal constant VKEY_V = 0xA77E57;

    function _verifierUA() internal view override returns (bytes32) {
        return nid(vm.addr(VKEY_V));
    }

    function _sigOf(address, bytes32 d) internal view override returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(VKEY_V, reg.uaAuthDigest(vOff, UAKinds.PURPOSE_PQZ_VERDICT, d));
        return abi.encodePacked(r, s, v);
    }
}

/// An `mldsa65` verifier UA (the fixture's ML-DSA stand-in accepts its signature bytes).
contract PqzPoolOffchainMldsaTest is PqzPoolOffchainCases {
    function _verifierUA() internal override returns (bytes32) {
        return _mldsaUA(91);
    }

    function _sigOf(address, bytes32) internal pure override returns (bytes memory) {
        return new bytes(ML65_SIG);
    }
}
