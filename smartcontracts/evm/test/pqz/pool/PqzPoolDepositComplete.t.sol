// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolDigest, PqzPoolDelivery, PqzPoolNoteIn, IPqzPoolHash} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {HookLeg} from "../../zether/ZetherWrapped.t.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";
import {PqzPoolStep1Base} from "./PqzPoolStep1Base.sol";

/// @notice pqz-pool L2 Task 11 (PQP-0021, PQP-0009, PQP-0007, PQP-0061): the hidden deposit's step 2, `R_NOTE_IN` (op 8)
///         over a statement the token builds from state, only the leaf from calldata; the leaf into the slot step 1
///         reserved, by op 13 on a `PRECOMPILE` token (the stand-in, its `APPEND` rows from `entries.json`) and by the hash
///         library on an `OFFCHAIN` one. Step 1 lands as in Task 10 (op 1 mocked on its exact input); op 8 is the stand-in's
///         accept set on its exact input, or the verdict on `OFFCHAIN`. UNAUDITED.
contract PqzPoolDepositCompleteTest is PqzPoolStep1Base {
    uint256 internal constant S_COMPLETED = 131; // completedDeposit (8 uint32 to a slot)
    uint256 internal constant S_RING = 65; // notes.roots[j] at 65 + 2j
    uint256 internal constant S_LEAVES = 125; // notes.leaves[n]
    uint256 internal constant BODY = 192; // the statement's body: π 48 ‖ label 64 ‖ c 64 ‖ cm 64 ‖ pk_pool ‖ u ‖ v_t
    uint256 internal constant O_C = BODY + 48 + 64;
    uint256 internal constant O_CM = O_C + 64;
    bytes32 internal constant NOTE_IN_TYPEHASH = keccak256(
        "PqzPoolNoteIn(bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock)"
        "PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant DIGEST_TYPEHASH = keccak256("PqzPoolDigest(uint256 w0,uint256 w1)");

    PqzPoolPrecompile internal pq;

    /// a step-2 row of `entries.json` (k = 1)
    struct Row {
        PqzPoolNoteIn n;
        bytes st;
        bytes proof;
        bytes appendIn;
        bytes appendOut;
        PqzPoolDigest root;
    }

    function setUp() public override {
        super.setUp();
        pq = _standIn(); // op 8 and op 13 (the fixture's mocks of ops 1, 3, 6, 7 and 15 answer before it)
    }

    // ------------------------------------------------------------------ rows and helpers

    /// The step-2 row (k = 1) of fixture token `variant`.
    function _row2(string memory variant) internal view returns (Row memory w) {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[1]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositComplete");
        w.n.chainUid = vm.parseJsonBytes32(j, string.concat(r, ".args.chainUid"));
        w.n.token = vm.parseJsonAddress(j, string.concat(r, ".args.token"));
        w.n.depositNo = uint64(vm.parseJsonUint(j, string.concat(r, ".args.depositNo")));
        w.n.leaf.w0 = vm.parseJsonUint(j, string.concat(r, ".args.leaf.w0"));
        w.n.leaf.w1 = vm.parseJsonUint(j, string.concat(r, ".args.leaf.w1"));
        w.n.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(r, ".args.validUntilBlock")));
        w.root.w0 = vm.parseJsonUint(j, string.concat(r, ".root.w0"));
        w.root.w1 = vm.parseJsonUint(j, string.concat(r, ".root.w1"));
        if (vm.keyExistsJson(j, string.concat(r, ".merkle[0]"))) {
            w.appendIn = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].input"));
            w.appendOut = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].output"));
        }
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        w.st = vm.parseJsonBytes(f, ".stmt");
        w.proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(w.st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(w.proof), vm.parseJsonBytes32(j, string.concat(r, ".proofKeccak")), "the row file's proof");
    }

    /// Fixture token `v` with its step 1 (row k = 0) landed: deposit 0 pending.
    function _rowToken(V memory v) internal returns (address t) {
        t = _make(v);
        (IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d, bytes memory st,) =
            _row(_name(v));
        _accept(st, P);
        IPqzPool(t).mtxPoolDepositHidden(a, c, d, P, _pqAuth(), "", _verdictFor(t, st, P));
        assertEq(_depositCount(t), 1);
    }

    /// The row's op 8 input accepted by the stand-in, and its `APPEND` loaded.
    function _arm(Row memory w) internal {
        pq.accept(_op8(w.st, w.proof));
        pq.loadRow(w.appendIn, w.appendOut);
    }

    function _op8(bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(8), uint32(st.length), st, proof);
    }

    /// A step 1 of `alice` on `t` (Task 10's `_land`, its own arguments); returns its deposit number.
    function _step1(address t, uint256 seed) internal returns (uint64 n) {
        n = _depositCount(t);
        bool aud = NormalPqzToken(t).auditorMode() != ZetherTypes.AuditorMode.NONE;
        _land(t, _sinkArgs(t, seed, aud), _c(seed), _dEmpty());
    }

    function _n(address t, uint64 no, PqzPoolDigest memory leaf) internal view returns (PqzPoolNoteIn memory) {
        return PqzPoolNoteIn(EnvKit.codeUidOf(t), t, no, leaf, uint64(_vub()));
    }

    /// The op 8 answer for `n` on `t`: the stand-in accepts exactly its input (`PRECOMPILE`), or the verdict over exactly its
    /// statement and proof (`OFFCHAIN`); returns the verdict argument.
    function _proved(address t, PqzPoolNoteIn memory n) internal returns (IPqzToken.PqzSignedVerdict memory) {
        bytes memory st = IPqzPool(t).poolNoteInStatement(n);
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) return _poolVerdict(t, st, P);
        pq.accept(_op8(st, P));
        return noVerdict();
    }

    function _complete(address t, PqzPoolNoteIn memory n) internal {
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
    }

    /// `_verdictFor` with field 2 the pool's id (PQP-0061).
    function _poolVerdict(address t, bytes memory st, bytes memory proof)
        internal
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        IPqzToken.PqzVerifyConfig memory vc = IPqzToken(t).pqzVerifyConfig();
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            t,
            block.chainid,
            IPqzPool(t).poolPsid(),
            keccak256(st),
            keccak256(proof),
            vc.pqzVerifierEpoch,
            uint64(block.timestamp + 600)
        );
        sv.sig.signature = hex"5157";
        bytes32 d =
            MessageHashUtils.toTypedDataHash(_sep(t), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, sv.pqzVerdict)));
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (vc.verifier, UAKinds.PURPOSE_PQZ_VERDICT, d, sv.sig)),
            ""
        );
    }

    /// The leaf of `k4-precompile-mds-all-A0C0L0U0`'s step 2 and its `APPEND` at index 0 (Cauchy): at index 0 the frontier
    /// is empty, so the same call is any Cauchy `PRECOMPILE` token's first insert of that leaf.
    function _leaf0() internal view returns (Row memory w) {
        w = _row2(_name(_u0()));
    }

    function _copy(PqzPoolNoteIn memory n) internal pure returns (PqzPoolNoteIn memory) {
        return PqzPoolNoteIn(n.chainUid, n.token, n.depositNo, PqzPoolDigest(n.leaf.w0, n.leaf.w1), n.validUntilBlock);
    }

    function _slice2(bytes memory b, uint256 from) internal pure returns (bytes memory) {
        return _slice(b, from, b.length - from);
    }

    function _ctx(PqzPoolNoteIn memory n) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                NOTE_IN_TYPEHASH,
                n.chainUid,
                n.token,
                n.depositNo,
                keccak256(abi.encode(DIGEST_TYPEHASH, n.leaf.w0, n.leaf.w1)),
                n.validUntilBlock
            )
        );
    }

    function _status(address t, uint256 no) internal view returns (uint8) {
        return uint8(_depositWord(t, no, 5) >> 104);
    }

    /// calls into `to` among `r` (with `op` its first input byte when `op` is non-zero)
    function _calls(Vm.AccountAccess[] memory r, address to, uint8 op) internal pure returns (uint256 k) {
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && r[i].account == to && (op == 0 || (r[i].data.length > 0 && uint8(r[i].data[0]) == op))) ++k;
        }
    }

    function _libCalls(Vm.AccountAccess[] memory r, bytes4 sel) internal pure returns (uint256 k) {
        for (uint256 i; i < r.length; ++i) {
            if (
                r[i].kind == VmSafe.AccountAccessKind.StaticCall && r[i].account == address(PqzPoolHashMds)
                    && r[i].data.length >= 4 && bytes4(r[i].data) == sel
            ) ++k;
        }
    }

    function _failedFlag() internal view returns (uint256) {
        return uint256(vm.load(address(vm), bytes32("failed")));
    }

    // ------------------------------------------------------------------ the statement (PQP-0061, core §7.2)

    /// `test_<view>_rows`: after each fixture token's step 1 (row 0), `poolNoteInStatement` of its step-2 arguments equals
    /// the row byte for byte: `NOTE-IN` `C0` and `C1`, an `OFFCHAIN` token, a Poseidon2 token (the label by `PqzPoolHashP2`).
    function test_statement_rows() public {
        if (!_set()) return; // the rows' fixture tokens are those of n2304-kmax4096 (the other sets' rows: CI)
        V[4] memory vs =
            [_u0(), V(4, false, 0, ALL, true, false, false), _off(), V(4, false, 1, ALL, false, false, true)];
        for (uint256 k; k < 4; ++k) {
            address t = _rowToken(vs[k]);
            Row memory w = _row2(_name(vs[k]));
            assertEq(w.n.token, t, "the row's token");
            bytes memory st = IPqzPool(t).poolNoteInStatement(w.n);
            assertEq(st, w.st, _name(vs[k]));
            assertEq(st.length, 560 + 16 * 2304, "560 + 16N");
        }
    }

    /// The body, past the 192-byte header, is built from state: a record field changed by `vm.store` moves it (the
    /// commitment `c`), and of the calldata only `leaf` moves it (at `cm`, nowhere else); `validUntilBlock`, `chainUid` and
    /// `token` move only the header's `ctx` word (offset 160). `depositNo` names the state read: `test_ctx_bindsDepositNo`.
    function test_statementBody_fromState_onlyLeafFromCalldata() public {
        address t = _make(_off());
        uint64 no = _step1(t, 50);
        PqzPoolNoteIn memory n = _n(t, no, _c(70));
        bytes memory st = IPqzPool(t).poolNoteInStatement(n);
        bytes memory body = _slice2(st, BODY);
        // calldata other than the leaf: the body unchanged, the ctx word moved
        PqzPoolNoteIn memory m = _n(t, no, _c(70));
        (m.validUntilBlock, m.chainUid, m.token) = (n.validUntilBlock + 1, bytes32(uint256(7)), address(0xBEEF));
        bytes memory s2 = IPqzPool(t).poolNoteInStatement(m);
        assertEq(_slice2(s2, BODY), body, "the body ignores every calldata field but the leaf");
        assertTrue(_stWord(s2, 5) != _stWord(st, 5), "ctx moved");
        // the leaf: exactly the cm bytes move
        m = _n(t, no, _c(71));
        s2 = IPqzPool(t).poolNoteInStatement(m);
        assertEq(_slice(s2, BODY, O_CM - BODY), _slice(st, BODY, O_CM - BODY), "before cm");
        assertEq(_slice(s2, O_CM, 64), abi.encode(_c(71)), "cm = n.leaf");
        assertEq(_slice2(s2, O_CM + 64), _slice2(st, O_CM + 64), "after cm");
        // a record field (the commitment's w0) changed in state: the c bytes move
        assertEq(_slice(st, O_C, 64), abi.encode(_c(50)), "c = the record's commitment");
        vm.store(t, bytes32(_at(no, S_DEPOSITS) + 2), bytes32(uint256(5)));
        s2 = IPqzPool(t).poolNoteInStatement(n);
        assertEq(uint256(bytes32(_slice(s2, O_C, 32))), 5, "c read from the record");
        assertEq(_slice2(s2, O_C + 32), _slice2(st, O_C + 32), "nothing else");
    }

    /// `ctx` binds `validUntilBlock`: the same call with only it changed has another word at offset 160 (the `hashStruct` of
    /// its struct) and the row's proof is `ProofRejected()`; the unchanged call lands (the control).
    function test_ctx_bindsValidUntilBlock() public {
        if (!_set()) return;
        address t = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        _arm(w);
        PqzPoolNoteIn memory m = _copy(w.n);
        m.validUntilBlock -= 1;
        bytes memory s2 = IPqzPool(t).poolNoteInStatement(m);
        assertTrue(_stWord(s2, 5) != _stWord(w.st, 5), "another ctx");
        assertEq(_stWord(s2, 5), _ctx(m), "the hashStruct of the changed struct");
        assertEq(_stWord(w.st, 5), _ctx(w.n), "the row's ctx");
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        IPqzPool(t).mtxPoolDepositComplete(m, w.proof, noVerdict());
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_status(t, 0), 2);
    }

    /// `ctx` binds `depositNo`: two pending credits, two structs that differ in `depositNo` only; the words at offset 160
    /// differ and each is the `hashStruct` of its own struct under the pinned `PqzPoolNoteIn` typehash.
    function test_ctx_bindsDepositNo() public {
        address t = _make(_off());
        _step1(t, 51);
        _step1(t, 52);
        PqzPoolNoteIn memory a = _n(t, 0, _c(72));
        PqzPoolNoteIn memory b = _n(t, 1, _c(72));
        bytes32 ca = _stWord(IPqzPool(t).poolNoteInStatement(a), 5);
        bytes32 cb = _stWord(IPqzPool(t).poolNoteInStatement(b), 5);
        assertTrue(ca != cb);
        assertEq(ca, _ctx(a));
        assertEq(cb, _ctx(b));
    }

    /// The proof binds the leaf: the row's call with another leaf (canonical) and the row's proof is `ProofRejected()`.
    function test_changedInput_proofRejected() public {
        if (!_set()) return;
        address t = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        _arm(w);
        PqzPoolNoteIn memory m = _copy(w.n);
        m.leaf = _c(73);
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        IPqzPool(t).mtxPoolDepositComplete(m, w.proof, noVerdict());
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_status(t, 0), 2, "the control lands");
    }

    // ------------------------------------------------------------------ the effects (PQP-0021, PQP-0009)

    /// The row's step 2 lands: the leaf at index 0, the root the row's, the record `status = 2` and `leafIndex`, the credit
    /// consumed, the completion log `[0]`, `PoolDeposited(0, 0, leaf)`.
    function test_lands_insertsLeaf_setsStatus2_logsCompletion() public {
        if (!_set()) return;
        address t = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        _arm(w);
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDeposited(0, 0, w.n.leaf);
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(uint64(_pw(t, 0)), 1, "nextIndex");
        assertEq(_pw(t, S_RING + 2), w.root.w0, "the row's root");
        assertEq(_pw(t, S_RING + 3), w.root.w1);
        assertEq(uint256(vm.load(t, bytes32(_at(0, S_LEAVES)))), w.n.leaf.w0, "leaves[0]");
        assertEq(uint256(vm.load(t, bytes32(_at(0, S_LEAVES) + 1))), w.n.leaf.w1);
        assertEq(_status(t, 0), 2, "status 2");
        assertEq(uint32(_depositWord(t, 0, 5) >> 64), 0, "leafIndex");
        (,,, bool used) = _sinkCredit(t, 0);
        assertTrue(used, "credit consumed");
        assertEq(_pw(t, S_COMPLETED), 1, "one completion");
        assertEq(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_COMPLETED)))), 0, "completedDeposit[0] = 0");
    }

    function test_reservedReleased() public {
        if (!_set()) return;
        address t = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        _arm(w);
        assertEq(_reserved(t), 1);
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_reserved(t), 0, "the reserved slot released");
    }

    /// The completion log: nine step 2s landing in the reverse order of their deposits; `completedDeposit` holds their
    /// numbers in landing order, eight to a slot (the ninth opens the second slot).
    function test_completionLog_packsEightPerSlot() public {
        address t = _make(_off());
        for (uint256 i; i < 9; ++i) {
            _step1(t, 100 + i);
        }
        for (uint256 i = 9; i > 0; --i) {
            _complete(t, _n(t, uint64(i - 1), _c(200 + i)));
        }
        assertEq(_pw(t, S_COMPLETED), 9, "length 9");
        bytes32 base = keccak256(abi.encode(ROOT + S_COMPLETED));
        uint256 s0 = uint256(vm.load(t, base));
        for (uint256 i; i < 8; ++i) {
            assertEq(uint32(s0 >> (32 * i)), 8 - i, "slot 0, in landing order");
        }
        assertEq(uint256(vm.load(t, bytes32(uint256(base) + 1))), 0, "slot 1: depositNo 0 alone");
        assertEq(uint64(_pw(t, 0)), 9, "nine leaves");
        for (uint256 i; i < 9; ++i) {
            assertEq(uint32(_depositWord(t, i, 5) >> 64), 8 - i, "leafIndex in landing order");
        }
    }

    // ------------------------------------------------------------------ refusals

    function test_unknownCredit() public {
        address t = _make(_off());
        PqzPoolNoteIn memory n = _n(t, 5, _c(74));
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, uint64(5)));
        IPqzPool(t).mtxPoolDepositComplete(n, P, noVerdict());
    }

    /// A public deposit's record (`source = 2`) has no sink credit: `PoolCreditUnknown`.
    function test_publicDepositNo_refused() public {
        address t = _make(_off());
        uint64 no = _step1(t, 53);
        PqzPoolNoteIn memory n = _n(t, no, _c(75));
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        bytes32 k = bytes32(_at(no, S_DEPOSITS) + 5);
        uint256 w5 = uint256(vm.load(t, k));
        vm.store(t, k, bytes32((w5 & ~(uint256(0xff) << 96)) | (uint256(2) << 96)));
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, no));
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
        vm.store(t, k, bytes32(w5));
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
    }

    function test_consumedTwice() public {
        address t = _make(_off());
        uint64 no = _step1(t, 54);
        PqzPoolNoteIn memory n = _n(t, no, _c(76));
        _complete(t, n);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolCreditConsumed.selector, no));
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
    }

    /// Unsigned: a stranger sends it and the same leaf lands.
    function test_anyoneMaySend() public {
        address t = _make(_off());
        uint64 no = _step1(t, 55);
        PqzPoolNoteIn memory n = _n(t, no, _c(77));
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        vm.prank(address(0xA11CE5));
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
        assertEq(_status(t, no), 2);
        assertEq(uint256(vm.load(t, bytes32(_at(0, S_LEAVES)))), _c(77).w0);
    }

    /// An attempt past its `validUntilBlock` is `PoolExpired()`; a fresh proof for a later block lands in the same
    /// transaction (the guard does not hold the reverted attempt: the second call into the token is not refused).
    function test_expiredAttempt_freshProofLands() public {
        address t = _make(_off());
        uint64 no = _step1(t, 56);
        PqzPoolNoteIn memory n = _n(t, no, _c(78));
        n.validUntilBlock = uint64(block.number);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        vm.roll(block.number + 1);
        vm.expectRevert(IPqzPool.PoolExpired.selector);
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
        n.validUntilBlock = uint64(block.number + 10);
        _complete(t, n);
        assertEq(_status(t, no), 2);
    }

    // ------------------------------------------------------------------ PAUSE, FREEZE, compliance (kinds 12 / 13)

    /// Kind 12's row token: step 2 under `PAUSE` and with its depositor frozen lands (no value leaves the depositor).
    function test_openUnderPauseAndFreeze() public {
        if (!_set()) return;
        V memory v = _reg();
        address t = _rowToken(v);
        Row memory w = _row2(_name(v));
        _arm(w);
        vm.startPrank(issuer);
        IRegulatedToken(t).pause(REF, uint64(block.timestamp + 1 days), EnvKit.codeUidOf(t));
        IRegulatedToken(t).freeze(alice, REF, 0, EnvKit.codeUidOf(t));
        vm.stopPrank();
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_status(t, 0), 2);
    }

    /// Kind 12: step 2 makes no call into the compliance registry (admission was step 1's, PQP-0070).
    function test_noComplianceRead() public {
        if (!_set()) return;
        V memory v = _reg();
        address t = _rowToken(v);
        Row memory w = _row2(_name(v));
        _arm(w);
        vm.expectCall(address(creg), bytes(""), 0);
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_status(t, 0), 2);
    }

    // ------------------------------------------------------------------ the tree's path (PQP-0007, PQP-0119)

    /// A scripted step 2 on a `PRECOMPILE` fixture token lands with its recorded op 13 row loaded; without it the stand-in's
    /// miss rule fails the test (the flag set, the poison root stored), never another revert.
    function test_step2_needsItsOp13Row() public {
        if (!_set()) return;
        address t = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        pq.accept(_op8(w.st, w.proof));
        uint256 snap = vm.snapshotState();
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict()); // no revert: the miss answers the poison
        assertEq(_failedFlag(), 1, "a miss marks the test failed");
        assertEq(_pw(t, S_RING + 2), type(uint256).max, "the poison, not a root");
        vm.store(address(vm), bytes32("failed"), bytes32(0)); // this test's own miss, on purpose
        vm.revertToState(snap);
        pq.loadRow(w.appendIn, w.appendOut);
        IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        assertEq(_failedFlag(), 0);
        assertEq(_pw(t, S_RING + 2), w.root.w0, "the row's root");
    }

    /// A `PRECOMPILE` token's step 2 makes the one `APPEND` call its row records and no call into the hash library's
    /// compression; an `OFFCHAIN` token's step 2 makes no op 13 call (its tree is then the library's); the two tokens' note
    /// trees after the same leaf are equal (the op's answer and the library's compressions agree).
    function test_treePath_followsVerifyMode() public {
        if (!_set()) return;
        address a = _rowToken(_u0());
        Row memory w = _row2(_name(_u0()));
        _arm(w);
        vm.startStateDiffRecording();
        IPqzPool(a).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        Vm.AccountAccess[] memory ra = vm.stopAndReturnStateDiff();
        assertEq(_calls(ra, PqzSafety.PQZ, 13), 1, "PRECOMPILE: one op 13 call");
        assertEq(_libCalls(ra, IPqzPoolHash.compress.selector), 0, "PRECOMPILE: no compression by the library");
        assertEq(_libCalls(ra, IPqzPoolHash.sponge.selector), 1, "the label's sponge");
        address b = _make(_off());
        uint64 no = _step1(b, 57);
        IPqzToken.PqzSignedVerdict memory v = _proved(b, _n(b, no, w.n.leaf));
        vm.startStateDiffRecording();
        IPqzPool(b).mtxPoolDepositComplete(_n(b, no, w.n.leaf), P, v);
        Vm.AccountAccess[] memory rb = vm.stopAndReturnStateDiff();
        assertEq(_calls(rb, PqzSafety.PQZ, 13), 0, "OFFCHAIN: no op 13 call");
        assertEq(_libCalls(rb, IPqzPoolHash.compress.selector), 32, "OFFCHAIN: 32 compressions");
        assertEq(uint64(_pw(a, 0)), uint64(_pw(b, 0)), "nextIndex");
        for (uint256 s = 1; s <= 4; ++s) {
            assertEq(_pw(a, s), _pw(b, s), "frontier[0], frontier[1]");
        }
        for (uint256 s = S_RING; s < S_RING + 4; ++s) {
            assertEq(_pw(a, s), _pw(b, s), "roots[0], roots[1]");
        }
        assertEq(vm.load(a, bytes32(_at(0, S_LEAVES))), vm.load(b, bytes32(_at(0, S_LEAVES))), "leaves[0]");
    }

    /// The interface token code calls the hash through (controller call T11-1) has the hash libraries' selectors.
    function test_hashIface_selectors() public pure {
        assertEq(IPqzPoolHash.compress.selector, PqzPoolHashMds.compress.selector);
        assertEq(IPqzPoolHash.sponge.selector, PqzPoolHashMds.sponge.selector);
        assertEq(IPqzPoolHash.compress.selector, PqzPoolHashP2.compress.selector);
        assertEq(IPqzPoolHash.sponge.selector, PqzPoolHashP2.sponge.selector);
    }

    // ------------------------------------------------------------------ re-entry (Part C)

    /// Step 2 called from inside another entry of the token (a wrapped token's leg re-entering from `mtxWrapShield`) is
    /// `Reentrancy()`; the harness disarmed, the same call lands (`HookLeg`, Task 10's harness).
    function test_reentry_refused() public {
        if (!_set()) return;
        _releaseWrapped();
        HookLeg hook = new HookLeg();
        IFactoryToken.TokenConfig memory c = _cfg(MAX_SHIELDED);
        c.features = (1 << GovernanceBits.PAYABLE);
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(hook), 1, 1);
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.maxFee) = (1, MAX_FEE);
        p.denominations = new uint64[](1);
        p.denominations[0] = 1_000_000;
        c.conf.pqzPool = p;
        address t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "hook-pool-2");
        _holders(t);
        hook.mint(address(this), 2 * SCALE);
        hook.approve(t, type(uint256).max);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(hook), SCALE, alice);
        uint64 no = _step1(t, 58);
        Row memory w = _leaf0();
        PqzPoolNoteIn memory n = _n(t, no, w.n.leaf);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        pq.loadRow(w.appendIn, w.appendOut);
        hook.arm(t, abi.encodeCall(IPqzPool.mtxPoolDepositComplete, (n, P, v)));
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(hook), SCALE, bob);
        assertEq(_status(t, no), 1);
        hook.arm(address(0), "");
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
        assertEq(_status(t, no), 2);
    }
}
