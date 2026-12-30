// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {
    PqzPoolDigest,
    PqzPoolDelivery,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolTyped,
    PqzPoolWithdrawHidden
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {PqzPoolWithdrawBase} from "./PqzPoolWithdraw.t.sol";
import {PqzPoolPackedCases} from "./PqzPoolPackedCases.sol";

/// @notice pqz-pool L2 Task 14 (PQP-0027, PQP-0035, PQP-0061): the merged hidden withdraw (`poolWithdrawForm() = 1`:
///         `PRECOMPILE`, Cauchy MDS, association `ALL`, no link). Its checks before op 10 (PQP-0026's without the association and
///         link, plus op 1's credit checks for the recipient and the openings), the statement the token rebuilds from the
///         packed fields (core §7.4), the payout credit in op 1's layout with the fields as received, the nullifier record and
///         only `fee` out of `SHIELD_POOL`. Synthetic withdraws run on fresh fixture tokens: the empty tree's root, the change
///         leaf `merkle-op.json`'s `append-seq-0` (op 13 replayed), op 10 accepted on its exact input; the `entries.json` row
///         replays op 10 and op 13. UNAUDITED.
contract PqzPoolWithdrawHiddenTest is PqzPoolWithdrawBase {
    using PqzPoolPackedCases for PqzPoolPackedCases.Case;

    /// the entry's gas at `test_blob_writeAsReceived_gas`'s withdraw (U0, C0, the design set); payment from state A2 (the
    /// blob's origin): 23,492,425 -> 23,556,420; CTR-PQZ-0083 (the proof's hash in the spend's record): -> 23,667,304
    uint256 internal constant GAS_PIN = 23_667_304;
    /// below one pack of `u` (`test_blob_writeAsReceived_gas` checks it against the measured pack)
    uint256 internal constant GAS_MARGIN = 45_000;

    /// a synthetic output: its packed fields and their `be8` coefficients
    struct Out {
        PqzPoolOutput o;
        bytes u;
        bytes vR;
        bytes vA;
    }

    // ------------------------------------------------------------------ helpers

    /// the merged form exists at this set (`PqzSet.POOL_MERGED_WITHDRAW`; not at `n2560-kmax16384`, PQP-0003)
    modifier merged() {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW);
        _;
    }

    function _aud(address t) internal view returns (bool) {
        return NormalPqzToken(t).auditorMode() != ZetherTypes.AuditorMode.NONE;
    }

    /// `append-seq-0`'s leaf: the change of a fresh token's first insert (its op 13 row loaded)
    function _leaf0() internal returns (PqzPoolDigest memory d) {
        MerkleRow memory r = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(r.input, r.output);
        d = _dAt(r.input, 32);
    }

    function _dAt(bytes memory b, uint256 off) internal pure returns (PqzPoolDigest memory d) {
        assembly ("memory-safe") {
            mstore(d, mload(add(add(b, 32), off)))
            mstore(add(d, 32), mload(add(add(b, 64), off)))
        }
    }

    /// A merged hidden withdraw on fresh token `t`: its current root, the nullifier from `seed`, the change `append-seq-0`,
    /// `WFEE` to `_feeTo()`, the payout to `bob` at key version 0, no relayer, the empty delivery.
    function _wh(address t, uint256 seed) internal returns (PqzPoolWithdrawHidden memory w) {
        w.chainUid = EnvKit.codeUidOf(t);
        w.token = t;
        w.root = _root(t);
        w.nullifier = _c(seed);
        w.changeLeaf = _leaf0();
        w.salt = bytes16(uint128(seed));
        (w.recipient, w.fee, w.feeRecipient) = (bob, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
    }

    /// A canonical output from `seed` (every lane below 2^40), `vAuditor` iff `aud`.
    function _outH(uint256 seed, bool aud) internal pure returns (Out memory x) {
        (x.u, x.vR) = (_blob(seed, PqzCt.PK), _blob(seed + 1, PqzCt.V));
        if (aud) x.vA = _blob(seed + 2, PqzCt.V);
        x.o.u = PqzCt.packMem(x.u);
        x.o.vRecipient = PqzCt.packMem(x.vR);
        x.o.vAuditor = PqzCt.packMem(x.vA);
    }

    function _op10(bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(10), uint32(st.length), st, proof);
    }

    /// Op 10 accepted on exactly the statement the view gives for `(w, o)`.
    function _armH(address t, PqzPoolWithdrawHidden memory w, PqzPoolOutput memory o) internal {
        pq.accept(_op10(IPqzPool(t).poolWithdrawHiddenStatement(w, o), P));
    }

    function _sendH(address t, PqzPoolWithdrawHidden memory w, PqzPoolOutput memory o) internal {
        _armH(t, w, o);
        IPqzPool(t).mtxPoolWithdrawHidden(w, o, P, noVerdict());
    }

    function _ref(PqzPoolWithdrawHidden memory w) internal pure returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", w.chainUid, w.token, w.nullifier));
    }

    /// The statement built here from the spec (core §7.4), independent of the token's builder.
    function _want(address t, PqzPoolWithdrawHidden memory w, Out memory x) internal view returns (bytes memory b) {
        bool c1 = IPqzPool(t).poolConfig().ragequitMode == 1;
        bool a = _aud(t);
        bytes32 tag = c1
            ? (a ? PqzPoolStmtLib.WITHDRAW_HIDDEN_C1U1 : PqzPoolStmtLib.WITHDRAW_HIDDEN_C1U0)
            : (a ? PqzPoolStmtLib.WITHDRAW_HIDDEN_C0U1 : PqzPoolStmtLib.WITHDRAW_HIDDEN_C0U0);
        uint256[6] memory pi = IPqzPool(t).poolConstant();
        b = bytes.concat(
            abi.encode(tag, IPqzPool(t).poolPsid(), block.chainid, t, w.chainUid, PqzPoolTyped.ctxOfWithdrawHidden(w)),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encode(w.root, w.nullifier, w.changeLeaf)
        );
        if (c1) {
            uint256 q = PqzSet.Q;
            b = bytes.concat(
                b,
                bytes16(bytes32(w.vMemo.w0)),
                abi.encodePacked(uint64(uint64(bytes8(w.salt)) % q), uint64(uint64(bytes8(w.salt << 64)) % q))
            );
        }
        b = bytes.concat(b, abi.encodePacked(w.fee), _pkOf(w.recipient));
        if (a) b = bytes.concat(b, _pkOf(NormalPqzToken(t).auditorUA()));
        b = bytes.concat(b, x.u, x.vR, x.vA);
    }

    /// the fixture's registered key of `ua` (`statement_transfer.json` row 0's keys)
    function _pkOf(bytes32 ua) internal view returns (bytes memory) {
        if (ua == bob) return _slice(txStmt, 640 + PqzCt.PK, PqzCt.PK);
        assertEq(ua, aud, "the fixture's auditor");
        return _slice(txStmt, 640 + 2 * PqzCt.PK, PqzCt.PK);
    }

    function _blobOf(address t, PqzPoolWithdrawHidden memory w) internal view returns (bytes memory) {
        return IPqzToken(t).pqzEntryBlob(_ref(w));
    }

    // ------------------------------------------------------------------ the statement (core §7.4, PQP-0027, PQP-0061)

    /// The row's token for this set (the design set's `A0C0L0U0`, `n2048-kmax1024`'s `A0C1L0U1`), "" where no row lands.
    function _rowV() internal pure returns (bool ok, V memory v) {
        bytes32 n = keccak256(bytes(PqzSet.NAME));
        if (n == keccak256("n2304-kmax4096")) return (true, V(4, false, 0, ALL, false, false, false));
        if (n == keccak256("n2048-kmax1024")) return (true, V(4, false, 0, ALL, true, false, true));
    }

    /// The `WITHDRAW-HIDDEN` row (k = 3) of fixture token `variant`: its arguments, statement, proof and `APPEND`.
    function _rowH(string memory variant)
        internal
        view
        returns (
            PqzPoolWithdrawHidden memory w,
            bytes memory st,
            bytes memory proof,
            bytes memory ain,
            bytes memory aout
        )
    {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[3]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolWithdrawHidden");
        w = _argsH(j, string.concat(r, ".args."));
        ain = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].input"));
        aout = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].output"));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(proof), vm.parseJsonBytes32(j, string.concat(r, ".proofKeccak")), "the row file's proof");
    }

    function _argsH(string memory j, string memory a) internal pure returns (PqzPoolWithdrawHidden memory w) {
        w.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        w.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        w.root = _dg(j, string.concat(a, "root"));
        w.nullifier = _dg(j, string.concat(a, "nullifier"));
        w.changeLeaf = _dg(j, string.concat(a, "changeLeaf"));
        w.vMemo = _dg(j, string.concat(a, "vMemo"));
        w.salt = bytes16(vm.parseJsonBytes(j, string.concat(a, "salt")));
        w.recipient = vm.parseJsonBytes32(j, string.concat(a, "recipient"));
        w.recipientKeyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "recipientKeyVersion")));
        w.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        w.fee = uint64(vm.parseJsonUint(j, string.concat(a, "fee")));
        w.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        w.openingsHash = vm.parseJsonBytes32(j, string.concat(a, "openingsHash"));
        w.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
        assertEq(vm.parseJsonUint(j, string.concat(a, "delivery.kemScheme")), 0, "the row's empty delivery");
    }

    function _dg(string memory j, string memory k) internal pure returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (vm.parseJsonUint(j, string.concat(k, ".w0")), vm.parseJsonUint(j, string.concat(k, ".w1")));
    }

    /// The row's `out` in the packed wire form, from its statement's `be8` lanes (`u`, `v_R`, `v_a` after the keys).
    function _rowOut(bytes memory st, bool c1, bool a) internal pure returns (Out memory x) {
        uint256 o = 440 + (c1 ? 32 : 0) + PqzCt.PK * (a ? 2 : 1);
        x.u = _slice(st, o, PqzCt.PK);
        x.vR = _slice(st, o + PqzCt.PK, PqzCt.V);
        if (a) x.vA = _slice(st, o + PqzCt.PK + PqzCt.V, PqzCt.V);
        x.o.u = PqzCt.packMem(x.u);
        x.o.vRecipient = PqzCt.packMem(x.vR);
        x.o.vAuditor = PqzCt.packMem(x.vA);
    }

    /// Fixture token `v` with its script's rows 0–2 landed (step 1, step 2, the public deposit): its tree holds the row's root.
    function _rowTokenH(V memory v) internal returns (address t) {
        string memory n = _name(v);
        t = _rowToken(v);
        Row memory s2 = _row2(n);
        _arm(s2);
        IPqzPool(t).mtxPoolDepositComplete(s2.n, s2.proof, noVerdict());
        (PqzPoolPublicDeposit memory p, bytes memory ain, bytes memory aout,,) = _rowPub(n);
        pq.loadRow(ain, aout);
        _give(t, alice, D1 * SCALE);
        _send(t, p);
    }

    /// Where the set has a landed `WITHDRAW-HIDDEN` row: the view over the row's packed `out` equals the row's statement
    /// (`pqz-stmt`'s from the same ciphertext) and the row lands with its proof and its `APPEND`. On every set: the view's
    /// bytes equal this test's own builder's (core §7.4) on `U0`, `U1` and `C1U1` tokens.
    function test_statement_rows() public merged {
        (bool has, V memory rv) = _rowV();
        uint256 snap = vm.snapshotState();
        if (has) {
            address t = _rowTokenH(rv);
            (PqzPoolWithdrawHidden memory w, bytes memory st, bytes memory proof, bytes memory ain, bytes memory aout) =
                _rowH(_name(rv));
            assertEq(w.token, t, "the row's token");
            Out memory x = _rowOut(st, rv.c, rv.u);
            bytes memory got = IPqzPool(t).poolWithdrawHiddenStatement(w, x.o);
            assertEq(got, st, _name(rv));
            assertEq(got, _want(t, w, x), "the row: this test's builder");
            pq.accept(_op10(st, proof));
            pq.loadRow(ain, aout);
            IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, proof, noVerdict());
            assertEq(_kind(t, w.nullifier), 1, "the row lands");
            bytes32[3] memory h = PqzOrigin.proofHashes(IPqzToken(t).pqzEntryBlob(_ref(w)), t);
            assertEq(h[0], keccak256(proof), "CTR-PQZ-0083: the proof's hash, from the payout's blob");
            assertEq(h[1] | h[2], 0, "no step A, no link");
        }
        vm.revertToState(snap); // the synthetic tokens below reuse the row token's salt
        V[3] memory vs = [_u0(), _u1(), V(4, false, 0, ALL, true, false, true)];
        for (uint256 k; k < 3; ++k) {
            address s = _make(vs[k]);
            PqzPoolWithdrawHidden memory y = _wh(s, 500 + k);
            if (vs[k].c) y.vMemo = PqzPoolDigest((uint256(7) << 192) | (uint256(9) << 128), 0);
            Out memory z = _outH(600 + k, vs[k].u);
            bytes memory b = IPqzPool(s).poolWithdrawHiddenStatement(y, z.o);
            assertEq(b, _want(s, y, z), _name(vs[k]));
            assertEq(b.length, (vs[k].u ? 696 + 24 * PqzSet.N : 568 + 16 * PqzSet.N) + (vs[k].c ? 32 : 0), "its length");
        }
    }

    /// PQP-0061: the view returns the statement where the entry refuses for a reason the statement does not hold: a spent
    /// nullifier, a sender that is not `relayer`, a passed `validUntilBlock`.
    function test_view_repeatsNoEntryCheck() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 510);
        Out memory x = _outH(610, false);
        bytes memory want = _want(t, w, x);
        _sendH(t, w, x.o); // the nullifier spent
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        assertEq(IPqzPool(t).poolWithdrawHiddenStatement(w, x.o), want, "spent");
        PqzPoolWithdrawHidden memory r = _wh(t, 511);
        r.relayer = address(0xAB);
        vm.prank(address(0xCD));
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdrawHidden(r, x.o, P, noVerdict());
        vm.prank(address(0xCD));
        assertEq(IPqzPool(t).poolWithdrawHiddenStatement(r, x.o), _want(t, r, x), "not the relayer");
        PqzPoolWithdrawHidden memory e = _wh(t, 512);
        vm.roll(e.validUntilBlock + 1);
        vm.expectRevert(IPqzPool.PoolExpired.selector);
        IPqzPool(t).mtxPoolWithdrawHidden(e, x.o, P, noVerdict());
        assertEq(IPqzPool(t).poolWithdrawHiddenStatement(e, x.o), _want(t, e, x), "expired");
    }

    // ------------------------------------------------------------------ the form and the credit checks (PQP-0027, A-9)

    /// A token of the two-step form (`OFFCHAIN`: `poolWithdrawForm() = 2`) refuses the merged entry, `PoolWithdrawForm(2)`;
    /// the merged-form token takes it (the control).
    function test_form2Token_refused() public {
        vm.skip(!PqzSet.HAS_POOL);
        address t = _offTok(4, false);
        assertEq(IPqzPool(t).poolWithdrawForm(), 2);
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root, w.recipient, w.validUntilBlock) =
        (EnvKit.codeUidOf(t), t, _root(t), bob, uint64(_vub()));
        Out memory x = _outH(620, false);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolWithdrawForm.selector, uint8(2)));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        if (!PqzSet.POOL_MERGED_WITHDRAW) return; // no merged-form token at this set
        address m = _make(_u0());
        assertEq(IPqzPool(m).poolWithdrawForm(), 1);
        PqzPoolWithdrawHidden memory y = _wh(m, 520);
        _sendH(m, y, x.o);
        assertEq(_kind(m, y.nullifier), 1, "the control lands");
    }

    /// An unregistered recipient: `AccountNotRegistered(ua)`.
    function test_credit_AccountNotRegistered() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 530);
        Out memory x = _outH(630, false);
        bytes32 nobody = bytes32(uint256(0xA11CE5));
        w.recipient = nobody;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AccountNotRegistered.selector, nobody));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        w.recipient = bob;
        _sendH(t, w, x.o);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// `recipientKeyVersion` not the recipient's current version: `StaleKeyVersion(ua, kv, current)`.
    function test_credit_StaleKeyVersion() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 540);
        Out memory x = _outH(640, false);
        w.recipientKeyVersion = 1;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(1), uint64(0)));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        w.recipientKeyVersion = 0;
        _sendH(t, w, x.o);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// On a PQZH value token a recipient of a kind that holds no PQZH value: `PqzhHolderKind(ua, kind)` (the token's `psid`
    /// set to `PQZH_ID` in storage, the recipient's kind mocked `MSIG`); with its kind mocked `MLDSA65` the same call lands.
    function test_credit_PqzhHolderKind() public merged {
        vm.skip(!PqzSet.HAS_PQZH);
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 550);
        Out memory x = _outH(650, false);
        _armH(t, w, x.o);
        vm.store(t, bytes32(PQZ_ROOT + 2), PqzSet.PQZH_ID);
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (bob)), abi.encode(UAKinds.MSIG));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzhHolderKind.selector, bob, UAKinds.MSIG));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (bob)), abi.encode(UAKinds.MLDSA65));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// With the auditor copy the recipient is not the auditor: `AuditorAsParty(ua)`.
    function test_credit_AuditorAsParty() public merged {
        address t = _make(_u1());
        assertEq(NormalPqzToken(t).auditorUA(), aud);
        PqzPoolWithdrawHidden memory w = _wh(t, 560);
        Out memory x = _outH(660, true);
        w.recipient = aud;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuditorAsParty.selector, aud));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        w.recipient = bob;
        _sendH(t, w, x.o);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// `u` all zero: `ZeroU()`; `u` empty: `BadPayload(0)`.
    function test_credit_ZeroU() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 570);
        Out memory x = _outH(670, false);
        PqzPoolOutput memory z = _with(x.o, 0, new bytes(PqzCt.PKP));
        vm.expectRevert(IPqzToken.ZeroU.selector);
        IPqzPool(t).mtxPoolWithdrawHidden(w, z, P, noVerdict());
        z = _with(x.o, 0, ""); // review A-5: an empty `u` is a wrong length, not a zero `u`
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0)));
        IPqzPool(t).mtxPoolWithdrawHidden(w, z, P, noVerdict());
        _sendH(t, w, x.o);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// Not an opening token: `openingsHash` non-zero is `PoolFieldForMode()`, an opening present `BadPayload`; 0 and empty
    /// land.
    function test_openingsHash_mismatch() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 580);
        Out memory x = _outH(680, false);
        w.openingsHash = keccak256(abi.encode(x.o.openingTo, x.o.openingAuditor));
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        w.openingsHash = 0;
        PqzPoolOutput memory o = x.o;
        o.openingTo.x25519Eph = bytes32(uint256(1));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0)));
        IPqzPool(t).mtxPoolWithdrawHidden(w, o, P, noVerdict());
        o.openingTo.x25519Eph = 0;
        _sendH(t, w, o);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// `vAuditor` present iff `auditorMode ≠ NONE` (PQP-0035), always on `OPTIONAL`: present on a `NONE` token and absent
    /// on an `OPTIONAL` one are `BadPayload(length)`; the right shape lands on each.
    function test_vAuditor_presentIffAuditorMode() public merged {
        address n = _make(_u0());
        address o = _make(_u1());
        assertEq(uint8(NormalPqzToken(o).auditorMode()), uint8(ZetherTypes.AuditorMode.OPTIONAL));
        PqzPoolWithdrawHidden memory wn = _wh(n, 590);
        PqzPoolWithdrawHidden memory wo = _wh(o, 591);
        Out memory yes = _outH(690, true);
        Out memory no = _outH(690, false);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCt.VP));
        IPqzPool(n).mtxPoolWithdrawHidden(wn, yes.o, P, noVerdict());
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0)));
        IPqzPool(o).mtxPoolWithdrawHidden(wo, no.o, P, noVerdict());
        _sendH(n, wn, no.o);
        _sendH(o, wo, yes.o);
        assertEq(_kind(n, wn.nullifier), 1, "NONE lands without");
        assertEq(_kind(o, wo.nullifier), 1, "OPTIONAL lands with");
    }

    // ------------------------------------------------------------------ the packed fields (PQP-0027's wire form)

    /// PQP-0027 (plan Task 14 property 2, `packed_no_unused_bit_assert`; controller call T14-1, option (b')): no packed
    /// field has a bit that belongs to no coefficient, `N·PACK_BITS` (a `u`) and `16·PACK_BITS` (a `v`) multiples of 8,
    /// read from `PqzSet`. A forge test at every pool set (the default here, the others on CI) in place of the
    /// compile-time assertion, which solc cannot state over `PqzSet`'s library members without a generator change.
    function test_packed_noUnusedBit() public {
        vm.skip(!PqzSet.HAS_POOL);
        assertEq(PqzSet.N * PqzSet.PACK_BITS % 8, 0, "N*PACK_BITS");
        assertEq(16 * PqzSet.PACK_BITS % 8, 0, "16*PACK_BITS");
    }

    /// PQP-0027's table (`PqzPoolPackedCases`) on `mtxPoolWithdrawHidden` and on `poolWithdrawHiddenStatement`, an `OPTIONAL`
    /// token (all three fields present): the positive control first (the view's statement; the entry lands, then rolled
    /// back), then one change at a time per field, each refused with the table's error by both.
    function test_packed_cases() public merged {
        address t = _make(_u1());
        PqzPoolWithdrawHidden memory w = _wh(t, 700);
        Out memory x = _outH(710, true);
        assertEq(IPqzPool(t).poolWithdrawHiddenStatement(w, x.o), _want(t, w, x), "the control: the view");
        uint256 snap = vm.snapshotState();
        _sendH(t, w, x.o);
        assertEq(_kind(t, w.nullifier), 1, "the control: the entry lands");
        vm.revertToState(snap);
        PqzPoolPackedCases.Case[6] memory cs = PqzPoolPackedCases.cases();
        for (uint256 f; f < 3; ++f) {
            bytes memory lanes = f == 0 ? x.u : f == 1 ? x.vR : x.vA;
            for (uint256 k; k < 6; ++k) {
                PqzPoolOutput memory o = _with(x.o, f, cs[k].field(lanes));
                bytes memory e = cs[k].err(lanes);
                vm.expectRevert(e);
                IPqzPool(t).poolWithdrawHiddenStatement(w, o);
                vm.expectRevert(e);
                IPqzPool(t).mtxPoolWithdrawHidden(w, o, P, noVerdict());
            }
        }
        assertEq(_kind(t, w.nullifier), 0, "nothing written");
    }

    function _with(PqzPoolOutput memory o, uint256 f, bytes memory b) internal pure returns (PqzPoolOutput memory r) {
        r = PqzPoolOutput(o.u, o.vRecipient, o.vAuditor, o.openingTo, o.openingAuditor);
        if (f == 0) r.u = b;
        else if (f == 1) r.vRecipient = b;
        else r.vAuditor = b;
    }

    // ------------------------------------------------------------------ the payout credit (PQP-0027, A-10)

    /// The blob is op 1's layout: `R ‖ P(v_f) ‖ tail`, `R = salt ‖ P(u ‖ vRecipient) ‖ [P(vAuditor)] ‖ recipient`, the sender-only
    /// `P(v_f)` and `ownTag` zero at full width, `tail`'s key versions the recipient's (and the auditor's), its count `1 + a`;
    /// the op-1 reader (`PqzCore.rOf` behind `pqzEntryBlob`'s callers) reads `R` from it.
    function test_blob_isOp1Layout() public merged {
        for (uint256 a; a < 2; ++a) {
            address t = _make(a == 1 ? _u1() : _u0());
            PqzPoolWithdrawHidden memory w = _wh(t, 720 + a);
            Out memory x = _outH(730 + a, a == 1);
            _sendH(t, w, x.o);
            bytes memory b = _blobOf(t, w);
            uint256 rl = 16 + PqzCt.PKP + PqzCt.VP * (1 + a) + 32;
            assertEq(b.length, rl + PqzCt.VP + 32 + 8 * (1 + a) + 65 + 1, "the length");
            assertEq(uint8(b[b.length - 1]), 1 + a, "u8(1 + a)");
            assertEq(_slice(b, rl, PqzCt.VP), new bytes(PqzCt.VP), "P(v_f) zero");
            assertEq(_slice(b, rl + PqzCt.VP, 32), new bytes(32), "ownTag zero");
            assertEq(uint64(bytes8(_slice(b, rl + PqzCt.VP + 32, 8))), 0, "the recipient's version");
            assertEq(bytes32(_slice(b, rl - 32, 32)), bob, "R ends with the recipient");
            assertEq(bytes16(_slice(b, 0, 16)), w.salt, "R starts with the salt");
        }
    }

    /// The blob's `P(u ‖ vRecipient)` and `P(vAuditor)` are the calldata fields' bytes, and the token's own expansion of them
    /// (the pending ciphertext the wallet reads) is the statement's `be8` words.
    function test_blob_holdsFieldsAsReceived() public merged {
        address t = _make(_u1());
        PqzPoolWithdrawHidden memory w = _wh(t, 740);
        Out memory x = _outH(750, true);
        uint64 i = NormalPqzToken(t).pqzAccount(bob, 0).pendingCount;
        _sendH(t, w, x.o);
        bytes memory b = _blobOf(t, w);
        assertEq(_slice(b, 16, PqzCt.PKP), x.o.u, "P(u) as received");
        assertEq(_slice(b, 16 + PqzCt.PKP, PqzCt.VP), x.o.vRecipient, "P(vRecipient) as received");
        assertEq(_slice(b, 16 + PqzCt.PKP + PqzCt.VP, PqzCt.VP), x.o.vAuditor, "P(vAuditor) as received");
        assertEq(
            NormalPqzToken(t).pqzPendingCt(bob, 0, i), bytes.concat(x.u, x.vR), "the expansion: the statement's lanes"
        );
    }

    /// L-8: a repack of canonical input writes the same bytes, so only the gas sees it: the entry's regular gas at this call
    /// is at most `GAS_PIN + GAS_MARGIN`, `GAS_MARGIN` below the measured cost of one pack of `u` (both figures in
    /// runs/2026-12-05-pqz-pool-l2-14-gas.txt).
    function test_blob_writeAsReceived_gas() public merged {
        vm.skip(!_set()); // the design set's figure
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 760);
        Out memory x = _outH(770, false);
        _armH(t, w, x.o);
        uint256 g = gasleft();
        bytes memory again = PqzCt.packMem(x.u);
        uint256 pack = g - gasleft();
        assertEq(again, x.o.u);
        g = gasleft();
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        uint256 used = g - gasleft();
        emit log_named_uint("entry gas", used);
        emit log_named_uint("pack of u gas", pack);
        assertLt(GAS_MARGIN, pack, "the margin is below one pack of u");
        assertLe(used, GAS_PIN + GAS_MARGIN, "the entry's gas");
    }

    /// The whole ciphertext stays in state: the blob (SSTORE2) holds `out`'s fields, read back by `pqzEntryBlob` and the
    /// pending entry.
    function test_ciphertextInState() public merged {
        address t = _make(_u1());
        PqzPoolWithdrawHidden memory w = _wh(t, 780);
        Out memory x = _outH(790, true);
        _sendH(t, w, x.o);
        address ptr = address(uint160(_spendWord(t, w.nullifier, 0)));
        assertEq(SSTORE2.read(ptr), _blobOf(t, w), "the record's blob is the entry's");
        bytes memory b = SSTORE2.read(ptr);
        assertEq(
            _slice(b, 16, PqzCt.PKP + 2 * PqzCt.VP),
            bytes.concat(x.o.u, x.o.vRecipient, x.o.vAuditor),
            "u, vRecipient, vAuditor in state"
        );
    }

    /// One pending slot of `(recipient, recipientKeyVersion)` and `Credited(recipient, index, keyVersion, entryRef)`.
    function test_pendingSlot_andCredited() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 800);
        Out memory x = _outH(810, false);
        uint64 i = NormalPqzToken(t).pqzAccount(bob, 0).pendingCount;
        _armH(t, w, x.o);
        vm.expectEmit(true, true, false, true, t);
        emit IPqzToken.Credited(bob, i, 0, _ref(w));
        IPqzPool(t).mtxPoolWithdrawHidden(w, x.o, P, noVerdict());
        assertEq(NormalPqzToken(t).pqzAccount(bob, 0).pendingCount, i + 1, "one pending slot");
        assertTrue(NormalPqzToken(t).pqzPending(bob, 0, i) != 0, "the slot written");
    }

    /// `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`; `entryPtr[entryRef]` the blob,
    /// the nullifier record's `outBlob` the same pointer; another nullifier another entry.
    function test_entryPtr_andEntryRef() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 820);
        Out memory x = _outH(830, false);
        _sendH(t, w, x.o);
        bytes32 ref = _ref(w);
        address ptr = address(uint160(uint256(vm.load(t, bytes32(uint256(keccak256(abi.encode(ref, PQZ_ROOT + 9))))))));
        assertTrue(ptr != address(0), "entryPtr[entryRef]");
        assertEq(address(uint160(_spendWord(t, w.nullifier, 0))), ptr, "the record's outBlob");
        assertEq(IPqzToken(t).pqzEntryBlob(ref), SSTORE2.read(ptr), "the blob");
        assertEq(
            PqzOrigin.blobAt(IPqzToken(t), bob, 0, IPqzToken(t).pqzAccount(bob, 0).pendingCount - 1), ptr, "the slot's"
        );
        PqzOrigin.check(ptr, t, w.chainUid, ref, 2, bytes32(w.nullifier.w0), w.nullifier.w1, true);
        PqzOrigin.word(ptr, t, ref);
        bytes32 other = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", w.chainUid, w.token, _c(821)));
        assertEq(IPqzToken(t).pqzEntryBlob(other), "", "no entry under another nullifier");
    }

    /// S-5: the nullifier record's `auditorEpoch` (beside `outBlob`) equals `entryAuditorEpoch[entryRef]`, at epoch 0 and at a
    /// non-zero epoch (set in storage, slot 0 byte 26).
    function test_nullifierRecord_auditorEpoch() public merged {
        for (uint32 e; e < 2; ++e) {
            address t = _make(e == 0 ? _u1() : V(4, false, 0, ALL, true, false, true));
            uint32 epoch = e == 0 ? 0 : 3;
            uint256 s0 = uint256(vm.load(t, bytes32(PQZ_ROOT)));
            vm.store(
                t, bytes32(PQZ_ROOT), bytes32((s0 & ~(uint256(type(uint32).max) << 208)) | (uint256(epoch) << 208))
            );
            (uint32 got,,,,) = NormalPqzToken(t).auditorState();
            assertEq(got, epoch, "the epoch set");
            PqzPoolWithdrawHidden memory w = _wh(t, 840 + e);
            Out memory x = _outH(850 + e, true);
            _sendH(t, w, x.o);
            uint256 rec = uint32(_spendWord(t, w.nullifier, 0) >> 160);
            uint256 ent = uint256(vm.load(t, bytes32(uint256(keccak256(abi.encode(_ref(w), PQZ_ROOT + 26))))));
            assertEq(rec, epoch, "the record's auditorEpoch");
            assertEq(rec, ent, "entryAuditorEpoch[entryRef]");
        }
    }

    /// Only `fee` leaves `SHIELD_POOL` (to `feeRecipient`); the recipient's public balance does not move; `totalShielded`
    /// falls by `fee`.
    function test_onlyFeeLeavesShieldPool() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 860);
        Out memory x = _outH(870, false);
        uint256 pool = IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL);
        uint256 ts = NormalPqzToken(t).totalShielded();
        uint256 rb = _bal(t, bob);
        _sendH(t, w, x.o);
        assertEq(IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL), pool - WFEE * SCALE, "only the fee out of SHIELD_POOL");
        assertEq(_bal(t, w.feeRecipient), WFEE * SCALE, "the fee to its recipient");
        assertEq(_bal(t, bob), rb, "no public payout");
        assertEq(NormalPqzToken(t).totalShielded(), ts - WFEE, "totalShielded");
    }

    /// The disclosure path reads leg 0, the recipient's (`RECEIVER_X`, the blob's `u` and `vRecipient` expanded); leg 1 is
    /// `BadPayload`.
    function test_disclosure_leg0Only() public merged {
        address t = _make(_u0());
        PqzPoolWithdrawHidden memory w = _wh(t, 880);
        Out memory x = _outH(890, false);
        _sendH(t, w, x.o);
        bytes memory st = NormalPqzToken(t).disclosureStatement(_ref(w), 0, 7, 1, 0);
        assertEq(_slice(st, 288 + PqzCt.PK, PqzCt.PK + PqzCt.V), bytes.concat(x.u, x.vR), "leg 0: u, vRecipient");
        vm.expectPartialRevert(IPqzToken.BadPayload.selector);
        NormalPqzToken(t).disclosureStatement(_ref(w), 1, 7, 1, 0);
    }

    /// PQP-0026's clarification on this entry: a malformed delivery is `DeliveryMalformed()` with no call to op 10; the
    /// well-formed call reaches it (one op 10 call, answered `ProofRejected()` with no accepted input).
    function test_malformedDelivery_noVerifierCall() public merged {
        address t = _make(V(4, false, 0, ALL, true, false, false)); // CREATOR: a delivery is the mode's field
        PqzPoolWithdrawHidden memory w = _wh(t, 900);
        Out memory x = _outH(910, false);
        w.delivery = _dFull(1);
        w.delivery.kemCt = _blob(2, 1599);
        (bytes memory ret, uint256 k) = _tryH(t, w, x.o);
        assertEq(ret, abi.encodeWithSelector(IPqzPool.DeliveryMalformed.selector));
        assertEq(k, 0, "no op 10 call");
        w.delivery = _dFull(1);
        (ret, k) = _tryH(t, w, x.o);
        assertEq(ret, abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        assertEq(k, 1, "the control: op 10 asked once");
    }

    function _tryH(address t, PqzPoolWithdrawHidden memory w, PqzPoolOutput memory o)
        internal
        returns (bytes memory ret, uint256 k)
    {
        vm.startStateDiffRecording();
        bool ok;
        (ok, ret) = t.call(abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (w, o, P, noVerdict())));
        Vm.AccountAccess[] memory r = vm.stopAndReturnStateDiff();
        if (ok) ret = "";
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && r[i].account == PQZ && r[i].data.length > 0 && uint8(r[i].data[0]) == 10) ++k;
        }
    }
}
