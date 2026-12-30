// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {
    IPqzPoolHash,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolRagequitAuth,
    PqzPoolTyped,
    PqzPoolWithdraw
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {PqzPoolWithdrawBase} from "./PqzPoolWithdraw.t.sol";
import {PqzPoolPackedCases} from "./PqzPoolPackedCases.sol";

/// @notice pqz-pool L2 Task 17 (PQP-0030, PQP-0032, PQP-0033, PQP-0009): the ragequit. Its checks in PQP-0030's order before the
///         depositor's `poolAuth` (over `PqzPoolRagequitAuth(r, keccak256(proof))`, purpose `pqz-pool`, the registry mock on
///         exactly its digest) and the proof, op 12 over a statement the token builds with the **stored** leaf (§7.6 of the
///         core), the nullifier record (kind 2) and the spend log, the payout to the depositor's own account (payout 1: public
///         units out of `SHIELD_POOL`; payout 2: a PQZ credit from `out`). Open under `PAUSE` and `FREEZE`, no association
///         check. Synthetic ragequits run on `OFFCHAIN` fixture tokens (the Solidity tree, a public deposit of `alice` first);
///         the `entries.json` rows replay op 12 on the four ragequit tokens of the set. The excluded depositor's ragequit is
///         Task 18's (controller call T17-3). UNAUDITED.
abstract contract PqzPoolRagequitBase is PqzPoolWithdrawBase {
    /// a synthetic output: its packed fields and their `be8` coefficients
    struct Out {
        PqzPoolOutput o;
        bytes u;
        bytes vR;
        bytes vA;
    }

    // ------------------------------------------------------------------ helpers

    function _aud(address t) internal view returns (bool) {
        return NormalPqzToken(t).auditorMode() != ZetherTypes.AuditorMode.NONE;
    }

    /// `alice`'s public deposit of `D1` on `t` (landed); returns its deposit number and leaf index.
    function _dep(address t, uint256 seed) internal returns (uint64 n, uint32 idx) {
        (n, idx) = (_depositCount(t), uint32(uint64(_pw(t, 0))));
        _landPub(t, _pub(t, D1, 0, seed));
    }

    /// A ragequit of deposit `n` at leaf `idx` on `t`, nullifier from `seed`: payout 1 of `D1`, or payout 2 at key version 0.
    function _rq(address t, uint64 n, uint32 idx, uint8 payout, uint256 seed)
        internal
        view
        returns (PqzPoolRagequit memory r)
    {
        r = PqzPoolRagequit(
            EnvKit.codeUidOf(t),
            t,
            alice,
            n,
            idx,
            _c(seed),
            payout,
            payout == 1 ? D1 : 0,
            0,
            bytes16(uint128(seed)),
            bytes32(0),
            uint64(_vub())
        );
    }

    /// A canonical output from `seed` (every lane below 2^40), `vAuditor` iff `aud`.
    function _outR(uint256 seed, bool aud) internal pure returns (Out memory x) {
        (x.u, x.vR) = (_blob(seed, PqzCt.PK), _blob(seed + 1, PqzCt.V));
        if (aud) x.vA = _blob(seed + 2, PqzCt.V);
        x.o.u = PqzCt.packMem(x.u);
        x.o.vRecipient = PqzCt.packMem(x.vR);
        x.o.vAuditor = PqzCt.packMem(x.vA);
    }

    function _none() internal pure returns (PqzPoolOutput memory o) {}

    /// A copy of `o`'s field references (a field set on the copy leaves `o` as it is).
    function _cp(PqzPoolOutput memory o) internal pure returns (PqzPoolOutput memory c) {
        (c.u, c.vRecipient, c.vAuditor, c.openingTo, c.openingAuditor) =
        (o.u, o.vRecipient, o.vAuditor, o.openingTo, o.openingAuditor);
    }

    function _op12(bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(12), uint32(st.length), st, proof);
    }

    /// The digest the depositor's `poolAuth` signs: `PqzPoolRagequitAuth(r, proofHash)` under the token's domain.
    function _rqDigest(address t, PqzPoolRagequit memory r, bytes32 proofHash) internal view returns (bytes32) {
        return
            MessageHashUtils.toTypedDataHash(_sep(t), PqzPoolTyped.ctxOfRagequitAuth(PqzPoolRagequitAuth(r, proofHash)));
    }

    /// Op 12 for `(r, o)` on `t`: the stand-in accepts exactly its input (`PRECOMPILE`), or the verdict over exactly its
    /// statement and `P` (`OFFCHAIN`).
    function _proved(address t, PqzPoolRagequit memory r, PqzPoolOutput memory o)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        bytes memory st = IPqzPool(t).poolRagequitStatement(r, o);
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) return _poolVerdict(t, st, P);
        pq.accept(_op12(st, P));
        return noVerdict();
    }

    /// Proved, signed by the depositor over `P`'s hash, sent.
    function _land(address t, PqzPoolRagequit memory r, PqzPoolOutput memory o) internal {
        IPqzToken.PqzSignedVerdict memory v = _proved(t, r, o);
        _allow(r.depositor, _rqDigest(t, r, keccak256(P)));
        IPqzPool(t).mtxPoolRagequit(r, o, P, _pqAuth(), v);
    }

    /// The depositor's `poolAuth` accepted on exactly `r`'s digest over `P` (before an `expectRevert`: it reads the token).
    function _auth(address t, PqzPoolRagequit memory r) internal {
        _allow(r.depositor, _rqDigest(t, r, keccak256(P)));
    }

    /// The call, no proof armed.
    function _call(address t, PqzPoolRagequit memory r, PqzPoolOutput memory o) internal {
        IPqzPool(t).mtxPoolRagequit(r, o, P, _pqAuth(), noVerdict());
    }

    function _uaBal(address t, bytes32 ua) internal view returns (uint256) {
        return IUALedger(t).balanceOfUA(ua);
    }

    function _hiddenTok() internal returns (address) {
        return _make(V(4, true, 0, ALL, false, false, false));
    }

    function _hiddenTokU1() internal returns (address) {
        return _make(V(4, true, 0, ALL, false, false, true));
    }

    /// The statement's prefix up to `nf` (core §7.6), built here from the spec: the header, the record's depositor, `π`,
    /// `be8(idx)`, the stored leaf `leaf`, the label `H_6(π; depositNo)` (the matrix's hash library), `nf`.
    function _prefix(address t, PqzPoolRagequit memory r, bytes32 depositor, PqzPoolDigest memory leaf)
        internal
        view
        returns (bytes memory)
    {
        bool c1 = IPqzPool(t).poolConfig().ragequitMode == 1;
        bytes32 tag;
        if (r.payout == 1) {
            tag = c1 ? PqzPoolStmtLib.RAGEQUIT_PUB_C1 : PqzPoolStmtLib.RAGEQUIT_PUB_C0;
        } else if (_aud(t)) {
            tag = c1 ? PqzPoolStmtLib.RAGEQUIT_HID_C1U1 : PqzPoolStmtLib.RAGEQUIT_HID_C0U1;
        } else {
            tag = c1 ? PqzPoolStmtLib.RAGEQUIT_HID_C1U0 : PqzPoolStmtLib.RAGEQUIT_HID_C0U0;
        }
        uint256[6] memory pi = IPqzPool(t).poolConstant();
        return bytes.concat(
            abi.encode(tag, IPqzPool(t).poolPsid(), block.chainid, t, r.chainUid, PqzPoolTyped.ctxOfRagequit(r)),
            abi.encode(depositor),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encodePacked(uint64(r.leafIndex)),
            abi.encode(leaf, _label(t, r.depositNo), r.nullifier)
        );
    }

    function _label(address t, uint64 n) internal view returns (PqzPoolDigest memory) {
        address h = IPqzPool(t).poolConfig().hashMatrix == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
        uint256[] memory m = new uint256[](1);
        m[0] = n;
        return PqzPoolDigestLib.pack(IPqzPoolHash(h).sponge(6, IPqzPool(t).poolConstant(), m));
    }

    /// The note tree's stored leaf `i` (`notes.leaves[i]`).
    function _leaf(address t, uint256 i) internal view returns (PqzPoolDigest memory d) {
        uint256 s = _at(i, S_LEAVES);
        (d.w0, d.w1) = (uint256(vm.load(t, bytes32(s))), uint256(vm.load(t, bytes32(s + 1))));
    }

    function _ref(PqzPoolRagequit memory r) internal pure returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", r.chainUid, r.token, r.nullifier));
    }

    /// Fixture token `v` with its script's rows 0–2 landed (step 1, step 2, the public deposit).
    function _rowTok(V memory v) internal returns (address t) {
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
}

/// The ragequit's tests (the helpers above are shared with Task 18's exclusion suite: an excluded deposit ragequits).
contract PqzPoolRagequitTest is PqzPoolRagequitBase {
    using PqzPoolPackedCases for PqzPoolPackedCases.Case;

    // ------------------------------------------------------------------ the rows (core §7.6, PQP-0061)

    /// Row 3 of fixture token `name` if it is a ragequit: its arguments, statement and proof.
    function _rowR(string memory name)
        internal
        view
        returns (bool has, PqzPoolRagequit memory r, bytes memory st, bytes memory proof)
    {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(name))
        ) {
            ++i;
        }
        string memory row = string.concat(".tokens[", vm.toString(i), "].rows[3]");
        if (keccak256(bytes(vm.parseJsonString(j, string.concat(row, ".entry")))) != keccak256("mtxPoolRagequit")) {
            return (false, r, st, proof);
        }
        has = true;
        r = _argsR(j, string.concat(row, ".args."));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(row, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(row, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(proof), vm.parseJsonBytes32(j, string.concat(row, ".proofKeccak")), "the row file's proof");
    }

    function _argsR(string memory j, string memory a) internal pure returns (PqzPoolRagequit memory r) {
        r.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        r.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        r.depositor = vm.parseJsonBytes32(j, string.concat(a, "depositor"));
        r.depositNo = uint64(vm.parseJsonUint(j, string.concat(a, "depositNo")));
        r.leafIndex = uint32(vm.parseJsonUint(j, string.concat(a, "leafIndex")));
        r.nullifier = _dg(j, string.concat(a, "nullifier"));
        r.payout = uint8(vm.parseJsonUint(j, string.concat(a, "payout")));
        r.amount = uint64(vm.parseJsonUint(j, string.concat(a, "amount")));
        r.keyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "keyVersion")));
        r.salt = bytes16(vm.parseJsonBytes(j, string.concat(a, "salt")));
        r.openingsHash = vm.parseJsonBytes32(j, string.concat(a, "openingsHash"));
        r.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
    }

    function _dg(string memory j, string memory k) internal pure returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (vm.parseJsonUint(j, string.concat(k, ".w0")), vm.parseJsonUint(j, string.concat(k, ".w1")));
    }

    /// The row's `out` in the packed wire form, from its statement's `be8` lanes (`u`, `v_D`, `v_a` after the keys).
    function _rowOut(bytes memory st, bool a) internal pure returns (Out memory x) {
        uint256 o = 472 + PqzCt.PK * (a ? 2 : 1);
        x.u = _slice(st, o, PqzCt.PK);
        x.vR = _slice(st, o + PqzCt.PK, PqzCt.V);
        if (a) x.vA = _slice(st, o + PqzCt.PK + PqzCt.V, PqzCt.V);
        x.o.u = PqzCt.packMem(x.u);
        x.o.vRecipient = PqzCt.packMem(x.vR);
        x.o.vAuditor = PqzCt.packMem(x.vA);
    }

    /// Every ragequit row of the set's `entries.json` (four: `PUB` and `HID`, `C0` and `C1`): after the fixture token's rows
    /// 0–2, `poolRagequitStatement` of row 3's arguments (and, on `HID`, the row's packed `out`) equals the row byte for
    /// byte, its prefix this test's own builder's with the stored leaf `leaves[leafIndex]`, and the row lands with its proof
    /// and the depositor's `poolAuth`.
    function test_statement_rows() public {
        V[] memory vs = _variants();
        uint256 rows;
        for (uint256 k; k < vs.length; ++k) {
            if (this.statementRow(vs[k])) ++rows; // a frame per token: its copies of `entries.json` leave the memory
        }
        assertEq(rows, 4, "four ragequit rows");
    }

    function statementRow(V memory v) external returns (bool) {
        (bool has, PqzPoolRagequit memory r, bytes memory st, bytes memory proof) = _rowR(_name(v));
        if (!has) return false;
        address t = _rowTok(v);
        assertEq(r.token, t, "the row's token");
        Out memory x;
        if (r.payout == 2) x = _rowOut(st, v.u);
        bytes memory got = IPqzPool(t).poolRagequitStatement(r, x.o);
        assertEq(got, st, _name(v));
        bytes memory pre = _prefix(t, r, r.depositor, _leaf(t, r.leafIndex));
        assertEq(_slice(got, 0, pre.length), pre, "the prefix: this test's builder");
        assertEq(got.length, r.payout == 1 ? 480 : (v.u ? 728 + 24 * PqzSet.N : 600 + 16 * PqzSet.N), "length");
        pq.accept(_op12(st, proof));
        _allow(r.depositor, _rqDigest(t, r, keccak256(proof)));
        IPqzPool(t).mtxPoolRagequit(r, x.o, proof, _pqAuth(), noVerdict());
        assertEq(_kind(t, r.nullifier), 2, "the row lands");
        assertEq(IPqzPool(t).poolNullifier(r.nullifier).proofHash, keccak256(proof), "CTR-PQZ-0083 on PRECOMPILE");
        return true;
    }

    /// On `OFFCHAIN` tokens (`C0` and `C1` public, `U0` and `U1` hidden): the public statement is this test's builder's, 480
    /// bytes; the hidden one `600 + 16N` (`U0`) / `728 + 24N` (`U1`), its prefix this test's builder's, `out`'s lanes last.
    function test_statement_offchain() public {
        V[4] memory os = [
            V(4, true, 0, ALL, false, false, false),
            V(4, true, 0, ALL, true, false, false),
            V(4, true, 0, ALL, false, false, false),
            V(4, true, 0, ALL, true, false, true)
        ];
        for (uint256 k; k < 4; ++k) {
            uint256 snap = vm.snapshotState();
            address t = _make(os[k]);
            (uint64 n, uint32 idx) = _dep(t, 900 + k);
            PqzPoolRagequit memory r = _rq(t, n, idx, k < 2 ? 1 : 2, 910 + k);
            Out memory x;
            if (k >= 2) x = _outR(920 + k, os[k].u);
            bytes memory b = IPqzPool(t).poolRagequitStatement(r, x.o);
            bytes memory want = _prefix(t, r, alice, _leaf(t, idx));
            want = k < 2 ? bytes.concat(want, abi.encodePacked(r.amount)) : want;
            assertEq(_slice(b, 0, want.length), want, _name(os[k]));
            if (k < 2) {
                assertEq(b.length, 480);
            } else {
                bytes memory tail = bytes.concat(x.u, x.vR, x.vA);
                assertEq(_slice(b, b.length - tail.length, tail.length), tail, "out's lanes last");
                assertEq(b.length, os[k].u ? 728 + 24 * PqzSet.N : 600 + 16 * PqzSet.N, "hidden length");
            }
            vm.revertToState(snap);
        }
    }

    /// PQP-0061: the view answers where the entry refuses for a reason the statement does not hold: no `poolAuth`, a spent
    /// nullifier, a passed `validUntilBlock`.
    function test_ragequitView_repeatsNoEntryCheck() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1000);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1001);
        Out memory x = _outR(1002, false);
        bytes memory want = IPqzPool(t).poolRagequitStatement(r, x.o);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, r, x.o);
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolRagequit(r, x.o, P, _pqAuth(), v);
        _land(t, r, x.o);
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolRagequit(r, x.o, P, _pqAuth(), v);
        assertEq(IPqzPool(t).poolRagequitStatement(r, x.o), want, "spent");
        vm.roll(r.validUntilBlock + 1);
        vm.expectRevert(IPqzPool.PoolExpired.selector);
        IPqzPool(t).mtxPoolRagequit(r, x.o, P, _pqAuth(), v);
        assertEq(IPqzPool(t).poolRagequitStatement(r, x.o), want, "expired");
    }

    // ------------------------------------------------------------------ PQP-0030's order

    /// Each adjacent pair of PQP-0030's checks (payout 2) broken together reverts with the earlier one's error: the payout
    /// kind, the amount, `out`'s lengths, `openingsHash`, the record in the tree, its depositor, the leaf index, the nullifier,
    /// the key version (the credit checks), `poolAuth`, the proof (no verdict). The unbroken call lands (the control).
    function test_checkOrder() public {
        bytes[11] memory err = [
            abi.encodeWithSelector(IPqzPool.PoolPayoutKind.selector),
            abi.encodeWithSelector(IPqzPool.PoolPayoutKind.selector),
            abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCt.PKP - 1),
            abi.encodeWithSelector(IPqzPool.PoolFieldForMode.selector),
            abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, uint64(77)),
            abi.encodeWithSelector(IPqzPool.PoolNotDepositor.selector),
            abi.encodeWithSelector(IPqzPool.PoolLeafUnknown.selector),
            abi.encodeWithSelector(IPqzPool.NullifierSpent.selector),
            abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, alice, uint64(1), uint64(0)),
            abi.encodeWithSelector(IPqzToken.AuthRejected.selector),
            abi.encodeWithSelector(IPqzToken.ProofRejected.selector)
        ];
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1010);
        for (uint256 k; k + 1 < err.length; ++k) {
            uint256 snap = vm.snapshotState();
            PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1011);
            Out memory x = _outR(1012, false);
            bool auth = _break(t, r, x, k) && _break(t, r, x, k + 1);
            if (auth) _allow(r.depositor, _rqDigest(t, r, keccak256(P)));
            vm.expectRevert(err[k]);
            IPqzPool(t).mtxPoolRagequit(r, x.o, P, _pqAuth(), noVerdict());
            vm.revertToState(snap);
        }
        PqzPoolRagequit memory ok = _rq(t, n, idx, 2, 1011);
        _land(t, ok, _outR(1012, false).o);
        assertEq(_kind(t, ok.nullifier), 2, "the control lands");
    }

    /// Check `k` of PQP-0030's list broken on `r`, `x` (or the token's state); false when `poolAuth` is the broken one.
    function _break(address t, PqzPoolRagequit memory r, Out memory x, uint256 k) internal returns (bool auth) {
        auth = k != 9;
        if (k == 0) {
            r.payout = 3;
        } else if (k == 1) {
            r.amount = 1;
        } else if (k == 2) {
            bytes memory u = x.o.u;
            assembly ("memory-safe") {
                mstore(u, sub(mload(u), 1))
            }
        } else if (k == 3) {
            r.openingsHash = bytes32(uint256(1));
        } else if (k == 4) {
            r.depositNo = 77;
        } else if (k == 5) {
            r.depositor = bob;
        } else if (k == 6) {
            r.leafIndex = uint32(uint64(_pw(t, 0)));
        } else if (k == 7) {
            vm.store(
                t, bytes32(_at(uint256(keccak256(abi.encode(r.nullifier))), S_SPENDS) + 1), bytes32(uint256(1) << 224)
            );
        } else if (k == 8) {
            r.keyVersion = 1;
        }
        // k == 9: no poolAuth accepted; k == 10: no verdict (the caller passes none)
    }

    // ------------------------------------------------------------------ the payout's kind and fields

    /// `payout` 0 and 3 are `PoolPayoutKind()`; payout 1 lands (the control).
    function test_payout0_and3_refused() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1020);
        PqzPoolRagequit memory r = _rq(t, n, idx, 0, 1021);
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, _none());
        r.payout = 3;
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, _none());
        _land(t, _rq(t, n, idx, 1, 1021), _none());
    }

    /// Payout 1 with `amount = 0`: `PoolPayoutKind()`.
    function test_payout1_zeroAmount() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1030);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1031);
        r.amount = 0;
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, _none());
    }

    /// Payout 1 with a non-empty `out` (`u`, an opening's key): `PoolPayoutKind()`; empty, it lands.
    function test_payout1_withOut() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1040);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1041);
        PqzPoolOutput memory o = _outR(1042, false).o;
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, o);
        o = _none();
        o.openingAuditor.x25519Eph = bytes32(uint256(1));
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, o);
        _land(t, r, _none());
        assertEq(_kind(t, r.nullifier), 2, "the control lands");
    }

    /// Payout 2 with `amount ≠ 0`: `PoolPayoutKind()`.
    function test_payout2_withAmount() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1050);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1051);
        r.amount = 1;
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolPayoutKind.selector);
        _call(t, r, _outR(1052, false).o);
    }

    /// Payout 2's `out` lengths (PQP-0027's wire form), before the record: `u` short, `vRecipient` long, `vAuditor` present
    /// without the auditor copy, each `BadPayload(length)` with the deposit number unknown (so a length check after the
    /// record would raise `PoolCreditUnknown`).
    function test_payout2_outLengths() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1060);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1061);
        r.depositNo = 99;
        Out memory x = _outR(1062, false);
        PqzPoolOutput memory o = _cp(x.o);
        o.u = _slice(x.o.u, 0, x.o.u.length - 1);
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCt.PKP - 1));
        _call(t, r, o);
        o = _cp(x.o);
        o.vRecipient = bytes.concat(x.o.vRecipient, hex"00");
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCt.VP + 1));
        _call(t, r, o);
        o = _outR(1062, true).o;
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCt.VP));
        _call(t, r, o);
    }

    /// Payout 2 on a token without the sealed opening: a non-zero `openingsHash` is `PoolFieldForMode()`; 0 lands.
    function test_payout2_openingsHash() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1070);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1071);
        Out memory x = _outR(1072, false);
        r.openingsHash = keccak256(abi.encode(x.o.openingTo, x.o.openingAuditor));
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        _call(t, r, x.o);
        r.openingsHash = 0;
        _land(t, r, x.o);
        assertEq(_kind(t, r.nullifier), 2, "the control lands");
    }

    /// Payout 2 at a key version not the depositor's current one: `StaleKeyVersion(depositor, kv, current)`.
    function test_payout2_staleKeyVersion() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1080);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1081);
        r.keyVersion = 1;
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, alice, uint64(1), uint64(0)));
        _call(t, r, _outR(1082, false).o);
    }

    /// Review A-1 (op 1's `_distinct`): payout 2 to a depositor whose key is the auditor's bytes is `KeyReused(auditor)`: one `u`
    /// under two equal keys would show the two copies' difference. Its own key back, it lands.
    function test_payout2_keyReused() public {
        address t = _hiddenTokU1();
        (uint64 n, uint32 idx) = _dep(t, 1084);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1085);
        Out memory x = _outR(1086, true);
        (uint64 v, address p,,) = IUARegistry(address(reg)).pqzScopedKeyOf(alice, t);
        (uint64 va, address pa, bytes32 qa, bool ka) = IUARegistry(address(reg)).pqzScopedKeyOf(aud, t);
        vm.mockCall(
            address(reg), abi.encodeCall(IUARegistry.pqzScopedKeyOf, (aud, t)), abi.encode(v, p, bytes32(0), true)
        );
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyReused.selector, aud));
        _call(t, r, x.o);
        assertEq(_kind(t, r.nullifier), 0, "unspent");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzScopedKeyOf, (aud, t)), abi.encode(va, pa, qa, ka));
        _land(t, r, x.o);
        assertEq(_kind(t, r.nullifier), 2, "the control lands");
    }

    // ------------------------------------------------------------------ the record, the leaf, the nullifier

    /// A hidden deposit still in the sink (`status = 1`) and an unknown deposit number: `PoolCreditUnknown(depositNo)`.
    function test_status1Record_refused() public {
        address t = _hiddenTok();
        uint64 s = _step1(t, 1090);
        assertEq(uint8(_depositWord(t, s, 5) >> 104), 1, "status 1: in the sink");
        (uint64 n, uint32 idx) = _dep(t, 1091);
        PqzPoolRagequit memory r = _rq(t, s, idx, 1, 1092);
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, s));
        _call(t, r, _none());
        r.depositNo = n + 1;
        _auth(t, r);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, n + 1));
        _call(t, r, _none());
    }

    /// `r.depositor` not the record's: `PoolNotDepositor()`, whoever signs (here `bob`, signing his own `r`).
    function test_otherDepositor() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1100);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1101);
        r.depositor = bob;
        _proved(t, r, _none());
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolNotDepositor.selector);
        _call(t, r, _none());
    }

    /// `leafIndex = nextIndex`: `PoolLeafUnknown()`; `nextIndex − 1` lands.
    function test_leafIndexPastNext() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1110);
        PqzPoolRagequit memory r = _rq(t, n, idx + 1, 1, 1111);
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolLeafUnknown.selector);
        _call(t, r, _none());
        r.leafIndex = idx;
        _land(t, r, _none());
        assertEq(_kind(t, r.nullifier), 2);
    }

    /// The nullifier record (kind 2, `w = amount`, `salt`) and the spend log (event 2) after a ragequit; the same nullifier again
    /// is `NullifierSpent()`.
    function test_nullifierSpent() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1120);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1121);
        uint256 logLen = _pw(t, S_SPEND_KEY);
        _land(t, r, _none());
        assertEq(_kind(t, r.nullifier), 2, "kind 2");
        assertEq(uint64(_spendWord(t, r.nullifier, 0) >> 192), D1, "w = amount");
        assertEq(_pw(t, S_SPEND_KEY), logLen + 1, "the spend log");
        assertEq(
            uint256(vm.load(t, bytes32(uint256(keccak256(abi.encode(ROOT + S_SPEND_KEY))) + logLen))),
            uint256(keccak256(abi.encode(r.nullifier))),
            "its key"
        );
        uint256 ev = uint256(vm.load(t, bytes32(uint256(keccak256(abi.encode(ROOT + S_SPEND_EVENT))) + logLen / 32)));
        assertEq((ev >> (8 * (logLen % 32))) & 0xff, 2, "event 2");
        _auth(t, r);
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        _call(t, r, _none());
    }

    /// The statement's `cm` is the stored leaf `leaves[leafIndex]`, not a field of the call: two deposits, a ragequit of
    /// deposit 0 at leaf 1 (a note of its lineage) reads leaf 1, at leaf 0 leaf 0.
    function test_statement_usesStoredLeaf() public {
        address t = _hiddenTok();
        (uint64 n,) = _dep(t, 1130);
        _dep(t, 1131);
        uint256 off = 192 + 32 + 48 + 8;
        for (uint32 i; i < 2; ++i) {
            PqzPoolRagequit memory r = _rq(t, n, i, 1, 1132);
            PqzPoolDigest memory leaf = _leaf(t, i);
            assertTrue(leaf.w0 != 0, "a stored leaf");
            bytes memory st = IPqzPool(t).poolRagequitStatement(r, _none());
            assertEq(_slice(st, off, 64), abi.encode(leaf), "cm = leaves[leafIndex]");
        }
        PqzPoolRagequit memory s = _rq(t, n, 1, 1, 1133);
        _land(t, s, _none());
        assertEq(_kind(t, s.nullifier), 2, "a lineage leaf lands");
    }

    // ------------------------------------------------------------------ the packed `out` (PQP-0027's wire form)

    /// Payout 2's present fields (`u`, `vRecipient`, `vAuditor` with the auditor copy) under PqzPoolPackedCases's six rows: the
    /// entry (lengths `BadPayload(length)` before the record, a coefficient `≥ q` `PoolNotCanonical()` before the proof) and
    /// the view refuse each; the nullifier stays unspent; the well-formed `out` lands (the control).
    function test_packed_cases() public {
        address t = _hiddenTokU1();
        (uint64 n, uint32 idx) = _dep(t, 1140);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1141);
        Out memory x = _outR(1142, true);
        PqzPoolPackedCases.Case[6] memory cs = PqzPoolPackedCases.cases();
        for (uint256 f; f < 3; ++f) {
            bytes memory lanes = f == 0 ? x.u : f == 1 ? x.vR : x.vA;
            for (uint256 k; k < 6; ++k) {
                PqzPoolOutput memory o = _cp(x.o);
                bytes memory b = cs[k].field(lanes);
                if (f == 0) o.u = b;
                else if (f == 1) o.vRecipient = b;
                else o.vAuditor = b;
                bytes memory e = cs[k].err(lanes);
                _auth(t, r);
                vm.expectRevert(e);
                _call(t, r, o);
                vm.expectRevert(e);
                IPqzPool(t).poolRagequitStatement(r, o);
            }
        }
        assertEq(_kind(t, r.nullifier), 0, "unspent");
        _land(t, r, x.o);
        assertEq(_kind(t, r.nullifier), 2, "the control lands");
    }

    // ------------------------------------------------------------------ poolAuth over the proof (PQP-0030, G6)

    /// The depositor's `poolAuth` over `PqzPoolRagequitAuth(r, keccak256(proof))`: without it (another UA's only), with
    /// another proof's hash, `AuthRejected()`; with it the call lands.
    function test_authOverProofHash_required() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1150);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1151);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, r, _none());
        _allow(bob, _rqDigest(t, r, keccak256(P)));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolRagequit(r, _none(), P, _pqAuth(), v);
        _allow(alice, _rqDigest(t, r, keccak256(hex"c0de0002")));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolRagequit(r, _none(), P, _pqAuth(), v);
        _allow(alice, _rqDigest(t, r, keccak256(P)));
        IPqzPool(t).mtxPoolRagequit(r, _none(), P, _pqAuth(), v);
        assertEq(_kind(t, r.nullifier), 2, "with the depositor's poolAuth");
    }

    /// The cooperative exit (controller call 127): a note `alice` deposited for another owner (`bob`), `bob`'s proof
    /// (`hex"c0de0b0b"`) over the statement: with `bob`'s signature only `AuthRejected()`, `bob` as the depositor
    /// `PoolNotDepositor()`; with `alice`'s `poolAuth` over that proof's hash it lands and pays `alice`, not `bob`.
    function test_cooperativeExit_lineage() public {
        address t = _hiddenTok();
        assertEq(IPqzPool(t).poolConfig().ragequitMode, 0, "LINEAGE");
        (uint64 n, uint32 idx) = _dep(t, 1160);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1161);
        bytes memory proof = hex"c0de0b0b";
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(t, IPqzPool(t).poolRagequitStatement(r, _none()), proof);
        _allow(bob, _rqDigest(t, r, keccak256(proof)));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolRagequit(r, _none(), proof, _pqAuth(), v);
        PqzPoolRagequit memory b = _rq(t, n, idx, 1, 1161);
        b.depositor = bob;
        vm.expectRevert(IPqzPool.PoolNotDepositor.selector);
        IPqzPool(t).mtxPoolRagequit(b, _none(), proof, _pqAuth(), v);
        uint256 ab = _uaBal(t, alice);
        uint256 bb = _uaBal(t, bob);
        _allow(alice, _rqDigest(t, r, keccak256(proof)));
        IPqzPool(t).mtxPoolRagequit(r, _none(), proof, _pqAuth(), v);
        assertEq(_uaBal(t, alice), ab + D1 * SCALE, "the depositor paid");
        assertEq(_uaBal(t, bob), bb, "the owner not");
    }

    // ------------------------------------------------------------------ the payouts and the ledger

    /// Payout 1: `amount · shieldScale` public units out of `SHIELD_POOL` to the depositor's UA-ledger balance, `totalShielded −
    /// amount`; the sender (a relayer) gets nothing.
    function test_public_paysDepositorsLedgerBalance() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1170);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1171);
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 ab = _uaBal(t, alice);
        address relayer = address(0xBEEF);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, r, _none());
        _allow(alice, _rqDigest(t, r, keccak256(P)));
        vm.prank(relayer);
        IPqzPool(t).mtxPoolRagequit(r, _none(), P, _pqAuth(), v);
        assertEq(_uaBal(t, alice), ab + D1 * SCALE, "the depositor's balance");
        assertEq(_bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), pool - D1 * SCALE, "out of SHIELD_POOL");
        assertEq(NormalPqzToken(t).totalShielded(), total - D1, "totalShielded - v");
        assertEq(_bal(t, bytes32(uint256(uint160(relayer)))), 0, "not the sender");
    }

    /// Payout 2: a PQZ credit to the depositor (the entry blob under `entryRef`, the record's `outBlob`), `totalShielded`
    /// unchanged, no public unit moves.
    function test_hidden_creditsDepositor() public {
        address t = _hiddenTok();
        (uint64 n, uint32 idx) = _dep(t, 1180);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1181);
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 pend = IPqzToken(t).pqzAccount(alice, 0).pendingCount;
        _land(t, r, _outR(1182, false).o);
        bytes memory blob = IPqzToken(t).pqzEntryBlob(_ref(r));
        assertTrue(blob.length != 0, "the credit's blob");
        assertTrue(address(uint160(_spendWord(t, r.nullifier, 0))) != address(0), "the record's outBlob");
        assertEq(IPqzToken(t).pqzAccount(alice, 0).pendingCount, pend + 1, "a pending credit to the depositor");
        address ptr = PqzOrigin.blobAt(IPqzToken(t), alice, 0, pend);
        PqzOrigin.check(ptr, t, r.chainUid, _ref(r), 2, bytes32(r.nullifier.w0), r.nullifier.w1, true);
        PqzOrigin.word(ptr, t, _ref(r));
        assertEq(NormalPqzToken(t).totalShielded(), total, "totalShielded unchanged");
        assertEq(_bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), pool, "SHIELD_POOL unchanged");
    }

    /// S-5 on a hidden ragequit: the record's `auditorEpoch` equals `entryAuditorEpoch[entryRef]`, at a non-zero epoch (set in
    /// storage, slot 0 byte 26).
    function test_hidden_record_auditorEpoch() public {
        address t = _hiddenTokU1();
        uint256 s0 = uint256(vm.load(t, bytes32(PQZ_ROOT)));
        vm.store(t, bytes32(PQZ_ROOT), bytes32((s0 & ~(uint256(type(uint32).max) << 208)) | (uint256(3) << 208)));
        (uint32 got,,,,) = NormalPqzToken(t).auditorState();
        assertEq(got, 3, "the epoch set");
        (uint64 n, uint32 idx) = _dep(t, 1190);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 1191);
        _land(t, r, _outR(1192, true).o);
        uint256 rec = uint32(_spendWord(t, r.nullifier, 0) >> 160);
        uint256 ent = uint256(vm.load(t, bytes32(uint256(keccak256(abi.encode(_ref(r), PQZ_ROOT + 26))))));
        assertEq(rec, 3, "the record's auditorEpoch");
        assertEq(rec, ent, "entryAuditorEpoch[entryRef]");
    }

    // ------------------------------------------------------------------ PAUSE, FREEZE, the mode, the association

    /// Kind 12 under `PAUSE`: a withdraw is `TokenPaused`; both payouts land.
    function test_openUnderPause_bothPayouts() public {
        address t = _make(V(12, true, 0, ALL, false, false, false));
        (uint64 n0, uint32 i0) = _dep(t, 1200);
        (uint64 n1, uint32 i1) = _dep(t, 1201);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        PqzPoolWithdraw memory w = _w(t, 1202);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        PqzPoolRagequit memory a = _rq(t, n0, i0, 1, 1203);
        _land(t, a, _none());
        PqzPoolRagequit memory b = _rq(t, n1, i1, 2, 1204);
        _land(t, b, _outR(1205, false).o);
        assertEq(_kind(t, a.nullifier), 2, "payout 1 under PAUSE");
        assertEq(_kind(t, b.nullifier), 2, "payout 2 under PAUSE");
    }

    /// Kind 12, the depositor frozen: the public ragequit lands to its balance, where `FREEZE` holds it (its next public
    /// deposit is `Frozen(depositor)`).
    function test_frozenDepositor_publicLands_valueFrozen() public {
        address t = _make(V(12, true, 0, ALL, false, false, false));
        (uint64 n, uint32 idx) = _dep(t, 1210);
        vm.prank(issuer);
        IRegulatedToken(t).freeze(alice, REF, 0, EnvKit.codeUidOf(t));
        uint256 ab = _uaBal(t, alice);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1211);
        _land(t, r, _none());
        assertEq(_uaBal(t, alice), ab + D1 * SCALE, "paid to the frozen depositor");
        PqzPoolPublicDeposit memory p = _pub(t, D1, 0, 1212);
        _allow(alice, _digest(t, p));
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.Frozen.selector, alice));
        IPqzPool(t).mtxPoolDepositPublic(p, _pqAuth());
    }

    /// `CREATOR`: a withdraw and a ragequit of the same note share its nullifier; the first wins, the other is
    /// `NullifierSpent()`, in either order.
    function test_creator_sameNullifierAsWithdraw_firstWins() public {
        address t = _make(V(4, true, 0, ALL, true, false, false));
        (uint64 n, uint32 idx) = _dep(t, 1220);
        _give(t, alice, D1 * SCALE);
        PqzPoolWithdraw memory w = _w(t, 1221);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 1221);
        _withdraw(t, w);
        _auth(t, r);
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        _call(t, r, _none());
        PqzPoolRagequit memory r2 = _rq(t, n, idx, 1, 1230);
        PqzPoolWithdraw memory w2 = _w(t, 1230);
        _land(t, r2, _none());
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w2);
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolWithdraw(w2, P, v);
    }

    /// No association check: on a `NAMED_ASP` fixture token (its rows 0–2 landed) with no ASP root posted, a withdraw's
    /// `aspRoot` is unknown and the ragequit of deposit 0 lands.
    function test_noAssociationCheck() public {
        address t = _rowTok(V(4, false, 1, NAMED, true, true, true));
        assertEq(IPqzPool(t).poolConfig().associationMode, NAMED, "NAMED_ASP");
        PqzPoolWithdraw memory w = _w(t, 1241);
        w.aspRoot = _c(1242);
        w.linkCommit = _c(1244);
        vm.expectRevert(IPqzPool.UnknownAspRoot.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        PqzPoolRagequit memory r = _rq(t, 0, 0, 1, 1243);
        _land(t, r, _none());
        assertEq(_kind(t, r.nullifier), 2, "no association proof");
    }
}
