// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {
    PqzPoolDigest,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {PqzPoolRagequitBase} from "./PqzPoolRagequit.t.sol";
import {PqzPoolPackedCases} from "./PqzPoolPackedCases.sol";

/// @notice pqz-pool L2 Tasks 15 and 16: the two-step withdraw's helpers (shared with `PqzPoolLinkTest`): step A and B
///         builders on `OFFCHAIN` tokens, the verdict or the stand-in over exactly a statement, the step-A record, the
///         auditor epoch, a key rotation; the `entries.json` row readers. UNAUDITED.
/// @dev On the ragequit base (Task 24 uses both: its `Out` and `_aud` are the ragequit base's).
abstract contract PqzPoolTwoStepBase is PqzPoolRagequitBase {
    uint64 internal constant FEEB = 7;
    uint256 internal constant S_STEPA = 130; // stepA[keccak256(nf)]: cw (2), recipient, then wMemo ‖ feeB ‖ epoch ‖ consumed
    uint256 internal constant PQZ_UA = 7; // PqzStorage.auditorUA
    uint256 internal constant PQZ_UAS = 25; // PqzStorage.auditorUAs

    // ------------------------------------------------------------------ helpers

    /// An `OFFCHAIN` pool token (form 2), `LINEAGE`, no link, auditor `OPTIONAL` iff `u`.
    function _tok(bool u) internal returns (address t) {
        t = _make(V(4, true, 0, ALL, false, false, u));
        assertEq(IPqzPool(t).poolWithdrawForm(), 2);
    }

    /// A step A on `t` of its current root: nullifier, change and `cw` from `seed`, the payout to `bob`, `WFEE` and `FEEB` to
    /// `_feeTo()`, no relayer, the empty delivery, no link.
    function _sa(address t, uint256 seed) internal view returns (PqzPoolWithdrawStepA memory w) {
        w.chainUid = EnvKit.codeUidOf(t);
        w.token = t;
        w.root = _root(t);
        w.nullifier = _c(seed);
        w.changeLeaf = _c(seed + 1);
        w.salt = bytes16(uint128(seed));
        w.recipient = bob;
        w.cw = _c(seed + 2);
        w.wMemo = bytes8(uint64(seed));
        (w.fee, w.feeRecipient, w.feeB) = (WFEE, _feeTo(), FEEB);
        w.validUntilBlock = uint64(_vub());
    }

    /// Step B of `w`'s nullifier at key version 0, its fee to `_feeTo()`, no relayer.
    function _sb(PqzPoolWithdrawStepA memory w) internal view returns (PqzPoolWithdrawStepB memory b) {
        (b.chainUid, b.token, b.nullifier) = (w.chainUid, w.token, w.nullifier);
        (b.feeRecipient, b.validUntilBlock) = (_feeTo(), uint64(_vub()));
    }

    /// A canonical output from `seed` (every lane below 2^40), `vAuditor` iff `aud`.
    function _outH(uint256 seed, bool aud) internal pure returns (Out memory x) {
        (x.u, x.vR) = (_blob(seed, PqzCt.PK), _blob(seed + 1, PqzCt.V));
        if (aud) x.vA = _blob(seed + 2, PqzCt.V);
        x.o.u = PqzCt.packMem(x.u);
        x.o.vRecipient = PqzCt.packMem(x.vR);
        x.o.vAuditor = PqzCt.packMem(x.vA);
    }

    function _op(uint8 op, bytes memory st) internal pure returns (bytes memory) {
        return abi.encodePacked(op, uint32(st.length), st, P);
    }

    /// The answer for `st` under `op`: the verdict over exactly it (`OFFCHAIN`) or the stand-in accepting exactly its input.
    function _proof(address t, uint8 op, bytes memory st) internal returns (IPqzToken.PqzSignedVerdict memory) {
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) return _poolVerdict(t, st, P);
        pq.accept(_op(op, st));
        return noVerdict();
    }

    function _stepA(address t, PqzPoolWithdrawStepA memory w) internal {
        IPqzToken.PqzSignedVerdict memory v = _proof(t, 9, IPqzPool(t).poolStepAStatement(w));
        IPqzPool(t).mtxPoolWithdrawStepA(w, P, v);
    }

    function _proveB(address t, PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        return _proof(t, 11, IPqzPool(t).poolStepBStatement(b, o));
    }

    function _stepB(address t, PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) internal {
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, o);
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, v);
    }

    /// The step-A record's last word: `wMemo`, `feeB`, `auditorEpoch`, `consumed`.
    function _rec(address t, PqzPoolDigest memory nf)
        internal
        view
        returns (bytes8 wMemo, uint64 feeB, uint32 epoch, bool consumed)
    {
        uint256 w = uint256(vm.load(t, bytes32(_at(uint256(keccak256(abi.encode(nf))), S_STEPA) + 3)));
        (wMemo, feeB, epoch, consumed) = (bytes8(uint64(w)), uint64(w >> 64), uint32(w >> 128), uint8(w >> 160) == 1);
    }

    function _epochOf(address t) internal view returns (uint32) {
        return uint32(uint256(vm.load(t, bytes32(PQZ_ROOT))) >> 208);
    }

    function _setEpoch(address t, uint32 e) internal {
        uint256 s0 = uint256(vm.load(t, bytes32(PQZ_ROOT)));
        vm.store(t, bytes32(PQZ_ROOT), bytes32((s0 & ~(uint256(type(uint32).max) << 208)) | (uint256(e) << 208)));
    }

    /// The auditor replaced by `n` (CTR-PQZ-0043's effect, in storage): `auditorUAs[e] = auditorUA`, `auditorUA = n`, the
    /// epoch `e + 1`.
    function _replaceAuditor(address t, bytes32 n) internal {
        uint32 e = _epochOf(t);
        vm.store(t, keccak256(abi.encode(uint256(e), PQZ_ROOT + PQZ_UAS)), vm.load(t, bytes32(PQZ_ROOT + PQZ_UA)));
        vm.store(t, bytes32(PQZ_ROOT + PQZ_UA), n);
        _setEpoch(t, e + 1);
        assertEq(NormalPqzToken(t).auditorUA(), n, "replaced");
    }

    /// `ua`'s key on `t` rotated to version 1, a new key from `seed` (the registry's scoped views mocked).
    function _rotate(address t, bytes32 ua, uint256 seed) internal returns (bytes memory k) {
        k = _blob(seed, PqzCt.PK);
        address p = SSTORE2.write(k);
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.pqzScopedKeyOf, (ua, t)),
            abi.encode(uint64(1), p, bytes32(0), true)
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.pqzScopedKeyAt, (ua, t, uint64(1))),
            abi.encode(p, bytes32(0), true)
        );
    }

    /// `ua`'s current key on `t` one byte short of the token's length (the registry's scoped view mocked).
    function _wrongLength(address t, bytes32 ua) internal {
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.pqzScopedKeyOf, (ua, t)),
            abi.encode(uint64(0), SSTORE2.write(_blob(0x5407, PqzCt.PK - 1)), bytes32(0), true)
        );
    }

    /// The `uint64` at bit `at` of `t`'s `slot` set to `x`.
    function _setLow64(address t, bytes32 slot, uint256 at, uint64 x) internal {
        uint256 w = uint256(vm.load(t, slot));
        vm.store(t, slot, bytes32((w & ~(uint256(type(uint64).max) << at)) | (uint256(x) << at)));
    }

    /// `ua`'s current key on `t`, read through the registry as the token reads it.
    function _keyBytes(address t, bytes32 ua) internal view returns (bytes memory) {
        (, address p,,) = IUARegistry(address(reg)).pqzScopedKeyOf(ua, t);
        return _slice(p.code, 1, PqzCt.PK);
    }

    // ------------------------------------------------------------------ the rows (design set, OFFCHAIN fixture tokens)

    /// Fixture token `v` (`OFFCHAIN`) with its script's rows 0–2 landed (step 1, step 2 by the verdict over the row, the
    /// public deposit): its tree holds the rows' root.
    function _rowTokenOff(V memory v) internal returns (address t) {
        string memory n = _name(v);
        t = _rowToken(v);
        Row memory s2 = _row2(n);
        IPqzPool(t).mtxPoolDepositComplete(s2.n, s2.proof, _poolVerdict(t, s2.st, s2.proof));
        (PqzPoolPublicDeposit memory p,,,,) = _rowPub(n);
        _give(t, alice, D1 * SCALE);
        _send(t, p);
    }

    function _rowAt(string memory variant, uint256 k, string memory entry)
        internal
        view
        returns (string memory j, string memory r, bytes memory st, bytes memory proof)
    {
        j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        r = string.concat(".tokens[", vm.toString(i), "].rows[", vm.toString(k), "]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), entry);
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(proof), vm.parseJsonBytes32(j, string.concat(r, ".proofKeccak")), "the row file's proof");
    }

    function _dg(string memory j, string memory k) internal pure returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (vm.parseJsonUint(j, string.concat(k, ".w0")), vm.parseJsonUint(j, string.concat(k, ".w1")));
    }

    function _argsA(string memory j, string memory r) internal pure returns (PqzPoolWithdrawStepA memory w) {
        string memory a = string.concat(r, ".args.");
        w.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        w.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        w.root = _dg(j, string.concat(a, "root"));
        w.aspRoot = _dg(j, string.concat(a, "aspRoot"));
        w.nullifier = _dg(j, string.concat(a, "nullifier"));
        w.changeLeaf = _dg(j, string.concat(a, "changeLeaf"));
        w.vMemo = _dg(j, string.concat(a, "vMemo"));
        w.salt = bytes16(vm.parseJsonBytes(j, string.concat(a, "salt")));
        w.recipient = vm.parseJsonBytes32(j, string.concat(a, "recipient"));
        w.cw = _dg(j, string.concat(a, "cw"));
        w.wMemo = bytes8(vm.parseJsonBytes(j, string.concat(a, "wMemo")));
        w.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        w.fee = uint64(vm.parseJsonUint(j, string.concat(a, "fee")));
        w.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        w.feeB = uint64(vm.parseJsonUint(j, string.concat(a, "feeB")));
        w.linkCommit = _dg(j, string.concat(a, "linkCommit"));
        w.feeL = uint64(vm.parseJsonUint(j, string.concat(a, "feeL")));
        w.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
        assertEq(vm.parseJsonUint(j, string.concat(a, "delivery.kemScheme")), 0, "the row's empty delivery");
    }

    function _argsB(string memory j, string memory r) internal pure returns (PqzPoolWithdrawStepB memory b) {
        string memory a = string.concat(r, ".args.");
        b.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        b.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        b.nullifier = _dg(j, string.concat(a, "nullifier"));
        b.recipientKeyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "recipientKeyVersion")));
        b.openingsHash = vm.parseJsonBytes32(j, string.concat(a, "openingsHash"));
        b.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        b.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        b.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
    }
}

/// @notice pqz-pool L2 Task 15 (PQP-0028, PQP-0009, PQP-0027, PQP-0061): the two-step hidden withdraw. Step A (op 9,
///         `WITHDRAW-COMMIT`) spends the note, inserts the change, pays `fee` and keeps the step-A record (`cw`, `recipient`,
///         `wMemo`, `feeB`, the auditor epoch); step B (op 11, `NOTE-OUT`), unsigned and open under `PAUSE`, credits the
///         recipient from the record and its own `out` (the packed wire form), at the recipient's current key version and
///         the record's epoch auditor, and pays `feeB` out of `SHIELD_POOL`. Synthetic withdraws run on `OFFCHAIN` tokens
///         (the two-step form; the Solidity tree; the verdict over exactly the statement); the `entries.json` rows of the
///         design set's `OFFCHAIN` tokens replay both steps. The link (Task 16) and the regulated recheck (Task 20) are not
///         here. UNAUDITED.
contract PqzPoolTwoStepTest is PqzPoolTwoStepBase {
    using PqzPoolPackedCases for PqzPoolPackedCases.Case;

    // ------------------------------------------------------------------ the statements (core §7.3, §7.5; PQP-0061)

    /// Step A's statement built here from the spec (core §7.3 with `cw` for `amount` and `feeB` after `fee`).
    function _wantA(address t, PqzPoolWithdrawStepA memory w) internal view returns (bytes memory b) {
        IPqzPool p = IPqzPool(t);
        bool a = p.poolConfig().associationMode != 0;
        bool c1 = p.poolConfig().ragequitMode == 1;
        bool l = p.poolConfig().auditorLink;
        uint256[6] memory pi = p.poolConstant();
        b = bytes.concat(
            abi.encode(
                PqzPoolStmtLib.tagOf(PqzPoolStmtLib.WITHDRAW_COMMIT, a, c1, l, _aud(t)),
                p.poolPsid(),
                block.chainid,
                t,
                w.chainUid,
                PqzPoolTyped.ctxOfWithdrawStepA(w)
            ),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encode(w.root)
        );
        if (a) b = bytes.concat(b, abi.encode(w.aspRoot));
        b = bytes.concat(b, abi.encode(w.nullifier, w.changeLeaf));
        if (c1) {
            uint256 q = PqzSet.Q;
            b = bytes.concat(
                b,
                bytes16(bytes32(w.vMemo.w0)),
                abi.encodePacked(uint64(uint64(bytes8(w.salt)) % q), uint64(uint64(bytes8(w.salt << 64)) % q))
            );
        }
        b = bytes.concat(b, abi.encode(w.cw), abi.encodePacked(w.fee, w.feeB));
        if (l) b = bytes.concat(b, abi.encode(w.linkCommit), abi.encodePacked(w.feeL));
    }

    /// Step B's statement built here (core §7.5): header, `π`, `cw`, `pk_R`, [`pk_a` of `aud`], `u`, `v_R`, [`v_a`].
    function _wantB(
        address t,
        PqzPoolWithdrawStepB memory b,
        PqzPoolDigest memory cw,
        bytes32 to,
        bytes32 a,
        Out memory x
    ) internal view returns (bytes memory s) {
        uint256[6] memory pi = IPqzPool(t).poolConstant();
        s = bytes.concat(
            abi.encode(
                PqzPoolStmtLib.tagOf(PqzPoolStmtLib.NOTE_OUT, false, false, false, _aud(t)),
                IPqzPool(t).poolPsid(),
                block.chainid,
                t,
                b.chainUid,
                PqzPoolTyped.ctxOfWithdrawStepB(b)
            ),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encode(cw),
            _keyBytes(t, to)
        );
        if (_aud(t)) s = bytes.concat(s, _keyBytes(t, a));
        s = bytes.concat(s, x.u, x.vR, x.vA);
    }

    /// On every set: step A's view equals this test's builder on `U0`, `U1`, `C1` and `L1` tokens (`L1` with a link commit
    /// and `feeL`); step B's on `U0` and `U1` (`pk_a` the epoch's auditor's key). The `entries.json` rows: `test_rows`.
    function test_statement_builders() public {
        V[4] memory vs = [
            V(4, true, 0, ALL, false, false, false),
            V(4, true, 0, ALL, false, false, true),
            V(4, true, 0, ALL, true, false, true),
            V(4, true, 0, ALL, false, true, true)
        ];
        for (uint256 k; k < 4; ++k) {
            address t = _make(vs[k]);
            PqzPoolWithdrawStepA memory w = _sa(t, 100 + k);
            if (vs[k].c) w.vMemo = PqzPoolDigest((uint256(5) << 192) | (uint256(6) << 128), 0);
            if (vs[k].l) (w.linkCommit, w.feeL) = (_c(140), 3);
            assertEq(IPqzPool(t).poolStepAStatement(w), _wantA(t, w), _name(vs[k]));
            if (k > 1) continue;
            _stepA(t, w);
            Out memory x = _outH(120 + k, vs[k].u);
            PqzPoolWithdrawStepB memory b = _sb(w);
            assertEq(IPqzPool(t).poolStepBStatement(b, x.o), _wantB(t, b, w.cw, bob, aud, x), _name(vs[k]));
        }
    }

    /// The design set's `OFFCHAIN` fixture tokens with both steps (`A0C0L0U0`, `A0C1L0U1`).
    function _rowVs() internal pure returns (V[2] memory) {
        return [V(4, true, 0, ALL, false, false, false), V(4, true, 0, ALL, true, false, true)];
    }

    /// At the design set: after each `OFFCHAIN` fixture token's rows 0–2, `poolStepAStatement` of row 3's arguments equals
    /// the row (`WITHDRAW-COMMIT`, the statement `pqz-stmt` made) and the row lands by the verdict over it.
    function test_statement_rows() public {
        vm.skip(!_set());
        V[2] memory vs = _rowVs();
        for (uint256 k; k < 2; ++k) {
            string memory n = _name(vs[k]);
            address t = _rowTokenOff(vs[k]);
            (string memory j, string memory r, bytes memory st, bytes memory proof) =
                _rowAt(n, 3, "mtxPoolWithdrawStepA");
            PqzPoolWithdrawStepA memory w = _argsA(j, r);
            assertEq(w.token, t, "the row's token");
            assertEq(IPqzPool(t).poolStepAStatement(w), st, n);
            IPqzPool(t).mtxPoolWithdrawStepA(w, proof, _poolVerdict(t, st, proof));
            assertEq(_kind(t, w.nullifier), 3, "step A lands");
        }
    }

    /// At the design set: after step A's row, `poolStepBStatement` of row 4's arguments and the packed `out` read from the
    /// row's statement lanes equals the row (`NOTE-OUT`), and the row lands, the record consumed.
    function test_stepB_statement_rows() public {
        vm.skip(!_set());
        V[2] memory vs = _rowVs();
        for (uint256 k; k < 2; ++k) {
            string memory n = _name(vs[k]);
            address t = _rowTokenOff(vs[k]);
            (string memory j, string memory r, bytes memory st, bytes memory proof) =
                _rowAt(n, 3, "mtxPoolWithdrawStepA");
            PqzPoolWithdrawStepA memory w = _argsA(j, r);
            IPqzPool(t).mtxPoolWithdrawStepA(w, proof, _poolVerdict(t, st, proof));
            (j, r, st, proof) = _rowAt(n, 4, "mtxPoolWithdrawStepB");
            PqzPoolWithdrawStepB memory b = _argsB(j, r);
            Out memory x;
            uint256 o = 304 + PqzCt.PK * (vs[k].u ? 2 : 1);
            x.o.u = PqzCt.packMem(_slice(st, o, PqzCt.PK));
            x.o.vRecipient = PqzCt.packMem(_slice(st, o + PqzCt.PK, PqzCt.V));
            if (vs[k].u) x.o.vAuditor = PqzCt.packMem(_slice(st, o + PqzCt.PK + PqzCt.V, PqzCt.V));
            assertEq(IPqzPool(t).poolStepBStatement(b, x.o), st, n);
            IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, proof, _poolVerdict(t, st, proof));
            (,,, bool consumed) = _rec(t, b.nullifier);
            assertTrue(consumed, "step B lands");
        }
    }

    // ------------------------------------------------------------------ step A

    /// A merged-form token refuses step A (`PoolWithdrawForm(1)`), where the set has the merged form.
    function test_form1Token_stepARefused() public {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW);
        address t = _make(V(4, false, 0, ALL, false, false, false));
        assertEq(IPqzPool(t).poolWithdrawForm(), 1);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolWithdrawForm.selector, uint8(1)));
        IPqzPool(t).mtxPoolWithdrawStepA(_sa(t, 200), P, noVerdict());
    }

    /// `fee`, `feeB` and `feeL` (an `L1` token) each at `maxFee` land; each at `maxFee + 1` is `PoolFeeTooHigh()`, the
    /// nullifier unspent.
    function test_stepA_feeRules_fee_feeB_feeL() public {
        address t = _make(V(4, true, 0, ALL, false, true, true));
        for (uint256 f; f < 3; ++f) {
            PqzPoolWithdrawStepA memory w = _sa(t, 210 + 10 * f);
            (w.linkCommit, w.feeL) = (_c(290), 1);
            if (f == 0) w.fee = MAX_FEE + 1;
            else if (f == 1) w.feeB = MAX_FEE + 1;
            else w.feeL = MAX_FEE + 1;
            vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
            IPqzPool(t).mtxPoolWithdrawStepA(w, P, noVerdict());
            assertEq(_kind(t, w.nullifier), 0, "unspent");
            if (f == 0) w.fee = MAX_FEE;
            else if (f == 1) w.feeB = MAX_FEE;
            else w.feeL = MAX_FEE;
            _stepA(t, w);
            assertEq(_kind(t, w.nullifier), 3, "at maxFee");
        }
    }

    /// Before the spend: an unregistered recipient (`AccountNotRegistered`), a recipient of another kind on a PQZH token
    /// (`PqzhHolderKind`), the epoch's auditor as recipient with the auditor copy (`AuditorAsParty`); the nullifier unspent.
    function test_stepA_creditChecks_beforeSpend() public {
        address t = _tok(true);
        PqzPoolWithdrawStepA memory w = _sa(t, 300);
        bytes32 none = nid(address(0xDEAD));
        w.recipient = none;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AccountNotRegistered.selector, none));
        IPqzPool(t).mtxPoolWithdrawStepA(w, P, noVerdict());
        w.recipient = aud;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuditorAsParty.selector, aud));
        IPqzPool(t).mtxPoolWithdrawStepA(w, P, noVerdict());
        if (PqzSet.HAS_PQZH) {
            w.recipient = bob;
            uint256 snap = vm.snapshotState();
            vm.store(t, bytes32(PQZ_ROOT + 2), PqzSet.PQZH_ID);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (bob)), abi.encode(UAKinds.MSIG));
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzhHolderKind.selector, bob, UAKinds.MSIG));
            IPqzPool(t).mtxPoolWithdrawStepA(w, P, noVerdict());
            vm.revertToState(snap);
        }
        assertEq(_kind(t, w.nullifier), 0, "unspent");
        w.recipient = bob;
        _stepA(t, w);
        assertEq(_kind(t, w.nullifier), 3, "the control lands");
    }

    /// Step A's effects: the record (`cw`, `recipient`, `wMemo`, `feeB`, `auditorEpoch`, not consumed), `fee` paid to the
    /// fee recipient out of `SHIELD_POOL` (`feeB` stays), the change inserted, the spend log's event 3, `PoolStepA`.
    function test_stepA_records() public {
        address t = _tok(true);
        _setEpoch(t, 2);
        PqzPoolWithdrawStepA memory w = _sa(t, 310);
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 n0 = uint64(_pw(t, 0));
        vm.expectEmit(t);
        emit IPqzPool.PoolStepA(w.nullifier, uint32(n0), bob, WFEE, FEEB);
        _stepA(t, w);
        uint256 base = _at(uint256(keccak256(abi.encode(w.nullifier))), S_STEPA);
        assertEq(uint256(vm.load(t, bytes32(base))), w.cw.w0, "cw");
        assertEq(uint256(vm.load(t, bytes32(base + 1))), w.cw.w1, "cw");
        assertEq(vm.load(t, bytes32(base + 2)), bob, "recipient");
        (bytes8 m, uint64 fb, uint32 e, bool c) = _rec(t, w.nullifier);
        assertEq(m, w.wMemo, "wMemo");
        assertEq(fb, FEEB, "feeB");
        assertEq(e, 2, "auditorEpoch");
        assertFalse(c, "not consumed");
        assertEq(_bal(t, _feeTo()), WFEE * SCALE, "fee paid");
        assertEq(pool - _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), WFEE * SCALE, "only fee left SHIELD_POOL");
        assertEq(total - NormalPqzToken(t).totalShielded(), WFEE, "totalShielded -= fee");
        assertEq(uint64(_pw(t, 0)), n0 + 1, "the change inserted");
        assertEq(_pw(t, S_SPEND_EVENT), 1);
        assertEq(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_EVENT)))), 3, "event 3");
    }

    /// A malformed delivery is refused before op 9 is asked (`DeliveryMalformed`, no call); the control reaches op 9 once
    /// (`ProofRejected`: nothing accepted). A `PRECOMPILE` `CREATOR` token on Poseidon2 (the two-step form).
    function test_stepA_malformedDelivery_noVerifierCall() public {
        address t = _make(V(4, false, 1, ALL, true, false, false));
        assertEq(IPqzPool(t).poolWithdrawForm(), 2);
        PqzPoolWithdrawStepA memory w = _sa(t, 320);
        w.delivery = _dFull(1);
        w.delivery.kemCt = _blob(2, 1599);
        (bytes memory ret, uint256 k) = _tryA(t, w);
        assertEq(ret, abi.encodeWithSelector(IPqzPool.DeliveryMalformed.selector));
        assertEq(k, 0, "no op 9 call");
        w.delivery = _dFull(1);
        (ret, k) = _tryA(t, w);
        assertEq(ret, abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        assertEq(k, 1, "the control: op 9 asked once");
    }

    /// The Fable review's E-1 (PQP-0028, the nullifier unspent; review dimension 3, a note spent twice through two exits or
    /// two steps): step A twice, step A after a public withdraw and after a ragequit, a public withdraw and a ragequit
    /// (payout 1) after step A; each `NullifierSpent()` with its proof armed, nothing written (the record's kind, the note
    /// tree's next index, the step-A record).
    function test_stepA_nullifierSpent_everyOrder() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 900);
        _stepA(t, w);
        assertEq(_kind(t, w.nullifier), 3, "step A spent it");
        PqzPoolWithdrawStepA memory a = _sa(t, 905);
        a.nullifier = w.nullifier;
        _spentA(t, a, 3, "step A twice");
        PqzPoolWithdraw memory pw = _w(t, 910);
        _withdraw(t, pw);
        a = _sa(t, 915);
        a.nullifier = pw.nullifier;
        _spentA(t, a, 1, "step A after a public withdraw");
        (uint64 n, uint32 idx) = _dep(t, 920);
        PqzPoolRagequit memory r = _rq(t, n, idx, 1, 921);
        _land(t, r, _none());
        a = _sa(t, 925);
        a.nullifier = r.nullifier;
        _spentA(t, a, 2, "step A after a ragequit");
        // the other exits after step A
        PqzPoolWithdraw memory x = _w(t, 930);
        x.nullifier = w.nullifier;
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, x);
        uint256 next = uint64(_pw(t, 0));
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolWithdraw(x, P, v);
        (n, idx) = _dep(t, 940);
        r = _rq(t, n, idx, 1, 941);
        r.nullifier = w.nullifier;
        v = _proved(t, r, _none());
        _auth(t, r);
        next = uint64(_pw(t, 0));
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolRagequit(r, _none(), P, _pqAuth(), v);
        assertEq(uint64(_pw(t, 0)), next, "a ragequit after step A: no leaf");
        assertEq(_kind(t, w.nullifier), 3, "still step A's");
        (,,, bool c) = _rec(t, w.nullifier);
        assertFalse(c, "the step-A record as it was");
    }

    /// Step A `a` on `t`, its proof armed: `NullifierSpent()`, the record's kind still `kind`, no change leaf, no record.
    function _spentA(address t, PqzPoolWithdrawStepA memory a, uint8 kind, string memory what) internal {
        IPqzToken.PqzSignedVerdict memory v = _proof(t, 9, IPqzPool(t).poolStepAStatement(a));
        uint256 next = uint64(_pw(t, 0));
        uint256 rec = uint256(vm.load(t, bytes32(_at(uint256(keccak256(abi.encode(a.nullifier))), S_STEPA) + 2)));
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, v);
        assertEq(_kind(t, a.nullifier), kind, what);
        assertEq(uint64(_pw(t, 0)), next, what);
        assertEq(uint256(vm.load(t, bytes32(_at(uint256(keccak256(abi.encode(a.nullifier))), S_STEPA) + 2))), rec, what);
    }

    function _tryA(address t, PqzPoolWithdrawStepA memory w) internal returns (bytes memory ret, uint256 k) {
        vm.startStateDiffRecording();
        bool ok;
        (ok, ret) = t.call(abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (w, P, noVerdict())));
        Vm.AccountAccess[] memory r = vm.stopAndReturnStateDiff();
        if (ok) ret = "";
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && r[i].account == PQZ && r[i].data.length > 0 && uint8(r[i].data[0]) == 9) ++k;
        }
    }

    // ------------------------------------------------------------------ step B

    /// A step B without a step-A record is `PoolStepAUnknown()`.
    function test_stepB_unknown() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 400);
        Out memory x = _outH(410, false);
        vm.expectRevert(IPqzPool.PoolStepAUnknown.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(_sb(w), x.o, P, noVerdict());
    }

    /// The record is consumed once: a second step B is `PoolStepAConsumed()`.
    function test_stepB_consumedTwice() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 420);
        _stepA(t, w);
        Out memory x = _outH(430, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "consumed");
        vm.expectRevert(IPqzPool.PoolStepAConsumed.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
    }

    /// Step B's `ctx` is its struct's `hashStruct` (F-3, A-7, E-8): on an opening token a copied step B with other openings
    /// (and their hash) is refused under the verdict of the original; a verdict for one nullifier is refused for another
    /// record with the same `cw`, recipient and `out`. Each original lands.
    function test_stepB_ctxIsItsStruct() public {
        address t = _opening();
        assertEq(IPqzPool(t).poolWithdrawForm(), 2);
        PqzPoolWithdrawStepA memory w = _sa(t, 440);
        PqzPoolWithdrawStepA memory w2 = _sa(t, 450);
        w2.cw = w.cw;
        _stepA(t, w);
        w2.root = _root(t);
        _stepA(t, w2);
        Out memory x = _outH(460, true);
        x.o.openingTo = _opening(1);
        x.o.openingAuditor = _opening(2);
        PqzPoolWithdrawStepB memory b = _sb(w);
        b.openingsHash = keccak256(abi.encode(x.o.openingTo, x.o.openingAuditor));
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        PqzPoolOutput memory y = PqzPoolOutput(x.o.u, x.o.vRecipient, x.o.vAuditor, _opening(3), x.o.openingAuditor);
        PqzPoolWithdrawStepB memory c = _sb(w);
        c.openingsHash = keccak256(abi.encode(y.openingTo, y.openingAuditor));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        IPqzPool(t).mtxPoolWithdrawStepB(c, y, P, v);
        PqzPoolWithdrawStepB memory b2 = _sb(w2);
        b2.openingsHash = b.openingsHash;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        IPqzPool(t).mtxPoolWithdrawStepB(b2, x.o, P, v);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        _stepB(t, b2, x.o);
    }

    function _opening(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    /// `recipientKeyVersion` is the recipient's current version: version 1 on a recipient at 0 is
    /// `StaleKeyVersion(ua, 1, 0)`; version 0 lands.
    function test_stepB_keyVersion_current() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 470);
        _stepA(t, w);
        Out memory x = _outH(480, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        b.recipientKeyVersion = 1;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(1), uint64(0)));
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, noVerdict());
        b.recipientKeyVersion = 0;
        _stepB(t, b, x.o);
    }

    /// F-8: the key is read at step B. The recipient rotates between the steps: step B at the old version is
    /// `StaleKeyVersion`; re-proved at the new version (its statement's `pk_R` the new key) it lands.
    function test_rotationBetweenSteps_reprovedLands() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 490);
        _stepA(t, w);
        bytes memory k = _rotate(t, bob, 495);
        Out memory x = _outH(500, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(0), uint64(1)));
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, noVerdict());
        b.recipientKeyVersion = 1;
        assertEq(_slice(IPqzPool(t).poolStepBStatement(b, x.o), 304, PqzCt.PK), k, "pk_R the new key");
        _stepB(t, b, x.o);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "re-proved lands");
    }

    /// The auditor is replaced between the steps by the recipient itself: step B's `pk_a` is the record's epoch auditor's
    /// current key, its blob's auditor version that auditor's, `entryAuditorEpoch` the record's epoch; the recipient, now
    /// the auditor, still receives.
    function test_auditorReplacedBetweenSteps() public {
        address t = _tok(true);
        PqzPoolWithdrawStepA memory w = _sa(t, 510);
        _stepA(t, w);
        _replaceAuditor(t, bob);
        Out memory x = _outH(520, true);
        PqzPoolWithdrawStepB memory b = _sb(w);
        bytes memory st = IPqzPool(t).poolStepBStatement(b, x.o);
        assertEq(_slice(st, 304 + PqzCt.PK, PqzCt.PK), _keyBytes(t, aud), "pk_a the old auditor's");
        _stepB(t, b, x.o);
        bytes32 ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", b.chainUid, t, b.nullifier));
        assertEq(IPqzToken(t).auditorUAOf(ref), aud, "the entry's auditor: the record's epoch's");
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "the new auditor receives");
    }

    /// S-2: the epoch's auditor by `auditorUAOf`'s rule at epoch 0, at a non-zero current epoch and at a replaced epoch: step
    /// A's `AuditorAsParty` against it and step B's `pk_a` its key.
    function test_epochAuditor_rows() public {
        V[3] memory vs = [
            V(4, true, 0, ALL, false, false, true),
            V(4, true, 0, ALL, true, false, true),
            V(4, true, 1, ALL, false, false, true)
        ];
        for (uint32 r; r < 3; ++r) {
            address t = _make(vs[r]);
            if (r == 1) _setEpoch(t, 4);
            PqzPoolWithdrawStepA memory w = _sa(t, 530 + 10 * r);
            w.recipient = aud;
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuditorAsParty.selector, aud));
            IPqzPool(t).mtxPoolWithdrawStepA(w, P, noVerdict());
            w.recipient = bob;
            _stepA(t, w);
            (,, uint32 e,) = _rec(t, w.nullifier);
            assertEq(e, r == 1 ? 4 : 0, "the record's epoch");
            if (r == 2) _replaceAuditor(t, alice);
            Out memory x = _outH(600 + r, true);
            PqzPoolWithdrawStepB memory b = _sb(w);
            bytes memory st = IPqzPool(t).poolStepBStatement(b, x.o);
            assertEq(_slice(st, 304 + PqzCt.PK, PqzCt.PK), _keyBytes(t, aud), "pk_a the epoch's auditor's");
            _stepB(t, b, x.o);
        }
    }

    /// `KeyReused` when `pk_R` and `pk_a` are the same bytes (op 1's guard): the auditor's key read as the recipient's.
    function test_stepB_keyReused() public {
        address t = _tok(true);
        PqzPoolWithdrawStepA memory w = _sa(t, 620);
        _stepA(t, w);
        (uint64 v, address p,,) = IUARegistry(address(reg)).pqzScopedKeyOf(bob, t);
        vm.mockCall(
            address(reg), abi.encodeCall(IUARegistry.pqzScopedKeyOf, (aud, t)), abi.encode(v, p, bytes32(0), true)
        );
        Out memory x = _outH(630, true);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyReused.selector, aud));
        IPqzPool(t).mtxPoolWithdrawStepB(_sb(w), x.o, P, noVerdict());
    }

    /// Review A-3: a recorded `feeB` above `maxFee` (written to storage: step A records none) is `PoolFeeTooHigh()` at step B,
    /// nothing consumed; at `maxFee` it lands.
    function test_stepB_feeB_aboveMax() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 6510);
        _stepA(t, w);
        bytes32 slot = bytes32(_at(uint256(keccak256(abi.encode(w.nullifier))), S_STEPA) + 3);
        _setLow64(t, slot, 64, MAX_FEE + 1);
        Out memory x = _outH(6520, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, noVerdict());
        _setLow64(t, slot, 64, MAX_FEE);
        _stepB(t, b, x.o);
        (, uint64 feeB,, bool c) = _rec(t, w.nullifier);
        assertTrue(c && feeB == MAX_FEE, "the control lands");
    }

    /// Review A-5: an empty or short `u` is `BadPayload(length)`, never `ZeroU()` (its lanes past the end are not its own).
    function test_stepB_uLength_beforeZeroU() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 6530);
        _stepA(t, w);
        Out memory x = _outH(6540, false);
        uint256[3] memory n = [uint256(0), 32, PqzCt.PKP - 1];
        for (uint256 i; i < 3; ++i) {
            x.o.u = new bytes(n[i]);
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, n[i]));
            IPqzPool(t).mtxPoolWithdrawStepB(_sb(w), x.o, P, noVerdict());
        }
    }

    /// An all-zero `u` is `ZeroU()`.
    function test_stepB_zeroU() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 640);
        _stepA(t, w);
        Out memory x = _outH(650, false);
        x.o.u = new bytes(x.o.u.length);
        vm.expectRevert(IPqzToken.ZeroU.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(_sb(w), x.o, P, noVerdict());
    }

    /// `feeB` leaves `SHIELD_POOL` to step B's fee recipient (A-6: paid from the note); the sender pays nothing;
    /// `totalShielded` falls by `feeB`; `PoolStepB`.
    function test_stepB_paysFeeB_fromShieldPool() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 660);
        _stepA(t, w);
        Out memory x = _outH(670, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        bytes32 to = nid(address(0xFEEB));
        b.feeRecipient = to;
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        address s = address(0x5E4D);
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 total = NormalPqzToken(t).totalShielded();
        vm.expectEmit(t);
        emit IPqzPool.PoolStepB(w.nullifier, bob, FEEB);
        vm.prank(s);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        assertEq(_bal(t, to), FEEB * SCALE, "feeB paid");
        assertEq(pool - _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), FEEB * SCALE, "out of SHIELD_POOL");
        assertEq(_bal(t, nid(s)), 0, "the sender pays nothing");
        assertEq(total - NormalPqzToken(t).totalShielded(), FEEB, "totalShielded -= feeB");
    }

    /// Kind 12 under `PAUSE`: step A is `TokenPaused`; step B of a record made before the pause lands (the note is spent).
    function test_stepB_openUnderPause() public {
        address t = _offTok(12, false);
        PqzPoolWithdrawStepA memory w = _sa(t, 680);
        _stepA(t, w);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        PqzPoolWithdrawStepA memory w2 = _sa(t, 690);
        w2.root = _root(t);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolWithdrawStepA(w2, P, noVerdict());
        _stepB(t, _sb(w), _outH(700, false).o);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "step B under PAUSE");
    }

    /// No relayer named: any sender lands step B (no signature).
    function test_stepB_anyoneMaySend() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 710);
        _stepA(t, w);
        Out memory x = _outH(720, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        vm.prank(address(0xA11CE5));
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c);
    }

    /// `relayer ≠ 0`: another sender is `PoolNotRelayer()`; the relayer lands it.
    function test_stepB_relayerBound() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 730);
        _stepA(t, w);
        Out memory x = _outH(740, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        b.relayer = address(0x4E1A);
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        vm.prank(b.relayer);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
    }

    /// The spend log: step A's event 3, then step B's 5, under the same full nullifier key.
    function test_stepB_logsEvent5() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 750);
        _stepA(t, w);
        _stepB(t, _sb(w), _outH(760, false).o);
        bytes32 base = keccak256(abi.encode(ROOT + S_SPEND_KEY));
        assertEq(_pw(t, S_SPEND_KEY), 2);
        assertEq(vm.load(t, base), keccak256(abi.encode(w.nullifier)));
        assertEq(vm.load(t, bytes32(uint256(base) + 1)), keccak256(abi.encode(w.nullifier)));
        assertEq(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_EVENT)))), 0x0503, "events 3, 5");
    }

    /// The record has no deadline: a failed step B leaves it; a step B sent far later lands.
    function test_noDeadline_recordKept() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 770);
        _stepA(t, w);
        Out memory x = _outH(780, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        b.recipientKeyVersion = 1;
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(1), uint64(0)));
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, noVerdict());
        vm.roll(block.number + 1_000_000);
        vm.warp(block.timestamp + 400 days);
        b = _sb(w);
        _stepB(t, b, x.o);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "lands later");
    }

    /// PQP-0027's table on `mtxPoolWithdrawStepB` and `poolStepBStatement` (all three fields present): the control first,
    /// then one change at a time per field; on the entry the record stays unconsumed.
    function test_packed_cases() public {
        address t = _tok(true);
        PqzPoolWithdrawStepA memory w = _sa(t, 790);
        _stepA(t, w);
        PqzPoolWithdrawStepB memory b = _sb(w);
        Out memory x = _outH(800, true);
        assertEq(IPqzPool(t).poolStepBStatement(b, x.o), _wantB(t, b, w.cw, bob, aud, x), "the control: the view");
        uint256 snap = vm.snapshotState();
        _stepB(t, b, x.o);
        vm.revertToState(snap);
        PqzPoolPackedCases.Case[6] memory cs = PqzPoolPackedCases.cases();
        for (uint256 f; f < 3; ++f) {
            bytes memory lanes = f == 0 ? x.u : f == 1 ? x.vR : x.vA;
            for (uint256 k; k < 6; ++k) {
                PqzPoolOutput memory o = _with(x.o, f, cs[k].field(lanes));
                bytes memory e = cs[k].err(lanes);
                vm.expectRevert(e);
                IPqzPool(t).poolStepBStatement(b, o);
                vm.expectRevert(e);
                IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, noVerdict());
            }
        }
        (,,, bool c) = _rec(t, w.nullifier);
        assertFalse(c, "the record stays");
    }

    function _with(PqzPoolOutput memory o, uint256 f, bytes memory b) internal pure returns (PqzPoolOutput memory r) {
        r = PqzPoolOutput(o.u, o.vRecipient, o.vAuditor, o.openingTo, o.openingAuditor);
        if (f == 0) r.u = b;
        else if (f == 1) r.vRecipient = b;
        else r.vAuditor = b;
    }

    /// The blob holds `out`'s fields as received (the stored form), the salt the nullifier record's (step A's), and the
    /// pending slot expands them to the statement's lanes.
    function test_stepB_blob_holdsFieldsAsReceived() public {
        address t = _tok(true);
        PqzPoolWithdrawStepA memory w = _sa(t, 810);
        _stepA(t, w);
        Out memory x = _outH(820, true);
        PqzPoolWithdrawStepB memory b = _sb(w);
        uint64 i = NormalPqzToken(t).pqzAccount(bob, 0).pendingCount;
        _stepB(t, b, x.o);
        bytes memory bl =
            IPqzToken(t).pqzEntryBlob(keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", b.chainUid, t, b.nullifier)));
        assertEq(_slice(bl, 0, 16), abi.encodePacked(w.salt), "salt from step A");
        assertEq(_slice(bl, 16, PqzCt.PKP), x.o.u, "P(u) as received");
        assertEq(_slice(bl, 16 + PqzCt.PKP, PqzCt.VP), x.o.vRecipient, "P(vRecipient) as received");
        assertEq(_slice(bl, 16 + PqzCt.PKP + PqzCt.VP, PqzCt.VP), x.o.vAuditor, "P(vAuditor) as received");
        assertEq(NormalPqzToken(t).pqzPendingCt(bob, 0, i), bytes.concat(x.u, x.vR), "the expansion");
        PqzOrigin.check(
            PqzOrigin.blobAt(IPqzToken(t), bob, 0, i),
            t,
            b.chainUid,
            keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", b.chainUid, t, b.nullifier)),
            2,
            bytes32(b.nullifier.w0),
            b.nullifier.w1,
            true
        );
    }

    /// The view repeats no entry check: it answers for a consumed record and for an unknown one (zero `cw`, no recipient),
    /// where the entry refuses.
    function test_stepBView_repeatsNoEntryCheck() public {
        address t = _tok(false);
        PqzPoolWithdrawStepA memory w = _sa(t, 830);
        _stepA(t, w);
        Out memory x = _outH(840, false);
        PqzPoolWithdrawStepB memory b = _sb(w);
        bytes memory before = IPqzPool(t).poolStepBStatement(b, x.o);
        _stepB(t, b, x.o);
        assertEq(IPqzPool(t).poolStepBStatement(b, x.o), before, "a consumed record");
        PqzPoolWithdrawStepB memory u = _sb(_sa(t, 850));
        assertEq(IPqzPool(t).poolStepBStatement(u, x.o).length, before.length, "an unknown record");
        vm.expectRevert(IPqzPool.PoolStepAConsumed.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, noVerdict());
    }
}
