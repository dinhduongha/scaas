// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolLinkRecord,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {PqzPoolTwoStepBase} from "./PqzPoolTwoStep.t.sol";
import {PqzPoolPackedCases} from "./PqzPoolPackedCases.sol";

/// @notice pqz-pool L2 Task 16's helpers (moved out of `PqzPoolLinkTest` for Task 20, test-only): the link token, the
///         linked withdraw and step A, a synthetic link ciphertext and its `mtxPoolLink`. UNAUDITED.
abstract contract PqzPoolLinkBase is PqzPoolTwoStepBase {
    uint256 internal constant S_LINKS = 135; // links[keccak256(nf)]: linkCommit (2), blob ‖ feeL ‖ epoch, linked ‖ keyVersion
    uint64 internal constant FEEL = 3;

    /// a synthetic link ciphertext: its packed fields and their `be8` coefficients
    struct Lk {
        PqzPoolLink k;
        bytes u;
        bytes v;
    }

    // ------------------------------------------------------------------ helpers

    function _feeLTo() internal pure returns (bytes32) {
        return nid(address(0xFEE1));
    }

    /// An `OFFCHAIN` link token (`LINEAGE`, auditor `OPTIONAL`, the two-step form).
    function _lt() internal returns (address t) {
        t = _make(V(4, true, 0, ALL, false, true, true));
        assertTrue(IPqzPool(t).poolConfig().auditorLink);
    }

    /// `_w` with the link: `linkCommit` from `seed`, `FEEL`.
    function _wl(address t, uint256 seed) internal view returns (PqzPoolWithdraw memory w) {
        w = _w(t, seed);
        (w.linkCommit, w.feeL) = (_c(seed + 5), FEEL);
    }

    /// `_sa` with the link: `linkCommit` from `seed`, `FEEL`.
    function _al(address t, uint256 seed) internal view returns (PqzPoolWithdrawStepA memory w) {
        w = _sa(t, seed);
        (w.linkCommit, w.feeL) = (_c(seed + 5), FEEL);
    }

    /// A canonical link ciphertext from `seed` (every lane below 2^40).
    function _lk(uint256 seed) internal pure returns (Lk memory x) {
        (x.u, x.v) = (_blob(seed, PqzCt.PK), _blob(seed + 1, PqzCt.V));
        x.k = PqzPoolLink(PqzCt.packMem(x.u), PqzCt.packMem(x.v));
    }

    /// The link of `nf` on `t` carrying `k`: `linkHash` its hash, `feeL` to `_feeLTo()`, no relayer.
    function _lo(address t, PqzPoolDigest memory nf, PqzPoolLink memory k)
        internal
        view
        returns (PqzPoolLinkOpen memory o)
    {
        (o.chainUid, o.token, o.nullifier, o.linkHash) = (EnvKit.codeUidOf(t), t, nf, keccak256(abi.encode(k)));
        (o.feeRecipient, o.validUntilBlock) = (_feeLTo(), uint64(_vub()));
    }

    function _proveL(address t, PqzPoolLinkOpen memory o, PqzPoolLink memory k)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        return _proof(t, 14, IPqzPool(t).poolLinkStatement(o, k));
    }

    function _link(address t, PqzPoolLinkOpen memory o, PqzPoolLink memory k) internal {
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k);
        IPqzPool(t).mtxPoolLink(o, k, P, v);
    }

    /// Word `i` of the link record of `nf`.
    function _lw(address t, PqzPoolDigest memory nf, uint256 i) internal view returns (uint256) {
        return uint256(vm.load(t, bytes32(_at(uint256(keccak256(abi.encode(nf))), S_LINKS) + i)));
    }

    function _linked(address t, PqzPoolDigest memory nf) internal view returns (bool) {
        return uint8(_lw(t, nf, 3)) == 1;
    }
}

/// @notice pqz-pool L2 Task 16 (PQP-0036, PQP-0029, PQP-0009, PQP-0027, PQP-0061): the auditor link. With the link a public
///         withdraw and step A pay nothing and keep the link record (`linkCommit`, `feeL`, the auditor epoch); `mtxPoolLink`
///         (op 14, `LINK`, unsigned, open under `PAUSE`) proves the link ciphertext `link` (the packed wire form, `linkHash`
///         its hash in `ctx`) to the record's epoch auditor, keeps it in state and releases the payouts; step B waits for it
///         (`PoolLinkPending`). Synthetic entries run on `OFFCHAIN` link tokens (the verdict over exactly the statement); the
///         `entries.json` rows of the design set's `PRECOMPILE` link tokens replay step A, the link and step B. UNAUDITED.
contract PqzPoolLinkTest is PqzPoolLinkBase {
    using PqzPoolPackedCases for PqzPoolPackedCases.Case;
    /// the link's gas at `test_link_writeAsReceived_gas` (the design set); payment from state E1 (the record's `proofHash`,
    /// one slot): 22,023,323 -> 22,121,243
    uint256 internal constant GAS_PIN = 22_121_243;
    /// below one pack of `u_l` (`test_link_writeAsReceived_gas` checks it against the measured pack)
    uint256 internal constant GAS_MARGIN = 45_000;

    /// The link's statement built here from the spec (core §7.8): header, `π`, `linkCommit`, `pk_a` of `a`, `u_l`, `v_l`.
    function _wantL(address t, PqzPoolLinkOpen memory o, PqzPoolDigest memory commit, bytes32 a, Lk memory x)
        internal
        view
        returns (bytes memory)
    {
        uint256[6] memory pi = IPqzPool(t).poolConstant();
        return bytes.concat(
            abi.encode(
                PqzPoolStmtLib.LINK_TAG,
                IPqzPool(t).poolPsid(),
                block.chainid,
                t,
                o.chainUid,
                PqzPoolTyped.ctxOfLinkOpen(o)
            ),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encode(commit),
            _keyBytes(t, a),
            x.u,
            x.v
        );
    }

    // ------------------------------------------------------------------ the rows (design set, PRECOMPILE link tokens)

    struct LRow {
        address t;
        PqzPoolLinkOpen o;
        PqzPoolLink k;
        bytes st;
        bytes proof;
        string j;
        string r;
    }

    /// Fixture token `v` (`PRECOMPILE`, `ALL`, the link, the two-step form) with rows 0–2 and step A (row 3, op 9 and its
    /// `APPEND` replayed) landed; the link row (k = 5): its arguments, `link` packed from the statement's `u_l`, `v_l`.
    function _rowLink(V memory v) internal returns (LRow memory x) {
        string memory n = _name(v);
        x.t = _rowTokenPre(v);
        _rowStepA(x.t, n);
        (x.j, x.r, x.st, x.proof) = _rowAt(n, 5, "mtxPoolLink");
        x.o = _argsL(x.j, x.r);
        x.k.u = PqzCt.packMem(_slice(x.st, 304 + PqzCt.PK, PqzCt.PK));
        x.k.v = PqzCt.packMem(_slice(x.st, 304 + 2 * PqzCt.PK, PqzCt.V));
        assertEq(x.st.length, 304 + 2 * PqzCt.PK + PqzCt.V, "432 + 16N");
    }

    /// Fixture token `v` (`PRECOMPILE`) with rows 0–2 landed (op 8 and the `APPEND`s replayed).
    function _rowTokenPre(V memory v) internal returns (address t) {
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

    /// Step A's row (k = 3) of `n` landed on `t` (op 9 on its exact input, its `APPEND`).
    function _rowStepA(address t, string memory n) internal {
        (string memory j, string memory r, bytes memory st, bytes memory proof) = _rowAt(n, 3, "mtxPoolWithdrawStepA");
        pq.accept(_op(9, st, proof));
        string memory m = string.concat(r, ".merkle[0].");
        pq.loadRow(vm.parseJsonBytes(j, string.concat(m, "input")), vm.parseJsonBytes(j, string.concat(m, "output")));
        IPqzPool(t).mtxPoolWithdrawStepA(_argsA(j, r), proof, noVerdict());
    }

    function _argsL(string memory j, string memory r) internal pure returns (PqzPoolLinkOpen memory o) {
        string memory a = string.concat(r, ".args.");
        o.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        o.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        o.nullifier = _dg(j, string.concat(a, "nullifier"));
        o.linkHash = vm.parseJsonBytes32(j, string.concat(a, "linkHash"));
        o.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        o.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        o.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
    }

    function _op(uint8 op, bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(op, uint32(st.length), st, proof);
    }

    /// The design set's `PRECOMPILE` link tokens of the two-step form (`A0C0L1U1`, `A0C1L1U1`).
    function _linkVs() internal pure returns (V[2] memory) {
        return [V(4, false, 0, ALL, false, true, true), V(4, false, 0, ALL, true, true, true)];
    }

    /// At the design set, on each `PRECOMPILE` link token: after step A's row, `poolLinkStatement` of the link row's arguments
    /// and the packed fields read from its statement equals the row (`LINK`, `432 + 16N` bytes), and the row lands by its
    /// proof (op 14 on its exact input); then step B's row (k = 4), refused before the link (`PoolLinkPending`), lands
    /// (controller call T16-1: the rows land in the order step A, the link, step B).
    function test_statement_rows() public {
        vm.skip(!_set());
        V[2] memory vs = _linkVs();
        for (uint256 i; i < 2; ++i) {
            LRow memory x = _rowLink(vs[i]);
            assertEq(x.o.token, x.t, "the row's token");
            (string memory j, string memory r, bytes memory stB, bytes memory proofB) =
                _rowAt(_name(vs[i]), 4, "mtxPoolWithdrawStepB");
            PqzPoolWithdrawStepB memory b = _argsB(j, r);
            Out memory y;
            uint256 off = 304 + 2 * PqzCt.PK;
            y.o.u = PqzCt.packMem(_slice(stB, off, PqzCt.PK));
            y.o.vRecipient = PqzCt.packMem(_slice(stB, off + PqzCt.PK, PqzCt.V));
            y.o.vAuditor = PqzCt.packMem(_slice(stB, off + PqzCt.PK + PqzCt.V, PqzCt.V));
            pq.accept(_op(11, stB, proofB));
            vm.expectRevert(IPqzPool.PoolLinkPending.selector);
            IPqzPool(x.t).mtxPoolWithdrawStepB(b, y.o, proofB, noVerdict());
            assertEq(IPqzPool(x.t).poolLinkStatement(x.o, x.k), x.st, _name(vs[i]));
            pq.accept(_op(14, x.st, x.proof));
            IPqzToken.PqzSignedVerdict memory v = noVerdict(); // PFS-0031: a verdict's words are not read here
            (v.pqzVerdict.proofHash, v.pqzVerdict.pqzVerifierEpoch) = (keccak256("another"), 7);
            IPqzPool(x.t).mtxPoolLink(x.o, x.k, x.proof, v);
            assertTrue(_linked(x.t, x.o.nullifier), "the link row lands");
            PqzPoolLinkRecord memory rec = IPqzPool(x.t).poolLink(x.o.nullifier);
            assertEq(rec.proofHash, keccak256(x.proof), "CTR-PQZ-0083: the proof's hash on PRECOMPILE too");
            assertEq(rec.pqzVerifierEpoch, 0, "PFS-0031: no epoch on PRECOMPILE");
            assertEq(IPqzToken(x.t).verifierAt(0), 0, "no verifier's row on PRECOMPILE");
            IPqzPool(x.t).mtxPoolWithdrawStepB(b, y.o, proofB, noVerdict());
            (,,, bool c) = _rec(x.t, b.nullifier);
            assertTrue(c, "step B's row lands after the link");
            _threeHashes(x, _name(vs[i]), keccak256(proofB));
        }
    }

    /// CTR-PQZ-0083: from step B's payout blob alone, step A's, step B's and the link's proof hashes.
    function _threeHashes(LRow memory x, string memory n, bytes32 stepB) internal view {
        (,,, bytes memory proofA) = _rowAt(n, 3, "mtxPoolWithdrawStepA");
        bytes32 ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", x.o.chainUid, x.t, x.o.nullifier));
        bytes32[3] memory h = PqzOrigin.proofHashes(IPqzToken(x.t).pqzEntryBlob(ref), x.t);
        assertEq(h[0], keccak256(proofA), "step A's, from the payout's blob");
        assertEq(h[1], stepB, "step B's, from the payout's blob");
        assertEq(h[2], keccak256(x.proof), "the link's, from the payout's blob");
        assertTrue(h[0] != h[1] && h[1] != h[2] && h[0] != h[2], "three proofs");
    }

    /// `linkHash = keccak256(abi.encode(link))` over the packed fields: the link row's `linkHash` is that hash of the fields
    /// packed from its statement, the `ctx` word (bytes `[160, 192)`) is the `hashStruct` with it and not with the hash of
    /// the `be8` form, and the token lands the row by it (the rest is the `be8` expansion: `test_statement_rows`); L0's `LINK` row of `stmts.json` packs to
    /// the `linkHash` of `typed.json`'s `PqzPoolLinkOpen` value, and its `ctx` is that row's.
    function test_linkHash_overPackedFields() public {
        vm.skip(!_set());
        LRow memory x = _rowLink(_linkVs()[0]);
        assertEq(keccak256(abi.encode(x.k)), x.o.linkHash, "linkHash over the packed fields");
        assertEq(bytes32(_slice(x.st, 160, 32)), PqzPoolTyped.ctxOfLinkOpen(x.o), "ctx");
        PqzPoolLinkOpen memory e = _argsL(x.j, x.r); // a copy: x.o lands below
        e.linkHash = keccak256(
            abi.encode(PqzPoolLink(_slice(x.st, 304 + PqzCt.PK, PqzCt.PK), _slice(x.st, 304 + 2 * PqzCt.PK, PqzCt.V)))
        );
        assertTrue(PqzPoolTyped.ctxOfLinkOpen(e) != bytes32(_slice(x.st, 160, 32)), "not the be8 form's");
        pq.accept(_op(14, x.st, x.proof));
        IPqzPool(x.t).mtxPoolLink(x.o, x.k, x.proof, noVerdict());
        assertTrue(_linked(x.t, x.o.nullifier), "the token takes the row's linkHash");
        string memory s = vm.readFile(string.concat(_dir(), "stmts.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(s, string.concat(".rows[", vm.toString(i), "].relation"))))
                != keccak256("LINK")
        ) {
            ++i;
        }
        bytes memory st = vm.parseJsonBytes(s, string.concat(".rows[", vm.toString(i), "].stmt"));
        bytes32 ctx = vm.parseJsonBytes32(s, string.concat(".rows[", vm.toString(i), "].ctx"));
        string memory ty = vm.readFile(string.concat(_dir(), "typed.json"));
        i = 0;
        while (
            keccak256(bytes(vm.parseJsonString(ty, string.concat(".ctx[", vm.toString(i), "].struct"))))
                != keccak256("PqzPoolLinkOpen")
        ) {
            ++i;
        }
        string memory c = string.concat(".ctx[", vm.toString(i), "]");
        PqzPoolLink memory l0 = PqzPoolLink(
            PqzCt.packMem(_slice(st, 304 + PqzCt.PK, PqzCt.PK)), PqzCt.packMem(_slice(st, 304 + 2 * PqzCt.PK, PqzCt.V))
        );
        assertEq(keccak256(abi.encode(l0)), vm.parseJsonBytes32(ty, string.concat(c, ".value.linkHash")), "L0's row");
        assertEq(ctx, vm.parseJsonBytes32(ty, string.concat(c, ".ctx")), "L0's ctx");
        assertEq(bytes32(_slice(st, 160, 32)), ctx, "L0's statement ctx word");
    }

    // ------------------------------------------------------------------ the withdraws with the link

    /// A link token refuses a zero `linkCommit` (`PoolFieldForMode`), on the public withdraw (with `feeL ≠ 0`) and on step A;
    /// the controls land.
    function test_linkToken_zeroLinkCommit_refused() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 100);
        w.linkCommit = PqzPoolDigest(0, 0);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        PqzPoolWithdrawStepA memory a = _al(t, 110);
        a.linkCommit = PqzPoolDigest(0, 0);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, noVerdict());
        _withdraw(t, _wl(t, 100));
        _stepA(t, _al(t, 110));
        assertEq(_kind(t, w.nullifier), 1, "the controls land");
        assertEq(_kind(t, a.nullifier), 3, "the controls land");
    }

    /// With the link a public withdraw pays nothing: `amount` and `fee` stay in `SHIELD_POOL`, `totalShielded` unchanged; the
    /// records keep `recipient`, `feeRecipient`, `linkCommit`, `feeL` and the epoch; the change is spendable at once.
    function test_linkedWithdraw_paysNothingBeforeLink() public {
        address t = _lt();
        _setEpoch(t, 3);
        PqzPoolWithdraw memory w = _wl(t, 120);
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 n0 = uint64(_pw(t, 0));
        _withdraw(t, w);
        assertEq(_bal(t, _payee()), 0, "no amount");
        assertEq(_bal(t, _feeTo()), 0, "no fee");
        assertEq(_bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), pool, "SHIELD_POOL kept");
        assertEq(NormalPqzToken(t).totalShielded(), total, "totalShielded unchanged");
        assertEq(bytes32(_spendWord(t, w.nullifier, 3)), _payee(), "the record's recipient");
        assertEq(bytes32(_spendWord(t, w.nullifier, 4)), _feeTo(), "the record's fee recipient");
        assertEq(_lw(t, w.nullifier, 0), w.linkCommit.w0, "linkCommit");
        assertEq(_lw(t, w.nullifier, 1), w.linkCommit.w1, "linkCommit");
        assertEq(uint64(_lw(t, w.nullifier, 2) >> 160), FEEL, "feeL");
        assertEq(uint32(_lw(t, w.nullifier, 2) >> 224), 3, "the epoch");
        assertFalse(_linked(t, w.nullifier), "not linked");
        assertEq(uint64(_pw(t, 0)), n0 + 1, "the change inserted");
        PqzPoolWithdraw memory w2 = _wl(t, 130);
        _withdraw(t, w2);
        assertEq(_kind(t, w2.nullifier), 1, "a spend at the new root lands");
    }

    /// With the link step B waits for it (`PoolLinkPending()`); after the link it lands.
    function test_stepB_beforeLink_refused() public {
        address t = _lt();
        PqzPoolWithdrawStepA memory w = _al(t, 140);
        _stepA(t, w);
        Out memory x = _outH(150, true);
        PqzPoolWithdrawStepB memory b = _sb(w);
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, x.o);
        vm.expectRevert(IPqzPool.PoolLinkPending.selector);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        Lk memory k = _lk(160);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        IPqzPool(t).mtxPoolWithdrawStepB(b, x.o, P, v);
        (,,, bool c) = _rec(t, w.nullifier);
        assertTrue(c, "after the link");
    }

    /// A link without a link record is `PoolLinkUnknown()`: a nullifier never spent, and one spent on a token without the
    /// link.
    function test_link_unknown() public {
        address t = _lt();
        Lk memory k = _lk(170);
        vm.expectRevert(IPqzPool.PoolLinkUnknown.selector);
        IPqzPool(t).mtxPoolLink(_lo(t, _c(171), k.k), k.k, P, noVerdict());
        address u = _make(V(4, true, 0, ALL, false, false, true));
        PqzPoolWithdraw memory w = _w(u, 175);
        _withdraw(u, w);
        vm.expectRevert(IPqzPool.PoolLinkUnknown.selector);
        IPqzPool(u).mtxPoolLink(_lo(u, w.nullifier, k.k), k.k, P, noVerdict());
    }

    /// The link lands once: a second is `PoolLinkDone()`.
    function test_link_twice() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 180);
        _withdraw(t, w);
        Lk memory k = _lk(190);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        assertTrue(_linked(t, w.nullifier), "linked");
        vm.expectRevert(IPqzPool.PoolLinkDone.selector);
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
    }

    /// `BadPayload`: `u` and `v` each one byte short and one byte long (their `linkHash` the hash of those fields), and a
    /// `linkHash` that is not the hash of the fields (`BadPayload(0)`); the record stays; the control lands.
    function test_link_lengths_andLinkHash() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 200);
        _withdraw(t, w);
        Lk memory k = _lk(210);
        for (uint256 f; f < 4; ++f) {
            PqzPoolLink memory b = PqzPoolLink(k.k.u, k.k.v);
            bytes memory g = f < 2 ? k.k.u : k.k.v;
            if (f % 2 == 0) {
                g = _slice(g, 0, g.length - 1);
            } else {
                g = bytes.concat(g, hex"00");
            }
            if (f < 2) b.u = g;
            else b.v = g;
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, g.length));
            IPqzPool(t).mtxPoolLink(_lo(t, w.nullifier, b), b, P, noVerdict());
        }
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        o.linkHash = keccak256(abi.encode(PqzPoolLink(k.k.u, k.k.u)));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0)));
        IPqzPool(t).mtxPoolLink(o, k.k, P, noVerdict());
        assertFalse(_linked(t, w.nullifier), "the record stays");
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        assertTrue(_linked(t, w.nullifier), "the control lands");
    }

    /// PQP-0027's case table on the link's `u` and `v` (each `linkHash` the hash of the changed fields): the view and the
    /// entry refuse each row (`BadPayload(length)`, `PoolNotCanonical()`); the record stays. The control: the view equals the
    /// statement built here (core §7.8) and the link lands.
    function test_packed_cases() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 220);
        _withdraw(t, w);
        Lk memory x = _lk(230);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, x.k);
        assertEq(IPqzPool(t).poolLinkStatement(o, x.k), _wantL(t, o, w.linkCommit, aud, x), "the control: the view");
        uint256 snap = vm.snapshotState();
        _link(t, o, x.k);
        vm.revertToState(snap);
        PqzPoolPackedCases.Case[6] memory cs = PqzPoolPackedCases.cases();
        for (uint256 f; f < 2; ++f) {
            bytes memory lanes = f == 0 ? x.u : x.v;
            for (uint256 k; k < 6; ++k) {
                bytes memory g = cs[k].field(lanes);
                PqzPoolLink memory b = f == 0 ? PqzPoolLink(g, x.k.v) : PqzPoolLink(x.k.u, g);
                PqzPoolLinkOpen memory ob = _lo(t, w.nullifier, b);
                bytes memory e = cs[k].err(lanes);
                vm.expectRevert(e);
                IPqzPool(t).poolLinkStatement(ob, b);
                vm.expectRevert(e);
                IPqzPool(t).mtxPoolLink(ob, b, P, noVerdict());
            }
        }
        assertFalse(_linked(t, w.nullifier), "the record stays");
    }

    /// PFS-0030: a link proved again for a reader carries a last block of 0, which no block takes: `PoolExpired()` on a link
    /// that has not landed, its record as it was. The control: the same link proved for the current block lands.
    function test_link_lastBlockZero_isExpired() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 234);
        _withdraw(t, w);
        Lk memory k = _lk(236);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        o.validUntilBlock = 0;
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        vm.expectRevert(IPqzPool.PoolExpired.selector);
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        assertFalse(_linked(t, w.nullifier), "the record stays");
        o.validUntilBlock = uint64(block.number);
        _link(t, o, k.k);
        assertTrue(_linked(t, w.nullifier), "the control lands");
    }

    /// The link keeps its ciphertext in state: the SSTORE2 bytes are `u ‖ v` as received (13,340 bytes at the design set),
    /// the key version the record's epoch auditor's (1 after a rotation), `linked`.
    function test_link_storesCiphertext_andKeyVersion() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 240);
        _withdraw(t, w);
        _rotate(t, aud, 245);
        Lk memory k = _lk(250);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        bytes memory b = SSTORE2.read(address(uint160(_lw(t, w.nullifier, 2))));
        assertEq(b, bytes.concat(k.k.u, k.k.v), "u || v as received");
        assertEq(b.length, PqzCt.PKP + PqzCt.VP, "N*PACK_BITS/8 + 2*PACK_BITS");
        if (_set()) assertEq(b.length, 13_340, "the design set");
        assertEq(uint64(_lw(t, w.nullifier, 3) >> 8), 1, "the auditor's key version");
        assertTrue(_linked(t, w.nullifier), "linked");
    }

    /// L-8: the link writes its fields as received (a repack of canonical input writes the same bytes, so only the gas sees
    /// it): the entry's regular gas at this call is at most `GAS_PIN + GAS_MARGIN`, `GAS_MARGIN` below the measured cost of one
    /// pack of `u_l` (both figures in runs/2026-12-05-pqz-pool-l2-16-gas.txt).
    function test_link_writeAsReceived_gas() public {
        vm.skip(!_set()); // the design set's figure
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 260);
        _withdraw(t, w);
        Lk memory k = _lk(270);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        uint256 g = gasleft();
        bytes memory again = PqzCt.packMem(k.u);
        uint256 pack = g - gasleft();
        assertEq(again, k.k.u);
        g = gasleft();
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        uint256 used = g - gasleft();
        emit log_named_uint("link gas", used);
        emit log_named_uint("pack of u_l gas", pack);
        assertLt(GAS_MARGIN, pack, "the margin is below one pack of u_l");
        assertLe(used, GAS_PIN + GAS_MARGIN, "the link's gas");
    }

    // ------------------------------------------------------------------ the payouts

    /// The link of a public withdraw pays `amount` to the recorded recipient, `fee` to the recorded fee recipient and `feeL`
    /// to the link's, out of `SHIELD_POOL`; `totalShielded −= amount + fee + feeL`.
    function test_link_pays_public() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 280);
        _withdraw(t, w);
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        uint256 total = NormalPqzToken(t).totalShielded();
        Lk memory k = _lk(290);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        assertEq(_bal(t, _payee()), WAMOUNT * SCALE, "amount");
        assertEq(_bal(t, _feeTo()), WFEE * SCALE, "fee");
        assertEq(_bal(t, _feeLTo()), FEEL * SCALE, "feeL");
        assertEq(pool - _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), (WAMOUNT + WFEE + FEEL) * SCALE, "SHIELD_POOL");
        assertEq(total - NormalPqzToken(t).totalShielded(), WAMOUNT + WFEE + FEEL, "totalShielded");
    }

    /// The link of step A pays `fee` and `feeL` (step A paid nothing); step B then pays `feeB` and credits `w` (a PQZ credit).
    function test_link_pays_stepA() public {
        address t = _lt();
        uint256 total = NormalPqzToken(t).totalShielded();
        PqzPoolWithdrawStepA memory w = _al(t, 300);
        _stepA(t, w);
        assertEq(_bal(t, _feeTo()), 0, "step A pays nothing");
        assertEq(NormalPqzToken(t).totalShielded(), total, "step A moves nothing");
        Lk memory k = _lk(310);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        assertEq(_bal(t, _feeTo()), WFEE * SCALE, "fee");
        assertEq(_bal(t, _feeLTo()), FEEL * SCALE, "feeL");
        assertEq(total - NormalPqzToken(t).totalShielded(), WFEE + FEEL, "fee + feeL");
        uint64 i = NormalPqzToken(t).pqzAccount(bob, 0).pendingCount;
        _stepB(t, _sb(w), _outH(320, true).o);
        assertEq(_bal(t, _feeTo()), (WFEE + FEEB) * SCALE, "feeB");
        assertEq(total - NormalPqzToken(t).totalShielded(), WFEE + FEEL + FEEB, "+ feeB");
        assertEq(NormalPqzToken(t).pqzAccount(bob, 0).pendingCount, i + 1, "w credited");
    }

    /// PQP-0009's pins at the withdraw: a linked public withdraw's `fee` and `feeL`, a linked step A's `fee`, `feeB` and `feeL`,
    /// each at `maxFee` lands and at `maxFee + 1` is `PoolFeeTooHigh()`.
    function test_link_feeL_aboveMax_atWithdraw() public {
        address t = _lt();
        for (uint256 f; f < 2; ++f) {
            PqzPoolWithdraw memory w = _wl(t, 330 + 10 * f);
            if (f == 0) w.fee = MAX_FEE + 1;
            else w.feeL = MAX_FEE + 1;
            vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
            if (f == 0) w.fee = MAX_FEE;
            else w.feeL = MAX_FEE;
            _withdraw(t, w);
            assertEq(_kind(t, w.nullifier), 1, "at maxFee");
        }
        for (uint256 f; f < 3; ++f) {
            PqzPoolWithdrawStepA memory a = _al(t, 360 + 10 * f);
            a.root = _root(t);
            if (f == 0) a.fee = MAX_FEE + 1;
            else if (f == 1) a.feeB = MAX_FEE + 1;
            else a.feeL = MAX_FEE + 1;
            vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
            IPqzPool(t).mtxPoolWithdrawStepA(a, P, noVerdict());
            if (f == 0) a.fee = MAX_FEE;
            else if (f == 1) a.feeB = MAX_FEE;
            else a.feeL = MAX_FEE;
            _stepA(t, a);
            assertEq(_kind(t, a.nullifier), 3, "at maxFee");
        }
    }

    /// S-1: a linked public withdraw with `recipient = 0`, `amount = 0` and a positive `fee` is `ZeroRecipient()`, the
    /// nullifier unspent; with a non-zero recipient it lands.
    function test_linkedWithdraw_zeroRecipient_refused_fee() public {
        _zeroRecipient(WFEE, 0);
    }

    /// S-1: as `…_fee` with `fee = 0` and a positive `feeL`.
    function test_linkedWithdraw_zeroRecipient_refused_feeL() public {
        _zeroRecipient(0, FEEL);
    }

    /// Review A-2 (§6): with the link the recipient is never zero, with every value zero too (`PoolLinked` names it); without
    /// the link the all-zero withdraw lands (`PqzPoolWithdrawTest.test_recipient_reserved_table`).
    function test_linkedWithdraw_zeroRecipient_refused_allZero() public {
        _zeroRecipient(0, 0);
    }

    function _zeroRecipient(uint64 fee, uint64 feeL) internal {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 390);
        (w.recipient, w.amount, w.fee, w.feeL) = (bytes32(0), 0, fee, feeL);
        vm.expectRevert(IPqzToken.ZeroRecipient.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        assertEq(_kind(t, w.nullifier), 0, "unspent");
        w.recipient = _payee();
        _withdraw(t, w);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    // ------------------------------------------------------------------ the auditor of the link

    /// A rotation of the epoch auditor's key before the link: the link proved over the old key is refused (the verdict's
    /// statement hash), re-proved at the new key it lands and records version 1.
    function test_link_auditorRotated_reprovedLands() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 400);
        _withdraw(t, w);
        Lk memory k = _lk(410);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        bytes memory nk = _rotate(t, aud, 415);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        assertEq(_slice(IPqzPool(t).poolLinkStatement(o, k.k), 304, PqzCt.PK), nk, "pk_a the new key");
        _link(t, o, k.k);
        assertEq(uint64(_lw(t, w.nullifier, 3) >> 8), 1, "version 1");
    }

    /// Review E-2: the auditor's current key of another length (an own-key token's first scoped key is not read at init, and it
    /// fixes the length for good) could never take the link: the linked withdraw and step A are
    /// `AccountNotRegistered(auditor)`, the nullifier unspent; with the key of the token's length each lands.
    function test_auditorKeyLength_checkedBeforeTheSpend() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 4010);
        PqzPoolWithdrawStepA memory a = _al(t, 4020);
        (uint64 v, address p, bytes32 q, bool kem) = IUARegistry(address(reg)).pqzScopedKeyOf(aud, t);
        _wrongLength(t, aud);
        bytes memory e = abi.encodeWithSelector(IPqzToken.AccountNotRegistered.selector, aud);
        vm.expectRevert(e);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        vm.expectRevert(e);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, noVerdict());
        assertEq(_kind(t, w.nullifier), 0, "unspent");
        assertEq(_kind(t, a.nullifier), 0, "unspent");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzScopedKeyOf, (aud, t)), abi.encode(v, p, q, kem));
        _withdraw(t, w);
        a.root = _root(t);
        _stepA(t, a);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
        assertEq(_kind(t, a.nullifier), 3, "the control lands");
    }

    /// Review A-3 (PQP-0009's recheck at the payment): a recorded `feeL` above `maxFee` (written to storage: no entry records
    /// one) is `PoolFeeTooHigh()` at the link, nothing consumed; at `maxFee` it lands.
    function test_link_feeL_aboveMax_atLink() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 4030);
        _withdraw(t, w);
        assertEq(uint64(_lw(t, w.nullifier, 2) >> 160), FEEL, "the feeL field");
        _setFeeL(t, w.nullifier, MAX_FEE + 1);
        Lk memory k = _lk(4040);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
        IPqzPool(t).mtxPoolLink(o, k.k, P, noVerdict());
        assertFalse(_linked(t, w.nullifier), "nothing consumed");
        _setFeeL(t, w.nullifier, MAX_FEE);
        _link(t, o, k.k);
        assertTrue(_linked(t, w.nullifier), "the control lands");
    }

    function _setFeeL(address t, PqzPoolDigest memory nf, uint64 feeL) internal {
        bytes32 slot = bytes32(_at(uint256(keccak256(abi.encode(nf))), S_LINKS) + 2);
        _setLow64(t, slot, 160, feeL);
    }

    /// Review F-1 (§6, CTR-UA-0027): a derived payee that no generation of the registry holds, or that does not sign, is
    /// refused where it is named: the payout and the fee of a public withdraw, step A's fee, step B's and the link's.
    function test_derivedPayee_existsAndSigns_everyEntry() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 4050);
        PqzPoolWithdrawStepA memory a = _al(t, 4060);
        for (uint256 i; i < 2; ++i) {
            (bytes32 x, bytes memory e) = _badPayee(i);
            bytes32 keep = w.recipient;
            w.recipient = x;
            vm.expectRevert(e);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
            (w.recipient, w.feeRecipient) = (keep, x);
            vm.expectRevert(e);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
            a.feeRecipient = x;
            vm.expectRevert(e);
            IPqzPool(t).mtxPoolWithdrawStepA(a, P, noVerdict());
            (w.feeRecipient, a.feeRecipient) = (_feeTo(), _feeTo());
        }
        w.recipient = alice; // a registered, signing derived UA: the control
        _withdraw(t, w);
        a.root = _root(t);
        _stepA(t, a);
        Lk memory k = _lk(4070);
        for (uint256 i; i < 2; ++i) {
            (bytes32 x, bytes memory e) = _badPayee(i);
            PqzPoolLinkOpen memory o = _lo(t, a.nullifier, k.k);
            o.feeRecipient = x;
            vm.expectRevert(e);
            IPqzPool(t).mtxPoolLink(o, k.k, P, noVerdict());
        }
        _link(t, _lo(t, a.nullifier, k.k), k.k);
        PqzPoolWithdrawStepB memory b = _sb(a);
        for (uint256 i; i < 2; ++i) {
            (bytes32 x, bytes memory e) = _badPayee(i);
            b.feeRecipient = x;
            vm.expectRevert(e);
            IPqzPool(t).mtxPoolWithdrawStepB(b, _outH(4080, true).o, P, noVerdict());
        }
        b.feeRecipient = alice;
        _stepB(t, b, _outH(4080, true).o);
        (,,, bool c) = _rec(t, a.nullifier);
        assertTrue(c, "a registered derived fee recipient lands");
    }

    /// 0: an id no generation holds; 1: one the registry reports as a key record that does not sign (`0x0142`).
    function _badPayee(uint256 i) internal returns (bytes32 x, bytes memory e) {
        if (i == 0) {
            return (
                keccak256("no such UA"),
                abi.encodeWithSelector(IUALedger.UANotRegistered.selector, keccak256("no such UA"))
            );
        }
        x = keccak256("a key record");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (x)), abi.encode(UAKinds.PQZ_MLWE));
        e = abi.encodeWithSelector(IUALedger.UAKindNotAccepted.selector, x, UAKinds.PQZ_MLWE);
    }

    /// The epoch is fixed at the withdraw: the auditor replaced before the link, the link's `pk_a` is the old auditor's key
    /// (the record's epoch), and it lands.
    function test_link_auditorEpochFixedAtWithdraw() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 420);
        _withdraw(t, w);
        _replaceAuditor(t, alice);
        Lk memory k = _lk(430);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        assertEq(IPqzPool(t).poolLinkStatement(o, k.k), _wantL(t, o, w.linkCommit, aud, k), "pk_a the record's epoch's");
        _link(t, o, k.k);
        assertEq(uint32(_lw(t, w.nullifier, 2) >> 224), 0, "the epoch fixed at the withdraw");
    }

    /// S-2: the link's `pk_a` at epoch 0, at a non-zero current epoch and at a replaced epoch, each the key of the UA
    /// `auditorUAOf`'s rule gives (the current `auditorUA` for the current epoch, else `auditorUAs[epoch]`).
    function test_link_epochAuditor_rows() public {
        V[3] memory vs = [
            V(4, true, 0, ALL, false, true, true),
            V(4, true, 0, ALL, true, true, true),
            V(4, true, 1, ALL, false, true, true)
        ];
        for (uint32 r; r < 3; ++r) {
            address t = _make(vs[r]);
            if (r == 1) _setEpoch(t, 4);
            PqzPoolWithdraw memory w = _wl(t, 440 + 10 * r);
            _withdraw(t, w);
            assertEq(uint32(_lw(t, w.nullifier, 2) >> 224), r == 1 ? 4 : 0, "the record's epoch");
            if (r == 2) _replaceAuditor(t, alice);
            Lk memory k = _lk(480 + r);
            PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
            bytes memory st = IPqzPool(t).poolLinkStatement(o, k.k);
            assertEq(_slice(st, 304, PqzCt.PK), _keyBytes(t, aud), "pk_a the epoch's auditor's");
            _link(t, o, k.k);
        }
    }

    // ------------------------------------------------------------------ pause, the spend log, the ledger

    /// The link is open under `PAUSE` (the note is spent): a withdraw is refused, the link lands and pays.
    function test_link_openUnderPause() public {
        address t = _make(V(12, true, 0, ALL, false, true, true));
        PqzPoolWithdraw memory w = _wl(t, 500);
        _withdraw(t, w);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        PqzPoolWithdraw memory w2 = _wl(t, 510);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolWithdraw(w2, P, noVerdict());
        Lk memory k = _lk(520);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        assertTrue(_linked(t, w.nullifier), "the link under PAUSE");
        assertEq(_bal(t, _payee()), WAMOUNT * SCALE, "paid");
    }

    /// The spend log: the withdraw's event 1, then the link's 4, under the same full nullifier key; `PoolLinked`.
    function test_link_logsEvent4() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 530);
        _withdraw(t, w);
        Lk memory k = _lk(540);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        vm.expectEmit(t);
        emit IPqzPool.PoolLinked(w.nullifier);
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        bytes32 base = keccak256(abi.encode(ROOT + S_SPEND_KEY));
        assertEq(_pw(t, S_SPEND_KEY), 2);
        assertEq(vm.load(t, base), keccak256(abi.encode(w.nullifier)));
        assertEq(vm.load(t, bytes32(uint256(base) + 1)), keccak256(abi.encode(w.nullifier)));
        assertEq(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_EVENT)))), 0x0401, "events 1, 4");
    }

    /// PQP-0009's pin, a note of 10 spent by a linked step A with change 1, `w = 6`, `fee = feeB = feeL = 1`: the public
    /// part the token holds. After step A nothing paid (waiting for the link `fee + feeL` = 2, for step B `w + feeB` = 7, the
    /// change 1 live); after the link 2 paid out; after step B `feeB` paid and `w` credited (paid out 9).
    function test_ledgerPin_note10() public {
        address t = _lt();
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 pool = _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
        PqzPoolWithdrawStepA memory w = _al(t, 550);
        (w.fee, w.feeB, w.feeL) = (1, 1, 1);
        _stepA(t, w);
        assertEq(NormalPqzToken(t).totalShielded(), total, "step A: 0 paid");
        Lk memory k = _lk(560);
        _link(t, _lo(t, w.nullifier, k.k), k.k);
        assertEq(total - NormalPqzToken(t).totalShielded(), 2, "the link: 2 paid out");
        assertEq(pool - _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), 2 * SCALE);
        uint64 i = NormalPqzToken(t).pqzAccount(bob, 0).pendingCount;
        _stepB(t, _sb(w), _outH(570, true).o);
        assertEq(total - NormalPqzToken(t).totalShielded(), 3, "step B: feeB paid, w credited (9 paid out)");
        assertEq(pool - _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), 3 * SCALE);
        assertEq(NormalPqzToken(t).pqzAccount(bob, 0).pendingCount, i + 1, "w credited");
        assertEq(_bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL)), NormalPqzToken(t).totalShielded() * SCALE, "the ledger");
    }
}
