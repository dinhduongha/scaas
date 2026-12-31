// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IERC20MetaTx} from "../../../src/metatx/IERC20MetaTx.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {
    POOL_SINK,
    PoolNotCanonical,
    PqzPoolDigest,
    PqzPoolDelivery,
    PqzPoolPublicDeposit,
    PqzPoolTyped,
    PqzPoolWithdraw
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolPublicBase} from "./PqzPoolDepositPublic.t.sol";

/// @notice pqz-pool L2 Task 13's public-withdraw helpers (shared with `PqzPoolFeesTest` and `PqzPoolDeliveryTest`): a withdraw
///         of a fixture token's current root (the empty tree's root `z_32` is in the ring from creation; the fixture's
///         `_fund` shielded the value `SHIELD_POOL` pays out), op 9 accepted on its exact input (`PRECOMPILE`) or the verdict
///         over exactly its statement (`OFFCHAIN`). No proof of op 9 is made here but the `entries.json` row's. UNAUDITED.
abstract contract PqzPoolWithdrawBase is PqzPoolPublicBase {
    uint256 internal constant S_SPENDS = 129; // spends[keccak256(nf)]: 5 words
    uint256 internal constant S_SPEND_KEY = 132; // spendKey (bytes32[])
    uint256 internal constant S_SPEND_EVENT = 133; // spendEvent (uint8[], 32 to a slot)
    uint256 internal constant S_MAX_FEE = 329; // config.maxFee (byte 0)
    uint64 internal constant WAMOUNT = 1000;
    uint64 internal constant WFEE = 10;

    function _payee() internal pure returns (bytes32) {
        return nid(address(0xB0B5));
    }

    function _feeTo() internal pure returns (bytes32) {
        return nid(address(0xFEE5));
    }

    /// The note tree's current root (`roots[(rootCount − 1) % 30]`).
    function _root(address t) internal view returns (PqzPoolDigest memory r) {
        uint256 j = ((_pw(t, 0) >> 128) - 1) % 30;
        (r.w0, r.w1) = (_pw(t, S_RING + 2 * j), _pw(t, S_RING + 2 * j + 1));
    }

    /// A public withdraw on `t` of its current root, nullifier and change leaf from `seed`, `WAMOUNT` to `_payee()`, `WFEE` to
    /// `_feeTo()`, no relayer, the empty delivery, no link.
    function _w(address t, uint256 seed) internal view returns (PqzPoolWithdraw memory w) {
        w.chainUid = EnvKit.codeUidOf(t);
        w.token = t;
        w.root = _root(t);
        w.nullifier = _c(seed);
        w.changeLeaf = _c(seed + 1);
        w.salt = bytes16(uint128(seed));
        (w.recipient, w.amount, w.fee, w.feeRecipient) = (_payee(), WAMOUNT, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
    }

    function _op9(bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(9), uint32(st.length), st, proof);
    }

    /// Op 9 for `w` on `t`: the stand-in accepts exactly its input (`PRECOMPILE`), or the verdict over exactly its statement
    /// and proof (`OFFCHAIN`); returns the verdict argument.
    function _provedW(address t, PqzPoolWithdraw memory w) internal returns (IPqzToken.PqzSignedVerdict memory) {
        bytes memory st = IPqzPool(t).poolWithdrawStatement(w);
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) return _poolVerdict(t, st, P);
        pq.accept(_op9(st, P));
        return noVerdict();
    }

    function _withdraw(address t, PqzPoolWithdraw memory w) internal {
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
    }

    function _spendWord(address t, PqzPoolDigest memory nf, uint256 i) internal view returns (uint256) {
        return uint256(vm.load(t, bytes32(_at(uint256(keccak256(abi.encode(nf))), S_SPENDS) + i)));
    }

    /// The nullifier record's `kind` (0: unspent).
    function _kind(address t, PqzPoolDigest memory nf) internal view returns (uint8) {
        return uint8(_spendWord(t, nf, 1) >> 224);
    }

    function _bal(address t, bytes32 ua) internal view returns (uint256) {
        return IERC20(t).balanceOf(address(uint160(uint256(ua))));
    }

    /// `nextIndex` of `t`'s note tree set to `n`, the other counters kept.
    function _setNext(address t, uint256 n) internal {
        uint256 w = _pw(t, 0);
        vm.store(t, bytes32(ROOT), bytes32((w & ~uint256(type(uint64).max)) | n));
    }
}

/// @notice pqz-pool L2 Task 13 (PQP-0026, PQP-0032, PQP-0033, PQP-0009): the public withdraw without the link. Its checks in
///         PQP-0026's order before the proof, op 9 over a statement the token builds (§7.3 of the core), the nullifier record and
///         the spend log, the change leaf inserted (a zero one too), `amount` and `fee` out of `SHIELD_POOL`. Synthetic withdraws
///         run on `OFFCHAIN` fixture tokens (the Solidity tree); the `entries.json` row replays op 9 and op 13. The fee rules are
///         `PqzPoolFeesTest`'s. UNAUDITED.
contract PqzPoolWithdrawTest is PqzPoolWithdrawBase {
    string internal constant C1_ROW = "k4-precompile-mds-all-A0C1L0U1";

    /// The withdraw row (k = 3) of fixture token `C1_ROW`: its arguments, the statement and proof, its `APPEND`.
    function _rowW()
        internal
        view
        returns (PqzPoolWithdraw memory w, bytes memory st, bytes memory proof, bytes memory ain, bytes memory aout)
    {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(C1_ROW))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[3]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolWithdraw");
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
        w.amount = uint64(vm.parseJsonUint(j, string.concat(a, "amount")));
        w.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        w.fee = uint64(vm.parseJsonUint(j, string.concat(a, "fee")));
        w.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        w.linkCommit = _dg(j, string.concat(a, "linkCommit"));
        w.feeL = uint64(vm.parseJsonUint(j, string.concat(a, "feeL")));
        w.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
        assertEq(vm.parseJsonUint(j, string.concat(a, "delivery.kemScheme")), 0, "the row's empty delivery");
        ain = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].input"));
        aout = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].output"));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(proof), vm.parseJsonBytes32(j, string.concat(r, ".proofKeccak")), "the row file's proof");
    }

    function _dg(string memory j, string memory k) internal pure returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (vm.parseJsonUint(j, string.concat(k, ".w0")), vm.parseJsonUint(j, string.concat(k, ".w1")));
    }

    /// Fixture token `C1_ROW` with its script's rows 0–2 landed (step 1, step 2, the public deposit): its tree holds the
    /// row's root.
    function _rowTokenW() internal returns (address t) {
        V memory v = V(4, false, 0, ALL, true, false, true);
        assertEq(_name(v), C1_ROW);
        t = _rowToken(v);
        Row memory s2 = _row2(C1_ROW);
        _arm(s2);
        IPqzPool(t).mtxPoolDepositComplete(s2.n, s2.proof, noVerdict());
        (PqzPoolPublicDeposit memory p, bytes memory ain, bytes memory aout,,) = _rowPub(C1_ROW);
        pq.loadRow(ain, aout);
        _give(t, alice, D1 * SCALE);
        _send(t, p);
    }

    function _cTok(bool creator) internal returns (address) {
        return _offTok(4, creator);
    }

    // ------------------------------------------------------------------ the statement (core §7.3, PQP-0061)

    /// `C1`: after the fixture token's rows 0–2, `poolWithdrawStatement` of row 3's arguments equals the row byte for byte
    /// (`A0C1L0`, 480 bytes) and the row lands with its proof and its `APPEND`. `C0`: the statement of an `OFFCHAIN` `LINEAGE`
    /// token is the header (`WITHDRAW-A0C0L0U0`'s tag, `ctx` the struct's `hashStruct`) ‖ `π` ‖ `root` ‖ `nf` ‖ `changeLeaf` ‖
    /// `be8(amount)` ‖ `be8(fee)`, 448 bytes, the `stmts.json` length of that variant.
    function test_statement_rows() public {
        if (_set()) {
            address t = _rowTokenW();
            (PqzPoolWithdraw memory w, bytes memory st, bytes memory proof, bytes memory ain, bytes memory aout) =
                _rowW();
            assertEq(w.token, t, "the row's token");
            bytes memory got = IPqzPool(t).poolWithdrawStatement(w);
            assertEq(got, st, C1_ROW);
            assertEq(got.length, 480, "448 + 32 (C1)");
            pq.accept(_op9(st, proof));
            pq.loadRow(ain, aout);
            IPqzPool(t).mtxPoolWithdraw(w, proof, noVerdict());
            assertEq(_kind(t, w.nullifier), 1, "the row lands");
            assertEq(IPqzPool(t).poolNullifier(w.nullifier).proofHash, keccak256(proof), "CTR-PQZ-0083 on PRECOMPILE");
            assertEq(uint64(_pw(t, 0)), 3, "the change at index 2");
        }
        address c = _cTok(false);
        PqzPoolWithdraw memory x = _w(c, 300);
        uint256[6] memory pi = IPqzPool(c).poolConstant();
        bytes memory want = bytes.concat(
            abi.encode(
                PqzPoolStmtLib.WITHDRAW_A0C0L0,
                IPqzPool(c).poolPsid(),
                block.chainid,
                c,
                x.chainUid,
                PqzPoolTyped.ctxOfWithdraw(x)
            ),
            abi.encodePacked(uint64(pi[0]), uint64(pi[1]), uint64(pi[2]), uint64(pi[3]), uint64(pi[4]), uint64(pi[5])),
            abi.encode(x.root, x.nullifier, x.changeLeaf),
            abi.encodePacked(x.amount, x.fee)
        );
        assertEq(IPqzPool(c).poolWithdrawStatement(x), want, "C0");
        assertEq(want.length, 448);
    }

    // ------------------------------------------------------------------ PQP-0026's order

    /// Each adjacent pair of PQP-0026's checks broken together reverts with the earlier one's error: the relayer, the fee
    /// rules, the amount range, the link fields, the payout destination, a free slot, the root, `aspRoot`, the nullifier, the
    /// delivery, the proof (no verdict). The unbroken call lands (the control).
    function test_checkOrder() public {
        bytes[11] memory err = [
            abi.encodeWithSelector(IPqzPool.PoolNotRelayer.selector),
            abi.encodeWithSelector(IPqzPool.PoolFeeTooHigh.selector),
            abi.encodeWithSelector(IPqzPool.PoolAmountRange.selector),
            abi.encodeWithSelector(IPqzPool.PoolFieldForMode.selector),
            abi.encodeWithSelector(IPqzPool.PoolSinkReserved.selector),
            abi.encodeWithSelector(IPqzPool.TreeFull.selector),
            abi.encodeWithSelector(IPqzPool.UnknownRoot.selector),
            abi.encodeWithSelector(PoolNotCanonical.selector),
            abi.encodeWithSelector(IPqzPool.NullifierSpent.selector),
            abi.encodeWithSelector(IPqzPool.DeliveryMalformed.selector),
            abi.encodeWithSelector(IPqzToken.ProofRejected.selector)
        ];
        address t = _cTok(true); // CREATOR: a delivery is the mode's field
        for (uint256 k; k + 1 < err.length; ++k) {
            uint256 snap = vm.snapshotState();
            PqzPoolWithdraw memory w = _w(t, 310);
            _break(t, w, k);
            _break(t, w, k + 1);
            vm.expectRevert(err[k]);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
            vm.revertToState(snap);
        }
        PqzPoolWithdraw memory ok = _w(t, 310);
        _withdraw(t, ok);
        assertEq(_kind(t, ok.nullifier), 1, "the control lands");
    }

    /// Check `k` of PQP-0026's list broken on `w` (or the token's state).
    function _break(address t, PqzPoolWithdraw memory w, uint256 k) internal {
        if (k == 0) {
            w.relayer = address(0xDEAD);
        } else if (k == 1) {
            w.fee = MAX_FEE + 1;
        } else if (k == 2) {
            w.amount = type(uint64).max; // + WFEE >= 2^64
        } else if (k == 3) {
            w.linkCommit = _c(311);
        } else if (k == 4) {
            w.recipient = POOL_SINK;
        } else if (k == 5) {
            _setNext(t, 2 ** 32);
        } else if (k == 6) {
            w.root = _c(312);
        } else if (k == 7) {
            w.aspRoot = _c(313);
        } else if (k == 8) {
            vm.store(
                t, bytes32(_at(uint256(keccak256(abi.encode(w.nullifier))), S_SPENDS) + 1), bytes32(uint256(1) << 224)
            );
        } else if (k == 9) {
            w.delivery.kemScheme = 1;
        }
        // k == 10: no verdict, no accepted input (the caller passes none)
    }

    /// `relayer ≠ 0` binds the sender: another sender is `PoolNotRelayer()`; the named relayer lands it.
    function test_relayerBound_otherSender() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 320);
        w.relayer = address(0xAB);
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        vm.prank(address(0xCD));
        vm.expectRevert(IPqzPool.PoolNotRelayer.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        vm.prank(address(0xAB));
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        assertEq(_kind(t, w.nullifier), 1);
    }

    /// Without the link, a non-zero `linkCommit` or `feeL` is `PoolFieldForMode()`.
    function test_linkFields_nonZero_withoutLink() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 330);
        w.linkCommit = _c(331);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        w = _w(t, 330);
        w.feeL = 1;
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
    }

    /// The payout's destination: `POOL_SINK` `PoolSinkReserved()`, `SHIELD_POOL` `ShieldPoolNotPayable()`, `UA_POOL`
    /// `UAPoolNotPayable()`, zero with a positive amount `ZeroRecipient()`, the token's own address `TransferToSelf()`; zero
    /// with amount 0 lands (the control).
    function test_recipient_reserved_table() public {
        address t = _cTok(false);
        bytes32[5] memory to = [
            POOL_SINK,
            MetaTxLib.pad(MetaTxLib.SHIELD_POOL),
            MetaTxLib.pad(MetaTxLib.UA_POOL),
            bytes32(0),
            MetaTxLib.pad(t)
        ];
        bytes4[5] memory e = [
            IPqzPool.PoolSinkReserved.selector,
            IUALedger.ShieldPoolNotPayable.selector,
            IUALedger.UAPoolNotPayable.selector,
            IPqzToken.ZeroRecipient.selector,
            IERC20MetaTx.TransferToSelf.selector
        ];
        for (uint256 i; i < 5; ++i) {
            PqzPoolWithdraw memory w = _w(t, 340);
            w.recipient = to[i];
            vm.expectRevert(e[i]);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        }
        PqzPoolWithdraw memory z = _w(t, 340);
        (z.recipient, z.amount) = (0, 0);
        _withdraw(t, z);
        assertEq(_kind(t, z.nullifier), 1, "zero with amount 0 lands");
    }

    /// A free slot for the change: at `nextIndex = 2^32 − 1` a withdraw lands its change in the last leaf; the next is
    /// `TreeFull()`.
    function test_treeFull() public {
        address t = _cTok(false);
        _setNext(t, 2 ** 32 - 1);
        PqzPoolWithdraw memory w = _w(t, 350);
        _withdraw(t, w);
        assertEq(uint64(_pw(t, 0)), 2 ** 32, "full");
        PqzPoolWithdraw memory x = _w(t, 352);
        vm.expectRevert(IPqzPool.TreeFull.selector);
        IPqzPool(t).mtxPoolWithdraw(x, P, noVerdict());
    }

    function test_unknownRoot() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 360);
        w.root = _c(361);
        vm.expectRevert(IPqzPool.UnknownRoot.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
    }

    /// The window holds the last 30 roots: a root 30th from the newest lands; once one more root is pushed it is the 31st
    /// and `UnknownRoot()`. (29 earlier pushes stood in by `rootCount`, the ring slot of the root kept.)
    function test_rootAged31() public {
        address t = _cTok(false);
        PqzPoolDigest memory r = _root(t);
        uint256 w0 = _pw(t, 0);
        vm.store(t, bytes32(ROOT), bytes32(w0 + (uint256(29) << 128)));
        PqzPoolWithdraw memory a = _w(t, 370);
        a.root = r;
        _withdraw(t, a); // r is the 30th newest: known; its change pushes the 31st
        PqzPoolWithdraw memory b = _w(t, 372);
        b.root = r;
        vm.expectRevert(IPqzPool.UnknownRoot.selector);
        IPqzPool(t).mtxPoolWithdraw(b, P, noVerdict());
        b.root = _root(t);
        _withdraw(t, b);
    }

    /// Under `ALL`, a non-zero `aspRoot` is `PoolNotCanonical()`.
    function test_aspRoot_nonZero_underAll() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 380);
        w.aspRoot = _c(381);
        vm.expectRevert(PoolNotCanonical.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
    }

    /// A spent nullifier is `NullifierSpent()`, with another change leaf and a fresh proof.
    function test_nullifierSpent() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 390);
        _withdraw(t, w);
        PqzPoolWithdraw memory x = _w(t, 390);
        x.changeLeaf = _c(399);
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, x);
        vm.expectRevert(IPqzPool.NullifierSpent.selector);
        IPqzPool(t).mtxPoolWithdraw(x, P, v);
    }

    // ------------------------------------------------------------------ the effects (PQP-0026, PQP-0009)

    /// The nullifier record (kind 1, the change's index, `w = amount`, the fee, the salt; no vMemo under `LINEAGE`), the spend
    /// log entry (the full key, event 1), the change leaf inserted though it is zero, `amount · shieldScale` to `recipient` and
    /// `fee · shieldScale` to `feeRecipient` out of `SHIELD_POOL`, `totalShielded − amount − fee`, `PoolWithdrawn`.
    function test_lands() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 400);
        w.changeLeaf = PqzPoolDigest(0, 0);
        uint256 pool = IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL);
        uint256 ts = NormalPqzToken(t).totalShielded();
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        vm.expectEmit(false, false, false, true, t);
        emit IPqzPool.PoolWithdrawn(w.nullifier, 0, w.recipient, WAMOUNT, WFEE);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        assertEq(_bal(t, w.recipient), WAMOUNT * SCALE, "amount to the recipient");
        assertEq(_bal(t, w.feeRecipient), WFEE * SCALE, "fee to its recipient");
        assertEq(IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL), pool - (WAMOUNT + WFEE) * SCALE, "out of SHIELD_POOL");
        assertEq(NormalPqzToken(t).totalShielded(), ts - WAMOUNT - WFEE, "totalShielded");
        assertEq(uint64(_pw(t, 0)), 1, "the zero change inserted");
        assertEq(vm.load(t, bytes32(_at(0, S_LEAVES))), bytes32(0), "leaves[0] = 0");
        uint256 s0 = _spendWord(t, w.nullifier, 0);
        assertEq(address(uint160(s0)), address(0), "no outBlob");
        assertEq(uint64(s0 >> 192), WAMOUNT, "w = amount");
        uint256 s1 = _spendWord(t, w.nullifier, 1);
        assertEq(uint128(s1), uint128(w.salt), "salt");
        assertEq(uint64(s1 >> 128), WFEE, "fee");
        assertEq(uint32(s1 >> 192), 0, "changeIndex");
        assertEq(uint8(s1 >> 224), 1, "kind 1");
        assertEq(_spendWord(t, w.nullifier, 2), 0, "no vMemo under LINEAGE");
        assertEq(_spendWord(t, w.nullifier, 3), 0, "no recipient record without the link");
        assertEq(_pw(t, S_SPEND_KEY), 1, "one spend");
        assertEq(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_KEY))), keccak256(abi.encode(w.nullifier)));
        assertEq(uint8(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_EVENT))))), 1, "event 1");
    }

    /// Two withdraws: `spendKey[i]` the full `keccak256(abi.encode(nf))`, `spendEvent` packed one byte per entry (both 1 in
    /// slot 0's two low bytes).
    function test_spendLog_fullKey_andPackedEvents() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory a = _w(t, 410);
        _withdraw(t, a);
        PqzPoolWithdraw memory b = _w(t, 412);
        b.root = _root(t);
        _withdraw(t, b);
        bytes32 base = keccak256(abi.encode(ROOT + S_SPEND_KEY));
        assertEq(_pw(t, S_SPEND_KEY), 2);
        assertEq(vm.load(t, base), keccak256(abi.encode(a.nullifier)));
        assertEq(vm.load(t, bytes32(uint256(base) + 1)), keccak256(abi.encode(b.nullifier)));
        assertEq(_pw(t, S_SPEND_EVENT), 2);
        assertEq(uint256(vm.load(t, keccak256(abi.encode(ROOT + S_SPEND_EVENT)))), 0x0101, "packed 32 to a slot");
    }

    // ------------------------------------------------------------------ the mode fields (PQP-0032, PQP-0033)

    /// `LINEAGE`: a non-zero `vMemo` or a non-empty delivery is `PoolFieldForMode()`.
    function test_lineage_vMemoOrDelivery_refused() public {
        address t = _cTok(false);
        PqzPoolWithdraw memory w = _w(t, 420);
        w.vMemo = PqzPoolDigest(1 << 192, 0);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        w = _w(t, 420);
        w.delivery = _dFull(1);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
    }

    /// `CREATOR`: `vMemo`'s lanes 2–7 zero, else `PoolNotCanonical()` (one test per lane); lanes 0 and 1 carry the memo, land
    /// and are recorded.
    function test_creator_vMemoLanes2to7_nonZero() public {
        address t = _cTok(true);
        for (uint256 lane = 2; lane < 8; ++lane) {
            PqzPoolWithdraw memory w = _w(t, 430);
            if (lane < 4) w.vMemo.w0 = uint256(1) << (192 - 64 * lane);
            else w.vMemo.w1 = uint256(1) << (192 - 64 * (lane - 4));
            vm.expectRevert(PoolNotCanonical.selector);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        }
        PqzPoolWithdraw memory ok = _w(t, 430);
        ok.vMemo = PqzPoolDigest((uint256(7) << 192) | (uint256(9) << 128), 0);
        _withdraw(t, ok);
        assertEq(_spendWord(t, ok.nullifier, 2), 7 | (uint256(9) << 64), "vMemo lanes 0, 1 recorded");
    }

    /// `CREATOR`: a pass with a delivery appends its record: the change's leaf index, `depositNo = 2^64 − 1`, the pointer of
    /// the bytes as sent; `PoolDelivery(index, changeIndex)`.
    function test_creator_passDelivery_recorded() public {
        address t = _cTok(true);
        PqzPoolWithdraw memory w = _w(t, 440);
        (w.recipient, w.amount) = (0, 0); // a pass: value stays in the pool but the fee
        w.delivery = _dFull(9);
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDelivery(0, 0);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        uint256 r = uint256(vm.load(t, bytes32(_at(0, 134))));
        assertEq(uint32(r), 0, "leafIndex: the change's");
        assertEq(uint64(r >> 32), type(uint64).max, "depositNo: 2^64 - 1");
        address ptr = address(uint160(r >> 96));
        assertEq(
            _slice(ptr.code, 1, ptr.code.length - 1),
            abi.encodePacked(w.delivery.kemScheme, w.delivery.kemCt, w.delivery.sealedNote, w.delivery.creatorMemo)
        );
    }

    // ------------------------------------------------------------------ PAUSE (kinds 12 / 13), the delivery before the proof

    /// Kind 12 under `PAUSE`: `TokenPaused(until)`; after the pause the same withdraw lands.
    function test_paused_refuses() public {
        address t = _offTok(12, false);
        PqzPoolWithdraw memory w = _w(t, 450);
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        vm.warp(until + 1);
        v = _provedW(t, w);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        assertEq(_kind(t, w.nullifier), 1);
    }

    /// The call `mtxPoolWithdraw(w, P, v)` on `t`, recorded: its revert data (empty when it lands) and the calls into `to`
    /// among its accesses (with `op` its first input byte when `op ≠ 0`), reverted frames included.
    function _tryW(address t, PqzPoolWithdraw memory w, IPqzToken.PqzSignedVerdict memory v, address to, uint8 op)
        internal
        returns (bytes memory ret, uint256 k)
    {
        vm.startStateDiffRecording();
        bool ok;
        (ok, ret) = t.call(abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, P, v)));
        Vm.AccountAccess[] memory r = vm.stopAndReturnStateDiff();
        if (ok) ret = "";
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && r[i].account == to && (op == 0 || (r[i].data.length > 0 && uint8(r[i].data[0]) == op))) ++k;
        }
    }

    /// PQP-0026's clarification: a malformed delivery is `DeliveryMalformed()` with no call to the precompile (`PRECOMPILE`)
    /// and before the verdict (`OFFCHAIN`: the verdict over the well-formed call's statement, so a check after it would revert
    /// with the verdict's error); the well-formed call reaches them (the control: one op 9 call answered `ProofRejected()`;
    /// the verdict accepted and the withdraw landed).
    function test_malformedDelivery_noVerifierCall() public {
        address p = _make(V(4, false, 0, ALL, true, false, false));
        PqzPoolWithdraw memory w = _w(p, 460);
        w.delivery = _dFull(1);
        w.delivery.kemCt = _blob(2, 1599);
        (bytes memory ret, uint256 k) = _tryW(p, w, noVerdict(), PQZ, 0);
        assertEq(ret, abi.encodeWithSelector(IPqzPool.DeliveryMalformed.selector));
        assertEq(k, 0, "no precompile call");
        w.delivery = _dFull(1);
        (ret, k) = _tryW(p, w, noVerdict(), PQZ, 9);
        assertEq(ret, abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        assertEq(k, 1, "the control: op 9 asked once");

        address o = _cTok(true);
        PqzPoolWithdraw memory x = _w(o, 462);
        x.delivery = _dFull(1);
        IPqzToken.PqzSignedVerdict memory v = _provedW(o, x);
        x.delivery.sealedNote = _blob(3, 134);
        (ret,) = _tryW(o, x, v, address(reg), 0);
        assertEq(ret, abi.encodeWithSelector(IPqzPool.DeliveryMalformed.selector));
        x.delivery = _dFull(1);
        (ret,) = _tryW(o, x, v, address(reg), 0);
        assertEq(ret, "", "the control lands");
        assertEq(_kind(o, x.nullifier), 1);
    }
}
