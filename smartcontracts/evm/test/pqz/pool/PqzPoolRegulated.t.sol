// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDigest,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolRagequitBase} from "./PqzPoolRagequit.t.sol";
import {PqzPoolRegKit} from "./PqzPoolRegKit.sol";

/// @notice pqz-pool L2 Task 20 (PQP-0070, PQP-0071, §6's regulated checks): on kind 12 the depositor's admission at step 1
///         and at the public deposit (its sender rows with their own errors, then the receiver check applied to itself,
///         `PoolNotAdmitted`), step 2 open after a freeze, the receiver check of a payout recipient (never a freeze check),
///         the ragequit's two payouts, `FORCE` outside the pool and the form by conditions only. `KYC` on (`creg`, the
///         `SANCTIONED` mask); the lists in the mirror (`PqzPoolRegKit`). The deferred fees are `PqzPoolFeeRedirectTest`'s.
///         UNAUDITED.
contract PqzPoolRegulatedTest is PqzPoolRagequitBase {
    uint256 internal formSalt;

    function _denylist() internal pure override returns (bool) {
        return true; // KYC on, the registry's SANCTIONED mask
    }

    /// A kind 12 `OFFCHAIN` pool token (`ALL`, `LINEAGE`, no link, no auditor; form 2).
    function _rt() internal returns (address) {
        return _make(V(12, true, 0, ALL, false, false, false));
    }

    function _keep() internal view returns (bytes32[] memory k) {
        k = new bytes32[](5);
        (k[0], k[1], k[2], k[3], k[4]) = (alice, bob, carol, _payee(), _feeTo());
    }

    /// Refusal `i` of `a` on `t` by the receiver check (0 `Denied`, 1 `NotAllowed`, 2 `NotEligible`); its error.
    function _refuse(address t, bytes32 a, uint256 i) internal returns (bytes memory) {
        if (i == 0) return PqzPoolRegKit.deny(t, a);
        if (i == 1) return PqzPoolRegKit.notAllowed(t, a, _keep());
        _attestDenied(a);
        return abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, a, uint8(0));
    }

    function _frz(address t, bytes32 a) internal {
        vm.prank(issuer);
        IRegulatedToken(t).freeze(a, REF, 0, EnvKit.codeUidOf(t));
    }

    /// Admission row `i` of the depositor `alice` on `t`: 0 `PAUSE`, 1 `FREEZE` (the sender rows' own errors, PQP-0024),
    /// 2 denied, 3 not allowed (the sender rows' lists), 4 not eligible (the receiver check applied to itself:
    /// `PoolNotAdmitted`).
    function _admitRow(address t, uint256 i) internal returns (bytes memory) {
        if (i == 0) {
            uint64 until = uint64(block.timestamp + 1 days);
            vm.prank(issuer);
            IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
            return abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until);
        }
        if (i == 1) {
            _frz(t, alice);
            return abi.encodeWithSelector(IRegulatedToken.Frozen.selector, alice);
        }
        if (i < 4) return _refuse(t, alice, i - 2);
        _attestDenied(alice);
        return abi.encodeWithSelector(IPqzPool.PoolNotAdmitted.selector, alice);
    }

    // ------------------------------------------------------------------ admission (PQP-0070)

    /// Step 1 of a refused depositor: each row's error, nothing recorded; the control lands.
    function test_step1_notAdmitted_table() public {
        address t = _rt();
        for (uint256 i; i < 5; ++i) {
            uint256 s = vm.snapshotState();
            IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 2000 + i, false);
            IPqzToken.PqzSignedVerdict memory v = _verdictFor(t, _stmt(t, a, _c(2010), _dEmpty()), P);
            bytes memory err = _admitRow(t, i);
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolDepositHidden(a, _c(2010), _dEmpty(), P, _pqAuth(), "", v);
            assertEq(_depositCount(t), 0, "nothing recorded");
            vm.revertToState(s);
        }
        _land(t, _sinkArgs(t, 2005, false), _c(2010), _dEmpty());
        assertEq(_depositCount(t), 1, "the control lands");
    }

    /// The public deposit of a refused depositor: each row's error, nothing moved; the control lands.
    function test_publicDeposit_notAdmitted_table() public {
        address t = _rt();
        for (uint256 i; i < 5; ++i) {
            uint256 s = vm.snapshotState();
            PqzPoolPublicDeposit memory p = _pub(t, D1, 0, 2100 + i);
            _give(t, alice, D1 * SCALE);
            _allow(alice, _digest(t, p));
            uint256 pool = IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL);
            bytes memory err = _admitRow(t, i);
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolDepositPublic(p, _pqAuth());
            assertEq(_depositCount(t), 0, "nothing recorded");
            assertEq(IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL), pool, "nothing moved");
            vm.revertToState(s);
        }
        _landPub(t, _pub(t, D1, 0, 2105));
        assertEq(_depositCount(t), 1, "the control lands");
    }

    /// Admission is decided at step 1: the depositor frozen in between, step 2 lands.
    function test_step2_afterFreeze_lands() public {
        address t = _rt();
        uint64 n = _step1(t, 2200);
        _frz(t, alice);
        _complete(t, _n(t, n, _c(2201)));
        assertEq(_status(t, n), 2, "completed");
    }

    // ------------------------------------------------------------------ payout recipients (§6, PQP-0071)

    /// The public withdraw's recipient refused by the receiver check: the hook's error, the nullifier unspent; the control
    /// lands.
    function test_withdraw_receiverCheck_table() public {
        address t = _rt();
        _dep(t, 2300);
        PqzPoolWithdraw memory w = _w(t, 2301);
        for (uint256 i; i < 3; ++i) {
            uint256 s = vm.snapshotState();
            IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
            bytes memory err = _refuse(t, _payee(), i);
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolWithdraw(w, P, v);
            assertEq(_kind(t, w.nullifier), 0, "unspent");
            vm.revertToState(s);
        }
        _withdraw(t, w);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// The merged hidden withdraw (form 1, a `PRECOMPILE` kind 12 token) whose recipient the receiver check refuses: the
    /// hook's error, the nullifier unspent; the control lands.
    function test_merged_receiverCheck_table() public {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW);
        address t = _make(V(12, false, 0, ALL, false, false, false));
        assertEq(IPqzPool(t).poolWithdrawForm(), 1);
        PqzPoolWithdrawHidden memory w = _wh(t, 2330);
        PqzPoolOutput memory o = _outR(2331, false).o;
        for (uint256 i; i < 3; ++i) {
            uint256 s = vm.snapshotState();
            pq.accept(
                abi.encodePacked(
                    uint8(10),
                    uint32(IPqzPool(t).poolWithdrawHiddenStatement(w, o).length),
                    IPqzPool(t).poolWithdrawHiddenStatement(w, o),
                    P
                )
            );
            bytes memory err = _refuse(t, bob, i);
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolWithdrawHidden(w, o, P, noVerdict());
            assertEq(_kind(t, w.nullifier), 0, "unspent");
            vm.revertToState(s);
        }
        bytes memory st = IPqzPool(t).poolWithdrawHiddenStatement(w, o);
        pq.accept(abi.encodePacked(uint8(10), uint32(st.length), st, P));
        IPqzPool(t).mtxPoolWithdrawHidden(w, o, P, noVerdict());
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// `PqzPoolWithdrawHiddenTest._wh`: the current root, the change `append-seq-0` (its op 13 row loaded), `WFEE` to
    /// `_feeTo()`, the payout to `bob` at key version 0.
    function _wh(address t, uint256 seed) internal returns (PqzPoolWithdrawHidden memory w) {
        MerkleRow memory r = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(r.input, r.output);
        bytes memory b = r.input;
        PqzPoolDigest memory d;
        assembly ("memory-safe") {
            mstore(d, mload(add(b, 64)))
            mstore(add(d, 32), mload(add(b, 96)))
        }
        (w.chainUid, w.token, w.root, w.nullifier, w.changeLeaf) = (EnvKit.codeUidOf(t), t, _root(t), _c(seed), d);
        w.salt = bytes16(uint128(seed));
        (w.recipient, w.fee, w.feeRecipient) = (bob, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
    }

    /// A frozen recipient receives (no freeze check on a payout, CTR-AS-0005).
    function test_frozenRecipient_receives() public {
        address t = _rt();
        _dep(t, 2310);
        _frz(t, _payee());
        uint256 b = _bal(t, _payee());
        _withdraw(t, _w(t, 2311));
        assertEq(_bal(t, _payee()), b + WAMOUNT * SCALE, "paid to the frozen recipient");
    }

    /// The whole note value in `fee` (`amount` 0, no recipient): lands, the fee recipient paid it all.
    function test_feeIsWholeNote() public {
        address t = _rt();
        _dep(t, 2320);
        PqzPoolWithdraw memory w = _w(t, 2321);
        (w.amount, w.recipient, w.fee) = (0, 0, D1);
        uint256 f = _bal(t, _feeTo());
        _withdraw(t, w);
        assertEq(_bal(t, _feeTo()), f + D1 * SCALE, "the fee is the note");
    }

    // ------------------------------------------------------------------ the ragequit (PQP-0030, PQP-0071)

    /// Payout 1 returns the value to its source: a depositor denied, not allowed or not eligible is paid all the same.
    function test_ragequit_payout1_runsNoReceiverCheck() public {
        address t = _rt();
        for (uint256 i; i < 3; ++i) {
            uint256 s = vm.snapshotState();
            (uint64 n, uint32 idx) = _dep(t, 2400 + i);
            _refuse(t, alice, i);
            uint256 ab = _uaBal(t, alice);
            _land(t, _rq(t, n, idx, 1, 2410 + i), _none());
            assertEq(_uaBal(t, alice), ab + D1 * SCALE, "paid to the refused depositor");
            vm.revertToState(s);
        }
    }

    /// Payout 2 is a credit to the depositor: its receiver check refuses as the hook does; the control lands.
    function test_ragequit_payout2_runsCreditChecks() public {
        address t = _rt();
        (uint64 n, uint32 idx) = _dep(t, 2420);
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 2421);
        PqzPoolOutput memory o = _outR(2422, false).o;
        for (uint256 i; i < 3; ++i) {
            uint256 s = vm.snapshotState();
            IPqzToken.PqzSignedVerdict memory v = _proved(t, r, o);
            _auth(t, r);
            bytes memory err = _refuse(t, alice, i);
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolRagequit(r, o, P, _pqAuth(), v);
            assertEq(_kind(t, r.nullifier), 0, "unspent");
            vm.revertToState(s);
        }
        _land(t, r, o);
        assertEq(_kind(t, r.nullifier), 2, "the control lands");
    }

    // ------------------------------------------------------------------ FORCE, the form (PQP-0071, PQP-0003)

    /// `FORCE` moves the subject's public balance only: a forced transfer of a depositor leaves `SHIELD_POOL`,
    /// `totalShielded` and the deposit record as they were; `SHIELD_POOL` is no freeze target, so no forced transfer
    /// names it.
    function test_forceDoesNotReachPool() public {
        address t = _rt();
        _dep(t, 2500);
        _give(t, alice, 50_000);
        bytes32 ben = nid(address(0xBE11));
        vm.prank(compliance);
        IRegulatedToken(t)
            .recordOrder(
                keccak256("order"),
                keccak256("doc"),
                alice,
                ben,
                50_000,
                uint64(block.timestamp + 10 days),
                EnvKit.codeUidOf(t)
            );
        bytes32 rid = keccak256(abi.encode(keccak256("order"), alice, ben));
        vm.prank(issuer);
        IRegulatedToken(t).freeze(alice, REF, rid, EnvKit.codeUidOf(t));
        uint256 pool = IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL);
        uint256 shielded = NormalPqzToken(t).totalShielded();
        bytes32 rec = vm.load(t, bytes32(_at(0, S_DEPOSITS)));
        uint256 ab = _uaBal(t, alice);
        vm.prank(issuer);
        IRegulatedToken(t).forceTransfer(rid, 20_000, EnvKit.codeUidOf(t));
        assertEq(_uaBal(t, alice), ab - 20_000, "the subject's public balance moved");
        assertEq(IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL), pool, "SHIELD_POOL untouched");
        assertEq(NormalPqzToken(t).totalShielded(), shielded, "totalShielded untouched");
        assertEq(vm.load(t, bytes32(_at(0, S_DEPOSITS))), rec, "the deposit record untouched");
        bytes32 sp = MetaTxLib.pad(MetaTxLib.SHIELD_POOL);
        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.FreezeTargetRefused.selector, sp));
        IRegulatedToken(t).freeze(sp, REF, 0, EnvKit.codeUidOf(t));
    }

    /// PQP-0003: the form is decided by the conditions alone: kinds 12 and 13 read the form kinds 4 and 5 read for the same
    /// pool config (`ALL`, `NAMED_ASP`, the link, Poseidon2; `PRECOMPILE`).
    function test_kinds12and13_formByConditionsOnly() public {
        vm.skip(!PqzSet.HAS_POOL);
        _releaseWrapped();
        for (uint256 r; r < 4; ++r) {
            IFactoryToken.PqzPoolConfig memory p;
            (p.mode, p.maxFee) = (1, MAX_FEE);
            p.denominations = new uint64[](0);
            if (r == 1) (p.associationMode, p.aspUA) = (NAMED, carol);
            if (r == 2) p.auditorLink = true;
            if (r == 3) p.hashMatrix = 1;
            uint8 want = r == 0 && PqzSet.POOL_MERGED_WITHDRAW ? 1 : 2;
            for (uint256 w; w < 2; ++w) {
                assertEq(_form(w == 1, false, p), want, "kind 4 / 5");
                assertEq(_form(w == 1, true, p), want, "kind 12 / 13: the same form");
            }
        }
    }

    function _form(bool wrapped, bool regulated, IFactoryToken.PqzPoolConfig memory p) internal returns (uint8) {
        IFactoryToken.TokenConfig memory c = regulated ? _regCfg() : _cfg(MAX_SHIELDED);
        if (wrapped) {
            c.features = (1 << GovernanceBits.PAYABLE) | (regulated ? c.features & ~uint256(0x1F) : 0);
            (c.lockedFeatures, c.roles.minter) = (0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        }
        c.conf.pqzPool = p;
        IOpenFactory.TokenKind k = regulated
            ? (wrapped ? IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED : IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED)
            : (wrapped ? IOpenFactory.TokenKind.WRAPPED_PQZ : IOpenFactory.TokenKind.NORMAL_PQZ);
        return IPqzPool(factory.createToken(k, 1, abi.encode(c), keccak256(abi.encode("form", ++formSalt))))
            .poolWithdrawForm();
    }
}
