// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PoolNotCanonical,
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolWithdrawStepA
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolTwoStepBase} from "./PqzPoolTwoStep.t.sol";

/// @notice pqz-pool L2 Task 19 (PQP-0038, PQP-0009's ASP record): `mtxPoolPostAspRoot` on a `NAMED_ASP` token (`aspUA` =
///         `carol`): the ASP's `auth` under `PURPOSE_PQZ_POOL` over `PqzPoolAspRoot` (the registry mock accepts exactly the
///         digest written out here), `(batch, nonce)` from the UA ledger's nonce map, the root into the 30-root ring read
///         from storage, `aspSeq`, `PoolAspRoot`; a step A (the two-step form of an `OFFCHAIN` token) proves against a
///         posted root. UNAUDITED.
contract PqzPoolAspTest is PqzPoolTwoStepBase {
    uint256 internal constant S_SEQ = 126; // depositCount ‖ deliveryCount ‖ assocEpoch ‖ aspSeq (byte 24)
    uint256 internal constant S_ASP = 263; // Layout.aspRoots: 30 digests, two words each
    bytes32 internal constant ASP_TH = keccak256(
        "PqzPoolAspRoot(bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock)"
        "PqzPoolDigest(uint256 w0,uint256 w1)"
    );

    // ------------------------------------------------------------------ helpers

    /// A `NAMED_ASP` `OFFCHAIN` token of `kind` (4 or 12; form 2), `LINEAGE`, no link, auditor off; its ASP `carol`. The
    /// token's own key (class `offchain-token`): creation checks only that `aspUA` is registered (owner 2026-12-16, T19b);
    /// `carol`'s key in the token's scope is registered after creation (`_holders`) and read at the post. The tree runs on
    /// the Solidity path (no op 13 row to load).
    function _named(uint8 kind) internal returns (address t) {
        t = _make(V(kind, true, 0, NAMED, false, false, false));
        assertTrue(IPqzToken(t).pqzVerifyConfig().pqzOwnKey, "the token's own key");
        assertEq(IPqzPool(t).poolConfig().aspUA, carol, "aspUA");
        assertEq(IPqzPool(t).poolWithdrawForm(), 2, "two-step form");
    }

    /// The ASP's post of `_c(seed)` on `t` at its lane 0's next nonce.
    function _asp(address t, uint256 seed) internal view returns (PqzPoolAspRoot memory a) {
        a = PqzPoolAspRoot(EnvKit.codeUidOf(t), t, _c(seed), 0, NormalPqzToken(t).mtxNonce(carol, 0), uint64(_vub()));
    }

    /// PQP-0109's `hashStruct` of `a`, written out here.
    function _hashAsp(PqzPoolAspRoot memory a) internal pure returns (bytes32) {
        bytes32 r = keccak256(abi.encode(DIGEST_TYPEHASH, a.root.w0, a.root.w1));
        return keccak256(abi.encode(ASP_TH, a.chainUid, a.token, r, a.batch, a.nonce, a.validUntilBlock));
    }

    function _digestAsp(address t, PqzPoolAspRoot memory a) internal view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(_sep(t), _hashAsp(a));
    }

    /// `carol`'s `auth` over `a` (the registry mock on exactly its digest), sent.
    function _post(address t, PqzPoolAspRoot memory a) internal {
        _allow(carol, _digestAsp(t, a));
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
    }

    function _postSeed(address t, uint256 seed) internal returns (PqzPoolAspRoot memory a) {
        a = _asp(t, seed);
        _post(t, a);
    }

    function _seq(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_SEQ) >> 192);
    }

    function _ring(address t, uint256 i) internal view returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (_pw(t, S_ASP + 2 * i), _pw(t, S_ASP + 2 * i + 1));
    }

    /// A step A on `t` against `aspRoot`, proved.
    function _saAsp(address t, uint256 seed, PqzPoolDigest memory aspRoot)
        internal
        view
        returns (PqzPoolWithdrawStepA memory w)
    {
        w = _sa(t, seed);
        w.aspRoot = aspRoot;
    }

    function _stepAExpect(address t, PqzPoolWithdrawStepA memory w, bytes memory err) internal {
        IPqzToken.PqzSignedVerdict memory v = _proof(t, 9, IPqzPool(t).poolStepAStatement(w));
        vm.expectRevert(err);
        IPqzPool(t).mtxPoolWithdrawStepA(w, P, v);
    }

    // ------------------------------------------------------------------ the entry (PQP-0038)

    /// `carol`'s post lands: slot 0 of the ring, `aspSeq` 1, `PoolAspRoot(root, 1)`, her nonce consumed; a second at slot 1.
    function test_signedByAspUA_lands() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 11);
        _allow(carol, _digestAsp(t, a));
        vm.expectEmit(true, true, true, true, t);
        emit IPqzPool.PoolAspRoot(a.root, 1);
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        assertEq(_seq(t), 1, "aspSeq");
        _eq(_ring(t, 0), a.root, "ring slot 0");
        assertEq(NormalPqzToken(t).mtxNonce(carol, 0), 1, "carol's nonce consumed");
        PqzPoolAspRoot memory b = _postSeed(t, 12);
        assertEq(_seq(t), 2, "aspSeq 2");
        _eq(_ring(t, 1), b.root, "ring slot 1");
        _eq(_ring(t, 0), a.root, "slot 0 kept");
    }

    /// T19b (owner 2026-12-16): a `NAMED_ASP` pool on a token with its own `OFFCHAIN` key is created while `aspUA` holds no
    /// key in the token's scope (the scope is the token's address, empty before creation); a `NAMED_ASP` pool whose
    /// `aspUA` is not registered is still refused (`PoolConfigInvalid(6)`, `test_custom_namedAspNotHolder_field6`).
    function test_ownKeyToken_namedAsp_created() public {
        V memory v = V(4, true, 0, NAMED, false, false, false);
        address at = factory.predictAddress(nid(address(this)), 1, uint16(4), keccak256(bytes(_name(v))));
        (, address p,,) = IUARegistry(address(reg)).pqzScopedKeyOf(carol, at);
        assertEq(p, address(0), "no key of carol in the token's scope before creation");
        assertEq(_named(4), at, "created");
    }

    /// T19b: the post checks the ASP's key in the token's scope (`_poolAuth`: `UAPqzHolder(aspUA)`), the registry's
    /// signature check accepting: without the key nothing is posted; with it (the control) the post lands.
    function test_post_aspWithoutScopedKey_refused() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 15);
        _allow(carol, _digestAsp(t, a));
        bytes memory q = abi.encodeCall(IUARegistry.pqzScopedKeyOf, (carol, t));
        (, bytes memory real) = address(reg).staticcall(q);
        vm.mockCall(address(reg), q, abi.encode(uint64(0), address(0), bytes32(0), false));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPqzHolder.selector, carol));
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        assertEq(_seq(t), 0, "nothing posted");
        vm.mockCall(address(reg), q, real);
        _post(t, a);
        assertEq(_seq(t), 1, "the control: the key in scope, the post lands");
    }

    /// An `auth` the registry accepts for `bob` (not the ASP) and refuses for `carol`: `AuthRejected`; `carol`'s lands.
    function test_otherSigner_refused() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 21);
        bytes32 d = _digestAsp(t, a);
        vm.mockCallRevert(
            address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, carol), "not carol's signature"
        );
        vm.mockCall(
            address(reg), abi.encodeCall(IUARegistry.requireAuthorized, (bob, PURPOSE_PQZ_POOL, d, _pqAuth())), ""
        );
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        assertEq(_seq(t), 0, "nothing posted");
        _post(t, a);
        assertEq(_seq(t), 1, "the control: carol's lands");
    }

    /// `carol`'s signature over the same digest under `PURPOSE_METATX`, not the pool's: `AuthRejected`.
    function test_signedUnderOtherPurpose_refused() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 31);
        bytes32 d = _digestAsp(t, a);
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, carol, PURPOSE_PQZ_POOL),
            "not under the pool's purpose"
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (carol, UAKinds.PURPOSE_METATX, d, _pqAuth())),
            ""
        );
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        _post(t, a);
        assertEq(_seq(t), 1, "the control: under PURPOSE_PQZ_POOL");
    }

    /// On an `ALL` and a `CHAIN_DERIVED` token: `PoolFieldForMode()` (before any signature read).
    function test_notNamedAsp_refused() public {
        address[2] memory ts =
            [_make(V(4, true, 0, ALL, false, false, false)), _make(V(12, true, 0, CHAIN, true, false, false))];
        for (uint256 i; i < 2; ++i) {
            PqzPoolAspRoot memory a = _asp(ts[i], 41);
            _allow(carol, _digestAsp(ts[i], a));
            vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
            IPqzPool(ts[i]).mtxPoolPostAspRoot(a, _pqAuth());
        }
        _postSeed(_named(4), 41);
    }

    /// The same post again: `MetaTxBadNonce(1, 0)`; the next nonce lands.
    function test_nonceConsumed_replayRefused() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _postSeed(t, 51);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 1, 0));
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        assertEq(_seq(t), 1, "the replay posted nothing");
        _postSeed(t, 52);
        assertEq(_seq(t), 2, "nonce 1 lands");
    }

    /// `validUntilBlock` below the block: `PoolExpired()`; at the block it lands.
    function test_expired() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 61);
        a.validUntilBlock = uint64(block.number - 1);
        _allow(carol, _digestAsp(t, a));
        vm.expectRevert(IPqzPool.PoolExpired.selector);
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        a.validUntilBlock = uint64(block.number);
        _post(t, a);
        assertEq(_seq(t), 1);
    }

    /// A root lane of `q` (one lane at a time, each word): `PoolNotCanonical()`; `q − 1` lands.
    function test_rootNotCanonical() public {
        address t = _named(4);
        uint256 q = PqzSet.Q;
        for (uint256 s; s < 256; s += 64) {
            for (uint256 w; w < 2; ++w) {
                PqzPoolAspRoot memory a = _asp(t, 71);
                if (w == 0) a.root.w0 = q << s;
                else a.root.w1 = q << s;
                vm.expectRevert(PoolNotCanonical.selector);
                IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
            }
        }
        PqzPoolAspRoot memory b = _asp(t, 71);
        b.root.w0 = (q - 1) << 192;
        _post(t, b);
        assertEq(_seq(t), 1);
    }

    /// 31 posts: the ring keeps the last 30 (post 31 in slot 0); a step A against the first root is `UnknownAspRoot()`,
    /// against the second it lands.
    function test_ring_keepsLast30() public {
        address t = _named(4);
        PqzPoolDigest[] memory r = new PqzPoolDigest[](31);
        for (uint256 i; i < 31; ++i) {
            r[i] = _postSeed(t, 1000 + 10 * i).root;
        }
        assertEq(_seq(t), 31, "aspSeq");
        _eq(_ring(t, 0), r[30], "post 31 in slot 0");
        for (uint256 i = 1; i < 30; ++i) {
            _eq(_ring(t, i), r[i], "slot i keeps post i + 1");
        }
        _stepAExpect(t, _saAsp(t, 800, r[0]), abi.encodeWithSelector(IPqzPool.UnknownAspRoot.selector));
        PqzPoolWithdrawStepA memory w = _saAsp(t, 810, r[1]);
        _stepA(t, w);
        (,,, bool c) = _rec(t, w.nullifier);
        assertFalse(c);
        assertEq(_kind(t, w.nullifier), 3, "the second root lands");
    }

    /// Before the post a step A against the root is `UnknownAspRoot()`; once `carol` posts it the same step A lands.
    function test_withdraw_provesAgainstPostedRoot() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 91);
        PqzPoolWithdrawStepA memory w = _saAsp(t, 900, a.root);
        _stepAExpect(t, w, abi.encodeWithSelector(IPqzPool.UnknownAspRoot.selector));
        _post(t, a);
        _stepA(t, w);
        assertEq(_kind(t, w.nullifier), 3, "step A against the posted root");
    }

    /// Kind 12 under `PAUSE`: a step A is `TokenPaused`, the post lands.
    function test_openUnderPause() public {
        address t = _named(12);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        PqzPoolAspRoot memory a = _asp(t, 95);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolWithdrawStepA(_saAsp(t, 950, a.root), P, noVerdict());
        _post(t, a);
        assertEq(_seq(t), 1, "posted under PAUSE");
    }

    /// The post changes four of the token's storage words: `aspSeq`'s word, the ring slot's two words and `carol`'s nonce
    /// word (no leaf list, PQP-0038).
    function test_noLeafListStored() public {
        address t = _named(4);
        PqzPoolAspRoot memory a = _asp(t, 97);
        _allow(carol, _digestAsp(t, a));
        vm.startStateDiffRecording();
        IPqzPool(t).mtxPoolPostAspRoot(a, _pqAuth());
        Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
        bytes32[] memory slots = new bytes32[](64);
        bytes32[] memory before = new bytes32[](64);
        uint256 n;
        for (uint256 i; i < rec.length; ++i) {
            for (uint256 j; j < rec[i].storageAccesses.length; ++j) {
                Vm.StorageAccess memory s = rec[i].storageAccesses[j];
                if (s.account != t || !s.isWrite) continue;
                bool seen;
                for (uint256 k; k < n; ++k) {
                    seen = seen || slots[k] == s.slot;
                }
                if (!seen) (slots[n], before[n++]) = (s.slot, s.previousValue);
            }
        }
        uint256 changed;
        bool seq;
        bool r0;
        bool r1;
        for (uint256 k; k < n; ++k) {
            if (vm.load(t, slots[k]) == before[k]) continue;
            ++changed;
            seq = seq || uint256(slots[k]) == ROOT + S_SEQ;
            r0 = r0 || uint256(slots[k]) == ROOT + S_ASP;
            r1 = r1 || uint256(slots[k]) == ROOT + S_ASP + 1;
        }
        assertTrue(seq && r0 && r1, "aspSeq and ring slot 0");
        assertEq(changed, 4, "the ring, the sequence and the nonce only");
        assertEq(NormalPqzToken(t).mtxNonce(carol, 0), 1, "the fourth: the nonce");
    }
}
