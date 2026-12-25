// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolDigest, PqzPoolPublicDeposit, PoolNotCanonical} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolAssocBase} from "./PqzPoolAssoc.t.sol";

/// @notice pqz-pool L2 Task 18 (PQP-0037, PQP-0009, PQP-0007's `PATH` uses): `poolExclude` on kinds 12 / 13. `freeze`'s pair
///         first (the chain word for a role holder, bit 5 set, held, a limited grant's expiry and budget, one use debited and
///         returned by any later refusal), then PQP-0037's checks in order, then the effects: a leaf in the tree becomes
///         `0^8` (the frontier repaired where 1, the stored nodes where 2), the new root, `assocEpoch + 1`, the window
///         restarted; a `status = 1` record where 2 only flagged, its step 2 then inserting no leaf. Synthetic runs on
///         `OFFCHAIN` tokens (the Solidity tree), each root against the rebuild; the fixture `PRECOMPILE` tokens replay their
///         scripted exclusions (op 13 from `entries.json`). UNAUDITED.
contract PqzPoolExcludeTest is PqzPoolAssocBase {
    uint8 internal constant FREEZE = GovernanceBits.FREEZE;
    bytes4 internal constant MISMATCH = PqzPoolTree.PoolPathMismatch.selector;

    function _uid(address t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(t);
    }

    /// `holder`'s grant on bit 5 of `t` from the admin (a new holder widens: two calls a `grantDelay` apart)
    function _grant(address t, address holder, IGovernance.GrantTerms memory g) internal {
        vm.prank(ownerA);
        IGovernance(t).setGrant(FREEZE, nid(holder), g, _uid(t));
        vm.warp(block.timestamp + 1 days);
        vm.prank(ownerA);
        IGovernance(t).setGrant(FREEZE, nid(holder), g, _uid(t));
    }

    function _uses(address t, address holder) internal view returns (uint32) {
        return IGovernance(t).grantOf(FREEZE, nid(holder)).uses;
    }

    function _try(address t, address from, uint64 n, bytes32 ref, PqzPoolDigest[] memory p, bytes32 cu)
        internal
        returns (bool ok, bytes memory ret)
    {
        vm.prank(from);
        (ok, ret) = t.call(abi.encodeCall(IPqzPool.poolExclude, (n, ref, p, cu)));
    }

    function _refused(
        address t,
        address from,
        uint64 n,
        bytes32 ref,
        PqzPoolDigest[] memory p,
        bytes32 cu,
        bytes memory e
    ) internal {
        (bool ok, bytes memory ret) = _try(t, from, n, ref, p, cu);
        assertFalse(ok, "refused");
        assertEq(ret, e, "the error");
    }

    /// a `CHAIN_DERIVED` token of the step with three public deposits (Solidity tree)
    function _three(uint8 matrix) internal returns (address t) {
        t = _chain(matrix);
        _pubDep(t, 61);
        _pubDep(t, 62);
        _pubDep(t, 63);
    }

    // ------------------------------------------------------------------ freeze's pair, then PQP-0037's order

    /// `ChainUidMismatch` for a role holder's wrong chain word; `MissingRole` for a caller without bit 5 (its word not
    /// read); `GrantExpired`; `GrantExhausted`; a later refusal (`ref = 0`) returns the debited use. Each beside its control.
    function test_freezePairFirst() public {
        address t = _three(0);
        PqzPoolDigest[] memory p = _pathFor(t, 0);
        bytes32 bad = keccak256("another chain");
        _refused(t, issuer, 0, REF, p, bad, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(t), bad));
        address stranger = address(new Holder());
        _refused(
            t, stranger, 0, REF, p, bad, abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(stranger))
        );
        // a holder with an expiry
        address e = address(new Holder());
        IGovernance.GrantTerms memory g;
        (g.max, g.validUntil) = (type(uint128).max, uint64(block.timestamp + 5 days));
        _grant(t, e, g);
        uint256 snap = vm.snapshotState();
        (bool ok,) = _try(t, e, 0, REF, p, _uid(t));
        assertTrue(ok, "the control: within its expiry");
        vm.revertToState(snap);
        vm.warp(block.timestamp + 6 days);
        _refused(t, e, 0, REF, p, _uid(t), abi.encodeWithSelector(IGovernance.GrantExpired.selector, FREEZE, nid(e)));
        // a one-use holder: a later refusal returns the use, the second exclusion is GrantExhausted
        address x = address(new Holder());
        (g.validUntil, g.maxUses) = (0, 1);
        _grant(t, x, g);
        _refused(t, x, 0, bytes32(0), p, _uid(t), abi.encodeWithSelector(IRegulatedToken.RefRequired.selector));
        assertEq(_uses(t, x), 0, "a later refusal reverts the debit");
        (ok,) = _try(t, x, 0, REF, p, _uid(t));
        assertTrue(ok, "the one use");
        assertEq(_uses(t, x), 1, "one use debited");
        _kitSet(0, PqzPoolDigest(0, 0));
        _refused(
            t, x, 1, REF, _pathFor(t, 1), _uid(t), abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5))
        );
    }

    /// CTR-GOV-0038: an EOA granted bit 5 at level 0 excludes, and still does after a raise to 2, which refuses the same grant
    /// to another EOA.
    function test_eoaHolderExcludes_andAfterARaise() public {
        address t = _three(0);
        address e = address(0xE0A);
        IGovernance.GrantTerms memory g;
        g.max = type(uint128).max;
        _grant(t, e, g);
        (bool ok,) = _try(t, e, 0, REF, _pathFor(t, 0), _uid(t));
        assertTrue(ok, "an EOA's exclusion lands");
        _kitSet(0, PqzPoolDigest(0, 0));
        bytes32 u = _uid(t);
        vm.startPrank(ownerA);
        IGovernance(t).setRoleHolderLevel(2, u);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, FREEZE, nid(address(0xE0B))));
        IGovernance(t).grantRole(FREEZE, nid(address(0xE0B)), u);
        vm.stopPrank();
        (ok,) = _try(t, e, 1, REF, _pathFor(t, 1), _uid(t));
        assertTrue(ok, "and after the raise");
    }

    /// A kind-12 token without bit 5 (the admin's `disableFeature`, delayed: two calls a `grantDelay` apart):
    /// `FeatureNotSet(5)` (no exclusion).
    function test_tokenWithoutFreeze_hasNoExclusion() public {
        address t = _chain(0);
        _pubDep(t, 71);
        for (uint256 i; i < 2; ++i) {
            vm.prank(ownerA);
            IGovernance(t).disableFeature(FREEZE, _uid(t));
            vm.warp(block.timestamp + 1 days);
        }
        _refused(
            t,
            issuer,
            0,
            REF,
            _pathFor(t, 0),
            _uid(t),
            abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE)
        );
    }

    /// A kind-12 token without a pool (the fixture's `tok`): `PoolDisabled()` after the pair.
    function test_poolDisabled() public {
        _refused(
            address(tok),
            issuer,
            0,
            REF,
            new PqzPoolDigest[](0),
            _uid(address(tok)),
            abi.encodeWithSelector(IPqzPool.PoolDisabled.selector)
        );
    }

    /// A pool token under `ALL`: `PoolFieldForMode()`.
    function test_notChainDerived() public {
        address t = _make(V(12, true, 0, ALL, true, false, false));
        _refused(
            t,
            issuer,
            0,
            REF,
            new PqzPoolDigest[](0),
            _uid(t),
            abi.encodeWithSelector(IPqzPool.PoolFieldForMode.selector)
        );
    }

    function test_refZero() public {
        address t = _three(0);
        _refused(
            t,
            issuer,
            0,
            bytes32(0),
            _pathFor(t, 0),
            _uid(t),
            abi.encodeWithSelector(IRegulatedToken.RefRequired.selector)
        );
        (bool ok,) = _try(t, issuer, 0, REF, _pathFor(t, 0), _uid(t));
        assertTrue(ok, "the control");
    }

    /// `depositNo = depositCount`: `PoolCreditUnknown(depositNo)`, nothing written (the root, the epoch).
    function test_depositNoPastCount_nothingWritten() public {
        for (uint8 m; m < 2; ++m) {
            address t = _three(m);
            PqzPoolDigest memory r = _assocRoot(t);
            _refused(
                t,
                issuer,
                3,
                REF,
                _pathFor(t, 2),
                _uid(t),
                abi.encodeWithSelector(IPqzPool.PoolCreditUnknown.selector, uint64(3))
            );
            assertTrue(_same(_assocRoot(t), r), "the root unchanged");
            assertEq(_epoch(t), 0, "the epoch unchanged");
            (bool ok,) = _try(t, issuer, 2, REF, _pathFor(t, 2), _uid(t));
            assertTrue(ok, "the control: the last deposit");
        }
    }

    function test_alreadyExcluded() public {
        address t = _three(1);
        _excl(t, 1);
        _refused(
            t,
            issuer,
            1,
            REF,
            new PqzPoolDigest[](0),
            _uid(t),
            abi.encodeWithSelector(IPqzPool.PoolAlreadyExcluded.selector)
        );
    }

    /// A `path` lane equal to `q`: `PoolNotCanonical()`, before the form's check in either step.
    function test_pathLaneNotCanonical() public {
        for (uint8 m; m < 2; ++m) {
            address t = _three(m);
            PqzPoolDigest[] memory p = m == 0 ? _siblings(1) : new PqzPoolDigest[](1);
            p[0].w0 = PqzSet.Q << 192;
            _refused(t, issuer, 1, REF, p, _uid(t), abi.encodeWithSelector(PoolNotCanonical.selector));
        }
    }

    /// Where 1: `path` must reproduce the stored root from `H_5(label)` (one sibling changed: `PoolPathMismatch()`); the
    /// rebuild's siblings land.
    function test_step1Form_pathReproducesRoot() public {
        address t = _three(0);
        PqzPoolDigest[] memory p = _siblings(1);
        p[16] = _aleaf(t, 1);
        _refused(t, issuer, 1, REF, p, _uid(t), abi.encodeWithSelector(MISMATCH));
        assertEq(_epoch(t), 0);
        _excl(t, 1);
        _rootIsRebuild(t, "the rebuild's siblings land");
    }

    /// 32 siblings where 2, none where 1: `PoolPathMismatch()`, no op 13 call (the fixture `PRECOMPILE` tokens too).
    function test_wrongPathForm_refused() public {
        address t1 = _three(0);
        _refused(t1, issuer, 1, REF, new PqzPoolDigest[](0), _uid(t1), abi.encodeWithSelector(MISMATCH));
        address t2 = _three(1);
        _refused(t2, issuer, 1, REF, _siblings(1), _uid(t2), abi.encodeWithSelector(MISMATCH));
        for (uint8 m; m < 2; ++m) {
            if (m == 1 && !_set()) return;
            address f = _rowTok(_fixChain(m));
            _kitReset(m);
            _kitSet(0, _aleaf(f, 0));
            _kitSet(1, _aleaf(f, 1));
            PqzPoolDigest[] memory p = m == 0 ? new PqzPoolDigest[](0) : _siblings(0);
            vm.startStateDiffRecording();
            _refused(f, issuer, 0, REF, p, _uid(f), abi.encodeWithSelector(MISMATCH));
            Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
            assertEq(_op13(rec, 0) + _op13(rec, 1), 0, "no op 13 call");
        }
    }

    // ------------------------------------------------------------------ the effects

    /// A leaf in the tree, in each step: `0^8` (where 2 the stored level-0 node), the root the rebuild's, `assocEpoch + 1`,
    /// the window restarted (the ring holds the new root alone), `excluded`, `PoolExcluded(depositNo, ref)`.
    function test_effects_leafInTree() public {
        for (uint8 m; m < 2; ++m) {
            address t = _three(m);
            PqzPoolDigest memory old = _assocRoot(t);
            PqzPoolDigest[] memory p = _pathFor(t, 1);
            vm.expectEmit(true, false, false, true, t);
            emit IPqzPool.PoolExcluded(1, REF);
            vm.prank(issuer);
            IPqzPool(t).poolExclude(1, REF, p, _uid(t));
            _kitSet(1, PqzPoolDigest(0, 0));
            _rootIsRebuild(t, "the root: a rebuild with the leaf 0^8");
            assertFalse(_same(_assocRoot(t), old), "the root moved");
            if (m == 1) assertEq(_anode(t, 0, 1).w0 | _anode(t, 0, 1).w1, 0, "level 0: 0^8");
            assertEq(_epoch(t), 1, "assocEpoch + 1");
            assertEq(_assocRootCount(t), 1, "the window restarted");
            assertTrue(_excluded(t, 1), "excluded");
            assertFalse(_excluded(t, 0), "the others not");
        }
    }

    /// Where 2, a `status = 1` record: only the flag (the root and the epoch unchanged, no op 13 call); its step 2 inserts
    /// no association leaf (the note `APPEND` alone on the fixture token).
    function test_status1Record_flagOnly() public {
        address t = _chain(1);
        _pubDep(t, 81);
        uint64 n = _hid1(t, 82);
        PqzPoolDigest memory r = _assocRoot(t);
        _excl(t, n);
        assertTrue(_excluded(t, n), "flagged");
        assertTrue(_same(_assocRoot(t), r), "the root unchanged");
        assertEq(_epoch(t), 0, "the epoch unchanged");
        _hid2(t, n);
        assertTrue(_same(_assocRoot(t), r), "its step 2: no association leaf");
        assertEq(_anode(t, 0, n).w0, 0, "no level-0 node");
        vm.skip(!_set());
        V memory v = _fixChain(1);
        address f = _rowToken(v);
        r = _assocRoot(f);
        vm.startStateDiffRecording();
        _excl(f, 0);
        assertEq(_op13(vm.stopAndReturnStateDiff(), 1), 0, "no op 13 call");
        assertTrue(_same(_assocRoot(f), r), "the fixture token's root unchanged");
        Row memory w = _row2(_name(v));
        _arm(w);
        vm.startStateDiffRecording();
        IPqzPool(f).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
        assertEq(_op13(rec, 0), 1, "the note APPEND alone");
        assertEq(_op13(rec, 1), 0, "no PATH");
    }

    /// Exclusions among inserts against a full recompute after every step: a longer free order on `OFFCHAIN` tokens in each
    /// step; the fixture `PRECOMPILE` tokens' scripted exclusions (the direct row, then the relayed row's arguments sent
    /// directly), each `assocRoot` the row's and the rebuild's.
    function test_exclusionThenInserts_againstFullRecompute() public {
        for (uint8 m; m < 2; ++m) {
            address t = _chain(m);
            uint64 a = _pubDep(t, 91);
            uint64 b = _hid1(t, 92);
            _pubDep(t, 93);
            _excl(t, a);
            _rootIsRebuild(t, "after excluding the first");
            uint64 c = _hid1(t, 94);
            _hid2(t, b);
            _rootIsRebuild(t, "after a step 2");
            _excl(t, b);
            _rootIsRebuild(t, "after excluding the second");
            _pubDep(t, 95);
            _hid2(t, c);
            _excl(t, c);
            _pubDep(t, 96);
            _rootIsRebuild(t, "after the free order");
        }
        for (uint8 m; m < 2; ++m) {
            if (m == 1 && !_set()) return;
            _scripted(_fixChain(m));
        }
    }

    /// the fixture token's rows 0–2, then its two exclusion rows (`poolExclude`, then `mtxPqzPoolExclude`'s arguments sent
    /// directly by the issuer)
    function _scripted(V memory v) internal {
        string memory name = _name(v);
        address f = _rowTok(v);
        _kitReset(v.matrix);
        _kitSet(0, _aleaf(f, 0));
        _kitSet(1, _aleaf(f, 1));
        _rootIsRebuild(f, "rows 0-2");
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(name))
        ) {
            ++i;
        }
        for (
            uint256 k = 3;
            vm.keyExistsJson(j, string.concat(".tokens[", vm.toString(i), "].rows[", vm.toString(k), "]"));
            ++k
        ) {
            string memory r = string.concat(".tokens[", vm.toString(i), "].rows[", vm.toString(k), "]");
            bytes32 e = keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".entry"))));
            if (e != keccak256("poolExclude") && e != keccak256("mtxPqzPoolExclude")) continue;
            uint64 n = uint64(vm.parseJsonUint(j, string.concat(r, ".args.depositNo")));
            uint256 len = vm.keyExistsJson(j, string.concat(r, ".args.path[0]")) ? 32 : 0;
            PqzPoolDigest[] memory p = new PqzPoolDigest[](len);
            for (uint256 x; x < len; ++x) {
                string memory at = string.concat(r, ".args.path[", vm.toString(x), "]");
                (p[x].w0, p[x].w1) =
                (vm.parseJsonUint(j, string.concat(at, ".w0")), vm.parseJsonUint(j, string.concat(at, ".w1")));
            }
            vm.prank(issuer);
            IPqzPool(f)
                .poolExclude(
                    n,
                    vm.parseJsonBytes32(j, string.concat(r, ".args.ref")),
                    p,
                    vm.parseJsonBytes32(j, string.concat(r, ".args.chainUid_"))
                );
            _kitSet(n, PqzPoolDigest(0, 0));
            _eq(_assocRoot(f), _rowAssocRoot(name, k), "the row's assocRoot");
            _rootIsRebuild(f, "the row's exclusion: the rebuild's");
        }
    }

    /// The token's exclusion with one op 13 call configured to fail, in each step: `PoolMerkleHashFailed()`, the record, the
    /// epoch and the role use unchanged; the same exclusion then lands.
    function test_exclude_merkleHashFailed_nothingDebited() public {
        for (uint8 m; m < 2; ++m) {
            if (m == 1 && !_set()) return;
            V memory v = _fixChain(m);
            address f = _rowTok(v);
            _kitReset(m);
            _kitSet(0, _aleaf(f, 0));
            _kitSet(1, _aleaf(f, 1));
            address x = address(new Holder());
            IGovernance.GrantTerms memory g;
            (g.max, g.maxUses) = (type(uint128).max, 100);
            _grant(f, x, g);
            PqzPoolDigest[] memory p = _pathFor(f, 0);
            bytes memory input = _pathInput(f, 0, m == 0 ? _aleaf(f, 0) : PqzPoolDigest(0, 0), m);
            pq.setNegative(input, 1, 0);
            _refused(f, x, 0, REF, p, _uid(f), abi.encodeWithSelector(PqzPoolTree.PoolMerkleHashFailed.selector));
            assertFalse(_excluded(f, 0), "the record unchanged");
            assertEq(_epoch(f), 0, "the epoch unchanged");
            assertEq(_uses(f, x), 0, "the role use unchanged");
            pq.setNegative(input, 0, 0);
            (bool ok,) = _try(f, x, 0, REF, p, _uid(f));
            assertTrue(ok, "the control lands");
        }
    }

    /// op 13's `PATH` input of the first (or only) call of excluding deposit `j` on `f`: the header, `leaf`, the rebuild's
    /// siblings
    function _pathInput(address, uint256 j, PqzPoolDigest memory leaf, uint8 m) internal view returns (bytes memory b) {
        b = abi.encodePacked(uint8(13), m, uint8(1), bytes25(0), uint32(j), leaf.w0, leaf.w1);
        for (uint256 i; i < 32; ++i) {
            PqzPoolDigest memory s = _kitNode(i, (j >> i) ^ 1);
            b = bytes.concat(b, abi.encode(s.w0, s.w1));
        }
    }

    // ------------------------------------------------------------------ what the exclusion is not

    /// No re-admission: no entry of the regulated faces' ABI re-admits (none but `poolExclude` names an exclusion), and an
    /// excluded record stays excluded (`PoolAlreadyExcluded()`).
    function test_noReadmissionEntry() public {
        string[2] memory faces = ["NormalPqzRegulatedToken", "WrappedPqzRegulatedToken"];
        for (uint256 i; i < 2; ++i) {
            string[] memory sigs = vm.parseJsonKeys(_art(faces[i]), ".methodIdentifiers");
            uint256 k;
            for (uint256 x; x < sigs.length; ++x) {
                bytes memory s = bytes(sigs[x]);
                if (_has(s, "xclu") || _has(s, "dmit") || _has(s, "nclude")) {
                    assertEq(sigs[x], "poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)", faces[i]);
                    ++k;
                }
            }
            assertEq(k, 1, "poolExclude alone");
        }
        address t = _three(0);
        _excl(t, 0);
        _refused(
            t, issuer, 0, REF, _siblings(0), _uid(t), abi.encodeWithSelector(IPqzPool.PoolAlreadyExcluded.selector)
        );
    }

    /// Under `PAUSE`, with the depositor frozen: the exclusion lands (neither state is read).
    function test_checksNeitherPauseNorFreezeState() public {
        address t = _three(0);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, uint64(block.timestamp + 1 days), _uid(t));
        vm.prank(issuer);
        IRegulatedToken(t).freeze(alice, REF, 0, _uid(t));
        _excl(t, 1);
        assertTrue(_excluded(t, 1), "lands under PAUSE and FREEZE");
    }

    /// The Fable review's A-1 (PQP-0071's stated limit, owner 2026-11-30: no `PAUSE` required): where the step is 1, a
    /// deposit landed between the path's read and the exclusion makes the exclusion `PoolPathMismatch()`, nothing written
    /// (the root the deposit left, the epoch, the window, the flag); the control: the path read after it lands.
    function test_exclude_depositAheadMismatches() public {
        address t = _three(0);
        assertEq(_step(t), 1, "step 1");
        PqzPoolDigest[] memory p = _pathFor(t, 1);
        _pubDep(t, 64);
        PqzPoolDigest memory r = _assocRoot(t);
        uint64 k = _assocRootCount(t);
        _refused(t, issuer, 1, REF, p, _uid(t), abi.encodeWithSelector(MISMATCH));
        assertTrue(_same(_assocRoot(t), r), "the root the deposit left");
        assertEq(_assocRootCount(t), k, "the window unchanged");
        assertEq(_epoch(t), 0, "the epoch unchanged");
        assertFalse(_excluded(t, 1), "not excluded");
        _excl(t, 1);
        assertTrue(_excluded(t, 1), "the control: the path read after the deposit");
        _rootIsRebuild(t, "the rebuild's root");
    }

    /// A-1, the issuer's procedure (`PAUSE` -> exclusions -> `FREEZE` -> resume): under `PAUSE` the deposit that would move
    /// the root is `TokenPaused(until)` and the exclusion built before it lands with that path.
    function test_exclude_underPause_depositRefused() public {
        address t = _three(0);
        PqzPoolDigest[] memory p = _pathFor(t, 1);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 64);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, _uid(t));
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        vm.prank(issuer);
        IPqzPool(t).poolExclude(1, REF, p, _uid(t));
        assertTrue(_excluded(t, 1), "the exclusion lands under PAUSE");
        assertEq(_depositCount(t), 3, "no deposit landed");
    }

    /// The Fable review's A-2 (PQP-0042): after an exclusion `poolAssocRoots()` answers `rootCount` 1 and `assocEpoch` 1;
    /// slot 0 is the new root and the slots past it keep the earlier window's roots, which are not live.
    function test_assocRootsView_afterExclusion() public {
        address t = _three(0);
        (PqzPoolDigest[30] memory before, uint64 n0,) = IPqzPool(t).poolAssocRoots();
        assertGt(n0, 1, "several roots pushed");
        _excl(t, 1);
        (PqzPoolDigest[30] memory roots, uint64 n, uint64 epoch) = IPqzPool(t).poolAssocRoots();
        assertEq(n, 1, "rootCount restarts at 1");
        assertEq(epoch, 1, "assocEpoch + 1");
        assertTrue(_same(roots[0], _assocRoot(t)), "slot 0: the live root");
        assertTrue(_same(roots[1], before[1]), "slot 1: the earlier window's root, kept but not live");
        assertTrue(roots[1].w0 | roots[1].w1 != 0, "a non-zero slot past rootCount");
    }

    /// `poolExclude` is absent from the ABI artifacts of kinds 4 and 5, present on 12 and 13.
    function test_plainFaces_haveNoPoolExclude() public view {
        string memory k = ".methodIdentifiers['poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)']";
        assertFalse(vm.keyExistsJson(_art("NormalPqzToken"), k), "kind 4");
        assertFalse(vm.keyExistsJson(_art("WrappedPqzToken"), k), "kind 5");
        assertTrue(vm.keyExistsJson(_art("NormalPqzRegulatedToken"), k), "kind 12");
        assertTrue(vm.keyExistsJson(_art("WrappedPqzRegulatedToken"), k), "kind 13");
    }

    /// An excluded deposit still ragequits (PQP-0037; T17-3).
    function test_excludedDeposit_ragequits() public {
        address t = _three(0);
        _excl(t, 0);
        _land(t, _rq(t, 0, 0, 1, 7001), _none());
        assertEq(_kind(t, _c(7001)), 2, "the ragequit lands");
    }

    function _art(string memory face) internal view returns (string memory) {
        return vm.readFile(
            string.concat(
                vm.projectRoot(), "/", vm.envOr("FOUNDRY_OUT", string("out")), "/", face, ".sol/", face, ".json"
            )
        );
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
