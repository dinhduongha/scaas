// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {PoolExcludeBase} from "./harness/PoolExcludeFixture.t.sol";

/// @notice zether-pool L2 Task 24 (anonymity contract spec §5.6, ZAP-0025, ZAP-0012's `CHAIN_DERIVED` tree, ZAP-0045,
///         ZAP-0046): `poolExclude` on kind 10 under `CHAIN_DERIVED`. `freeze`'s authority pair, each refusal beside its
///         control (bit 5 not set, a stranger, a sibling chain's word, an expired and a used-up grant); the pool, mode,
///         `ref`, label and path checks after it; the label's withdraw refused under every later root, its ragequit
///         accepted, another label's withdraw against the new root accepted; open under `PAUSE`; the tree rebuilt from
///         `poolDeposits` pages. The proofs: `exclude-entries.json` (key 6), `exclude-ragequit-entries.json` (key 17).
///         UNAUDITED.
contract PoolExcludeTest is PoolExcludeBase {
    /// One exclusion of label 0 of three by the issuer (`gasTotalUsed`), measured. §10's estimate beside it: ≈ 4.7 M direct
    /// (64 permutations, the siblings, the frontier rewrites).
    uint256 constant GAS_EXCLUDE = 5_015_604;
    uint256 constant R = ZetherPoolTypes.R;
    uint8 constant FREEZE = GovernanceBits.FREEZE;
    bytes32 constant REF = bytes32(uint256(0x5EF));
    address constant ADMIN = address(0x0A11);
    address constant STRANGER = address(0x5757);
    /// a limited holder: a regulated bit's holder has code (`RoleNotContract`)
    address H;

    string exRows;
    string rqRows;

    function setUp() public {
        _excludeScenario();
        H = address(new Holder());
        exRows = vm.readFile(_path(EXCLUDES));
        rqRows = vm.readFile(_path(EXRQS));
    }

    // ------------------------------------------------------------------ the tree from pages (ZAP-0012, ZAP-0066)

    /// The association leaves of `t` as a reader takes them from `poolDeposits` pages of `page`: `hash2(ASSOC, label, 0)`,
    /// or 0 where the record says `excluded`.
    function _leavesOf(address t, uint32 page) internal view returns (uint256[] memory leaves) {
        uint256 n = IZetherPool(t).poolDepositCount();
        leaves = new uint256[](n);
        for (uint32 from; from < n; from += page) {
            (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
                IZetherPool(t).poolDeposits(from, page);
            for (uint256 i; i < labels.length; ++i) {
                assertEq(recs[i].depositIndex, from + i, "the record's position");
                leaves[from + i] = recs[i].excluded ? 0 : PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(labels[i]), 0);
            }
        }
    }

    /// The siblings of position `i` and the root of `leaves` (depth 32, empty subtrees `zero(h)`).
    function _tree(uint256[] memory leaves, uint256 i) internal pure returns (bytes32[32] memory sib, bytes32 root) {
        uint256[] memory level = leaves;
        for (uint256 h; h < 32; ++h) {
            uint256 j = (i >> h) ^ 1;
            sib[h] = bytes32(j < level.length ? level[j] : PoseidonBls.zero(h));
            uint256[] memory up = new uint256[]((level.length + 1) / 2);
            for (uint256 k; k < up.length; ++k) {
                uint256 r = 2 * k + 1 < level.length ? level[2 * k + 1] : PoseidonBls.zero(h);
                up[k] = PoseidonBls.hash2(PoseidonBls.NODE, level[2 * k], r);
            }
            level = up;
        }
        root = bytes32(level.length == 0 ? PoseidonBls.zero(32) : level[0]);
    }

    function _sib(address t, uint256 i) internal view returns (bytes32[32] memory s) {
        (s,) = _tree(_leavesOf(t, 100), i);
    }

    function _uid(address t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(t);
    }

    function _exclude(address who, address t, uint64 nonce) internal {
        bytes32[32] memory s = _sib(t, nonce);
        (bytes32 label, bytes32 word) = (_labelOf(t, nonce), _uid(t));
        vm.prank(who);
        IZetherPool(t).poolExclude(label, REF, s, word);
    }

    function _excludeExpect(address who, address t, uint64 nonce, bytes32 word, bytes memory err) internal {
        bytes32[32] memory s = _sib(t, nonce);
        bytes32 label = _labelOf(t, nonce);
        vm.prank(who);
        vm.expectRevert(err);
        IZetherPool(t).poolExclude(label, REF, s, word);
    }

    function _excluded(address t, uint64 nonce) internal view returns (bool) {
        return IZetherPool(t).poolDeposit(_labelOf(t, nonce)).excluded;
    }

    /// `holder` gets `g` on bit 5 from the admin (two calls a `grantDelay` apart: a new holder widens).
    function _setGrant(address holder, IGovernance.GrantTerms memory g) internal {
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(holder), g, _uid(xtok));
        vm.warp(block.timestamp + 1 days);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(holder), g, _uid(xtok));
        assertTrue(IGovernance(xtok).hasRole(FREEZE, nid(holder)), "holder");
    }

    function _assoc(address t) internal view returns (bytes32[30] memory roots, uint32 window, uint32 epoch) {
        return IZetherPool(t).poolAssocRoots();
    }

    // ------------------------------------------------------------------ the rows

    function _w(uint256 i) internal view returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        string memory k = string.concat(".rows[", vm.toString(i), "]");
        assertEq(vm.parseJsonAddress(exRows, string.concat(k, ".token")), xtok, "the row's token is this scenario's");
        w.chainUid = vm.parseJsonBytes32(exRows, string.concat(k, ".w.chainUid"));
        w.root = vm.parseJsonBytes32(exRows, string.concat(k, ".w.root"));
        w.aspRoot = vm.parseJsonBytes32(exRows, string.concat(k, ".w.aspRoot"));
        w.nullifier = vm.parseJsonBytes32(exRows, string.concat(k, ".w.nullifier"));
        w.changeLeaf = vm.parseJsonBytes32(exRows, string.concat(k, ".w.changeLeaf"));
        w.leg = uint8(vm.parseJsonUint(exRows, string.concat(k, ".w.leg")));
        w.recipient = vm.parseJsonBytes32(exRows, string.concat(k, ".w.recipient"));
        w.amount = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.amount")));
        w.relayer = vm.parseJsonBytes32(exRows, string.concat(k, ".w.relayer"));
        w.fee = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.fee")));
        w.validUntilBlock = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.validUntilBlock")));
        assertEq(w.recipient, MetaTxLib.pad(RCPT_REG));
    }

    function _withdraw(uint256 i, ZetherPoolTypes.ZetherPoolWithdraw memory w) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        bytes memory proof = vm.parseJsonBytes(exRows, string.concat(".rows[", vm.toString(i), "].proof"));
        IZetherPool(xtok).mtxPoolWithdraw(w, none, nolink, proof);
    }

    function _withdrawExpect(uint256 i, ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory err) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        bytes memory proof = vm.parseJsonBytes(exRows, string.concat(".rows[", vm.toString(i), "].proof"));
        vm.expectRevert(err);
        IZetherPool(xtok).mtxPoolWithdraw(w, none, nolink, proof);
    }

    function _ragequit() internal {
        bytes32 label = vm.parseJsonBytes32(rqRows, ".rows[0].label");
        assertEq(label, _labelOf(xtok, 0), "the row's label");
        bytes32 nf = vm.parseJsonBytes32(rqRows, ".rows[0].nullifier");
        bytes memory proof = vm.parseJsonBytes(rqRows, ".rows[0].proof");
        (bytes32 sep, bytes32 uid) = _separator(xtok);
        (bytes32 sh,) = th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), label, 0, V, nf, VUB);
        bytes32 signed = th.ragequitSigned(sep, sh, proof);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed));
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        IZetherPool(xtok).mtxPoolRagequit(label, 0, V, nf, VUB, proof, auth);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    // ------------------------------------------------------------------ the entry

    /// The issuer (bit 5) excludes label 0 of three: the record `excluded`, the label kept in `depositLabels`, the window
    /// restarted with the recomputed root alone (`assocEpoch` 1), `PoolLabelExcluded(label, ref)`.
    function test_excludeAccepted() public {
        bytes32 label = _labelOf(xtok, 0);
        (, uint32 w0, uint32 e0) = _assoc(xtok);
        assertEq(w0, 4, "the empty root and three deposits");
        assertEq(e0, 0);
        vm.recordLogs();
        _exclude(issuer, xtok, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[0], IZetherPool.PoolLabelExcluded.selector);
        assertEq(logs[0].topics[1], label);
        assertEq(logs[0].data, abi.encode(REF));
        assertTrue(_excluded(xtok, 0), "excluded");
        assertFalse(_excluded(xtok, 1), "another label not");
        (bytes32[] memory labels,) = IZetherPool(xtok).poolDeposits(0, 1);
        assertEq(labels[0], label, "the label kept");
        (bytes32[30] memory roots, uint32 w, uint32 e) = _assoc(xtok);
        (, bytes32 want) = _tree(_leavesOf(xtok, 100), 0);
        assertEq(roots[0], want, "the recomputed root");
        assertEq(w, 1);
        assertEq(e, 1);
    }

    function test_gasPin() public {
        _exclude(issuer, xtok, 0);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("poolExclude transaction gas (label 0 of three)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_EXCLUDE, "exclusion gas pin");
    }

    // ------------------------------------------------------------------ the authority (CTR-GOV-0034's set, direct)

    /// Bit 5 not set (Y): `FeatureNotSet(5)` for the issuer, the admin and a stranger alike; the issuer on X accepted.
    function test_authority_FeatureNotSet() public {
        _excludeExpect(issuer, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        _excludeExpect(ADMIN, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        _excludeExpect(
            STRANGER, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE)
        );
        _exclude(issuer, xtok, 0);
    }

    /// A token without bit 5 has no exclusion: nobody's call lands, every label stays in the association set.
    function test_noFreezeNoExclusion() public {
        assertFalse(IGovernance(ytok).hasRole(FREEZE, nid(ADMIN)));
        _excludeExpect(issuer, ytok, 0, _uid(ytok), abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        assertFalse(_excluded(ytok, 0), "kept");
        (, uint32 w, uint32 e) = _assoc(ytok);
        assertEq(w, 2);
        assertEq(e, 0);
    }

    /// A stranger is `MissingRole(5, it)` whatever its word (its own chain's or a sibling's); the issuer accepted.
    function test_authority_stranger() public {
        bytes memory err = abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER));
        _excludeExpect(STRANGER, xtok, 0, _uid(xtok), err);
        _excludeExpect(STRANGER, xtok, 0, bytes32(uint256(_uid(xtok)) ^ 1), err);
        _exclude(issuer, xtok, 0);
    }

    /// The issuer under a sibling chain's word: `ChainUidMismatch`, nothing written, no use debited from a grant holder.
    function test_authority_siblingChainWord() public {
        bytes32 other = bytes32(uint256(_uid(xtok)) ^ 1);
        _excludeExpect(
            issuer, xtok, 0, other, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), other)
        );
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 2);
        _setGrant(H, g);
        _excludeExpect(H, xtok, 0, other, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), other));
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 0, "no use debited");
        assertFalse(_excluded(xtok, 0), "nothing written");
        (, uint32 w, uint32 e) = _assoc(xtok);
        assertEq(w, 4);
        assertEq(e, 0);
        _exclude(H, xtok, 0);
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 1, "one use");
    }

    /// A limited holder past its grant's `validUntil`: `GrantExpired(5, holder)`; before it accepted.
    function test_authority_grantExpired() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.validUntil) = (type(uint128).max, uint64(block.timestamp + 5 days));
        _setGrant(H, g);
        uint256 snap = vm.snapshotState();
        _exclude(H, xtok, 0);
        vm.revertToState(snap);
        vm.warp(uint256(g.validUntil) + 1);
        _excludeExpect(
            H, xtok, 0, _uid(xtok), abi.encodeWithSelector(IGovernance.GrantExpired.selector, FREEZE, nid(H))
        );
    }

    /// A one-use grant: the first exclusion accepted, a second (another label) `GrantExhausted(5)`.
    function test_authority_grantExhausted() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        _setGrant(H, g);
        _exclude(H, xtok, 0);
        _excludeExpect(H, xtok, 1, _uid(xtok), abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)));
    }

    // ------------------------------------------------------------------ the checks after the authority

    /// `ref = 0`: `RefRequired()` (the regulated kinds' error); the same call with a reference accepted.
    function test_refRequired() public {
        bytes32[32] memory s = _sib(xtok, 0);
        (bytes32 label, bytes32 word) = (_labelOf(xtok, 0), _uid(xtok));
        vm.prank(issuer);
        vm.expectRevert(_sel(IRegulatedToken.RefRequired.selector));
        IZetherPool(xtok).poolExclude(label, 0, s, word);
        _exclude(issuer, xtok, 0);
    }

    /// On a pool not `CHAIN_DERIVED` (W2, kind 10 under `ALL`) `PoolFieldForMode`, and on a token without a pool
    /// `PoolDisabled`, both only after `freeze`'s pair: a stranger is `MissingRole` there first.
    function test_poolAndModeAfterAuthority() public {
        bytes32[32] memory s;
        bytes32 label = _labelOf(wtok[2], 0);
        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER)));
        IZetherPool(wtok[2]).poolExclude(label, REF, s, _uid(wtok[2]));
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.PoolFieldForMode.selector));
        IZetherPool(wtok[2]).poolExclude(label, REF, s, _uid(wtok[2]));
        address off = _offToken();
        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(STRANGER)));
        IZetherPool(off).poolExclude(label, REF, s, _uid(off));
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.PoolDisabled.selector));
        IZetherPool(off).poolExclude(label, REF, s, _uid(off));
    }

    /// Kind 10 with bit 5 and the pool off.
    function _offToken() internal returns (address t) {
        IFactoryToken.TokenConfig memory c = _pcfg(10, false, _zp(2));
        c.lockedFeatures = 0;
        c.admin = nid(ADMIN);
        c.grantDelay = 1 days;
        c.features |= REG;
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
        c.reg.termsHash = keccak256("terms");
        t = factory.createToken(IOpenFactory.TokenKind(10), _release(10, SET_OK), abi.encode(c), bytes32(++saltN));
        assertFalse(IZetherPool(t).poolOn());
    }

    /// A label without a record `LabelUnknown`; an excluded one `LabelExcluded`.
    function test_labelUnknownAndExcluded() public {
        bytes32[32] memory s = _sib(xtok, 0);
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.LabelUnknown.selector));
        IZetherPool(xtok).poolExclude(bytes32(uint256(0x1abe1)), REF, s, _uid(xtok));
        _exclude(issuer, xtok, 0);
        _excludeExpect(issuer, xtok, 0, _uid(xtok), _sel(IZetherPool.LabelExcluded.selector));
    }

    /// An exclusion is permanent: no entry re-admits the label; a second exclusion is `LabelExcluded`, under any path.
    function test_reExclusionImpossible() public {
        _exclude(issuer, xtok, 1);
        bytes32[32] memory s = _sib(xtok, 1);
        bytes32 label = _labelOf(xtok, 1);
        vm.prank(issuer);
        vm.expectRevert(_sel(IZetherPool.LabelExcluded.selector));
        IZetherPool(xtok).poolExclude(label, REF, s, _uid(xtok));
        assertTrue(_excluded(xtok, 1), "still excluded");
    }

    /// A path made before another deposit is stale (`AssociationPathStale`): the grant's use count, the association
    /// window and the records unchanged; the fresh path accepted.
    function test_stalePathChangesNothing() public {
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        _setGrant(H, g);
        bytes32[32] memory s = _sib(xtok, 0);
        bytes32 label = _labelOf(xtok, 0);
        _deposit(xtok, 0xC3);
        (bytes32[30] memory r0, uint32 w0, uint32 e0) = _assoc(xtok);
        vm.prank(H);
        vm.expectRevert(_sel(IZetherPool.AssociationPathStale.selector));
        IZetherPool(xtok).poolExclude(label, REF, s, _uid(xtok));
        assertEq(IGovernance(xtok).grantOf(FREEZE, nid(H)).uses, 0, "no use debited");
        (bytes32[30] memory r1, uint32 w1, uint32 e1) = _assoc(xtok);
        assertEq(keccak256(abi.encode(r0, w0, e0)), keccak256(abi.encode(r1, w1, e1)), "the window unchanged");
        assertFalse(_excluded(xtok, 0), "the record unchanged");
        _exclude(H, xtok, 0);
    }

    /// `PAUSE` stops deposits and withdraws, never an exclusion (ZAP-0045, ZAP-0046).
    function test_openUnderPause() public {
        vm.prank(issuer);
        IRegulatedToken(xtok).pause(REF, uint64(block.timestamp + 1 days), _uid(xtok));
        _exclude(issuer, xtok, 0);
        assertTrue(_excluded(xtok, 0));
    }

    // ------------------------------------------------------------------ after the exclusion

    /// Note 0's withdraw: accepted before (the control); after label 0's exclusion `UnknownAspRoot` against the root it
    /// was proved under, `BadProof` against the current root (its label is leaf 0 there), and the same after a later
    /// deposit moved the root again; note 1's withdraw against the new root accepted.
    function test_excludedLabelCannotWithdraw() public {
        ZetherPoolTypes.ZetherPoolWithdraw memory w = _w(0);
        uint256 snap = vm.snapshotState();
        _withdraw(0, w);
        vm.revertToState(snap);
        _exclude(issuer, xtok, 0);
        _withdrawExpect(0, w, _sel(IZetherPool.UnknownAspRoot.selector));
        (bytes32[30] memory roots,,) = _assoc(xtok);
        w.aspRoot = roots[0];
        _withdrawExpect(0, w, _sel(IZetherPoolVerifier.BadProof.selector));
        ZetherPoolTypes.ZetherPoolWithdraw memory w1 = _w(1);
        assertEq(w1.aspRoot, roots[0], "row 1 is proved under the new root");
        snap = vm.snapshotState();
        _withdraw(1, w1);
        vm.revertToState(snap);
        _deposit(xtok, 0xC3);
        (roots,,) = _assoc(xtok);
        w = _w(0);
        (bytes32[30] memory nroots, uint64 n) = IZetherPool(xtok).poolRoots();
        (w.root, w.aspRoot) = (nroots[(n - 1) % 30], roots[1]);
        _withdrawExpect(0, w, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    /// The excluded label's depositor ragequits (ZAP-0046's exit): accepted, the depositor paid.
    function test_excludedLabelRagequits() public {
        _exclude(issuer, xtok, 0);
        uint256 b0 = NormalZetherToken(xtok).balanceOf(dAddr);
        _ragequit();
        assertEq(NormalZetherToken(xtok).balanceOf(dAddr), b0 + V * SCALE, "paid");
    }

    /// A reader rebuilds the contract's association root from `poolDeposits` pages (`excluded` read as leaf 0), any page
    /// size; label 1 of three excluded; the page bound (`PageTooLarge` over 100, a short page at the end, an empty one
    /// past it).
    function test_readerRebuildsTreeFromPages() public {
        _exclude(issuer, xtok, 1);
        (bytes32[30] memory roots,,) = _assoc(xtok);
        for (uint32 page = 1; page <= 4; ++page) {
            (, bytes32 root) = _tree(_leavesOf(xtok, page), 0);
            assertEq(root, roots[0], "the contract's root from the pages");
        }
        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
            IZetherPool(xtok).poolDeposits(1, 1);
        assertEq(labels[0], _labelOf(xtok, 1), "the excluded label listed");
        assertTrue(recs[0].excluded);
        assertEq(recs[0].depositor, dep);
        (labels,) = IZetherPool(xtok).poolDeposits(2, 5);
        assertEq(labels.length, 1, "short at the end");
        (labels,) = IZetherPool(xtok).poolDeposits(3, 5);
        assertEq(labels.length, 0, "empty past it");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101)));
        IZetherPool(xtok).poolDeposits(0, 101);
    }
}
