// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../src/governance/GovernanceRouterBase.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {MockWallet} from "../ua/UARegistryBase.sol";
import {TYPED_OPS, SALTED_DOMAIN, msgField, domainField, checkRow} from "../metatx/NamedEntry.t.sol";
import {PoolExcludeBase} from "../zether/pool/harness/PoolExcludeFixture.t.sol";

/// @notice zether-pool L2 Task 25 (CTR-GOV-0034, ZAP-0025's pin, review R2-X-2, R2-7): the token's `poolExclude` against the
///         merged `GovernanceRouter`'s `mtxZetherPoolExclude`. The forwarded selector equals the token's; Task 24's authority
///         set holds through the router, each refusal beside its control, nothing written, no grant debited, no nonce spent;
///         the `typed_ops.json` row's digest is the merged router's, its forwarded call decodes on the token's ABI; an op
///         signed here for the token's own state (a deposited label, the tree's current siblings) lands on the real token
///         and excludes the label; fee 0 relays; a stale path bubbles `AssociationPathStale`. The holders of bit 5 are
///         ERC-1271 wallets (a regulated bit's holder has code), each signing the router's digest with its owner's key.
///         UNAUDITED.
contract GovRouterZetherPoolTest is PoolExcludeBase {
    uint8 constant FREEZE = GovernanceBits.FREEZE;
    bytes32 constant REF = bytes32(uint256(0x5EF));
    address constant ADMIN = address(0x0A11);
    address constant SENDER = address(0xBEEF);
    uint256 constant BATCH = 3;
    string constant ZETHER = "UAZetherPoolExclude";

    /// The wallets: `w` the holder (a grant with no bound but uses counted), `e` one with an expiry, `x` one use, `s` none.
    uint256 constant WK = 0xA0D1;
    uint256 constant EK = 0xA0D2;
    uint256 constant XK = 0xA0D3;
    uint256 constant SK = 0xA0D4;
    mapping(address => uint256) keyOf;
    address w;
    address e;
    address x;
    address s;
    uint64 expiry;

    function setUp() public {
        _excludeScenario();
        (w, e, x, s) = (_wallet(WK), _wallet(EK), _wallet(XK), _wallet(SK));
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 100);
        _setGrant(w, g);
        expiry = uint64(block.timestamp + 5 days);
        (g.maxUses, g.validUntil) = (0, expiry);
        _setGrant(e, g);
        (g.maxUses, g.validUntil) = (1, 0);
        _setGrant(x, g);
    }

    function _wallet(uint256 k) internal returns (address a) {
        a = address(new MockWallet(vm.addr(k), 0, 0, address(reg)));
        keyOf[a] = k;
    }

    /// `holder` gets `g` on bit 5 of X from the admin (a new holder widens: two calls a `grantDelay` apart).
    function _setGrant(address holder, IGovernance.GrantTerms memory g) internal {
        bytes32 uid = _uid(xtok);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(holder), g, uid);
        vm.warp(block.timestamp + 1 days);
        vm.prank(ADMIN);
        IGovernance(xtok).setGrant(FREEZE, nid(holder), g, uid);
        assertTrue(IGovernance(xtok).hasRole(FREEZE, nid(holder)), "holder");
    }

    function _uid(address t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(t);
    }

    function _uses(address holder) internal view returns (uint32) {
        return IGovernance(xtok).grantOf(FREEZE, nid(holder)).uses;
    }

    // ------------------------------------------------------------------ the op

    struct Op {
        address target;
        bytes32 label;
        bytes32 ref;
        bytes32[32] siblings;
        bytes32 chainUid;
        MetaTxLib.UAEnvelope env;
        IUARegistry.UASig auth;
    }

    /// The router's domain separator (salted with its chain word).
    function _domain(GovernanceRouter r) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) = r.eip712Domain();
        return
            keccak256(abi.encode(SALTED_DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt));
    }

    /// `UAZetherPoolExclude`'s digest on `r`: the typehash, `from`, `target`, the op's words (`siblings` as the
    /// `keccak256` of its 32 words), the envelope's tail with `relayer` and `feeRecipient` unbound (mode `NONE`).
    function _digest(GovernanceRouter r, Op memory o) internal view returns (bytes32) {
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(T.UA_ZETHER_POOL_EXCLUDE, o.env.from, o.target),
                abi.encode(o.label, o.ref, keccak256(abi.encodePacked(o.siblings)), o.chainUid),
                abi.encode(o.env.batch, o.env.nonce, o.env.validUntil, o.env.mode, address(0), o.env.fee, address(0))
            )
        );
        return MessageHashUtils.toTypedDataHash(_domain(r), sh);
    }

    /// `signer` (a wallet) excludes position `nonce`'s label of `t` with the tree's current siblings, signed now.
    function _op(address signer, address t, uint64 nonce) internal view returns (Op memory o) {
        o.target = t;
        o.label = _labelOf(t, nonce);
        o.ref = REF;
        (o.siblings,) = _tree(_leavesOf(t, 100), nonce);
        o.chainUid = _uid(t);
        o.env = MetaTxLib.UAEnvelope(
            nid(signer),
            BATCH,
            router.mtxNonce(nid(signer), BATCH),
            block.timestamp + 1 hours,
            0,
            address(0),
            0,
            address(0)
        );
        _sign(signer, o);
    }

    function _sign(address signer, Op memory o) internal view {
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(keyOf[signer], _digest(router, o));
        o.auth.signature = abi.encodePacked(r, ss, v);
    }

    function _relay(Op memory o) internal {
        vm.prank(SENDER);
        router.mtxZetherPoolExclude(o.env, o.target, o.label, o.ref, o.siblings, o.chainUid, o.auth);
    }

    /// `o` refused with `err`: nothing written on X (the window, the label's record), no use debited from `holder`, no
    /// nonce spent.
    function _refused(Op memory o, address holder, bytes memory err) internal {
        (bytes32[30] memory r0, uint32 w0, uint32 e0) = IZetherPool(xtok).poolAssocRoots();
        (uint32 u0, uint256 n0) = (_uses(holder), router.mtxNonce(o.env.from, BATCH));
        vm.expectRevert(err);
        _relay(o);
        (bytes32[30] memory r1, uint32 w1, uint32 e1) = IZetherPool(xtok).poolAssocRoots();
        assertEq(keccak256(abi.encode(r0, w0, e0)), keccak256(abi.encode(r1, w1, e1)), "the window unchanged");
        assertFalse(IZetherPool(xtok).poolDeposit(o.label).excluded, "the record unchanged");
        assertEq(_uses(holder), u0, "no use debited");
        assertEq(router.mtxNonce(o.env.from, BATCH), n0, "no nonce spent");
    }

    // ------------------------------------------------------------------ the pin

    /// The router forwards the token's own selector, `poolExclude(bytes32,bytes32,bytes32[32],bytes32)`, and the call it
    /// builds runs on the real token: the issuer's direct call with the router's selector and words excludes the label.
    function test_selectorPinAgainstToken() public {
        assertEq(IZetherPool.poolExclude.selector, T.POOL_EXCLUDE_ZETHER_SELECTOR, "the router's constant");
        assertEq(
            IZetherPool.poolExclude.selector, bytes4(keccak256("poolExclude(bytes32,bytes32,bytes32[32],bytes32)"))
        );
        (bytes32[32] memory sib,) = _tree(_leavesOf(xtok, 100), 0);
        bytes memory cd =
            abi.encodeWithSelector(T.POOL_EXCLUDE_ZETHER_SELECTOR, _labelOf(xtok, 0), REF, sib, _uid(xtok));
        vm.prank(issuer);
        (bool ok,) = xtok.call(cd);
        assertTrue(ok, "the forwarded call lands on the token");
        assertTrue(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 0)).excluded);
    }

    // ------------------------------------------------------------------ the authority, relayed (CTR-GOV-0034)

    /// Task 24's set through the router, each refusal beside its control (`w`'s op on X, landing): bit 5 not set on Y
    /// `FeatureNotSet(5)`; a wallet without the bit `MissingRole(5, it)`, its own word or a sibling's; the holder under a
    /// sibling chain's word `ChainUidMismatch`; past its grant's expiry `GrantExpired`; a one-use grant's second
    /// exclusion `GrantExhausted(5)`; `ref = 0` `RefRequired`. Nothing written, no use debited, no nonce spent on a refusal.
    function test_relayedAuthoritySet() public {
        uint256 snap = vm.snapshotState();
        _relay(_op(w, xtok, 0)); // the control
        assertTrue(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 0)).excluded, "control");
        assertEq(_uses(w), 1, "one use");
        vm.revertToState(snap);

        Op memory o = _op(w, ytok, 0);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, FREEZE));
        _relay(o);
        assertFalse(IZetherPool(ytok).poolDeposit(_labelOf(ytok, 0)).excluded);

        o = _op(s, xtok, 0);
        _refused(o, w, abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(s)));
        o.chainUid = bytes32(uint256(_uid(xtok)) ^ 1);
        _sign(s, o);
        _refused(o, w, abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(s)));

        o = _op(w, xtok, 0);
        o.chainUid = bytes32(uint256(_uid(xtok)) ^ 1);
        _sign(w, o);
        _refused(o, w, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), o.chainUid));

        o = _op(w, xtok, 0);
        o.ref = 0;
        _sign(w, o);
        _refused(o, w, abi.encodeWithSelector(IRegulatedToken.RefRequired.selector));

        snap = vm.snapshotState();
        _relay(_op(e, xtok, 0)); // before the expiry, the control
        vm.revertToState(snap);
        vm.warp(uint256(expiry) + 1);
        _refused(_op(e, xtok, 0), e, abi.encodeWithSelector(IGovernance.GrantExpired.selector, FREEZE, nid(e)));

        _relay(_op(x, xtok, 0));
        assertEq(_uses(x), 1);
        _refused(_op(x, xtok, 1), x, abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)));
        assertFalse(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 1)).excluded);
    }

    // ------------------------------------------------------------------ the row of typed_ops.json

    /// The row made in Part S for a stub target: its digest is the merged router's (a router at the row's
    /// `verifyingContract` under the row's chain word, `T`'s typehash, the row's words); its router calldata carries the
    /// row's fields, and the call the router forwards decodes on the token's ABI to the row's `label`, `ref`, 32
    /// `siblings` and chain word. Sent to the real token (never to land: its label and path are not this token's) it is
    /// read by the token's own decoder: the holder's word check names the row's chain word, and under this token's word
    /// the label is unknown.
    function test_relayedVectorDigestAndDecode() public {
        string memory j = vm.readFile(TYPED_OPS);
        checkRow(j, ZETHER, "gov_router");
        Op memory o = _rowOp(j);
        // the merged router at the row's address, under the row's chain word (the domain's salt)
        address vc = vm.parseJsonAddress(j, domainField(ZETHER, "gov_router", "domain.verifyingContract"));
        deployCodeTo(
            "GovernanceRouter.sol:GovernanceRouter",
            abi.encode(o.chainUid, address(reg), address(0), false, address(0)),
            vc
        );
        assertEq(
            _domain(GovernanceRouter(vc)),
            vm.parseJsonBytes32(j, domainField(ZETHER, "gov_router", "domainSeparator")),
            "domain"
        );
        assertEq(
            _digest(GovernanceRouter(vc), o),
            vm.parseJsonBytes32(j, domainField(ZETHER, "gov_router", "digest")),
            "the row's digest"
        );
        bytes memory fwd = _rowForwarded(j, o);
        _decodesTo(fwd, o);
        // the token's decoder: the issuer's word check names the row's chain word; under X's word the row's label is not X's
        vm.prank(issuer);
        (bool ok, bytes memory ret) = xtok.call(fwd);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uid(xtok), o.chainUid));
        vm.prank(issuer);
        (ok, ret) = xtok.call(abi.encodeCall(IZetherPool.poolExclude, (o.label, o.ref, o.siblings, _uid(xtok))));
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IZetherPool.LabelUnknown.selector));
    }

    /// The row's message as an `Op` (its signature not needed: the digest is compared).
    function _rowOp(string memory j) internal pure returns (Op memory o) {
        o.target = vm.parseJsonAddress(j, msgField(ZETHER, "target"));
        o.label = vm.parseJsonBytes32(j, msgField(ZETHER, "label"));
        o.ref = vm.parseJsonBytes32(j, msgField(ZETHER, "ref"));
        o.chainUid = vm.parseJsonBytes32(j, msgField(ZETHER, "chainUid"));
        bytes32[] memory sib = vm.parseJsonBytes32Array(j, msgField(ZETHER, "siblings"));
        assertEq(sib.length, 32);
        for (uint256 i; i < 32; ++i) {
            o.siblings[i] = sib[i];
        }
        o.env.from = vm.parseJsonBytes32(j, msgField(ZETHER, "from"));
        o.env.batch = vm.parseJsonUint(j, msgField(ZETHER, "batch"));
        o.env.nonce = vm.parseJsonUint(j, msgField(ZETHER, "nonce"));
        o.env.validUntil = vm.parseJsonUint(j, msgField(ZETHER, "validUntil"));
        o.env.mode = uint32(vm.parseJsonUint(j, msgField(ZETHER, "mode")));
        o.env.fee = vm.parseJsonUint(j, msgField(ZETHER, "fee"));
    }

    /// The row's router calldata carries the row's fields, each in its static word (after the selector: the envelope's
    /// 8, `target`, `label`, `ref`, the 32 siblings in place, the chain word); the call the router forwards from them, as
    /// it builds it.
    function _rowForwarded(string memory j, Op memory o) internal pure returns (bytes memory) {
        bytes memory cd = vm.parseJsonBytes(j, domainField(ZETHER, "gov_router", "calldata"));
        assertEq(bytes4(cd), GovernanceRouter.mtxZetherPoolExclude.selector);
        assertEq(_wordAt(cd, 0), o.env.from, "from");
        assertEq(_wordAt(cd, 8), bytes32(uint256(uint160(o.target))), "target");
        assertEq(_wordAt(cd, 9), o.label, "label");
        assertEq(_wordAt(cd, 10), o.ref, "ref");
        bytes32[32] memory sibs;
        for (uint256 i; i < 32; ++i) {
            sibs[i] = _wordAt(cd, 11 + i);
            assertEq(sibs[i], o.siblings[i], "sibling");
        }
        assertEq(_wordAt(cd, 43), o.chainUid, "chain word");
        return
            abi.encodeWithSelector(
                T.POOL_EXCLUDE_ZETHER_SELECTOR, _wordAt(cd, 9), _wordAt(cd, 10), sibs, _wordAt(cd, 43)
            );
    }

    function _wordAt(bytes memory cd, uint256 w) internal pure returns (bytes32 v) {
        uint256 at = 4 + 32 * w;
        assembly ("memory-safe") {
            v := mload(add(add(cd, 32), at))
        }
    }

    /// `fwd` is the token's `poolExclude` call and decodes on its ABI to `o`'s label, ref, siblings and chain word.
    function _decodesTo(bytes memory fwd, Op memory o) internal pure {
        assertEq(fwd, abi.encodeCall(IZetherPool.poolExclude, (o.label, o.ref, o.siblings, o.chainUid)), "the ABI");
        (bytes32 l2, bytes32 r2, bytes32[32] memory s2, bytes32 c2) =
            abi.decode(_tail(fwd), (bytes32, bytes32, bytes32[32], bytes32));
        assertEq(l2, o.label, "label");
        assertEq(r2, o.ref, "ref");
        assertEq(keccak256(abi.encode(s2)), keccak256(abi.encode(o.siblings)), "siblings");
        assertEq(c2, o.chainUid, "chain word");
    }

    function _tail(bytes memory cd) internal pure returns (bytes memory t) {
        t = new bytes(cd.length - 4);
        for (uint256 i; i < t.length; ++i) {
            t[i] = cd[i + 4];
        }
    }

    // ------------------------------------------------------------------ a fresh op on the real token (review R2-7)

    /// The holder signs, for X's state, an exclusion of label 0 with the tree's current siblings; relayed by anyone it
    /// lands: the record `excluded`, leaf 0 in the tree a reader rebuilds, the window restarted (`assocEpoch + 1`),
    /// `PoolLabelExcluded(label, ref)` from X, the router's nonce spent, `UAMetaTransactionExecuted`.
    function test_relayedFreshOpLandsOnRealToken() public {
        Op memory o = _op(w, xtok, 0);
        (,, uint32 e0) = IZetherPool(xtok).poolAssocRoots();
        vm.recordLogs();
        _relay(o);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == xtok && logs[i].topics[0] == IZetherPool.PoolLabelExcluded.selector) {
                assertEq(logs[i].topics[1], o.label);
                assertEq(logs[i].data, abi.encode(o.ref));
                seen = true;
            }
        }
        assertTrue(seen, "PoolLabelExcluded");
        assertTrue(IZetherPool(xtok).poolDeposit(o.label).excluded, "excluded");
        assertFalse(IZetherPool(xtok).poolDeposit(_labelOf(xtok, 1)).excluded, "label 1 not");
        uint256[] memory leaves = _leavesOf(xtok, 100);
        assertEq(leaves[0], 0, "leaf 0");
        (bytes32[30] memory roots, uint32 win, uint32 e1) = IZetherPool(xtok).poolAssocRoots();
        (, bytes32 want) = _tree(leaves, 0);
        assertEq(roots[0], want, "the root the reader rebuilds");
        assertEq(win, 1, "the window restarted");
        assertEq(e1, e0 + 1, "assocEpoch + 1");
        assertEq(router.mtxNonce(nid(w), BATCH), 1, "the nonce spent");
        assertEq(_uses(w), 1);
    }

    /// Relayable at fee 0 by any relayer: the envelope's `relayer` and `feeRecipient` unbound (mode `NONE`), set non-zero
    /// after the signature, the op lands.
    function test_relayedAtFeeZero() public {
        Op memory o = _op(w, xtok, 1);
        assertEq(o.env.fee, 0);
        (o.env.relayer, o.env.feeRecipient) = (address(0xBA), address(0xBB));
        vm.prank(address(0xCAFE));
        router.mtxZetherPoolExclude(o.env, o.target, o.label, o.ref, o.siblings, o.chainUid, o.auth);
        assertTrue(IZetherPool(xtok).poolDeposit(o.label).excluded);
    }

    /// A path signed before a deposit is stale: `AssociationPathStale` bubbles through the router, the use count, the
    /// window and the nonce unchanged; the op signed over the fresh path lands.
    function test_relayedStalePath() public {
        Op memory o = _op(w, xtok, 0);
        _deposit(xtok, 0xC3);
        _refused(o, w, abi.encodeWithSelector(IZetherPool.AssociationPathStale.selector));
        assertFalse(IZetherPool(xtok).poolDeposit(o.label).excluded);
        _relay(_op(w, xtok, 0));
        assertTrue(IZetherPool(xtok).poolDeposit(o.label).excluded);
    }
}
