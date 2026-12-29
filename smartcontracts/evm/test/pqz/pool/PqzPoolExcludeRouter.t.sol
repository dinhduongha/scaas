// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceRouter} from "../../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../../src/governance/GovernanceRouterBase.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDigest} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {nid} from "../../helpers/Ids.sol";
import {MockWallet} from "../../ua/UARegistryBase.sol";
import {TYPED_OPS, SALTED_DOMAIN, msgField, domainField, checkRow} from "../../metatx/NamedEntry.t.sol";
import {PqzPoolAssocBase} from "./PqzPoolAssoc.t.sol";

/// @notice pqz-pool L2 Task 18 (PQP-0110's token half and pins, CTR-GOV-0034): the token's `poolExclude` against the merged
///         `GovernanceRouter`'s `mtxPqzPoolExclude`. The forwarded selector and the typehash are the router's; the
///         `typed_ops.json` row's digest is the merged router's and its forwarded call decodes on the token's ABI; an op
///         signed here for the token's own state (an existing deposit, the association tree's current siblings where
///         `poolAssocStep() = 1`, the empty path where 2) relayed through the router excludes the deposit, at fee 0;
///         CTR-GOV-0034's authority set, direct and relayed, each refusal beside its control, nothing written, no grant
///         debited, no nonce spent. The holders of bit 5 are ERC-1271 wallets signing the router's digest. UNAUDITED.
contract PqzPoolExcludeRouterTest is PqzPoolAssocBase {
    uint8 internal constant FREEZE = GovernanceBits.FREEZE;
    address internal constant SENDER = address(0xBEEF);
    uint256 internal constant BATCH = 3;
    string internal constant OP = "UAPqzPoolExclude";
    uint256 internal constant WK = 0xA0D1;
    uint256 internal constant EK = 0xA0D2;
    uint256 internal constant XK = 0xA0D3;
    uint256 internal constant SK = 0xA0D4;

    GovernanceRouter internal router;
    mapping(address => uint256) internal keyOf;

    /// the factory's tokens take `router` (made first, at the factory's address-to-be)
    function _newFactory() internal override returns (OpenFactory) {
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, EnvKit.nextCreate(2));
        return EnvKit.factory(registrar, PQZ_UID, notice, address(router));
    }

    function _wallet(uint256 k) internal returns (address a) {
        a = address(new MockWallet(vm.addr(k), 0, 0, address(reg)));
        keyOf[a] = k;
    }

    /// `holder`'s grant on bit 5 of `t` from the admin (two calls a `grantDelay` apart)
    function _grant(address t, address holder, IGovernance.GrantTerms memory g) internal {
        for (uint256 i; i < 2; ++i) {
            vm.prank(ownerA);
            IGovernance(t).setGrant(FREEZE, nid(holder), g, EnvKit.codeUidOf(t));
            if (i == 0) vm.warp(block.timestamp + 1 days);
        }
        assertTrue(IGovernance(t).hasRole(FREEZE, nid(holder)), "holder");
    }

    function _uses(address t, address holder) internal view returns (uint32) {
        return IGovernance(t).grantOf(FREEZE, nid(holder)).uses;
    }

    // ------------------------------------------------------------------ the op

    struct Op {
        address target;
        uint64 depositNo;
        bytes32 ref;
        PqzPoolDigest[] path;
        bytes32 chainUid;
        MetaTxLib.UAEnvelope env;
        IUARegistry.UASig auth;
    }

    function _domain(GovernanceRouter r) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) = r.eip712Domain();
        return
            keccak256(abi.encode(SALTED_DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt));
    }

    /// `UAPqzPoolExclude`'s digest on `r`: `path` as the `keccak256` of its members' struct hashes, the envelope's tail with
    /// `relayer` and `feeRecipient` unbound (mode `NONE`).
    function _digest(GovernanceRouter r, Op memory o) internal view returns (bytes32) {
        bytes32[] memory h = new bytes32[](o.path.length);
        for (uint256 i; i < h.length; ++i) {
            h[i] = keccak256(abi.encode(keccak256("PqzPoolDigest(uint256 w0,uint256 w1)"), o.path[i].w0, o.path[i].w1));
        }
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(T.UA_PQZ_POOL_EXCLUDE, o.env.from, o.target),
                abi.encode(o.depositNo, o.ref, keccak256(abi.encodePacked(h)), o.chainUid),
                abi.encode(o.env.batch, o.env.nonce, o.env.validUntil, o.env.mode, address(0), o.env.fee, address(0))
            )
        );
        return MessageHashUtils.toTypedDataHash(_domain(r), sh);
    }

    /// `signer` excludes deposit `n` of `t` with the path of `t`'s step (the rebuild's), signed now, fee 0
    function _op(address signer, address t, uint64 n) internal view returns (Op memory o) {
        (o.target, o.depositNo, o.ref, o.path, o.chainUid) = (t, n, REF, _pathFor(t, n), EnvKit.codeUidOf(t));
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
        router.mtxPqzPoolExclude(o.env, o.target, o.depositNo, o.ref, o.path, o.chainUid, o.auth);
    }

    /// `o` refused with `err`: the root, the epoch and the record unchanged, no use debited from `holder`, no nonce spent
    function _refused(Op memory o, address holder, bytes memory err) internal {
        address t = o.target;
        PqzPoolDigest memory r0 = _assocRoot(t);
        (uint64 e0, uint32 u0, uint256 n0) = (_epoch(t), _uses(t, holder), router.mtxNonce(o.env.from, BATCH));
        vm.expectRevert(err);
        _relay(o);
        assertTrue(_same(_assocRoot(t), r0), "the root unchanged");
        assertEq(_epoch(t), e0, "the epoch unchanged");
        assertFalse(_excluded(t, o.depositNo), "the record unchanged");
        assertEq(_uses(t, holder), u0, "no use debited");
        assertEq(router.mtxNonce(o.env.from, BATCH), n0, "no nonce spent");
    }

    // ------------------------------------------------------------------ the pins

    /// The token's `poolExclude` selector is the router's forwarded constant (`0x034cfbb0`).
    function test_selectorEqualsRoutersConstant() public pure {
        assertEq(IPqzPool.poolExclude.selector, T.POOL_EXCLUDE_PQZ_SELECTOR, "the router's constant");
        assertEq(IPqzPool.poolExclude.selector, bytes4(0x034cfbb0));
    }

    /// The router's typehash is `typed_ops.json`'s row's, and its `PqzPoolDigest` member hash the token's.
    function test_digestTypehashEqualsRouters() public view {
        string memory j = vm.readFile(TYPED_OPS);
        assertEq(T.UA_PQZ_POOL_EXCLUDE, vm.parseJsonBytes32(j, string.concat(".ops.", OP, ".typehash")));
        assertEq(
            T.UA_PQZ_POOL_EXCLUDE, keccak256(bytes(vm.parseJsonString(j, string.concat(".ops.", OP, ".typeString"))))
        );
        assertEq(T.PQZ_POOL_DIGEST_TYPEHASH, keccak256("PqzPoolDigest(uint256 w0,uint256 w1)"));
    }

    // ------------------------------------------------------------------ the row of typed_ops.json

    /// The row (a stub target, its own `depositNo`, `ref` and path): its digest is the merged router's at the row's
    /// address under the row's chain word, and its forwarded call decodes on the token's ABI to the row's `depositNo`,
    /// `ref`, 32 `path` digests and chain word; sent to the real token (never to land) the holder's word check names the
    /// row's chain word.
    function test_relayedVectorDigestAndDecode() public {
        string memory j = vm.readFile(TYPED_OPS);
        checkRow(j, OP, "gov_router");
        Op memory o = _rowOp(j);
        address vc = vm.parseJsonAddress(j, domainField(OP, "gov_router", "domain.verifyingContract"));
        deployCodeTo(
            "GovernanceRouter.sol:GovernanceRouter",
            abi.encode(o.chainUid, address(reg), address(0), false, address(0)),
            vc
        );
        assertEq(
            _domain(GovernanceRouter(vc)), vm.parseJsonBytes32(j, domainField(OP, "gov_router", "domainSeparator"))
        );
        assertEq(_digest(GovernanceRouter(vc), o), vm.parseJsonBytes32(j, domainField(OP, "gov_router", "digest")));
        bytes memory fwd = _forwarded(vm.parseJsonBytes(j, domainField(OP, "gov_router", "calldata")), o);
        _decodesTo(fwd, o);
        address t = _three(0);
        vm.prank(issuer);
        (bool ok, bytes memory ret) = t.call(fwd);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, EnvKit.codeUidOf(t), o.chainUid));
    }

    /// the router calldata's envelope and target are the row's; the call the router forwards from its words
    function _forwarded(bytes memory cd, Op memory o) internal pure returns (bytes memory) {
        assertEq(bytes4(cd), GovernanceRouter.mtxPqzPoolExclude.selector);
        (MetaTxLib.UAEnvelope memory e, address target) = abi.decode(_tail(cd), (MetaTxLib.UAEnvelope, address));
        assertEq(e.from, o.env.from, "from");
        assertEq(target, o.target, "target");
        // the op's words after the envelope's 8 and `target`
        (, uint64 dn, bytes32 ref, PqzPoolDigest[] memory path, bytes32 cu) =
            abi.decode(_tail(cd), (bytes32[9], uint64, bytes32, PqzPoolDigest[], bytes32));
        return abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR, dn, ref, path, cu);
    }

    /// `fwd` is the token's `poolExclude` call and decodes on its ABI to `o`'s words, 32 `path` digests
    function _decodesTo(bytes memory fwd, Op memory o) internal pure {
        assertEq(fwd, abi.encodeCall(IPqzPool.poolExclude, (o.depositNo, o.ref, o.path, o.chainUid)), "the ABI");
        (uint64 dn, bytes32 ref, PqzPoolDigest[] memory p, bytes32 cu) =
            abi.decode(_tail(fwd), (uint64, bytes32, PqzPoolDigest[], bytes32));
        assertEq(dn, o.depositNo, "depositNo");
        assertEq(ref, o.ref, "ref");
        assertEq(p.length, 32, "32 path digests");
        assertEq(keccak256(abi.encode(p)), keccak256(abi.encode(o.path)), "path");
        assertEq(cu, o.chainUid, "chain word");
    }

    function _rowOp(string memory j) internal pure returns (Op memory o) {
        o.target = vm.parseJsonAddress(j, msgField(OP, "target"));
        o.depositNo = uint64(vm.parseJsonUint(j, msgField(OP, "depositNo")));
        o.ref = vm.parseJsonBytes32(j, msgField(OP, "ref"));
        o.chainUid = vm.parseJsonBytes32(j, msgField(OP, "chainUid"));
        o.path = new PqzPoolDigest[](32);
        for (uint256 i; i < 32; ++i) {
            string memory at = string.concat(msgField(OP, "path"), "[", vm.toString(i), "]");
            (o.path[i].w0, o.path[i].w1) =
            (vm.parseJsonUint(j, string.concat(at, ".w0")), vm.parseJsonUint(j, string.concat(at, ".w1")));
        }
        o.env.from = vm.parseJsonBytes32(j, msgField(OP, "from"));
        o.env.batch = vm.parseJsonUint(j, msgField(OP, "batch"));
        o.env.nonce = vm.parseJsonUint(j, msgField(OP, "nonce"));
        o.env.validUntil = vm.parseJsonUint(j, msgField(OP, "validUntil"));
        o.env.mode = uint32(vm.parseJsonUint(j, msgField(OP, "mode")));
        o.env.fee = vm.parseJsonUint(j, msgField(OP, "fee"));
    }

    function _tail(bytes memory cd) internal pure returns (bytes memory t) {
        t = new bytes(cd.length - 4);
        for (uint256 i; i < t.length; ++i) {
            t[i] = cd[i + 4];
        }
    }

    // ------------------------------------------------------------------ fresh ops on the real token

    /// An op signed here by a bit-5 holder for the token's own state, relayed (fee 0), excludes the deposit in each step:
    /// the record `excluded`, the leaf `0^8` (the root the rebuild's), `assocEpoch + 1`, `PoolExcluded` emitted.
    function test_relayedFreshOpLandsOnRealToken() public {
        for (uint8 m; m < 2; ++m) {
            address t = _three(m);
            address w = _wallet(WK + 16 * m);
            IGovernance.GrantTerms memory g;
            (g.max, g.maxUses) = (type(uint128).max, 100);
            _grant(t, w, g);
            Op memory o = _op(w, t, 1);
            vm.expectEmit(true, false, false, true, t);
            emit IPqzPool.PoolExcluded(1, REF);
            _relay(o);
            _kitSet(1, PqzPoolDigest(0, 0));
            assertTrue(_excluded(t, 1), "excluded");
            _rootIsRebuild(t, "the leaf 0^8");
            assertEq(_epoch(t), 1, "assocEpoch + 1");
            assertEq(_uses(t, w), 1, "one use");
        }
    }

    /// CTR-GOV-0038: an EOA granted bit 5 at level 0 signs an exclusion, relayed at fee 0; it still lands after a raise to 2.
    function test_relayedByAnEoaHolder_andAfterARaise() public {
        address t = _three(0);
        address e = vm.addr(WK);
        keyOf[e] = WK;
        IGovernance.GrantTerms memory g;
        g.max = type(uint128).max;
        _grant(t, e, g);
        _relay(_op(e, t, 0));
        assertTrue(_excluded(t, 0), "an EOA's exclusion lands");
        _kitSet(0, PqzPoolDigest(0, 0));
        bytes32 u = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        IGovernance(t).setRoleHolderLevel(2, u);
        _relay(_op(e, t, 1));
        assertTrue(_excluded(t, 1), "and after the raise");
    }

    /// CTR-GOV-0034's set, relayed, each refusal beside its control (`w`'s op, landing): a wallet without the bit
    /// `MissingRole(5, it)`; the holder under another chain word `ChainUidMismatch`; `ref = 0` `RefRequired`; past its
    /// grant's expiry `GrantExpired`; a one-use grant's second exclusion `GrantExhausted(5)`; a signature not the holder's
    /// refused by the router. Directly, the issuer's call lands and a stranger's is `MissingRole`.
    function test_relayedAuthoritySet() public {
        address t = _three(0);
        (address w, address e, address x, address s) = (_wallet(WK), _wallet(EK), _wallet(XK), _wallet(SK));
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 100);
        _grant(t, w, g);
        uint64 expiry = uint64(block.timestamp + 5 days);
        (g.maxUses, g.validUntil) = (0, expiry);
        _grant(t, e, g);
        (g.maxUses, g.validUntil) = (1, 0);
        _grant(t, x, g);

        uint256 snap = vm.snapshotState();
        _relay(_op(w, t, 0));
        assertTrue(_excluded(t, 0), "control");
        vm.revertToState(snap);

        _refused(_op(s, t, 0), w, abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(s)));

        Op memory o = _op(w, t, 0);
        o.chainUid = bytes32(uint256(o.chainUid) ^ 1);
        _sign(w, o);
        _refused(o, w, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, EnvKit.codeUidOf(t), o.chainUid));

        o = _op(w, t, 0);
        o.ref = 0;
        _sign(w, o);
        _refused(o, w, abi.encodeWithSelector(IRegulatedToken.RefRequired.selector));

        _wrongKey(t, w);

        snap = vm.snapshotState();
        _relay(_op(e, t, 0)); // before the expiry, the control
        vm.revertToState(snap);
        vm.warp(uint256(expiry) + 1);
        _refused(_op(e, t, 0), e, abi.encodeWithSelector(IGovernance.GrantExpired.selector, FREEZE, nid(e)));

        _relay(_op(x, t, 0));
        assertEq(_uses(t, x), 1);
        _kitSet(0, PqzPoolDigest(0, 0));
        _refused(_op(x, t, 1), x, abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)));

        // direct: the issuer lands, a stranger is MissingRole
        (PqzPoolDigest[] memory p1, bytes32 cu) = (_pathFor(t, 1), EnvKit.codeUidOf(t));
        vm.prank(s);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, FREEZE, nid(s)));
        IPqzPool(t).poolExclude(1, REF, p1, cu);
        _excl(t, 1);
        assertTrue(_excluded(t, 1), "the issuer's direct call");
    }

    /// the holder's `from` with another key's signature: the router refuses before the token, nothing written
    function _wrongKey(address t, address w) internal {
        Op memory o = _op(w, t, 0);
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(SK, _digest(router, o));
        o.auth.signature = abi.encodePacked(r, ss, v);
        PqzPoolDigest memory r0 = _assocRoot(t);
        vm.prank(SENDER);
        (bool ok,) = address(router)
            .call(
                abi.encodeCall(
                    GovernanceRouter.mtxPqzPoolExclude,
                    (o.env, o.target, o.depositNo, o.ref, o.path, o.chainUid, o.auth)
                )
            );
        assertFalse(ok, "not the holder's signature");
        assertTrue(_same(_assocRoot(t), r0) && !_excluded(t, 0), "nothing written");
    }

    function _three(uint8 m) internal returns (address t) {
        t = _chain(m);
        _pubDep(t, 61);
        _pubDep(t, 62);
        _pubDep(t, 63);
    }
}
