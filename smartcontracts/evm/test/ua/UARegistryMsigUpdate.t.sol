// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UARegistryAuxLib} from "../../src/ua/UARegistryAuxLib.sol";
import {UARegistryRegLib} from "../../src/ua/UARegistryRegLib.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UAStore} from "../../src/ua/UAStore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {UACall} from "./UACall.sol";
import {UARegistryBase} from "./UARegistryBase.sol";

/// A verifier that burns every gas it is given and accepts (the worst a capped member can cost).
contract Burner {
    function verify(bytes calldata, bytes32, bytes calldata) external view returns (bool) {
        while (gasleft() > 1_000) {}
        return true;
    }

    function verifyPop(bytes calldata, bytes32, bytes calldata) external view returns (bool) {
        while (gasleft() > 1_000) {}
        return true;
    }
}

/// Calls `target` giving its frame exactly `gas` (under `--isolate` each probe is its own transaction, all cold).
contract FrameProbe {
    function probe(address target, bytes calldata data, uint256 gas) external returns (bool ok) {
        (ok,) = target.call{gas: gas}(data);
    }
}

/// The frame gas of one `requireAuthorized` from a contract, every account and slot cold (one transaction).
contract HotProbe {
    function cost(UARegistry r, bytes32 ua, bytes32 purpose, bytes32 digest, IUARegistry.UASig calldata s)
        external
        view
        returns (uint256 g)
    {
        g = gasleft();
        r.requireAuthorized(ua, purpose, digest, s);
        g -= gasleft();
    }
}

/// CTR-UA-0044 (TODO 3ze, owner 2026-11-14: old members disabled, new members may be added, the UA id fixed once at
/// registration; the version follows the chain, so the next one is version + 1, no jump): `updateMsig` disables old
/// slots, appends new ones, changes weights and the threshold, one registry at a time; the id stays the first structure's. Each
/// refusal runs next to a passing twin that differs in that one thing. Members: EOAs (native, ECDSA), `mldsa65` keys and one
/// `p256` key under the stand-in verifier (`_sig`).
contract UARegistryMsigUpdateTest is UARegistryBase {
    uint16 internal constant ML = 0x0131;
    uint16 internal constant P256 = 0x0101;
    uint16 internal constant EOA = UAKinds.EVM_EOA;
    uint256 internal constant PA = 0xA11CE;
    uint256 internal constant PB = 0xB0B;
    uint256 internal constant PC = 0xC0C;
    uint256 internal constant PD = 0xD0D;
    uint256 internal constant PE = 0xE0E;
    address internal constant REG_M = 0x5cA0000000000000000000000000000000000002;
    address internal constant REG_G2 = 0x5CA0000000000000000000000000000000000004;
    address internal constant REG_X = 0x5cA0000000000000000000000000000000000005;
    bytes32 internal constant TX = keccak256("a metatx digest");
    bytes32 internal constant CHAT = keccak256("a pqchat record");

    UARegistry internal r;
    bytes32 internal a;
    bytes32 internal b;
    bytes32 internal c;
    bytes32 internal d;
    bytes32 internal e;
    bytes32[7] internal ml; // ml[1] … ml[6]: registered `mldsa65` ids
    bytes32 internal p1;

    mapping(bytes32 => uint256) internal pkOf;
    mapping(bytes32 => bytes) internal keyOfId;
    mapping(bytes32 => uint16) internal kindOfId;
    mapping(bytes32 => bytes32[]) internal innerSigners; // an `msig` member: which of its slots sign for it
    bool internal noTag; // `_pqzKeyCall` leaves the version tag out (CTR-UA-0074's refusal)
    UARegistry internal dom; // ≠ 0: the registry whose `UAAuth` domain native leaves sign in (a gen-1 record read through gen 2)

    struct Up {
        bytes32 ua;
        uint64 version;
        IUARegistry.MsigStructure st;
        uint256 enabled;
        uint64 until;
    }

    function setUp() public override {
        super.setUp();
        r = _deploy(REG_M, chainUidA, address(0), false, BUDGET, address(0), true, _cfgsMl(400_000));
        (a, b, c, d, e) = (_eoaId(PA), _eoaId(PB), _eoaId(PC), _eoaId(PD), _eoaId(PE));
        for (uint256 i = 1; i <= 6; ++i) {
            bytes memory k = _mlKey(i);
            ml[i] = UAKinds.uaOf(ML, k);
            (kindOfId[ml[i]], keyOfId[ml[i]]) = (ML, k);
        }
        p1 = UAKinds.uaOf(P256, _key(P256));
        (kindOfId[p1], keyOfId[p1]) = (P256, _key(P256));
        _members(r);
    }

    // ----- fixtures -----

    function _eoaId(uint256 pk) internal returns (bytes32 id) {
        id = _pad(vm.addr(pk));
        (kindOfId[id], pkOf[id]) = (EOA, pk);
    }

    function _cfgsMl(uint64 mlCap) internal view returns (UARegistry.KindConfig[] memory cfg) {
        UARegistry.KindConfig[] memory base = _cfgs(address(mock));
        cfg = new UARegistry.KindConfig[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            cfg[i] = base[i];
        }
        cfg[base.length] = UARegistry.KindConfig(ML, address(mock), mlCap, false, 0);
    }

    function _mlKey(uint256 salt) internal pure returns (bytes memory pk) {
        pk = new bytes(1952);
        for (uint256 i; i < pk.length; i += 32) {
            bytes32 w = keccak256(abi.encode(salt, i));
            for (uint256 j; j < 32 && i + j < pk.length; ++j) {
                pk[i + j] = w[j];
            }
        }
    }

    function _members(UARegistry x) internal {
        for (uint256 i = 1; i <= 6; ++i) {
            _register(x, ML, keyOfId[ml[i]]);
        }
        _register(x, P256, _key(P256));
    }

    function _ids(bytes32 x) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = x;
    }

    function _ids(bytes32 x, bytes32 y) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](2);
        (l[0], l[1]) = (x, y);
    }

    function _ids(bytes32 x, bytes32 y, bytes32 z) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](3);
        (l[0], l[1], l[2]) = (x, y, z);
    }

    function _idx(IUARegistry.MsigStructure memory st, bytes32 id) internal pure returns (uint16) {
        for (uint256 i; i < st.members.length; ++i) {
            if (st.members[i].id == id) return uint16(i);
        }
        revert("no such slot");
    }

    /// One leaf's signature over `md` (derived: under `member`; native: `typed` itself on a portable record, its `UAAuth` over `md`
    /// on a transaction).
    function _leaf(UARegistry x, bytes32 id, bytes32 md, bytes32 typed, bool portable)
        internal
        view
        returns (bytes memory)
    {
        uint16 k = kindOfId[id];
        if (address(dom) != address(0)) x = dom;
        if (k == EOA) {
            return portable ? _ecdsa(pkOf[id], typed) : _ecdsa(pkOf[id], x.uaAuthDigest(id, UAKinds.PURPOSE_MEMBER, md));
        }
        return _sig(keyOfId[id], UAKinds.uaMessage(k, UAKinds.PURPOSE_MEMBER, md));
    }

    /// The `MemberSig[]` of `ids` in the structure `st` of `ua` over `(purpose, digest)`, in index order; an `msig` member signs by
    /// its `innerSigners` over its own current structure.
    function _sigs(
        UARegistry x,
        IUARegistry.MsigStructure memory st,
        bytes32 ua,
        bytes32[] memory ids,
        bytes32 purpose,
        bytes32 digest,
        bool portable
    ) internal view returns (IUARegistry.MemberSig[] memory s) {
        bytes32 md = _memberDigest(ua, purpose, digest);
        s = new IUARegistry.MemberSig[](ids.length);
        for (uint256 i; i < ids.length; ++i) {
            bytes32 id = ids[i];
            if (kindOfId[id] == UAKinds.MSIG) {
                s[i] = IUARegistry.MemberSig(_idx(st, id), _inner(x, id, md, digest, portable), _tag(x, id));
            } else {
                s[i] = IUARegistry.MemberSig(
                    _idx(st, id), new IUARegistry.InnerSig[](0), _leaf(x, id, md, digest, portable)
                );
            }
        }
        for (uint256 i = 1; i < s.length; ++i) {
            for (uint256 j = i; j > 0 && s[j - 1].index > s[j].index; --j) {
                (s[j - 1], s[j]) = (s[j], s[j - 1]);
            }
        }
    }

    function _inner(UARegistry x, bytes32 iu, bytes32 md, bytes32 typed, bool portable)
        internal
        view
        returns (IUARegistry.InnerSig[] memory l)
    {
        bytes32 mdi = UAKinds.memberDigest(iu, UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_MEMBER, md));
        IUARegistry.MsigStructure memory st = x.msigOf(iu);
        bytes32[] memory who = innerSigners[iu];
        l = new IUARegistry.InnerSig[](who.length);
        for (uint256 i; i < who.length; ++i) {
            l[i] = IUARegistry.InnerSig(_idx(st, who[i]), _leaf(x, who[i], mdi, typed, portable));
        }
        for (uint256 i = 1; i < l.length; ++i) {
            for (uint256 j = i; j > 0 && l[j - 1].index > l[j].index; --j) {
                (l[j - 1], l[j]) = (l[j], l[j - 1]);
            }
        }
    }

    /// CTR-UA-0074: the version tag of the `msig` `ua` on `x` now (empty at version 0, else 8 bytes big-endian).
    function _tag(UARegistry x, bytes32 ua) internal view returns (bytes memory) {
        (uint64 v,,) = x.msigStateOf(ua);
        return v == 0 ? bytes("") : abi.encodePacked(v);
    }

    function _auth(UARegistry x, bytes32 ua, IUARegistry.MemberSig[] memory s)
        internal
        view
        returns (IUARegistry.UASig memory u)
    {
        (u.signature, u.members) = (_tag(x, ua), s);
    }

    /// Registers `threshold`-of-`ids` (weights `w`) on `x`, its `pop` by `popIds` (empty: none), then every other slot accepts.
    function _reg(UARegistry x, uint16 threshold, bytes32[] memory ids, uint16[] memory w, bytes32[] memory popIds)
        internal
        returns (bytes32 ua)
    {
        Member[] memory m = new Member[](ids.length);
        for (uint256 i; i < ids.length; ++i) {
            m[i] = Member(kindOfId[ids[i]], ids[i], w[i]);
        }
        bytes memory key = _msigKey(threshold, m);
        ua = UAKinds.uaOf(UAKinds.MSIG, key);
        IUARegistry.MsigStructure memory st = UACall.structure(key);
        bytes memory pop = popIds.length == 0
            ? bytes("")
            : abi.encode(_sigs(x, st, ua, popIds, UAKinds.PURPOSE_POP_V2, _regDigest(ua, UAKinds.MSIG), true));
        UACall.register(x, UAKinds.MSIG, key, _none(), pop, "");
        for (uint256 i; i < ids.length; ++i) {
            if (!x.memberAccepted(ua, _idx(st, ids[i]))) _accept(x, ua, ids[i]);
        }
        kindOfId[ua] = UAKinds.MSIG;
    }

    function _w(uint256 n) internal pure returns (uint16[] memory w) {
        w = new uint16[](n);
        for (uint256 i; i < n; ++i) {
            w[i] = 1;
        }
    }

    function _accept(UARegistry x, bytes32 ua, bytes32 id) internal {
        bytes32 typed = UAKinds.membershipDigest(ua, id);
        x.acceptMembership(ua, _sigs(x, x.msigOf(ua), ua, _ids(id), UAKinds.PURPOSE_MEMBERSHIP, typed, true)[0]);
    }

    /// 2-of-{a, b, c} EOAs, weight 1, every slot accepted.
    function _eoa3(UARegistry x) internal returns (bytes32) {
        return _reg(x, 2, _ids(a, b, c), _w(3), new bytes32[](0));
    }

    /// 2-of-{ml1, ml2, ml3}: PQ-eligible, `pop` by ml1 + ml2, ml3 accepted.
    function _pq3(UARegistry x) internal returns (bytes32) {
        return _reg(x, 2, _ids(ml[1], ml[2], ml[3]), _w(3), _ids(ml[1], ml[2]));
    }

    // ----- the update -----

    function _next(UARegistry x, bytes32 ua) internal view returns (Up memory u) {
        (uint64 v, uint256 en,) = x.msigStateOf(ua);
        u = Up(ua, v + 1, x.msigOf(ua), en, uint64(block.number + 100));
    }

    function _typed(Up memory u, bytes32 cu, address registry) internal pure returns (bytes32) {
        return UAKinds.msigUpdateDigest(u.ua, cu, registry, u.version, u.st, u.enabled, u.until);
    }

    /// `ids` of the **stored** structure on `x` sign `u` for `(cu, registry)`.
    function _upSigs(UARegistry x, Up memory u, bytes32[] memory ids, bytes32 cu, address registry)
        internal
        view
        returns (IUARegistry.MemberSig[] memory)
    {
        return _sigs(x, x.msigOf(u.ua), u.ua, ids, UAKinds.PURPOSE_MSIG_UPDATE, _typed(u, cu, registry), true);
    }

    function _apply(UARegistry x, Up memory u, bytes32[] memory ids) internal {
        IUARegistry.MemberSig[] memory s = _upSigs(x, u, ids, x.chainUid(), address(x));
        x.updateMsig(u.ua, u.version, u.st, u.enabled, u.until, s, x.chainUid());
    }

    function _refused(UARegistry x, Up memory u, bytes32[] memory ids, bytes memory err) internal {
        bytes32 cu = x.chainUid();
        IUARegistry.MemberSig[] memory s = _upSigs(x, u, ids, cu, address(x));
        vm.expectRevert(err); // `chainUid()` read before: the next call is the update
        x.updateMsig(u.ua, u.version, u.st, u.enabled, u.until, s, cu);
    }

    function _append(Up memory u, uint16 kind, bytes32 id, uint16 weight, bool on) internal pure {
        IUARegistry.MsigMember[] memory m = new IUARegistry.MsigMember[](u.st.members.length + 1);
        for (uint256 i; i < u.st.members.length; ++i) {
            m[i] = u.st.members[i];
        }
        m[m.length - 1] = IUARegistry.MsigMember(kind, id, weight);
        u.st.members = m;
        if (on) u.enabled |= 1 << (m.length - 1);
    }

    function _append(Up memory u, bytes32 id, bool on) internal view {
        _append(u, kindOfId[id], id, 1, on);
    }

    function _set(Up memory u, bytes32 id, bool on) internal pure {
        uint256 bit = 1 << _idx(u.st, id);
        u.enabled = on ? u.enabled | bit : u.enabled & ~bit;
    }

    function _err(bytes4 sel, bytes32 ua) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel, ua);
    }

    function _keyData0120() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IUARegistry.UAKeyData.selector, UAKinds.MSIG);
    }

    function _slots(uint256 n) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IUARegistry.UAMsigSlots.selector, n);
    }

    function _authorizes(UARegistry x, bytes32 ua, bytes32[] memory ids) internal view {
        x.requireAuthorized(
            ua,
            UAKinds.PURPOSE_METATX,
            TX,
            _auth(x, ua, _sigs(x, x.msigOf(ua), ua, ids, UAKinds.PURPOSE_METATX, TX, false))
        );
    }

    function _portable(UARegistry x, bytes32 ua, bytes32[] memory ids) internal view {
        x.requirePortable(
            ua,
            UAKinds.PURPOSE_PQCHAT,
            CHAT,
            _auth(x, ua, _sigs(x, x.msigOf(ua), ua, ids, UAKinds.PURPOSE_PQCHAT, CHAT, true))
        );
    }

    function _authRefused(UARegistry x, bytes32 ua, bytes32[] memory ids) internal {
        IUARegistry.UASig memory s = _auth(x, ua, _sigs(x, x.msigOf(ua), ua, ids, UAKinds.PURPOSE_METATX, TX, false));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        x.requireAuthorized(ua, UAKinds.PURPOSE_METATX, TX, s);
        s = _auth(x, ua, _sigs(x, x.msigOf(ua), ua, ids, UAKinds.PURPOSE_PQCHAT, CHAT, true));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        x.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, CHAT, s);
    }

    /// `setPqzKey(ua, version)` by `ids` (a fresh key per `salt`).
    function _pqzKeyCall(UARegistry x, bytes32 ua, uint64 version, bytes32[] memory ids, uint256 salt)
        internal
        view
        returns (bytes memory)
    {
        bytes memory key = new bytes(16_384);
        key[0] = bytes1(uint8(salt));
        key[1] = bytes1(uint8(salt >> 8));
        bytes32 hash = keccak256(abi.encode("proof", salt));
        bytes32 h = UAKinds.keyHashOf(UAKinds.PQZ_MLWE, key);
        bytes32 rd = version == 0
            ? UAKinds.pqzKeyRecordDigest(ua, h, hash)
            : UAKinds.pqzKeyVersionRecordDigest(ua, version, h, hash);
        IUARegistry.UASig memory s;
        s.members = _sigs(x, x.msigOf(ua), ua, ids, UAKinds.PURPOSE_PQZ_KEY, rd, true);
        if (!noTag) s.signature = _tag(x, ua);
        return abi.encodeCall(IUARegistry.setPqzKey, (ua, version, key, hash, s));
    }

    function _call(address t, bytes memory data) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = t.call(data);
    }

    function _callRefused(address t, bytes memory data, bytes memory err) internal {
        (bool ok, bytes memory ret) = t.call(data);
        assertFalse(ok, "refused");
        assertEq(ret, err);
    }

    // ----- digests (vectors: ../vectors/ua/portable.json) -----

    /// The typehashes, the purpose and the digest by hand: what `clientkeys` and `ua-rs` hash.
    function test_msigUpdateTypehashesPinned() public pure {
        assertEq(
            UAKinds.UA_MSIG_UPDATE_TYPEHASH,
            keccak256(
                "UAMsigUpdate(bytes32 ua,bytes32 chainUid,address registry,uint64 version,uint16 threshold,UAMsigMember[] members,uint256 enabled,uint64 validUntilBlock)UAMsigMember(uint16 kind,bytes32 id,uint16 weight)"
            )
        );
        assertEq(UAKinds.UA_MSIG_UPDATE_TYPEHASH, 0x4f444098cb5d1c5e604d10d13c9c803ac8429ef9938342ded6997343b9c48ac6);
        assertEq(UAKinds.UA_MSIG_MEMBER_TYPEHASH, 0x49ee2633d577df4283fdcf2546b6c8b72f1e3cddb2449cefdfc6eed31e26a05a);
        assertEq(UAKinds.PURPOSE_MSIG_UPDATE, keccak256("scaas.ua.purpose.msig-update.v1"));
        assertEq(UAKinds.PURPOSE_MSIG_UPDATE, 0x200cc8b48b9348af55b58ea4506db28f5a9b48de75c7d03cebd6e96c302145c6);
        assertEq(IUARegistry.updateMsig.selector, bytes4(0x533f2d73));
        assertEq(IUARegistry.msigStateOf.selector, bytes4(0xdaee052e));
        assertEq(IUARegistry.ChainUidMismatch.selector, bytes4(0x14767f45));

        IUARegistry.MsigStructure memory st;
        st.threshold = 2;
        st.members = new IUARegistry.MsigMember[](2);
        st.members[0] = IUARegistry.MsigMember(EOA, bytes32(uint256(0xa1)), 1);
        st.members[1] = IUARegistry.MsigMember(ML, keccak256("m"), 3);
        (bytes32 ua, bytes32 cu, address reg_) = (keccak256("an msig"), keccak256("a chain"), address(0x5ca));
        bytes32 h0 = keccak256(abi.encode(UAKinds.UA_MSIG_MEMBER_TYPEHASH, EOA, bytes32(uint256(0xa1)), uint16(1)));
        bytes32 h1 = keccak256(abi.encode(UAKinds.UA_MSIG_MEMBER_TYPEHASH, ML, keccak256("m"), uint16(3)));
        bytes32 sh = keccak256(
            abi.encode(
                UAKinds.UA_MSIG_UPDATE_TYPEHASH,
                ua,
                cu,
                reg_,
                uint64(7),
                uint16(2),
                keccak256(abi.encodePacked(h0, h1)),
                uint256(3),
                uint64(99)
            )
        );
        assertEq(
            UAKinds.msigUpdateDigest(ua, cu, reg_, 7, st, 3, 99),
            keccak256(abi.encodePacked(hex"1901", UAKinds.PORTABLE_DOMAIN_SEPARATOR, sh))
        );
    }

    // ----- positive controls -----

    /// 2-of-3 → disable c, append d, threshold 2: the view of the current structure, the words, the event; the id, the
    /// registration, `pop`, `keyOf` keep the first structure; d accepts its new slot; the new quorum authorizes on both paths, the
    /// old one (with the disabled c) on none.
    function test_updateDisableAppend() public {
        bytes32 ua = _eoa3(r);
        (, bytes memory key0,, bytes memory pop0,) = UACall.registrationOf(address(r), ua);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        _append(u, d, true);
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(r));
        vm.expectEmit(address(r));
        emit IUARegistry.UAMsigUpdated(ua, 1, 2, 4, u.enabled);
        vm.prank(address(0xBEEF)); // anyone submits
        r.updateMsig(ua, 1, u.st, u.enabled, u.until, s, chainUidA);

        IUARegistry.MsigStructure memory now_ = r.msigOf(ua);
        assertEq(abi.encode(now_), abi.encode(u.st), "msigOf: the current structure, every slot");
        (uint64 v, uint256 en, uint256 acc) = r.msigStateOf(ua);
        assertEq(v, 1);
        assertEq(en, u.enabled);
        assertEq(acc, 7, "accepted bits never cleared: c's stays");
        uint16 ic = _idx(now_, c);
        assertFalse(r.memberAccepted(ua, ic), "a disabled slot does not count");
        assertFalse(r.memberAccepted(ua, 3), "an appended slot has not accepted");
        (, bytes memory key1,, bytes memory pop1,) = UACall.registrationOf(address(r), ua);
        assertEq(key1, key0, "registrationOf keeps the first structure");
        assertEq(pop1, pop0);
        assertEq(UAKinds.uaOf(UAKinds.MSIG, key1), ua, "MM-1: the id is the first structure's");
        assertEq(r.keyOf(ua).length, 0, "MM-10: no key");
        (IUARegistry.Record memory rec,) = r.recordOf(ua);
        assertTrue(rec.keyPtr != address(0), "MM-7: the blob pointer");
        for (uint256 i; i < 3; ++i) {
            assertEq(abi.encode(now_.members[i]), abi.encode(UACall.structure(key0).members[i]), "prefix");
        }

        _authRefused(r, ua, _ids(a, d)); // d has not accepted yet
        _accept(r, ua, d);
        assertTrue(r.memberAccepted(ua, 3));
        _authorizes(r, ua, _ids(a, d));
        _portable(r, ua, _ids(a, d));
        _authorizes(r, ua, _ids(a, b));
        _authRefused(r, ua, _ids(b, c)); // the old quorum with the disabled slot: refused on every path
    }

    /// A never-updated `msig`: version 0, every slot enabled, the registration's bytes; nothing else changes.
    function test_neverUpdated() public {
        bytes32 ua = _eoa3(r);
        (uint64 v, uint256 en, uint256 acc) = r.msigStateOf(ua);
        assertEq(v, 0);
        assertEq(en, 7);
        assertEq(acc, 7);
        (IUARegistry.Record memory rec,) = r.recordOf(ua);
        assertEq(rec.keyPtr, address(0));
        for (uint256 i; i < 3; ++i) {
            assertTrue(r.memberAccepted(ua, i));
        }
        assertFalse(r.memberAccepted(ua, 3));
        _authorizes(r, ua, _ids(a, b));
        (v, en, acc) = r.msigStateOf(a);
        assertEq(v + en + acc, 0, "not an msig");
    }

    /// Re-enable: a slot that accepted before counts at once.
    function test_reEnable() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        _apply(r, u, _ids(a, b));
        _authRefused(r, ua, _ids(a, c));
        u = _next(r, ua);
        _set(u, c, true);
        _apply(r, u, _ids(a, b));
        _authorizes(r, ua, _ids(a, c));
        (uint64 v,,) = r.msigStateOf(ua);
        assertEq(v, 2);
    }

    /// Weights only, then the threshold only.
    function test_weightThenThreshold() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        // `lo` the lower slot of a and b: it signs first, so after it reaches the threshold the chain path refuses the next slot
        (bytes32 lo, bytes32 hi) = _idx(u.st, a) < _idx(u.st, b) ? (a, b) : (b, a);
        u.st.members[_idx(u.st, lo)].weight = 2;
        _apply(r, u, _ids(a, b));
        _authRefused(r, ua, _ids(lo, hi)); // lo alone reaches 2: a slot after the threshold, and not minimal on the portable path
        _authorizes(r, ua, _ids(lo));
        u = _next(r, ua);
        u.st.threshold = 3;
        _apply(r, u, _ids(lo));
        _authRefused(r, ua, _ids(lo));
        _authorizes(r, ua, _ids(lo, hi));
    }

    /// The last block of `validUntilBlock` passes; one later is `UAMsigExpired`.
    function test_validUntilBlock() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        u.until = uint64(block.number);
        _apply(r, u, _ids(a, b));
        u = _next(r, ua);
        u.until = uint64(block.number);
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(r));
        vm.roll(block.number + 1);
        vm.expectRevert(_err(IUARegistry.UAMsigExpired.selector, ua));
        r.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, chainUidA);
    }

    // ----- CTR-UA-0074 (owner 2026-11-25): every version readable, the signature names its version -----

    /// The reader rule of CTR-UA-0074 for a portable record of an `msig` of EOAs: the tag's version, `msigAt` of it, the slots enabled
    /// there and accepted, each signature over the typed digest, the weights against that version's threshold. No other version.
    function _readerOk(UARegistry x, bytes32 ua, bytes32 typed, IUARegistry.UASig memory s)
        internal
        view
        returns (bool)
    {
        uint64 v;
        if (s.signature.length == 8) v = uint64(bytes8(s.signature));
        if (s.signature.length != 0 && v == 0) return false; // not empty, and not 8 bytes of a version ≥ 1
        (IUARegistry.MsigStructure memory st, uint256 en) = x.msigAt(ua, v);
        (,, uint256 acc) = x.msigStateOf(ua);
        uint256 w;
        for (uint256 i; i < s.members.length; ++i) {
            uint256 ix = s.members[i].index;
            if (ix >= st.members.length || (en & acc) >> ix & 1 == 0) return false;
            if (i != 0 && ix <= s.members[i - 1].index) return false;
            if (_signer(typed, s.members[i].sig) != st.members[ix].id) return false;
            w += st.members[ix].weight;
        }
        return st.threshold != 0 && w >= st.threshold;
    }

    function _signer(bytes32 typed, bytes memory sig) internal pure returns (bytes32) {
        (bytes32 r_, bytes32 s_) = abi.decode(sig, (bytes32, bytes32));
        return _pad(ecrecover(typed, uint8(sig[64]), r_, s_));
    }

    /// F-1b: a record `a + b` signed before an update that disabled `b` verifies afterwards against the version its signature names,
    /// and against no other; the registry keeps refusing the old quorum for a new record under either tag.
    function test_history_recordBeforeUpdateVerifiesAfter() public {
        bytes32 ua = _eoa3(r);
        IUARegistry.MsigStructure memory st0 = r.msigOf(ua);
        IUARegistry.UASig memory old = _auth(r, ua, _sigs(r, st0, ua, _ids(a, b), UAKinds.PURPOSE_PQCHAT, CHAT, true));
        assertEq(old.signature.length, 0, "version 0: no tag, the bytes of before this rule");
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, CHAT, old); // accepted: a consumer keeps `old` (or its hash)
        assertTrue(_readerOk(r, ua, CHAT, old), "control: verifiable before the update");

        Up memory u = _next(r, ua);
        _set(u, b, false); // b's key leaked: disabled
        _apply(r, u, _ids(a, c));

        assertTrue(_readerOk(r, ua, CHAT, old), "the kept record verifies against its version");
        IUARegistry.UASig memory asCurrent = old;
        asCurrent.signature = _tag(r, ua);
        assertFalse(_readerOk(r, ua, CHAT, asCurrent), "control: the current structure refuses it (the hole F-1b)");

        // the leaked key signs a new record: the old quorum is refused whatever tag it carries
        bytes32 forged = keccak256("a record after the update");
        IUARegistry.UASig memory f = _auth(r, ua, _sigs(r, st0, ua, _ids(a, b), UAKinds.PURPOSE_PQCHAT, forged, true));
        f.signature = "";
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, forged, f);
        f.signature = abi.encodePacked(uint64(1));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, forged, f);
        // control: the current quorum with the current tag passes, and a reader follows it
        IUARegistry.UASig memory g = _auth(r, ua, _sigs(r, st0, ua, _ids(a, c), UAKinds.PURPOSE_PQCHAT, forged, true));
        assertEq(g.signature, abi.encodePacked(uint64(1)));
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, forged, g);
        assertTrue(_readerOk(r, ua, forged, g));
    }

    /// Only the current version's tag is accepted, in its one form, on the chain-bound path and the portable one.
    function test_history_tagIsTheCurrentVersion() public {
        bytes32 ua = _eoa3(r);
        IUARegistry.UASig memory p =
            _auth(r, ua, _sigs(r, r.msigOf(ua), ua, _ids(a, b), UAKinds.PURPOSE_PQCHAT, CHAT, true));
        IUARegistry.UASig memory t =
            _auth(r, ua, _sigs(r, r.msigOf(ua), ua, _ids(a, b), UAKinds.PURPOSE_METATX, TX, false));
        bytes[5] memory bad0 =
            [bytes(hex"0000000000000000"), hex"0000000000000001", hex"00", hex"00000000000000", new bytes(32)];
        for (uint256 i; i < bad0.length; ++i) {
            _tagRefused(ua, p, t, bad0[i]);
        }
        _tagAccepted(ua, p, t, "");

        Up memory u = _next(r, ua);
        _append(u, d, false); // version 1: the same signers, the same slots
        _apply(r, u, _ids(a, b));
        bytes[6] memory bad1 = [
            bytes(""),
            hex"0000000000000000",
            hex"0000000000000002",
            hex"01",
            hex"000000000000000100",
            abi.encode(uint256(1))
        ];
        for (uint256 i; i < bad1.length; ++i) {
            _tagRefused(ua, p, t, bad1[i]);
        }
        _tagAccepted(ua, p, t, hex"0000000000000001");
    }

    function _tagAccepted(bytes32 ua, IUARegistry.UASig memory p, IUARegistry.UASig memory t, bytes memory tag)
        internal
        view
    {
        (p.signature, t.signature) = (tag, tag);
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, CHAT, p);
        r.requireAuthorized(ua, UAKinds.PURPOSE_METATX, TX, t);
    }

    function _tagRefused(bytes32 ua, IUARegistry.UASig memory p, IUARegistry.UASig memory t, bytes memory tag)
        internal
    {
        (p.signature, t.signature) = (tag, tag);
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.requirePortable(ua, UAKinds.PURPOSE_PQCHAT, CHAT, p);
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.requireAuthorized(ua, UAKinds.PURPOSE_METATX, TX, t);
    }

    /// `msigAt`: every version from 0 to the current one, its structure and enabled word as stored; nothing else answers.
    function test_history_msigAtEveryVersion() public {
        assertEq(IUARegistry.msigAt.selector, bytes4(0x7006bbe1));
        bytes32 ua = _eoa3(r);
        (, bytes memory key0,,,) = UACall.registrationOf(address(r), ua);
        IUARegistry.MsigStructure memory st0 = UACall.structure(key0);

        Up memory u1 = _next(r, ua);
        _set(u1, c, false);
        _append(u1, d, true);
        _apply(r, u1, _ids(a, b));
        _accept(r, ua, d);
        Up memory u2 = _next(r, ua);
        u2.st.threshold = 3;
        u2.st.members[0].weight = 2;
        _apply(r, u2, _ids(a, d));

        (IUARegistry.MsigStructure memory s, uint256 en) = r.msigAt(ua, 0);
        assertEq(abi.encode(s), abi.encode(st0), "version 0: the registration's structure");
        assertEq(en, 7, "version 0: every slot enabled");
        assertEq(
            UAKinds.uaOf(UAKinds.MSIG, UAStore.cut(UAStore.blob(s, 0, 0, address(0)), 0, 4 + 36 * 3)),
            ua,
            "version 0 hashes to the id"
        );
        (s, en) = r.msigAt(ua, 1);
        assertEq(abi.encode(s), abi.encode(u1.st), "version 1 as stored");
        assertEq(en, u1.enabled);
        (s, en) = r.msigAt(ua, 2);
        assertEq(abi.encode(s), abi.encode(u2.st), "version 2 as stored");
        assertEq(en, u2.enabled);
        assertEq(abi.encode(s), abi.encode(r.msigOf(ua)), "the current version is msigOf");
        assertEq(abi.encode(uint64(2), en, uint256(15)), _state(ua), "msigStateOf: version 2, its enabled word");

        (s, en) = r.msigAt(ua, 3);
        assertEq(s.threshold, 0, "a version never stored: empty");
        assertEq(s.members.length, 0);
        assertEq(en, 0);
        (s, en) = r.msigAt(ml[1], 0);
        assertEq(s.threshold | s.members.length | en, 0, "not an msig: empty");
        (s, en) = r.msigAt(keccak256("nobody"), 1);
        assertEq(s.threshold | s.members.length | en, 0, "unregistered: empty");

        _chain(ua);
    }

    /// State only: each blob names the one before it, down to the registration's bytes; the layout pin did not move.
    function _chain(bytes32 ua) internal view {
        (IUARegistry.Record memory rec,) = r.recordOf(ua);
        address p2 = rec.keyPtr;
        address p1 = address(bytes20(_tail(p2)));
        assertTrue(p1 != address(0) && p1 != p2 && p1.code.length != 0, "version 1's blob kept, named by version 2's");
        assertEq(address(bytes20(_tail(p1))), address(0), "version 1 names version 0: the registration's bytes");
        assertEq(p2.code.length, 1 + 64 + 36 * 4, "MM-6 + prev: 64 fixed bytes, 36 a slot");
    }

    function _tail(address ptr) internal view returns (bytes memory t) {
        t = new bytes(20);
        assembly ("memory-safe") {
            extcodecopy(ptr, add(t, 32), sub(extcodesize(ptr), 20), 20)
        }
    }

    function _state(bytes32 ua) internal view returns (bytes memory) {
        (uint64 v, uint256 en, uint256 acc) = r.msigStateOf(ua);
        return abi.encode(v, en, acc);
    }

    /// An `msig` member's tag rides in its slot's `MemberSig.sig`: the inner's current version, nothing else.
    function test_history_innerTag() public {
        bytes32 in_ = _eoa3(r);
        innerSigners[in_] = _ids(a, b);
        bytes32 out = _reg(r, 2, _ids(in_, d, e), _w(3), new bytes32[](0));
        _portable(r, out, _ids(in_, d)); // inner at version 0: no tag
        Up memory u = _next(r, in_);
        _append(u, e, false);
        _apply(r, u, _ids(a, b));

        IUARegistry.UASig memory s =
            _auth(r, out, _sigs(r, r.msigOf(out), out, _ids(in_, d), UAKinds.PURPOSE_PQCHAT, CHAT, true));
        uint256 k = s.members[0].members.length != 0 ? 0 : 1; // the inner's slot among the two signers
        assertEq(s.signature.length, 0, "the outer is still at version 0");
        assertEq(s.members[k].sig, abi.encodePacked(uint64(1)), "the inner's tag in its slot");
        r.requirePortable(out, UAKinds.PURPOSE_PQCHAT, CHAT, s);
        s.members[k].sig = "";
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, out));
        r.requirePortable(out, UAKinds.PURPOSE_PQCHAT, CHAT, s);
        s.members[k].sig = abi.encodePacked(uint64(2));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, out));
        r.requirePortable(out, UAKinds.PURPOSE_PQCHAT, CHAT, s);

        IUARegistry.UASig memory t =
            _auth(r, out, _sigs(r, r.msigOf(out), out, _ids(in_, d), UAKinds.PURPOSE_METATX, TX, false));
        r.requireAuthorized(out, UAKinds.PURPOSE_METATX, TX, t);
        t.members[k].sig = "";
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, out));
        r.requireAuthorized(out, UAKinds.PURPOSE_METATX, TX, t);
    }

    /// CTR-UA-0074: an `msig` member's slot object (its acceptance, its `pop` slot) is its list followed by its tag.
    function test_history_memberObjectKeepsTheTag() public {
        bytes32 in_ = _pq3(r);
        innerSigners[in_] = _ids(ml[1], ml[2]);
        Up memory u = _next(r, in_);
        _append(u, ml[6], false);
        _apply(r, u, _ids(ml[1], ml[2])); // the member at version 1

        bytes32 out = _reg(r, 2, _ids(in_, ml[4], ml[5]), _w(3), _ids(ml[4], ml[5])); // `in_` accepts later
        IUARegistry.MemberSig memory m = _sigs(
            r, r.msigOf(out), out, _ids(in_), UAKinds.PURPOSE_MEMBERSHIP, UAKinds.membershipDigest(out, in_), true
        )[0];
        assertEq(m.sig, abi.encodePacked(uint64(1)));
        assertEq(r.memberSigHashOf(out, m.index), keccak256(bytes.concat(abi.encode(m.members), m.sig)), "acceptance");

        bytes32 out2 = _reg(r, 2, _ids(in_, ml[4], ml[6]), _w(3), _ids(in_, ml[4])); // `in_` signs the `pop`
        IUARegistry.MemberSig[] memory pop = _sigs(
            r, r.msigOf(out2), out2, _ids(in_, ml[4]), UAKinds.PURPOSE_POP_V2, _regDigest(out2, UAKinds.MSIG), true
        );
        m = pop[pop[0].members.length != 0 ? 0 : 1];
        assertEq(m.sig, abi.encodePacked(uint64(1)));
        assertEq(r.memberSigHashOf(out2, m.index), keccak256(bytes.concat(abi.encode(m.members), m.sig)), "pop slot");
    }

    /// CTR-UA-0074: the bound counts the 32 bytes of an `msig` slot's version tag (`_slotBytes`): the same update passes on a
    /// registry whose `txGasCap` is exactly its need and is refused `UAMsigSlots` one gas below.
    function test_history_boundCountsTheTag() public {
        uint256 n = 200;
        uint256 w = 2 * UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 50_000
            + (UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 400_000);
        uint256 need = UARegistryRegLib.MSIG_UPDATE_GAS + n * UARegistryRegLib.MSIG_UPDATE_SLOT_GAS
            + UARegistryRegLib.MSIG_UPDATE_INNER_GAS + w + 16 * ((192 + 32 + 128 + 3_328) + (192 + 1_024));
        for (uint256 k; k < 2; ++k) {
            txCap = uint64(need - k);
            UARegistry x = _deploy(
                address(uint160(REG_X) + uint160(k)),
                keccak256("chain x"),
                address(0),
                false,
                BUDGET,
                address(0),
                true,
                _cfgsMl(400_000)
            );
            _members(x);
            bytes32 i_ = _reg(x, 1, _ids(ml[1]), _w(1), _ids(ml[1]));
            innerSigners[i_] = _ids(ml[1]);
            bytes32 ua = _reg(x, 2, _ids(i_, a, b), _w(3), new bytes32[](0));
            Up memory u = _next(x, ua);
            for (uint256 j = 3; j < n; ++j) {
                _append(u, EOA, bytes32(uint256(0x40000 + j)), 1, false);
            }
            if (k == 0) _apply(x, u, _ids(a, b));
            else _refused(x, u, _ids(a, b), _slots(n));
        }
        txCap = 1 << 24;
    }

    // ----- refusals: rows 1–4 -----

    function test_refusedChainUid() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        bytes32 other = keccak256("another chain");
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(r));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.ChainUidMismatch.selector, chainUidA, other));
        r.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, other);
        // signed for another chain word, submitted with this one
        s = _upSigs(r, u, _ids(a, b), other, address(r));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, chainUidA);
        _apply(r, u, _ids(a, b));
    }

    /// Gen 1 and gen 2 of one chain word: an `msig` registered on both (gen 1 does not see gen 2); an update signed for gen 2's
    /// address is refused on gen 1, the one for gen 1 passes there. Gen 2 refuses an update of a record gen 1 holds (row 3).
    function test_refusedOtherRegistry() public {
        UARegistry g2 =
            _deploy(REG_G2, chainUidA, address(r), false, BUDGET, address(0), true, new UARegistry.KindConfig[](0));
        bytes32 ua = _eoa3(g2);
        _eoa3(r);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(g2));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, chainUidA);
        _apply(r, u, _ids(a, b));
        _apply(g2, u, _ids(a, b)); // its own update, signed for its own address

        bytes32 g1only = _reg(r, 2, _ids(a, b, d), _w(3), new bytes32[](0));
        Up memory w = _next(r, g1only);
        s = _upSigs(r, w, _ids(a, b), chainUidA, address(g2));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, g1only));
        g2.updateMsig(g1only, w.version, w.st, w.enabled, w.until, s, chainUidA);
    }

    function test_refusedNotAnMsig() public {
        Up memory u = _next(r, _eoa3(r));
        u.ua = ml[1];
        _refusedUnsigned(r, u, _err(IUARegistry.UAUnauthorized.selector, ml[1]));
        u.ua = keccak256("unregistered");
        _refusedUnsigned(r, u, _err(IUARegistry.UAUnauthorized.selector, u.ua));
    }

    function _refusedUnsigned(UARegistry x, Up memory u, bytes memory err) internal {
        bytes32 cu = x.chainUid();
        vm.expectRevert(err);
        x.updateMsig(u.ua, u.version, u.st, u.enabled, u.until, new IUARegistry.MemberSig[](0), cu);
    }

    /// MM-13: exactly the stored version + 1: `+ 2`, the stored one, below it and a replay are `UAMsigVersion(ua, stored)`.
    function test_refusedVersion() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        u.version = 2;
        _refused(r, u, _ids(a, b), abi.encodeWithSelector(IUARegistry.UAMsigVersion.selector, ua, uint64(0)));
        u.version = 0;
        _refused(r, u, _ids(a, b), abi.encodeWithSelector(IUARegistry.UAMsigVersion.selector, ua, uint64(0)));
        u.version = 1;
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(r));
        r.updateMsig(ua, 1, u.st, u.enabled, u.until, s, chainUidA);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAMsigVersion.selector, ua, uint64(1)));
        r.updateMsig(ua, 1, u.st, u.enabled, u.until, s, chainUidA); // a replay of the applied update
        u = _next(r, ua);
        u.version = 3;
        _refused(r, u, _ids(a, b), abi.encodeWithSelector(IUARegistry.UAMsigVersion.selector, ua, uint64(1)));
        u.version = 2;
        _apply(r, u, _ids(a, b));
    }

    // ----- rows 5–8 -----

    function test_refusedSlots() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        IUARegistry.MsigMember[] memory two = new IUARegistry.MsigMember[](2);
        (two[0], two[1]) = (u.st.members[0], u.st.members[1]);
        IUARegistry.MsigMember[] memory keep = u.st.members;
        u.st.members = two;
        u.enabled = 3;
        _refused(r, u, _ids(a, b), _slots(2)); // a slot removed
        u.st.members = keep;
        u.enabled = 15;
        _refused(r, u, _ids(a, b), _slots(3)); // an enabled bit past the slots
        u.enabled = 7;
        for (uint256 i; i < 254; ++i) {
            _append(u, EOA, bytes32(uint256(0x10000 + i)), 1, false);
        }
        _refused(r, u, _ids(a, b), _slots(257));
        u = _next(r, ua);
        for (uint256 i; i < 14; ++i) {
            _append(u, EOA, bytes32(uint256(0x10000 + i)), 1, true);
        }
        _refused(r, u, _ids(a, b), _slots(17)); // 17 enabled
        u.enabled &= ~uint256(1 << 16);
        _apply(r, u, _ids(a, b)); // 16 enabled
    }

    function test_refusedSlotChanged() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        uint16 i = _idx(u.st, b);
        u.st.members[i].kind = UAKinds.EVM_CONTRACT;
        _refused(r, u, _ids(a, b), abi.encodeWithSelector(IUARegistry.UAMsigSlotChanged.selector, i));
        u.st.members[i].kind = EOA;
        u.st.members[i].id = e;
        _refused(r, u, _ids(a, b), abi.encodeWithSelector(IUARegistry.UAMsigSlotChanged.selector, i));
        u.st.members[i].id = b;
        _apply(r, u, _ids(a, b));
    }

    /// Row 7: weight 0, a duplicate id (under its kind, and under a second native kind: one slot per id), a native kind with a derived id,
    /// a kind no member may have, a self-slot (appended enabled, and appended disabled then enabled).
    function test_refusedKeyData() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        u.st.members[0].weight = 0;
        _refused(r, u, _ids(a, b), _keyData0120());
        _appendRefused(ua, EOA, a, true);
        _appendRefused(ua, UAKinds.EVM_CONTRACT, a, true);
        _appendRefused(ua, UAKinds.EVM_CONTRACT, a, false);
        _appendRefused(ua, EOA, ml[1], true);
        _appendRefused(ua, UAKinds.ZETHER_BLS12381, ml[4], true);
        _appendRefused(ua, UAKinds.MSIG, ua, true);
        u = _next(r, ua);
        _append(u, UAKinds.MSIG, ua, 1, false); // a disabled self-slot is no member yet
        _apply(r, u, _ids(a, b));
        u = _next(r, ua);
        _set(u, ua, true);
        _refused(r, u, _ids(a, b), _keyData0120());
        u = _next(r, ua);
        _append(u, d, true);
        _apply(r, u, _ids(a, b));
    }

    function _appendRefused(bytes32 ua, uint16 kind, bytes32 id, bool on) internal {
        Up memory u = _next(r, ua);
        _append(u, kind, id, 1, on);
        _refused(r, u, _ids(a, b), _keyData0120());
    }

    /// Row 8 (Q1): the threshold counts enabled and accepted weight; an appended slot has not accepted.
    function test_refusedThreshold() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        u.st.threshold = 0;
        _refused(r, u, _ids(a, b), _err(IUARegistry.UAMsigThreshold.selector, ua));
        _set(u, c, false);
        _append(u, d, true);
        u.st.threshold = 3; // a + b accepted, d not yet: 2
        _refused(r, u, _ids(a, b), _err(IUARegistry.UAMsigThreshold.selector, ua));
        u.st.threshold = 2;
        _apply(r, u, _ids(a, b));
        _accept(r, ua, d);
        u = _next(r, ua);
        u.st.threshold = 3;
        _apply(r, u, _ids(a, b));
    }

    // ----- row 9: who signs -----

    function test_refusedSigners() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        _append(u, d, true);
        _append(u, e, true);
        bytes32 typed = _typed(u, chainUidA, address(r));
        bytes memory unauthorized = _err(IUARegistry.UAUnauthorized.selector, ua);
        // the target's new members only: their slots are past the stored ones
        _sigsRefused(u, _sigs(r, u.st, ua, _ids(d, e), UAKinds.PURPOSE_MSIG_UPDATE, typed, true), unauthorized);
        _sigsRefused(u, _upSigs(r, u, _ids(a), chainUidA, address(r)), unauthorized); // short of the threshold
        _sigsRefused(u, _upSigs(r, u, _ids(a, b, c), chainUidA, address(r)), unauthorized); // not minimal
        _apply(r, u, _ids(a, b));

        // a disabled slot, and an enabled slot that never accepted
        u = _next(r, ua);
        _sigsRefused(u, _upSigs(r, u, _ids(a, c), chainUidA, address(r)), unauthorized);
        _sigsRefused(u, _upSigs(r, u, _ids(a, d), chainUidA, address(r)), unauthorized);
        _accept(r, ua, d);
        _apply(r, u, _ids(a, d));
    }

    function _sigsRefused(Up memory u, IUARegistry.MemberSig[] memory s, bytes memory err) internal {
        vm.expectRevert(err);
        r.updateMsig(u.ua, u.version, u.st, u.enabled, u.until, s, chainUidA);
    }

    // ----- row 10: appended or re-enabled members -----

    function test_refusedMemberUnknown() public {
        bytes32 ua = _eoa3(r);
        bytes32 stranger = UAKinds.uaOf(ML, _mlKey(99));
        kindOfId[stranger] = ML;
        Up memory u = _next(r, ua);
        _append(u, stranger, false);
        _refused(r, u, _ids(a, b), _err(IUARegistry.UAMemberUnknown.selector, stranger)); // unregistered (appended disabled too)
        u = _next(r, ua);
        _append(u, 0x0130, ml[1], 1, true); // registered as mldsa65, listed as mldsa44
        _refused(r, u, _ids(a, b), _err(IUARegistry.UAMemberUnknown.selector, ml[1]));
        u = _next(r, ua);
        _append(u, ml[1], true);
        _apply(r, u, _ids(a, b));
    }

    /// An `msig` member that holds an `msig` (a third level) is refused when appended; when it grew one after it was listed, the
    /// outer keeps it (it signs nothing at that level) and may disable it, but not enable it again.
    function test_nestedThirdLevel() public {
        bytes32 j = _reg(r, 1, _ids(ml[6]), _w(1), _ids(ml[6]));
        innerSigners[j] = _ids(ml[6]);
        bytes32 i = _pq3(r);
        innerSigners[i] = _ids(ml[1], ml[2]);
        bytes32 v = _reg(r, 2, _ids(i, ml[4], ml[5]), _w(3), _ids(ml[4], ml[5]));
        // I grows a third level: j appended (flat now)
        Up memory u = _next(r, i);
        _append(u, j, true);
        _apply(r, u, _ids(ml[1], ml[2]));
        _accept(r, i, j);
        // a new msig appending I: I holds an msig now
        bytes32 w = _eoa3(r);
        u = _next(r, w);
        _append(u, i, true);
        _refused(r, u, _ids(a, b), _err(IUARegistry.UAMemberUnknown.selector, i));

        // V keeps I: its key write and an unrelated update run; I signs nothing for V at a level that is not there
        (bool ok,) = _call(address(r), _pqzKeyCall(r, v, 0, _ids(ml[4], ml[5]), 1));
        assertTrue(ok, "V rotates its key with I grown");
        u = _next(r, v);
        u.st.members[_idx(u.st, ml[4])].weight = 1; // unchanged weights: a version step only
        _apply(r, u, _ids(ml[4], ml[5]));
        _authorizes(r, v, _ids(i, ml[4])); // I's own quorum ml1 + ml2 still signs for it
        u = _next(r, v);
        _set(u, i, false);
        _apply(r, u, _ids(ml[4], ml[5]));
        u = _next(r, v);
        _set(u, i, true);
        _refused(r, u, _ids(ml[4], ml[5]), _err(IUARegistry.UAMemberUnknown.selector, i));
    }

    /// MM-14: at a member's level its own `msig` slot is classical weight, never followed: an I whose new msig member weighs its
    /// threshold is no longer PQ for V, which then may not write its PQZ key (fail closed).
    function test_nestedThirdLevelIsClassical() public {
        bytes32 j = _reg(r, 1, _ids(ml[6]), _w(1), _ids(ml[6]));
        bytes32 i = _pq3(r);
        innerSigners[i] = _ids(ml[1], ml[2]);
        bytes32 v = _reg(r, 2, _ids(i, ml[4], ml[5]), _w(3), _ids(ml[4], ml[5]));
        Up memory u = _next(r, i);
        _append(u, UAKinds.MSIG, j, 2, true); // classical 2 at I's own level is j's weight there: I's threshold
        _apply(r, u, _ids(ml[1], ml[2]));
        u = _next(r, v);
        u.st.members[_idx(u.st, i)].weight = 2;
        // I weighs 2, classical for V (j not followed): V's classical 2 reaches its threshold 2, V stops being PQ-eligible (row 12)
        _refused(r, u, _ids(ml[4], ml[5]), _err(IUARegistry.UAPqzHolder.selector, v));
        u.st.threshold = 3; // classical 2 < 3: still PQ-eligible
        _apply(r, u, _ids(ml[4], ml[5]));
    }

    // ----- rows 11–13 -----

    /// Row 11: the target's enabled slots pass the registration bound (`verifyBudget`).
    function test_refusedBound() public {
        UARegistry x =
            _deploy(REG_X, keccak256("chain x"), address(0), false, 1_300_000, address(0), true, _cfgsMl(400_000));
        _members(x);
        bytes32 ua = _eoa3(x);
        Up memory u = _next(x, ua);
        for (uint256 k = 1; k <= 3; ++k) {
            _append(u, ml[k], true);
        }
        u.st.threshold = 3; // three of the lightest: 3 × (400 k + 45 k) + 2,500 > 1.3 M
        _refused(x, u, _ids(a, b), _keyData0120());
        u.st.threshold = 2; // 2 × 445 k + 2,500
        _apply(x, u, _ids(a, b));
        // the bound counts the enabled slots only: the three mldsa65 slots disabled, 3-of-{a, b, c} is 3 × 95 k + 2,500 (with them,
        // the three lightest would take the 400 k caps: 1,337,500 > 1.3 M)
        u = _next(x, ua);
        for (uint256 k = 1; k <= 3; ++k) {
            _set(u, ml[k], false);
        }
        u.st.threshold = 3;
        _apply(x, u, _ids(a, b));
    }

    /// Row 12 (Q4): a PQ-eligible `msig` stays PQ-eligible; a PQ-eligible target passes the debit bound.
    function test_refusedPqzHolder() public {
        bytes32 ua = _pq3(r);
        Up memory u = _next(r, ua);
        _append(u, a, true);
        u.st.members[3].weight = 2; // classical 2 ≥ threshold 2
        _refused(r, u, _ids(ml[1], ml[2]), _err(IUARegistry.UAPqzHolder.selector, ua));
        u.st.members[3].weight = 1;
        _apply(r, u, _ids(ml[1], ml[2]));
        // a classical-dominant msig that stays so is not judged by the debit bound
        bytes32 cl = _eoa3(r);
        Up memory w = _next(r, cl);
        for (uint256 k = 1; k <= 3; ++k) {
            _append(w, ml[k], true);
        }
        _set(w, c, false);
        _apply(r, w, _ids(a, b)); // classical a + b = 2, threshold 2: not eligible, allowed
    }

    /// Row 12's debit bound: caps chosen from this set's `PQZ_DEBIT_MIN_GAS` so that 2-of-3 passes and 3-of-3 does not.
    function test_refusedDebitBound() public {
        uint256 room = uint256(txCap) - PqzSet.PQZ_DEBIT_MIN_GAS - PqzSet.PQZ_DEBIT_RETENTION_GAS; // what the authorization may take
        uint64 cap = uint64(room * 63 / 64 / 3 + 50_000); // three such signers exceed it; two do not
        UARegistry x =
            _deploy(REG_X, keccak256("chain x"), address(0), false, 3 * cap + 300_000, address(0), true, _cfgsMl(cap));
        _members(x);
        bytes32 ua = _pq3(x);
        Up memory u = _next(x, ua);
        u.st.threshold = 3;
        _refused(x, u, _ids(ml[1], ml[2]), _err(IUARegistry.UAPqzHolder.selector, ua));
        u.st.threshold = 2;
        _apply(x, u, _ids(ml[1], ml[2]));
    }

    /// Row 13: a target whose next update would not fit one transaction: 3-of-4 `mldsa65` at 400 k; the largest count that fits
    /// is taken from the pinned constants, one more is refused.
    function test_refusedNextUpdate() public {
        bytes32 ua = _reg(r, 3, _ids(ml[1], ml[2], ml[3]), _w(3), _ids(ml[1], ml[2], ml[3]));
        uint256 worst = 3 * (UARegistryRegLib.MSIG_MEMBER_GAS + 400_000) + UARegistryRegLib.MSIG_ACCEPTED_GAS;
        worst += 16 * 3 * (192 + 3_328); // Fable P2-1: the quorum's signature calldata, three mldsa65 signatures (3,309 B each)
        uint256 fit =
            (uint256(txCap) - UARegistryRegLib.MSIG_UPDATE_GAS - worst) / UARegistryRegLib.MSIG_UPDATE_SLOT_GAS;
        assertLt(fit, 256, "row 13 must be able to refuse here: heavier signers if the constants move");
        Up memory u = _next(r, ua);
        for (uint256 i = 3; i <= fit; ++i) {
            _append(u, EOA, bytes32(uint256(0x10000 + i)), 1, false);
        }
        _refused(r, u, _ids(ml[1], ml[2], ml[3]), _slots(fit + 1));
        IUARegistry.MsigMember[] memory m = new IUARegistry.MsigMember[](fit);
        for (uint256 i; i < fit; ++i) {
            m[i] = u.st.members[i];
        }
        u.st.members = m;
        _apply(r, u, _ids(ml[1], ml[2], ml[3]));
    }

    /// Row 13's term per enabled `msig` member (Fable P2-2): 2-of-{I, a, b}, I = 1-of-{ml1}; the largest count that fits is taken
    /// from the pinned constants with that term, one more is refused (without the term it would fit).
    function test_refusedNextUpdateInner() public {
        bytes32 i_ = _reg(r, 1, _ids(ml[1]), _w(1), _ids(ml[1]));
        innerSigners[i_] = _ids(ml[1]);
        bytes32 ua = _reg(r, 2, _ids(i_, a, b), _w(3), new bytes32[](0));
        uint256 w = 2 * UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 50_000
            + (UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 400_000);
        uint256 calldata_ = 16 * ((192 + 128 + 3_328) + (192 + 1_024));
        uint256 fit =
            (uint256(txCap) - UARegistryRegLib.MSIG_UPDATE_GAS - w - calldata_ - UARegistryRegLib.MSIG_UPDATE_INNER_GAS)
                / UARegistryRegLib.MSIG_UPDATE_SLOT_GAS;
        assertLt(fit, 256);
        Up memory u = _next(r, ua);
        for (uint256 k = 3; k <= fit; ++k) {
            _append(u, EOA, bytes32(uint256(0x40000 + k)), 1, false);
        }
        _refused(r, u, _ids(a, b), _slots(fit + 1));
        IUARegistry.MsigMember[] memory m = new IUARegistry.MsigMember[](fit);
        for (uint256 k; k < fit; ++k) {
            m[k] = u.st.members[k];
        }
        u.st.members = m;
        _apply(r, u, _ids(a, b));
    }

    // ----- acceptance, generations, the library -----

    /// MM-11: an appended slot accepts by `acceptMembership`; past the slots is refused; a disabled slot may accept.
    function test_acceptAppendedSlot() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        _append(u, d, false);
        _apply(r, u, _ids(a, b));
        IUARegistry.MemberSig memory s =
            _sigs(r, u.st, ua, _ids(d), UAKinds.PURPOSE_MEMBERSHIP, UAKinds.membershipDigest(ua, d), true)[0];
        s.index = 4;
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        r.acceptMembership(ua, s);
        _accept(r, ua, d);
        (,, uint256 acc) = r.msigStateOf(ua);
        assertEq(acc >> 3 & 1, 1, "a disabled slot accepted");
        assertFalse(r.memberAccepted(ua, 3), "and counts once enabled");
    }

    /// Gen 2 forwards the current structure of a gen-1 record (`msigOf`, `msigStateOf`, `memberAccepted`) and its authorization.
    function test_gen2ForwardsCurrent() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        _append(u, d, true);
        _apply(r, u, _ids(a, b));
        _accept(r, ua, d);
        UARegistry g2 =
            _deploy(REG_G2, chainUidA, address(r), false, BUDGET, address(0), true, new UARegistry.KindConfig[](0));
        dom = r; // gen 1 verifies its native members in its own domain
        assertEq(abi.encode(g2.msigOf(ua)), abi.encode(r.msigOf(ua)));
        (uint64 v, uint256 en, uint256 acc) = g2.msigStateOf(ua);
        (uint64 v1, uint256 en1, uint256 acc1) = r.msigStateOf(ua);
        assertEq(v, v1);
        assertEq(en, en1);
        assertEq(acc, acc1);
        for (uint256 k; k < 5; ++k) {
            assertEq(g2.memberAccepted(ua, k), r.memberAccepted(ua, k));
        }
        _authorizes(g2, ua, _ids(a, d));
        _authRefused(g2, ua, _ids(b, c));
        _gen2History(g2, ua);
    }

    function _gen2History(UARegistry g2, bytes32 ua) internal {
        // CTR-UA-0074: every version through gen 2, and gen 1's tag on gen 2's path
        for (uint64 k; k < 3; ++k) {
            (IUARegistry.MsigStructure memory s2, uint256 e2) = g2.msigAt(ua, k);
            (IUARegistry.MsigStructure memory s1, uint256 e1) = r.msigAt(ua, k);
            assertEq(abi.encode(s2), abi.encode(s1));
            assertEq(e2, e1);
            assertEq(s1.threshold != 0, k < 2, "versions 0 and 1 answer, 2 does not");
        }
        IUARegistry.UASig memory t;
        t.members = _sigs(g2, g2.msigOf(ua), ua, _ids(a, d), UAKinds.PURPOSE_METATX, TX, false);
        assertEq(_tag(g2, ua), abi.encodePacked(uint64(1)));
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, ua));
        g2.requireAuthorized(ua, UAKinds.PURPOSE_METATX, TX, t);
    }

    /// A gen-2 `msig` over a gen-1 `msig` member that was updated on gen 1: the member's tag travels to its holder with its list.
    function test_history_innerHeldByGen1() public {
        bytes32 in_ = _eoa3(r);
        innerSigners[in_] = _ids(a, b);
        Up memory u = _next(r, in_);
        _append(u, e, false);
        _apply(r, u, _ids(a, b));
        UARegistry g2 =
            _deploy(REG_G2, chainUidA, address(r), false, BUDGET, address(0), true, new UARegistry.KindConfig[](0));
        dom = r; // gen 1 verifies its native members in its own domain
        bytes32 out = _reg(g2, 2, _ids(in_, ml[4], ml[5]), _w(3), _ids(ml[4], ml[5])); // PQ-eligible: a `pop`
        IUARegistry.UASig memory t =
            _auth(g2, out, _sigs(g2, g2.msigOf(out), out, _ids(in_, ml[4]), UAKinds.PURPOSE_METATX, TX, false));
        uint256 k = t.members[0].members.length != 0 ? 0 : 1;
        assertEq(t.members[k].sig, abi.encodePacked(uint64(1)));
        g2.requireAuthorized(out, UAKinds.PURPOSE_METATX, TX, t);
        t.members[k].sig = "";
        vm.expectRevert(_err(IUARegistry.UAUnauthorized.selector, out));
        g2.requireAuthorized(out, UAKinds.PURPOSE_METATX, TX, t);
    }

    /// On a gen-2 PQZ host, `setPqzKey` of a gen-1 `msig` signs against gen 1's current structure: an appended signer counts, and a
    /// raised threshold is the raised one (never `registrationOf`'s first structure).
    function test_gen2HostCurrentStructure() public {
        bytes32 ua = _pq3(r);
        Up memory u = _next(r, ua);
        _append(u, ml[4], true);
        _apply(r, u, _ids(ml[1], ml[2]));
        _accept(r, ua, ml[4]);
        UARegistry.KindConfig[] memory cfg = new UARegistry.KindConfig[](1);
        cfg[0] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(mock), 400_000, false, 0);
        UARegistry g2 = _deploy(REG_G2, chainUidA, address(r), false, BUDGET, address(0), true, cfg);
        (bool ok,) = _call(address(g2), _pqzKeyCall(g2, ua, 0, _ids(ml[1], ml[4]), 1));
        assertTrue(ok, "an appended signer");

        u = _next(r, ua);
        u.st.threshold = 3;
        _apply(r, u, _ids(ml[1], ml[4]));
        _callRefused(
            address(g2), _pqzKeyCall(g2, ua, 1, _ids(ml[1], ml[2]), 2), _err(IUARegistry.UAUnauthorized.selector, ua)
        );
        (ok,) = _call(address(g2), _pqzKeyCall(g2, ua, 1, _ids(ml[1], ml[2], ml[3]), 2));
        assertTrue(ok, "three of the raised threshold");
    }

    function _callOrRevert(address t, bytes memory data) internal {
        (bool ok, bytes memory ret) = t.call(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }

    /// A PQ `msig` after an update: the new quorum writes its PQZ key, the old one with the disabled slot does not.
    function test_setPqzKeyAfterUpdate() public {
        bytes32 ua = _pq3(r);
        Up memory u = _next(r, ua);
        _set(u, ml[3], false);
        _append(u, ml[4], true);
        _apply(r, u, _ids(ml[1], ml[2]));
        _accept(r, ua, ml[4]);
        _callRefused(
            address(r), _pqzKeyCall(r, ua, 0, _ids(ml[2], ml[3]), 1), _err(IUARegistry.UAUnauthorized.selector, ua)
        );
        _setPqzKeyTag(ua);
    }

    /// CTR-UA-0074: the tag is the current version's on this path too, and the stored signature keeps it.
    function _setPqzKeyTag(bytes32 ua) internal {
        noTag = true;
        bytes memory bare = _pqzKeyCall(r, ua, 0, _ids(ml[1], ml[4]), 1);
        noTag = false;
        _callRefused(address(r), bare, _err(IUARegistry.UAUnauthorized.selector, ua));
        _callOrRevert(address(r), _pqzKeyCall(r, ua, 0, _ids(ml[1], ml[4]), 1));
        bytes memory kept = r.pqzKeySigOf(ua, 0);
        assertEq(kept.length % 32, 8, "abi.encode(members), then the 8-byte tag");
        assertEq(bytes8(UAStore.cut(kept, kept.length - 8, 8)), bytes8(uint64(1)));
        assertEq(UAStore.word(kept, 32), 2, "the list of two before the tag");
    }

    /// The nested positive control: an inner updated under an outer; the outer signs with the inner's new quorum on both paths.
    function test_nestedInnerUpdated() public {
        bytes32 i = _pq3(r);
        innerSigners[i] = _ids(ml[1], ml[2]);
        bytes32 v = _reg(r, 2, _ids(i, ml[4], ml[5]), _w(3), _ids(ml[4], ml[5]));
        Up memory u = _next(r, i);
        _set(u, ml[2], false);
        _append(u, ml[6], true);
        _apply(r, u, _ids(ml[1], ml[2]));
        _accept(r, i, ml[6]);
        _authRefused(r, v, _ids(i, ml[4])); // I's old quorum names the disabled ml2
        innerSigners[i] = _ids(ml[1], ml[6]);
        _authorizes(r, v, _ids(i, ml[4]));
        _portable(r, v, _ids(i, ml[4]));
    }

    /// `verifierShape` (frozen-shape rule, §5.3) differs after a disable-only update.
    function test_verifierShapeMoves() public {
        bytes32 ua = _eoa3(r);
        bytes32 before = PqzCore.verifierShape(address(r), ua, false);
        Up memory u = _next(r, ua);
        _set(u, c, false);
        _apply(r, u, _ids(a, b));
        assertTrue(PqzCore.verifierShape(address(r), ua, false) != before);
    }

    /// Called directly, the library's writer reverts (solc's call protection); the registry is the only way in.
    function test_libraryDirectCallReverts() public {
        bytes32 ua = _eoa3(r);
        Up memory u = _next(r, ua);
        IUARegistry.MemberSig[] memory s = _upSigs(r, u, _ids(a, b), chainUidA, address(r));
        (bool ok,) = address(UARegistryAuxLib)
            .call(
                abi.encodeWithSelector(
                    UARegistryAuxLib.updateMsig.selector, ua, u.version, u.st, u.enabled, u.until, s, chainUidA
                )
            );
        assertFalse(ok);
        r.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, chainUidA);
    }

    // ----- 256 slots (P1-2: no reader masks by `(1 << count) - 1`) -----

    /// A PQ `msig` grown to 256 slots (16 enabled at most): `requireAuthorized`, `requirePortable`, `setPqzKey` and a further
    /// `updateMsig` all pass; the further update fits one transaction. Its own registry: `mldsa65` at a 100 k cap.
    function test_256Slots() public {
        UARegistry x =
            _deploy(REG_X, keccak256("chain x"), address(0), false, BUDGET, address(0), true, _cfgsMl(100_000));
        _members(x);
        bytes32 ua = _pq3(x);
        Up memory u = _next(x, ua);
        for (uint256 i; i < 253; ++i) {
            _append(u, EOA, bytes32(uint256(0x10000 + i)), 1, false);
        }
        _apply(x, u, _ids(ml[1], ml[2]));
        assertEq(x.msigOf(ua).members.length, 256);
        _authorizes(x, ua, _ids(ml[1], ml[3]));
        _portable(x, ua, _ids(ml[2], ml[3]));
        _callOrRevert(address(x), _pqzKeyCall(x, ua, 0, _ids(ml[1], ml[2]), 1));
        assertFalse(x.memberAccepted(ua, 255));
        u = _next(x, ua);
        u.enabled |= 1 << 255; // the last slot, a 256-safe shift
        bytes memory data = abi.encodeCall(
            IUARegistry.updateMsig,
            (
                ua,
                u.version,
                u.st,
                u.enabled,
                u.until,
                _upSigs(x, u, _ids(ml[1], ml[2]), x.chainUid(), address(x)),
                x.chainUid()
            )
        );
        uint256 total = _gasTotal(address(x), data);
        emit log_named_uint("updateMsig, 256 slots, a further update (regular + state)", total);
        assertLe(total, x.txGasCap(), "the next update fits one transaction");
        (, uint256 en,) = x.msigStateOf(ua);
        assertEq(en >> 255, 1);
    }

    /// Owner X1: row 13's bound reads the registry's `txGasCap`, never 2^24. The 256-slot update `test_256Slots` applies at 2^24
    /// (its next update ≈ 16.3 M, regular + state) is refused `UAMsigSlots(256)` on the same registry built with a cap of 15 M,
    /// more than 1 M below its need (and above `verifyBudget`).
    function test_msigBound_readsTxGasCap() public {
        for (uint256 i; i < 2; ++i) {
            txCap = i == 0 ? 1 << 24 : 15_000_000;
            UARegistry x = _deploy(
                address(uint160(REG_X) + uint160(i)),
                keccak256("chain x"),
                address(0),
                false,
                BUDGET,
                address(0),
                true,
                _cfgsMl(100_000)
            );
            assertEq(x.txGasCap(), txCap);
            _members(x);
            bytes32 ua = _pq3(x);
            Up memory u = _next(x, ua);
            for (uint256 j; j < 253; ++j) {
                _append(u, EOA, bytes32(uint256(0x10000 + j)), 1, false);
            }
            if (i == 0) _apply(x, u, _ids(ml[1], ml[2])); // the positive control
            else _refused(x, u, _ids(ml[1], ml[2]), _slots(256));
        }
        txCap = 1 << 24;
    }

    // ----- gas -----

    function _gasTotal(address t, bytes memory data) internal returns (uint256) {
        _callOrRevert(t, data);
        Vm.Gas memory g = vm.lastCallGas();
        return g.gasTotalUsed + uint256(int256(g.gasStateUsed));
    }

    /// An `msig` of 3 accepted EOAs and `n - 3` disabled EOA slots; returns the calldata of its next update (version + 1, no
    /// change, signed by a + b): the form row 13 bounds.
    function _grown(uint256 n) internal returns (address, bytes memory) {
        UARegistry x = _deploy(
            address(uint160(0x5ca00 + n)),
            keccak256(abi.encode("chain", n)),
            address(0),
            false,
            BUDGET,
            address(0),
            true,
            _cfgsMl(400_000)
        );
        bytes32 ua = _eoa3(x);
        if (n > 3) {
            Up memory g = _next(x, ua);
            for (uint256 i = 3; i < n; ++i) {
                _append(g, EOA, bytes32(uint256(0x10000 + i)), 1, false);
            }
            _apply(x, g, _ids(a, b));
        }
        Up memory u = _next(x, ua);
        return (
            address(x),
            abi.encodeCall(
                IUARegistry.updateMsig,
                (
                    ua,
                    u.version,
                    u.st,
                    u.enabled,
                    u.until,
                    _upSigs(x, u, _ids(a, b), x.chainUid(), address(x)),
                    x.chainUid()
                )
            )
        );
    }

    /// Row 13's model: an update of `n` slots (regular + EIP-8037 state gas, intrinsic and calldata included, two EOA signers
    /// whose real cost is far under their 50 k caps) stays under `MSIG_UPDATE_GAS + n × MSIG_UPDATE_SLOT_GAS`. Logs the figures the
    /// constants were set from.
    function test_gas_updateRowModel() public {
        uint256[4] memory ns = [uint256(3), 16, 64, 256];
        uint256[4] memory g;
        for (uint256 k; k < 4; ++k) {
            (address x, bytes memory data) = _grown(ns[k]);
            g[k] = _gasTotal(x, data);
            emit log_named_uint(string.concat("updateMsig total gas, slots ", vm.toString(ns[k])), g[k]);
            assertLe(
                g[k], UARegistryRegLib.MSIG_UPDATE_GAS + ns[k] * UARegistryRegLib.MSIG_UPDATE_SLOT_GAS, "row 13 model"
            );
        }
        emit log_named_uint("per slot (256 - 16) / 240", (g[3] - g[1]) / 240);
        emit log_named_uint("fixed (3 slots less 3 per-slot)", g[0] - 3 * ((g[3] - g[1]) / 240));
    }

    /// Spec 2026-11-19-registry-verify-only-kinds §4 (owner P9, P15): `MSIG_REGISTER_GAS` covers the dearest registration of a
    /// structure, 16 slots (the most a registration takes), no attributes (a PQZ key is the debit bound's, M2): regular gas,
    /// intrinsic and calldata included (EIP-8037: the per-transaction cap binds the regular dimension). Logs the figures.
    function test_gas_registerRowModel() public {
        Member[] memory m = new Member[](16);
        for (uint256 i; i < 16; ++i) {
            m[i] = Member(EOA, _eoaId(0x1000 + i), 1);
        }
        bytes memory key = _msigKey(1, m);
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, key);
        IUARegistry.MemberSig[] memory pop;
        _callOrRevert(address(r), abi.encodeCall(IUARegistry.registerMsig, (UACall.structure(key), _none(), pop, "")));
        uint256 g = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("registerMsig regular gas, 16 EOA slots", g);
        emit log_named_uint("its state gas (the block's)", uint256(int256(vm.lastCallGas().gasStateUsed)));
        assertLe(g, UARegistryRegLib.MSIG_REGISTER_GAS, "MSIG_REGISTER_GAS");
    }

    /// §4 (owner P15): `PQZ_KEY_WRITE_GAS` covers a `setPqzKey` of the largest PQZ key of the four sets (22,528 B) by a PQ
    /// `msig` (two `mldsa65` members on the mock): regular gas, intrinsic and calldata included. Logs the figures.
    function test_gas_pqzKeyWriteRowModel() public {
        bytes32 ua = _pq3(r);
        bytes memory key = new bytes(22_528);
        key[0] = 0x01;
        bytes32 hash = keccak256("proof");
        bytes32 rd = UAKinds.pqzKeyRecordDigest(ua, UAKinds.keyHashOf(UAKinds.PQZ_MLWE, key), hash);
        IUARegistry.UASig memory s =
            _auth(r, ua, _sigs(r, r.msigOf(ua), ua, _ids(ml[1], ml[2]), UAKinds.PURPOSE_PQZ_KEY, rd, true));
        _callOrRevert(address(r), abi.encodeCall(IUARegistry.setPqzKey, (ua, 0, key, hash, s)));
        uint256 g = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("setPqzKey regular gas, 22,528 B key, 2 mldsa65 members", g);
        emit log_named_uint("its state gas (the block's)", uint256(int256(vm.lastCallGas().gasStateUsed)));
        // the key's calldata at the EIP-7976 floor, 64 gas a byte where the standard path pays 16; the rotation list's append
        // (CTR-UA-0078, `PqzRotationLists.t.sol` `test_gas_append`: 22,439 measured), which a transaction at its floor does not show;
        // 2,048 for an `msig`'s version tag
        assertLe(g + 48 * key.length + 22_500 + 2_048, UARegistryRegLib.PQZ_KEY_WRITE_GAS, "PQZ_KEY_WRITE_GAS");
    }

    /// The hot path: `requireAuthorized` of a 2-of-3 EOA `msig`, never updated and updated (the blob read replaces the registration
    /// blob's, and the record's slot is read once either way).
    function test_gas_requireAuthorized() public {
        bytes32 ua = _eoa3(r);
        HotProbe p = new HotProbe();
        IUARegistry.UASig memory s =
            _auth(r, ua, _sigs(r, r.msigOf(ua), ua, _ids(a, b), UAKinds.PURPOSE_METATX, TX, false));
        uint256 g0 = p.cost(r, ua, UAKinds.PURPOSE_METATX, TX, s);
        Up memory u = _next(r, ua);
        _apply(r, u, _ids(a, b));
        s = _auth(r, ua, _sigs(r, r.msigOf(ua), ua, _ids(a, b), UAKinds.PURPOSE_METATX, TX, false));
        uint256 g1 = p.cost(r, ua, UAKinds.PURPOSE_METATX, TX, s);
        emit log_named_uint("requireAuthorized 2-of-3, never updated", g0);
        emit log_named_uint("requireAuthorized 2-of-3, updated", g1);
        assertLe(g1, g0, "an updated msig reads no more");
    }

    // ----- Fable P2-3: the verify bound with 256-slot blobs (spec §8 "bound rows with a 256-slot inner msig") -----

    /// The least frame gas `requireAuthorized(ua)` succeeds with, by bisection under `bound`; asserts it fits `bound`.
    function _least(UARegistry x, bytes32 ua, IUARegistry.UASig memory s, uint256 bound) internal returns (uint256 hi) {
        FrameProbe p = new FrameProbe();
        bytes memory call_ = abi.encodeCall(IUARegistry.requireAuthorized, (ua, UAKinds.PURPOSE_METATX, TX, s));
        assertTrue(p.probe(address(x), call_, bound), "authorizes within verifyBudget");
        uint256 lo;
        for (hi = bound; hi - lo > 1;) {
            uint256 mid = (lo + hi) / 2;
            if (p.probe(address(x), call_, mid)) hi = mid;
            else lo = mid;
        }
    }

    /// Every signing slot's signature, a real `mldsa65` size (3,309 B), in index order (the burner accepts any bytes).
    function _burnSigs(UARegistry x, bytes32 ua, bytes32[] memory ids)
        internal
        view
        returns (IUARegistry.MemberSig[] memory s)
    {
        IUARegistry.MsigStructure memory st = x.msigOf(ua);
        s = new IUARegistry.MemberSig[](ids.length);
        for (uint256 i; i < ids.length; ++i) {
            if (kindOfId[ids[i]] == UAKinds.MSIG) {
                IUARegistry.MsigStructure memory ist = x.msigOf(ids[i]);
                bytes32[] memory who = innerSigners[ids[i]];
                IUARegistry.InnerSig[] memory l = new IUARegistry.InnerSig[](who.length);
                for (uint256 j; j < who.length; ++j) {
                    l[j] = IUARegistry.InnerSig(_idx(ist, who[j]), new bytes(3309));
                }
                for (uint256 j = 1; j < l.length; ++j) {
                    for (uint256 k = j; k > 0 && l[k - 1].index > l[k].index; --k) {
                        (l[k - 1], l[k]) = (l[k], l[k - 1]);
                    }
                }
                s[i] = IUARegistry.MemberSig(_idx(st, ids[i]), l, _tag(x, ids[i]));
            } else {
                s[i] = IUARegistry.MemberSig(_idx(st, ids[i]), new IUARegistry.InnerSig[](0), new bytes(3309));
            }
        }
        for (uint256 i = 1; i < s.length; ++i) {
            for (uint256 j = i; j > 0 && s[j - 1].index > s[j].index; --j) {
                (s[j - 1], s[j]) = (s[j], s[j - 1]);
            }
        }
    }

    /// `n - k` disabled EOA slots appended to `ua` on `x` (version + 1), signed by `ids` (burner verifiers accept any bytes).
    function _widen(UARegistry x, bytes32 ua, uint256 n, bytes32[] memory ids) internal {
        Up memory u = _next(x, ua);
        for (uint256 i = u.st.members.length; i < n; ++i) {
            _append(u, EOA, bytes32(uint256(0x20000 + i)), 1, false);
        }
        IUARegistry.MemberSig[] memory s = _burnSigs(x, ua, ids);
        x.updateMsig(ua, u.version, u.st, u.enabled, u.until, s, x.chainUid());
    }

    /// An outer V = 2-of-{I, ml4} over an inner I = 2-of-{ml1, ml2, ml3}, every member's verifier burning its whole 400 k cap:
    /// registered at exactly its bound after I grew to 230 slots (row 13 refuses more at these caps), V authorizes within that bound;
    /// V grown to 230 slots too, again (each level copies its 8,324 B blob). The bound: I's worst 2 x (400 k + 45 k) + 3,500 = 893,500 as V's slot, V's 2 x 45 k +
    /// 3,500 + 893,500 + 400 k = 1,387,000.
    function test_gas_wideBlobsAtBound() public {
        uint256 bound = 1_387_000;
        Burner burner = new Burner();
        UARegistry.KindConfig[] memory cfg = new UARegistry.KindConfig[](1);
        cfg[0] = UARegistry.KindConfig(ML, address(burner), 400_000, false, 0);
        UARegistry x = _deploy(REG_X, keccak256("chain x"), address(0), false, uint64(bound), address(0), true, cfg);
        for (uint256 i = 1; i <= 4; ++i) {
            _register(x, ML, keyOfId[ml[i]]);
        }
        bytes32 i_ = _pq3(x);
        innerSigners[i_] = _ids(ml[1], ml[2]);
        _widen(x, i_, 230, _ids(ml[1], ml[2])); // row 13 admits about 239 at these caps
        bytes32 v = _reg(x, 2, _ids(i_, ml[4]), _w(2), _ids(i_, ml[4]));
        uint256 l1 = _least(x, v, _auth(x, v, _burnSigs(x, v, _ids(i_, ml[4]))), bound);
        _widen(x, v, 230, _ids(i_, ml[4]));
        uint256 l2 = _least(x, v, _auth(x, v, _burnSigs(x, v, _ids(i_, ml[4]))), bound);
        emit log_named_uint("bound (verifyBudget)", bound);
        emit log_named_uint("least frame gas, inner 230 slots", l1);
        emit log_named_uint("least frame gas, inner and outer 230 slots", l2);
    }

    // ----- Fable P2-2: an update over enabled msig members of 256 slots each (what row 13's constants do not walk) -----

    /// The update of an outer with `m` enabled inner msig members, each grown to 250 slots (signed by two EOAs), measured
    /// against row 13's model `w + MSIG_UPDATE_GAS + n x MSIG_UPDATE_SLOT_GAS`: logged, the margin recorded in CTR-UA-0044.
    function test_gas_updateOverWideInners() public {
        uint256 m = 4;
        UARegistry x =
            _deploy(REG_X, keccak256("chain x"), address(0), false, BUDGET, address(0), true, _cfgsMl(400_000));
        _members(x);
        bytes32[] memory outer = new bytes32[](m + 2);
        for (uint256 k; k < m; ++k) {
            bytes32 iu = _reg(x, 1, _ids(ml[k + 1]), _w(1), _ids(ml[k + 1]));
            innerSigners[iu] = _ids(ml[k + 1]);
            _widenSigned(x, iu, 250, _ids(ml[k + 1]));
            outer[k] = iu;
        }
        (outer[m], outer[m + 1]) = (a, b);
        uint16[] memory w = _w(m + 2);
        bytes32 ua = _reg(x, 2, outer, w, new bytes32[](0));
        Up memory u = _next(x, ua);
        bytes memory data = abi.encodeCall(
            IUARegistry.updateMsig,
            (ua, u.version, u.st, u.enabled, u.until, _upSigs(x, u, _ids(a, b), x.chainUid(), address(x)), x.chainUid())
        );
        uint256 total = _gasTotal(address(x), data);
        // w: 2 x 45 k + 3,500 + two inners of 45 k + 3,500 + 400 k; a: two inner slots of 192 + 128 + 3,328 B (one mldsa65 leaf each)
        uint256 worst = 2 * UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 2
            * (UARegistryRegLib.MSIG_MEMBER_GAS + UARegistryRegLib.MSIG_ACCEPTED_GAS + 400_000);
        uint256 model = worst + 16 * 2 * (192 + 128 + 3_328) + UARegistryRegLib.MSIG_UPDATE_GAS + (m + 2)
            * UARegistryRegLib.MSIG_UPDATE_SLOT_GAS + m * UARegistryRegLib.MSIG_UPDATE_INNER_GAS;
        emit log_named_uint("updateMsig over 4 inner msigs of 250 slots (regular + state)", total);
        emit log_named_uint("row 13's model for it", model);
        assertLe(total, model, "row 13 covers the walk over wide inner msigs");
    }

    function _widenSigned(UARegistry x, bytes32 ua, uint256 n, bytes32[] memory ids) internal {
        Up memory u = _next(x, ua);
        for (uint256 i = u.st.members.length; i < n; ++i) {
            _append(u, EOA, bytes32(uint256(0x30000 + i)), 1, false);
        }
        _apply(x, u, ids);
    }
}
