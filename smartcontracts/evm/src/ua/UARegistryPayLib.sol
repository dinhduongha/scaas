// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "./IUARegistry.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";
import {UARegistryCoreLib} from "./UARegistryCoreLib.sol";
import {BlsMultiKeyData} from "./BlsMultiKeyData.sol";
import {UAPayKem} from "./UAPayKem.sol";

/// @title `UARegistry`'s fourth library (plan 2026-12-05-pqz-anonymity-l2 Task 25-0, owner 2026-12-06: a fourth registry
///        library; every registry contract at its current size line): the cold typed key reads moved off the face to make
///        room for the payment KEM entries (ZAP-0054, PQP-0080) — `keyOf`, `kemKeyOf`, `muSig2KeyOf`, `frostKeyOf`. No contract
///        reads them on chain (`msigOf` and `kemKeyAt`, which `PqzCore` and `PqGroup*` read, stay on the face). Run by
///        DELEGATECALL inside the registry's view (`_libView`, the four appended words unread), so `address(this)` is the
///        registry and the storage its `UAStore.Layout`; same bodies, same return bytes as on the face
///        (`test/ua/UARegistryRoom.t.sol`). A record held by an earlier generation is read there (`UARegistryCoreLib._holder`,
///        the face's `_away`). Task 25a: the payment KEM record space of ZAP-0054 / PQP-0080, `setPaymentKemKey` (its signature
///        checked by `UARegistryCoreLib.portableOk`, one nested DELEGATECALL with the registry's four appended words, as
///        `UARegistryAuxLib`'s) and its views. Called directly every entry reverts (solc's library call protection; none
///        is `view`). UNAUDITED.
library UARegistryPayLib {
    /// `UARegistry.UAConfig(0)`: the core library has no code.
    error UAConfig(uint16 kind);

    function _core(bytes memory call) private returns (bytes memory ret) {
        address core = address(UARegistryCoreLib);
        if (core.code.length == 0) revert UAConfig(0);
        bool ok;
        (ok, ret) = core.delegatecall(bytes.concat(call, msg.data[msg.data.length - 128:]));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    // ----- ZAP-0054 / PQP-0080: the payment KEM record (Task 25a) -----

    /// An id this generation holds (`UAUnauthorized`): its kind and the key data its signature verifies under (an `msig`:
    /// its current structure, CTR-UA-0044).
    function _holder(bytes32 ua) private view returns (uint16 kind, bytes memory d) {
        IUARegistry.Record memory r = UAStore.layout().records[ua];
        kind = r.kind;
        if (kind == 0) revert IUARegistry.UAUnauthorized(ua);
        if (kind == UAKinds.MSIG) d = UAStore.msig(ua, r.keyPtr);
        else (d,) = UAStore.registration(ua, r);
    }

    /// `sig` over `uaMessage(kind, PURPOSE_PAYMENT_KEM, rd)` (`UAUnauthorized`): a single key by `UARegistryCoreLib.portableOk`;
    /// an `msig` by the quorum of its current structure, `UARegistryCoreLib.msigOk` (enabled and accepted slots, minimal,
    /// `signature` its version tag, whatever its PQ weight: ZAP-0054, review F-2), `members` non-empty, no `keyData`.
    function _payOk(uint16 kind, bytes memory d, bytes32 ua, bytes32 rd, IUARegistry.UASig calldata sig) private {
        bytes memory ok;
        if (kind == UAKinds.MSIG) {
            if (sig.members.length == 0 || sig.keyData.length != 0 || !UAStore.verOk(sig.signature, d)) {
                revert IUARegistry.UAUnauthorized(ua);
            }
            bytes32 md = UAKinds.memberDigest(ua, UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_PAYMENT_KEM, rd));
            ok = _core(abi.encodeWithSelector(UARegistryCoreLib.msigOk.selector, ua, md, rd, d, sig.members));
        } else {
            ok = _core(
                abi.encodeWithSelector(
                    UARegistryCoreLib.portableOk.selector, kind, d, ua, UAKinds.PURPOSE_PAYMENT_KEM, rd, sig
                )
            );
        }
        if (!abi.decode(ok, (bool))) revert IUARegistry.UAUnauthorized(ua);
    }

    function setPaymentKemKey(
        bytes32 ua,
        uint8 family,
        uint64 version,
        IUARegistry.KemKey calldata kem,
        IUARegistry.UASig calldata sig
    ) external {
        (uint16 kind, bytes memory d) = _holder(ua);
        (bytes memory kemPk, bytes32 rd) = UAPayKem.check(ua, family, version, kem);
        _payOk(kind, d, ua, rd, sig);
        UAPayKem.store(ua, family, version, kemPk, UAPayKem.sigBytes(sig));
    }

    /// Task 25b: a published payment request (ZAP-0054).
    function setPaymentRequest(
        bytes32 ua,
        uint8 family,
        bytes32 chainUid,
        address token,
        uint32 seq,
        uint64 kemVersion,
        bytes32 kemPkHash,
        uint32 k,
        bytes calldata aK,
        IUARegistry.UASig calldata sig
    ) external {
        // the named fields in memory: with `kemPkHash` (Task 25d) they no longer fit the stack beside the holder's words
        UAPayKem.Req memory q = UAPayKem.Req(ua, family, chainUid, token, seq, kemVersion, kemPkHash, k);
        (uint16 kind, bytes memory d) = _holder(ua);
        _payOk(kind, d, q.ua, UAPayKem.reqCheck(q, aK), sig);
        UAPayKem.reqStore(q, aK, UAPayKem.sigBytes(sig));
    }

    function paymentRequestCount(bytes32 ua, uint8 family, address token) external returns (uint256) {
        return UAStore.layout().payReq[ua][family][token].length;
    }

    function paymentRequests(bytes32 ua, uint8 family, address token, uint256 from, uint256 n)
        external
        returns (IUARegistry.PaymentRequest[] memory requests)
    {
        if (n > 100) revert IUARegistry.PageTooLarge(n);
        UAStore.PayReq[] storage list = UAStore.layout().payReq[ua][family][token];
        uint256 a = from < list.length ? from : list.length;
        uint256 b = list.length - a < n ? list.length : a + n;
        requests = new IUARegistry.PaymentRequest[](b - a);
        for (uint256 i; i < requests.length; ++i) {
            requests[i] = UAPayKem.req(list[a + i], family);
        }
    }

    function paymentRequestLatest(bytes32 ua, uint8 family, address token)
        external
        returns (uint64 kemVersion, bytes32 kemPkHash, uint32 k, bytes memory aK, bytes memory sig)
    {
        UAStore.PayReq[] storage list = UAStore.layout().payReq[ua][family][token];
        if (list.length == 0) return (0, 0, 0, "", "");
        IUARegistry.PaymentRequest memory q = UAPayKem.req(list[list.length - 1], family);
        return (q.kemVersion, q.kemPkHash, q.k, q.aK, q.sig);
    }

    function paymentKemAt(bytes32 ua, uint8 family, uint64 version)
        external
        returns (IUARegistry.KemKey memory kem, bytes32 kemPkHash, bytes memory sig)
    {
        UAStore.Layout storage s = UAStore.layout();
        (kem, sig) = UAStore.split(SSTORE2.readChunks(s.payKem[ua][family][version]));
        kemPkHash = s.payKemHash[ua][family][version];
    }

    function paymentKemCount(bytes32 ua, uint8 family) external returns (uint256) {
        return UAStore.layout().payKemList[ua][family].length;
    }

    function paymentKemVersions(bytes32 ua, uint8 family, uint256 from, uint256 n)
        external
        returns (uint64[] memory versions)
    {
        if (n > 100) revert IUARegistry.PageTooLarge(n);
        uint256[] storage list = UAStore.layout().payKemList[ua][family];
        uint256 a = from < list.length ? from : list.length;
        uint256 b = list.length - a < n ? list.length : a + n;
        versions = new uint64[](b - a);
        for (uint256 i; i < versions.length; ++i) {
            versions[i] = uint64(list[a + i]);
        }
    }

    function paymentKemLatest(bytes32 ua, uint8 family) external returns (uint64) {
        uint256[] storage list = UAStore.layout().payKemList[ua][family];
        return list.length == 0 ? 0 : uint64(list[list.length - 1]);
    }

    // ----- CTR-UA-0078: the PQZ rotation lists, this generation's words alone -----

    function pqzRotationCount() external returns (uint256) {
        return UAStore.layout().pqzRotations.length;
    }

    function pqzRotationPage(uint256 start, uint256 n) external returns (bytes32[] memory page) {
        return _rotations(UAStore.layout().pqzRotations, start, n);
    }

    function pqzScopedRotationCount(address scope) external returns (uint256) {
        return UAStore.layout().scopedRotations[scope].length;
    }

    function pqzScopedRotationPage(address scope, uint256 start, uint256 n) external returns (bytes32[] memory page) {
        return _rotations(UAStore.layout().scopedRotations[scope], start, n);
    }

    /// Up to `n` words from `start`, at most 1,024 whatever is asked; none at or past the length.
    function _rotations(bytes32[] storage list, uint256 start, uint256 n) private view returns (bytes32[] memory page) {
        uint256 count = list.length;
        if (start >= count) return page;
        if (n > 1024) n = 1024;
        if (n > count - start) n = count - start;
        page = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            page[i] = list[start + i];
        }
    }

    // ----- Task 25-0: the typed key reads moved off the face -----

    function muSig2KeyOf(bytes32 ua) external returns (IUARegistry.MuSig2Key memory k) {
        address h = UARegistryCoreLib._holder(ua);
        if (h != address(0)) return IUARegistry(h).muSig2KeyOf(ua);
        IUARegistry.Record memory r = UAStore.layout().records[ua];
        if (r.kind != UAKinds.MUSIG2_SECP256K1 && r.kind != UAKinds.MUSIG2_BN254) return k;
        (uint256 size, bytes memory d) = (UAStore.vkLength(r.kind), UAStore.keyRest(ua)); // u16 n ‖ n × key
        k.aggKey = SSTORE2.read(r.keyPtr);
        k.memberKeys = new bytes[](UAStore.u16(d, 0));
        for (uint256 i; i < k.memberKeys.length; ++i) {
            k.memberKeys[i] = UAStore.cut(d, 2 + i * size, size);
        }
    }

    function frostKeyOf(bytes32 ua) external returns (IUARegistry.FrostKey memory k) {
        address h = UARegistryCoreLib._holder(ua);
        if (h != address(0)) return IUARegistry(h).frostKeyOf(ua);
        IUARegistry.Record memory r = UAStore.layout().records[ua];
        if (r.kind != UAKinds.FROST_SECP256K1 && r.kind != UAKinds.FROST_BN254) return k;
        (uint256 size, bytes memory d) = (UAStore.vkLength(r.kind), UAStore.keyRest(ua)); // u16 t ‖ u16 n ‖ n × member
        k.groupKey = SSTORE2.read(r.keyPtr);
        uint256 t = UAStore.u16(d, 0);
        k.threshold = uint16(t);
        k.members = new IUARegistry.FrostMember[](UAStore.u16(d, 2));
        for (uint256 i; i < k.members.length; ++i) {
            uint256 o = 4 + i * ((t + 1) * size + 32);
            IUARegistry.FrostMember memory m = k.members[i];
            m.commitments = new bytes[](t);
            for (uint256 j; j < t; ++j) {
                m.commitments[j] = UAStore.cut(d, o + j * size, size);
            }
            m.r = UAStore.cut(d, o + t * size, size);
            m.z = bytes32(UAStore.word(d, o + (t + 1) * size));
        }
    }

    function kemKeyOf(bytes32 ua) external returns (uint64 version, IUARegistry.KemKey memory kem, bytes memory sig) {
        address h = UARegistryCoreLib._holder(ua);
        if (h != address(0)) return IUARegistry(h).kemKeyOf(ua);
        version = UAStore.layout().kemMax[ua];
        (kem, sig) = UAStore.kemAt(ua, version);
    }

    function keyOf(bytes32 ua) external returns (bytes memory) {
        address h = UARegistryCoreLib._holder(ua);
        if (h != address(0)) return IUARegistry(h).keyOf(ua);
        IUARegistry.Record memory r = UAStore.layout().records[ua];
        if (r.kind == UAKinds.MSIG) return ""; // CTR-UA-0044 MM-10: its `keyPtr` is a structure, never a key
        // `bls12381-multi` (N2): `apk` in EIP-2537 form, one point of the stored `ua ‖ c(apk) ‖ …`, never the pointer's bytes
        if (r.kind == UAKinds.BLS12381_MULTI) return BlsMultiKeyData.point(SSTORE2.read(r.keyPtr, 0, 224), 0);
        return SSTORE2.read(r.keyPtr);
    }
}
