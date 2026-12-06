// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "./IUARegistry.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";
import {UARegistryCoreLib} from "./UARegistryCoreLib.sol";
import {BlsMultiKeyData} from "./BlsMultiKeyData.sol";

/// @title `UARegistry`'s fourth library (plan 2026-12-05-pqz-anonymity-l2 Task 25-0, owner 2026-12-06: a fourth registry
///        library; every registry contract at its current size line): the cold typed key reads moved off the face to make
///        room for the payment KEM entries (ZAP-54, PQP-80) — `keyOf`, `kemKeyOf`, `muSig2KeyOf`, `frostKeyOf`. No contract
///        reads them on chain (`msigOf` and `kemKeyAt`, which `PqzCore` and `PqGroup*` read, stay on the face). Run by
///        DELEGATECALL inside the registry's view (`_libView`, the four appended words unread), so `address(this)` is the
///        registry and the storage its `UAStore.Layout`; same bodies, same return bytes as on the face
///        (`test/ua/UARegistryRoom.t.sol`). A record held by an earlier generation is read there (`UARegistryCoreLib._holder`,
///        the face's `_away`). Called directly every entry reverts (solc's library call protection; none is `view`). UNAUDITED.
library UARegistryPayLib {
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
        if (r.kind == UAKinds.MSIG) return ""; // CTR-UA-44 MM-10: its `keyPtr` is a structure, never a key
        // `bls12381-multi` (N2): `apk` in EIP-2537 form, one point of the stored `ua ‖ c(apk) ‖ …`, never the pointer's bytes
        if (r.kind == UAKinds.BLS12381_MULTI) return BlsMultiKeyData.point(SSTORE2.read(r.keyPtr, 0, 224), 0);
        return SSTORE2.read(r.keyPtr);
    }
}
