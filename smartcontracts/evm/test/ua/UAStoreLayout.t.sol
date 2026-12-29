// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {UAStore} from "../../src/ua/UAStore.sol";
import {PqUA} from "../../src/ua/PqUA.sol";

/// 3zh (owner 2026-11-15, F-12): `UAStore.expanded`'s inline part count against `PqUA.mldsaParts`, every kind 0x0100-0x01ff:
/// all three pointers set, the length it reads back in pointers.
contract UAStorePartsProbe {
    function parts(uint16 kind, bytes32 u) external returns (uint256) {
        UAStore.Layout storage s = UAStore.layout();
        (s.ekPtr[u][0], s.ekPtr[u][1], s.ekPtr[u][2]) = (address(0xa1), address(0xa2), address(0xa3));
        bytes memory ek = UAStore.expanded(u, kind);
        if (ek.length >= 20) require(address(bytes20(ek)) == address(0xa1), "part 0 first");
        return ek.length / 20;
    }
}

/// Writes one field of every `UAStore.Layout` slot through the source's own struct, so the test reads where the compiler
/// put each one.
contract UAStoreProbe {
    function poke(bytes32 u) external {
        UAStore.Layout storage s = UAStore.layout();
        s.records[u].kind = 0x71; // 0
        s.keyOwner[u] = bytes32(uint256(0x72)); // 1
        s.pqzKey[u][5] = UAStore.PqzKey(address(0x73), true, true); // 2
        s.ekPtr[u][1] = address(0x74); // 3
        s.ekPtr[u][2] = address(0x86); // 3, base + 2 since 3zh (address[3], mldsa87's third part; owner 2026-11-15)
        s.uaCount[0x75] = 0x76; // 4
        s.uaAt[0x75][7] = u; // 5
        s.reg[u].push(address(0x77)); // 6
        s.pqzPopHash[u][5] = bytes32(uint256(0x78)); // 7
        s.pqzPop[u][5].push(address(0x79)); // 8
        s.pqzKeySig[u][5].push(address(0x7a)); // 9
        s.kem[u][5].push(address(0x7b)); // 10
        s.kemMax[u] = 0x7c; // 11
        s.kemCommit[u].kemPkHash = bytes32(uint256(0x7d)); // 12
        s.retiredRegPqzKey[u] = address(0x7e); // 13 (retired by R2, a placeholder)
        s.retiredRegPqzPopHash[u] = bytes32(uint256(0x7f)); // 14 (retired by R2, a placeholder)
        s.accepted[u] = 0x80; // 15
        s.memberSigHash[u][3] = bytes32(uint256(0x81)); // 16
        s.pqzVersions[u] = UAStore.PqzVersions(0x82, 0x83, true); // 17
        s.pqzKeyUsed[u][bytes32(uint256(0x84))] = true; // 18
        s.popSlots[u] = 0x85; // 19 (CTR-UA-0033 Change 2026-11-08, plan T66a)
        address sc = address(0x5C09E); // the three-key model's scoped records (K3-0003), keyed (ua, scope, version)
        s.scopedKey[u][sc][5] = UAStore.PqzKey(address(0x86), true, false); // 20
        s.scopedPopHash[u][sc][5] = bytes32(uint256(0x87)); // 21
        s.scopedPop[u][sc][5].push(address(0x88)); // 22
        s.scopedOpenKem[u][sc][5] = address(0x89); // 23
        s.scopedVersions[u][sc] = UAStore.PqzVersions(0x8a, 0x8b, true); // 24
        s.scopedCount[sc] = 0x8c; // 25
        s.scopedAt[sc][7] = u; // 26
        s.payKem[u][2][5].push(address(0x8d)); // 27 (ZAP-0054, Task 25a: 27-29 appended)
        s.payKemHash[u][2][5] = bytes32(uint256(0x8e)); // 28
        s.payKemList[u][1].push(0x8f); // 29
        UAStore.PayReq storage q = s.payReq[u][2][address(0x70cE)].push(); // 30 (Task 25b), keyed (ua, family, token)
        (q.kemVersion, q.k, q.sig) = (0x90, 0x91, address(0x92));
        (q.aK[0], q.aK[1]) = (bytes32(uint256(0x93)), bytes32(uint256(0x94)));
        q.kemPkHash = bytes32(uint256(0x95)); // Task 25d: word 3 of the element (stride 3 -> 4)
        s.payReq[u][2][address(0x70cE)].push().kemVersion = 0x96; // element 1 at word 4
        s.pqzRotations.push(bytes32(uint256(0x97))); // 31 (CTR-UA-0078)
        s.scopedRotations[sc].push(bytes32(uint256(0x98))); // 32
    }
}

/// The active pin of the registry's storage (spec 2026-11-06-pqz-key-versions §2.3, Codex: `UARegistrySplit.t.sol`, which
/// `UAStore`'s comment named, lives under `legacy/` and is no gate). Every slot number of `UAStore.Layout`, the nested
/// PQZ mappings keyed `(ua, version)` (2, 7, 8, 9), the retired placeholders 13 and 14 (R2), `PqzVersions` (17: `latest`
/// in bytes 0–7, `current` 8–15, `listed` byte 16), `pqzKeyUsed` (18) and `popSlots` (19, plan T66a: slots 0–18 unmoved, 19 appended);
/// the three-key model's scoped PQZ key records 20–26 (spec 2026-11-13-pqz-three-keys K3-0003: slots 0–19 unmoved, 20–26 appended);
/// the payment KEM record 27–29 (ZAP-0054 / PQP-0080, plan 2026-12-05-pqz-anonymity-l2 Task 25a: slots 0–26 unmoved, 27–29 appended);
/// the published payment requests 30 (Task 25b: slots 0–29 unmoved, 30 appended; Task 25d: the element's `kemPkHash` appended
/// as its word 3, stride 3 → 4, words 0–2 unmoved);
/// the PQZ rotation lists 31 and 32 (CTR-UA-0078: slots 0–30 unmoved, 31–32 appended).
/// Moves only old → new in a commit.
contract UAStoreLayoutTest is Test {
    using stdJson for string;

    bytes32 internal constant U = 0xcafe00000000000000000000000000000000000000000000000000000000a11a;

    function _m(bytes32 k, uint256 slot) internal pure returns (bytes32) {
        return keccak256(abi.encode(k, slot));
    }

    function _mm(bytes32 k1, uint256 k2, uint256 slot) internal pure returns (bytes32) {
        return keccak256(abi.encode(k2, _m(k1, slot)));
    }

    function _mm2(bytes32 k1, bytes32 k2, uint256 slot) internal pure returns (bytes32) {
        return keccak256(abi.encode(k2, _m(k1, slot)));
    }

    function _at(address a, bytes32 s) internal view returns (uint256) {
        return uint256(vm.load(a, s));
    }

    function test_UAStoreLayout() public {
        UAStoreProbe p = new UAStoreProbe();
        p.poke(U);
        address a = address(p);
        assertEq(uint16(_at(a, _m(U, 0))), 0x71, "0 records");
        assertEq(_at(a, _m(U, 1)), 0x72, "1 keyOwner");
        assertEq(_at(a, _mm(U, 5, 2)), uint256(0x73) | 1 << 160 | 1 << 168, "2 pqzKey[ua][version]: ptr, proven, added");
        assertEq(_at(a, bytes32(uint256(_m(U, 3)) + 1)), 0x74, "3 ekPtr");
        assertEq(
            _at(a, bytes32(uint256(_m(U, 3)) + 2)), 0x86, "3 ekPtr[u][2] (3zh: address[3], base + 0 and + 1 unmoved)"
        );
        assertEq(_at(a, keccak256(abi.encode(uint256(0x75), uint256(4)))), 0x76, "4 uaCount");
        assertEq(
            _at(a, keccak256(abi.encode(uint256(7), keccak256(abi.encode(uint256(0x75), uint256(5)))))),
            uint256(U),
            "5 uaAt"
        );
        assertEq(_at(a, _m(U, 6)), 1, "6 reg (length)");
        assertEq(_at(a, _mm(U, 5, 7)), 0x78, "7 pqzPopHash[ua][version]");
        assertEq(_at(a, _mm(U, 5, 8)), 1, "8 pqzPop[ua][version] (length)");
        assertEq(_at(a, keccak256(abi.encode(_mm(U, 5, 8)))), 0x79, "8 pqzPop[ua][version][0]");
        assertEq(_at(a, _mm(U, 5, 9)), 1, "9 pqzKeySig[ua][version] (length)");
        assertEq(_at(a, _mm(U, 5, 10)), 1, "10 kem[ua][version] (length)");
        assertEq(_at(a, _m(U, 11)), 0x7c, "11 kemMax");
        assertEq(_at(a, _m(U, 12)), 0x7d, "12 kemCommit");
        assertEq(_at(a, _m(U, 13)), 0x7e, "13 retired");
        assertEq(_at(a, _m(U, 14)), 0x7f, "14 retired");
        assertEq(_at(a, _m(U, 15)), 0x80, "15 accepted");
        assertEq(_at(a, _mm(U, 3, 16)), 0x81, "16 memberSigHash");
        assertEq(
            _at(a, _m(U, 17)), uint256(0x82) | uint256(0x83) << 64 | 1 << 128, "17 pqzVersions: latest, current, listed"
        );
        assertEq(_at(a, keccak256(abi.encode(uint256(0x84), _m(U, 18)))), 1, "18 pqzKeyUsed[ua][pqzKeyHash]");
        assertEq(_at(a, _m(U, 19)), 0x85, "19 popSlots");
        bytes32 sc = bytes32(uint256(0x5C09E));
        assertEq(
            _at(a, keccak256(abi.encode(uint256(5), _mm2(U, sc, 20)))),
            uint256(0x86) | 1 << 160,
            "20 scopedKey[ua][scope][version]"
        );
        assertEq(_at(a, keccak256(abi.encode(uint256(5), _mm2(U, sc, 21)))), 0x87, "21 scopedPopHash");
        assertEq(_at(a, keccak256(abi.encode(uint256(5), _mm2(U, sc, 22)))), 1, "22 scopedPop (length)");
        assertEq(_at(a, keccak256(abi.encode(uint256(5), _mm2(U, sc, 23)))), 0x89, "23 scopedOpenKem");
        assertEq(_at(a, _mm2(U, sc, 24)), uint256(0x8a) | uint256(0x8b) << 64 | 1 << 128, "24 scopedVersions");
        assertEq(_at(a, _m(sc, 25)), 0x8c, "25 scopedCount");
        assertEq(_at(a, keccak256(abi.encode(uint256(7), _m(sc, 26)))), uint256(U), "26 scopedAt");
        // ZAP-0054 (CLI-SDK-0010: a payer reads these words): keyed (ua, uint8 family, uint64 version)
        bytes32 pk27 = keccak256(abi.encode(uint256(5), _mm(U, 2, 27)));
        assertEq(_at(a, pk27), 1, "27 payKem[ua][family][version] (length)");
        assertEq(_at(a, keccak256(abi.encode(pk27))), 0x8d, "27 payKem[ua][family][version][0]");
        assertEq(_at(a, keccak256(abi.encode(uint256(5), _mm(U, 2, 28)))), 0x8e, "28 payKemHash");
        assertEq(_at(a, _mm(U, 1, 29)), 1, "29 payKemList[ua][family] (length)");
        assertEq(_at(a, keccak256(abi.encode(_mm(U, 1, 29)))), 0x8f, "29 payKemList[ua][family][0]");
        // Task 25b: keyed (ua, uint8 family, address token), an array of {kemVersion ‖ k ‖ sig} (one word) and aK (two)
        bytes32 rq = keccak256(abi.encode(address(0x70cE), _mm(U, 2, 30)));
        assertEq(_at(a, rq), 2, "30 payReq[ua][family][token] (length)");
        bytes32 e = keccak256(abi.encode(rq));
        assertEq(_at(a, e), uint256(0x90) | uint256(0x91) << 64 | uint256(0x92) << 96, "30 kemVersion | k | sig");
        assertEq(_at(a, bytes32(uint256(e) + 1)), 0x93, "30 aK[0]");
        assertEq(_at(a, bytes32(uint256(e) + 2)), 0x94, "30 aK[1]");
        assertEq(_at(a, bytes32(uint256(e) + 3)), 0x95, "30 kemPkHash (Task 25d)");
        assertEq(_at(a, bytes32(uint256(e) + 4)), 0x96, "30 element 1: stride 4 (Task 25d)");
        assertEq(_at(a, bytes32(uint256(31))), 1, "31 pqzRotations (length)");
        assertEq(_at(a, keccak256(abi.encode(uint256(31)))), 0x97, "31 pqzRotations[0]");
        assertEq(_at(a, _m(sc, 32)), 1, "32 scopedRotations[scope] (length)");
        assertEq(_at(a, keccak256(abi.encode(_m(sc, 32)))), 0x98, "32 scopedRotations[scope][0]");
    }

    /// The registry keeps `UAStore.Layout` at slot 0 (its only state variable): the probe's slots are the registry's.
    function test_UAStoreLayoutAtSlot0() public view {
        string memory art =
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/UARegistry.sol/UARegistry.json"));
        assertEq(art.readString(".storageLayout.storage[0].label"), "_s");
        assertEq(art.readString(".storageLayout.storage[0].slot"), "0");
        assertFalse(vm.keyExistsJson(art, ".storageLayout.storage[1]"));
    }

    /// F-12: one part count for the registry's read and the verifier's (`PqUA.mldsaParts`: 1 / 2 / 3 for 0x0130 / 0x0131 / 0x0134,
    /// 0 for every other kind).
    function test_expandedPartsAgreeWithPqUA() public {
        UAStorePartsProbe p = new UAStorePartsProbe();
        for (uint16 k = 0x0100; k < 0x0200; ++k) {
            assertEq(p.parts(k, bytes32(uint256(k))), PqUA.mldsaParts(k), vm.toString(uint256(k)));
        }
        assertEq(PqUA.mldsaParts(0x0130) + PqUA.mldsaParts(0x0131) + PqUA.mldsaParts(0x0134), 6);
    }
}
