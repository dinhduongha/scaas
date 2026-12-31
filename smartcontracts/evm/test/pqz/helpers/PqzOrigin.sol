// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDigest} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice PFS-0003 as a payee reads it, from the slot's word alone: the origin of the blob a pending slot names, read from the
///         blob's end, and the payment's reference recomputed from it. UNAUDITED.
library PqzOrigin {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Origin {
        uint8 kind;
        bytes32 a; // kind 1: `fromUA`; kind 2: the nullifier's first word
        uint256 b; // kind 1: the counter before its increment; kind 2: its second word
    }

    function blobAt(IPqzToken t, bytes32 ua, uint64 v, uint256 i) internal view returns (address) {
        return address(uint160(t.pqzPending(ua, v, uint64(i)) >> 96));
    }

    function read(address ptr) internal view returns (Origin memory o) {
        bytes memory c = ptr.code; // STOP ‖ data
        require(uint8(c[c.length - 1]) != 0, "a blob with a reader");
        o.kind = uint8(c[c.length - 2]);
        require(o.kind == 1 || o.kind == 2, "a known kind");
        (uint256 end, uint256 b) = (c.length - 2, 0);
        bytes32 a;
        uint256 len = o.kind == 1 ? 40 : 64;
        assembly ("memory-safe") {
            let p := add(add(c, 32), sub(end, len))
            a := mload(p)
            b := mload(add(p, 32))
        }
        (o.a, o.b) = (a, o.kind == 1 ? b >> 192 : b);
    }

    /// The reference recomputed by the built rule of the origin's kind.
    function refOf(Origin memory o, address t, bytes32 uid) internal view returns (bytes32) {
        return o.kind == 1
            ? keccak256(abi.encode(PqzCore.TAG_ENTRY, block.chainid, uid, t, o.a, o.b))
            : keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", uid, t, o.a, o.b));
    }

    /// CTR-PQZ-0083: the proofs' hashes of a pool payout as a reader finds them from its blob's bytes alone: the nullifier from
    /// the blob's end, then the three keyed views (the spend's, step B's or op 17's, the link's).
    function proofHashes(bytes memory blob, address t) internal view returns (bytes32[3] memory h) {
        require(uint8(blob[blob.length - 1]) != 0 && uint8(blob[blob.length - 2]) == 2, "a pool payout's blob");
        PqzPoolDigest memory nf;
        assembly ("memory-safe") {
            let p := add(blob, sub(mload(blob), 34)) // 32 + length - 2 - 64
            mstore(nf, mload(p))
            mstore(add(nf, 32), mload(add(p, 32)))
        }
        IPqzPool p_ = IPqzPool(t);
        return [p_.poolNullifier(nf).proofHash, p_.poolStepA(nf).proofHash, p_.poolLink(nf).proofHash];
    }

    /// The whole word `entryPtr[ref]`, read raw, is `ptr` and nothing else (field 9 of `scaas.pqz`): every entry but op 16's,
    /// whose word holds its versions too. An entry writes the pointer only, so this fails where a reference is met twice or a
    /// plain payment stores a version.
    function word(address ptr, address t, bytes32 ref) internal view {
        uint256 root = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
        VM.assertEq(
            uint256(VM.load(t, keccak256(abi.encode(ref, root + 9)))), uint160(ptr), "the entry's word is the pointer"
        );
    }

    /// `ptr`'s origin is `(kind, a, b)` and leads to `ref`; where `main`, the entry of `ref` is this very blob.
    function check(address ptr, address t, bytes32 uid, bytes32 ref, uint8 kind, bytes32 a, uint256 b, bool main)
        internal
        view
    {
        Origin memory o = read(ptr);
        VM.assertEq(uint256(o.kind), kind, "the origin's kind");
        VM.assertEq(o.a, a, kind == 1 ? "the sender" : "the nullifier's first word");
        VM.assertEq(o.b, b, kind == 1 ? "the counter before the payment" : "the nullifier's second word");
        VM.assertEq(refOf(o, t, uid), ref, "the reference recomputed");
        if (main) {
            VM.assertEq(
                keccak256(ptr.code), keccak256(bytes.concat(hex"00", IPqzToken(t).pqzEntryBlob(ref))), "its blob"
            );
        }
    }
}
