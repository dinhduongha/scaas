// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";
import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {PqzPoolDigest} from "./PqzPoolTypes.sol";
import {PqzPoolPermMds} from "./PqzPoolPermMds.sol";
import {PqzPoolPermP2} from "./PqzPoolPermP2.sol";

/// @notice The PQZ pool's state (PQP-0004, PQP-0009): one ERC-7201 namespace `scaas.pqz.pool` in the token, its layout
///         pinned (`test/v2/layout/namespaces.json`, key `pqzPool`). Appended only: a field is never moved or removed.
///         **UNAUDITED.**
library PqzPoolStore {
    // keccak256(abi.encode(uint256(keccak256("scaas.pqz.pool")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant SLOT = 0x997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a885100;

    /// a depth-32 append-only tree (PQP-0007): the counters, the frontier (current only at the set bits of
    /// `nextIndex`), the ring of the last 30 roots, every leaf (the note tree; the association frontier keeps none)
    struct Tree {
        uint64 nextIndex; // up to 2^32 (full)
        uint64 reservedLeaves; // the sink credits not yet consumed (the note tree)
        uint64 rootCount;
        PqzPoolDigest[32] frontier;
        PqzPoolDigest[30] roots;
        mapping(uint256 => PqzPoolDigest) leaves;
    }

    /// PQP-0009's deposit record
    struct Deposit {
        bytes32 depositor;
        bytes32 entryRef; // hidden
        PqzPoolDigest commitment; // hidden: c (PQP-0020); public: the precommitment p (PQP-0024)
        bytes16 salt;
        uint64 sendCounter; // hidden: the depositor's at step 1
        uint64 keyVersion; // hidden: the depositor's at step 1
        uint64 denomination; // public
        uint32 leafIndex;
        uint8 source; // 1 hidden, 2 public
        uint8 status; // 1 in the sink, 2 in the tree
        bool excluded;
        bytes32 excludeRef; // the exclusion's reference (PFS-0023)
        bytes32 proofHash; // hidden: of step 2's proof (CTR-PQZ-0083)
    }

    /// PQP-0009's nullifier record, keyed by `keccak256(abi.encode(nf))`
    struct Spend {
        address outBlob; // a hidden payout's op blob, else 0
        uint32 auditorEpoch; // beside outBlob: the epoch of the auditor its auditor copy is encrypted to (0 while outBlob is 0)
        uint64 w; // public, else 0
        bytes16 salt;
        uint64 fee;
        uint32 changeIndex;
        uint8 kind; // 1 withdraw, 2 ragequit, 3 step A; with a second auditor (SAU-0033): 4 step A, 5 merged hidden withdraw
        uint64[2] vMemo; // CREATOR only (PQP-0033)
        bytes32 recipient; // with the link (PQP-0029)
        bytes32 feeRecipient; // with the link
        bytes32 proofHash; // of the withdraw's, ragequit's or step A's proof (CTR-PQZ-0083)
    }

    /// PQP-0009's step A record (the two-step form), keyed by `keccak256(abi.encode(nf))`
    struct StepA {
        PqzPoolDigest cw;
        bytes32 recipient;
        bytes8 wMemo;
        uint64 feeB;
        uint32 auditorEpoch; // the obligation's auditor
        bool consumed;
        bytes32 proofHash; // of the proof that consumed it, step B's or the taxed payment's (CTR-PQZ-0083)
    }

    /// SAU-0033: a step A with a second auditor, the built record's fields and the UA; `entryRef` the payout's, under which
    /// `scaas.pqz` holds its reference, written only for a reference that is not 0
    struct StepASecondAuditor {
        StepA a;
        bytes32 secondAuditorUA;
        bytes32 entryRef;
    }

    /// PQP-0005's sink record of a hidden deposit (one slot): where step 1's `u`, `v_t` sit in its op blob, as a pending slot
    struct SinkCredit {
        address blob;
        uint16 uOff;
        uint16 vOff;
        bool consumed; // set by step 2, once
    }

    /// PQP-0009's delivery record (one slot)
    struct Delivery {
        uint32 leafIndex; // 2^32 - 1 while a hidden deposit is in the sink
        uint64 depositNo; // 2^64 - 1 for a withdraw's change
        address pointer; // SSTORE2 of the record (PQP-0081)
    }

    /// PQP-0009's auditor link record, keyed by `keccak256(abi.encode(nf))`
    struct Link {
        PqzPoolDigest linkCommit;
        address blob; // the link ciphertext's op blob
        uint64 feeL;
        uint32 auditorEpoch; // fixed at the withdraw / step A
        bool linked;
        uint64 keyVersion; // the auditor's key version the blob is encrypted to
        uint32 pqzVerifierEpoch; // PFS-0031, on an `OFFCHAIN` token: the epoch of the link's verdict
        bytes32 proofHash; // of the link's proof (PFS-0031, CTR-PQZ-0083)
    }

    /// the fields a later task needs are appended, never inserted
    struct Layout {
        // the note tree (PQP-0007)
        Tree notes;
        // the records (PQP-0009)
        uint64 depositCount;
        uint64 deliveryCount;
        uint64 assocEpoch;
        uint64 aspSeq;
        mapping(uint256 => Deposit) deposits;
        mapping(bytes32 => uint32[]) depositsOf;
        mapping(bytes32 => Spend) spends;
        mapping(bytes32 => StepA) stepA;
        uint32[] completedDeposit; // the completion log, 8 to a slot
        bytes32[] spendKey; // the spend log
        // 32 to a slot: 1 withdraw, 2 ragequit, 3 step A, 4 link landed, 5 step B landed, 6 taxed step B landed; with a second
        // auditor: 7 step A, 8 step B landed, 9 merged hidden withdraw, 10 taxed step B landed
        uint8[] spendEvent;
        mapping(uint256 => Delivery) deliveries;
        mapping(bytes32 => Link) links;
        // the association tree (CHAIN_DERIVED): a frontier (step 1) or the stored nodes (step 2), keyed by level and index
        Tree assoc;
        mapping(uint256 => mapping(uint256 => PqzPoolDigest)) assocNodes;
        // NAMED_ASP
        PqzPoolDigest[30] aspRoots;
        // the pool constant π (PQP-0006), fixed at creation
        uint64[6] pi;
        // PQP-0001, PQP-0002: the pool field as created and the resolved answer, fixed at `initialize` (Task 6)
        IFactoryToken.PqzPoolConfig config;
        bool on;
        // PQP-0003, PQP-0005: fixed at `initialize` on a pool token (Task 7); all zero on a token without a pool
        address sinkPointer; // the env's `deps[ENV_PQZ_POOL_SINK]`, checked against the expansion
        uint8 withdrawForm; // 1 merged, 2 two-step
        uint8 assocStep; // `CHAIN_DERIVED`: 1 or 2; else 0
        bytes32 psid; // the set's pool id of `hashMatrix`
        // PQP-0005: the sink records, keyed by `depositNo` (Task 10)
        mapping(uint256 => SinkCredit) sinkCredit;
        // SAU-0033: the step-A records made with a second auditor, keyed as `stepA`, which is not written for them
        mapping(bytes32 => StepASecondAuditor) stepASecondAuditor;
    }

    /// PQP-0006's pool constant `π`: six words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖ token(20) ‖ be64(ctr))`,
    /// `ctr` from 0, read as 8-byte big-endian words masked to the bit length of `q − 1`, accepted below `q`
    function poolDom(bytes32 chainUid, address token) internal pure returns (uint256[6] memory d) {
        uint256 q = PqzSet.Q;
        uint256 bits;
        for (uint256 x = q - 1; x != 0; x >>= 1) {
            ++bits;
        }
        uint256 mask = (uint256(1) << bits) - 1;
        uint256 n;
        for (uint64 ctr; n < 6; ++ctr) {
            uint256 h = uint256(keccak256(abi.encodePacked("SCAAS-POOL-DOM-V0", chainUid, token, ctr)));
            for (uint256 i; i < 4 && n < 6; ++i) {
                uint256 v = (h >> (192 - 64 * i)) & mask;
                if (v < q) d[n++] = v;
            }
        }
    }

    /// the empty subtree `z_h`, `h ≤ 32`, of `matrix` (0 Cauchy MDS, 1 Poseidon2): the generated tables of
    /// `PqzPoolPerm*` (no hash library is imported by any source the faces import: a `PqzPoolHash*` via-IR compile does not
    /// fit the release build's memory cap when it joins the faces' unit; the tree reaches the hash by `IPqzPoolHash`)
    function zero(uint8 matrix, uint256 h) internal pure returns (PqzPoolDigest memory d) {
        bytes memory z = matrix == 0 ? PqzPoolPermMds.Z : PqzPoolPermP2.Z;
        require(h <= 32 && z.length == 33 * 64);
        assembly ("memory-safe") {
            let p := add(add(z, 32), mul(h, 64))
            mstore(d, mload(p))
            mstore(add(d, 32), mload(add(p, 32)))
        }
    }

    /// PQP-0005's public seed of the sink key: `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid,
    /// keccak256(bytes(PqzSet.NAME))))`, the set's own name (never `SET_DIGEST`)
    function sinkSeed(bytes32 chainUid) internal pure returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(bytes(PqzSet.NAME))));
    }

    /// `pk_pool`'s `PqzCt.PK` bytes: `PqzSet.N` coefficients, each 8 bytes big-endian, the 8-byte big-endian words of
    /// `keccak256(seed ‖ be64(ctr))`, `ctr` from 0, masked to the bit length of `q − 1` and accepted below `q` (`poolDom`'s
    /// method)
    function sinkKey(bytes32 seed) internal pure returns (bytes memory k) {
        uint256 q = PqzSet.Q;
        uint256 bits;
        for (uint256 x = q - 1; x != 0; x >>= 1) {
            ++bits;
        }
        uint256 mask = (uint256(1) << bits) - 1;
        k = new bytes(8 * PqzSet.N);
        assembly ("memory-safe") {
            let p := add(k, 32)
            let end := add(p, mload(k))
            mstore(0, seed)
            for { let ctr := 0 } lt(p, end) { ctr := add(ctr, 1) } {
                mstore(32, shl(192, ctr))
                let h := keccak256(0, 40)
                for { let s := 192 } and(lt(p, end), lt(s, 256)) { s := sub(s, 64) } {
                    let v := and(shr(s, h), mask)
                    if lt(v, q) {
                        mstore(p, shl(192, v)) // its 24 zero bytes are the next words' or past the end
                        p := add(p, 8)
                    }
                }
            }
        }
    }

    /// PQP-0005's check: `ptr`'s code is exactly SSTORE2's stored form of the sink key of `chainUid` (`0x00 ‖ key`)
    function sinkMatches(bytes32 chainUid, address ptr) internal view returns (bool) {
        return ptr.codehash == keccak256(bytes.concat(hex"00", sinkKey(sinkSeed(chainUid))));
    }

    function layout() internal pure returns (Layout storage l) {
        assembly ("memory-safe") {
            l.slot := SLOT
        }
    }
}
