// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @notice A digest of the PQZ pool's hash (PQP-0006): two field elements, each below the field's modulus. The router signs and
///         forwards it as an array member of `poolExclude`'s `path` (CTR-GOV-0034): EIP-712 `PqzPoolDigest(uint256 w0,uint256 w1)`.
///         The pool's other structs join this file with the pool's contract layer. **UNAUDITED.**
struct PqzPoolDigest {
    uint256 w0;
    uint256 w1;
}
import {IPqzToken} from "../IPqzToken.sol";

// ---- SIZE SKETCH ONLY (Task 1, never merged): the structs of §6 and the records of PQP-0009, as the spec states them.


struct PqzPoolDelivery {
    uint8 kemScheme;
    bytes kemCt;
    bytes sealedNote;
    bytes creatorMemo;
}

struct PqzPoolNoteIn {
    bytes32 chainUid;
    address token;
    uint64 depositNo;
    PqzPoolDigest leaf;
    uint64 validUntilBlock;
}

struct PqzPoolPublicDeposit {
    bytes32 chainUid;
    address token;
    bytes32 depositor;
    uint64 denomination;
    uint8 passed;
    PqzPoolDigest precommitment;
    bytes16 salt;
    PqzPoolDelivery delivery;
    uint256 batch;
    uint256 nonce;
    uint64 validUntilBlock;
}

struct PqzPoolWithdraw {
    bytes32 chainUid;
    address token;
    PqzPoolDigest root;
    PqzPoolDigest aspRoot;
    PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf;
    PqzPoolDigest vMemo;
    bytes16 salt;
    bytes32 recipient;
    uint64 amount;
    address relayer;
    uint64 fee;
    bytes32 feeRecipient;
    PqzPoolDelivery delivery;
    PqzPoolDigest linkCommit;
    uint64 feeL;
    uint64 validUntilBlock;
}

struct PqzPoolWithdrawHidden {
    bytes32 chainUid;
    address token;
    PqzPoolDigest root;
    PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf;
    PqzPoolDigest vMemo;
    bytes16 salt;
    bytes32 recipient;
    uint64 recipientKeyVersion;
    address relayer;
    uint64 fee;
    bytes32 feeRecipient;
    bytes32 openingsHash;
    PqzPoolDelivery delivery;
    uint64 validUntilBlock;
}

struct PqzPoolOutput {
    bytes u;
    bytes vRecipient;
    bytes vAuditor;
    IPqzToken.PqzOpening openingTo;
    IPqzToken.PqzOpening openingAuditor;
}

struct PqzPoolWithdrawStepA {
    bytes32 chainUid;
    address token;
    PqzPoolDigest root;
    PqzPoolDigest aspRoot;
    PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf;
    PqzPoolDigest vMemo;
    bytes16 salt;
    bytes32 recipient;
    PqzPoolDigest cw;
    bytes8 wMemo;
    address relayer;
    uint64 fee;
    bytes32 feeRecipient;
    uint64 feeB;
    PqzPoolDelivery delivery;
    PqzPoolDigest linkCommit;
    uint64 feeL;
    uint64 validUntilBlock;
}

struct PqzPoolWithdrawStepB {
    bytes32 chainUid;
    address token;
    PqzPoolDigest nullifier;
    uint64 recipientKeyVersion;
    bytes32 openingsHash;
    address relayer;
    bytes32 feeRecipient;
    uint64 validUntilBlock;
}

struct PqzPoolLinkOpen {
    bytes32 chainUid;
    address token;
    PqzPoolDigest nullifier;
    bytes32 linkHash;
    address relayer;
    bytes32 feeRecipient;
    uint64 validUntilBlock;
}

struct PqzPoolLink {
    bytes u;
    bytes v;
}

struct PqzPoolRagequit {
    bytes32 chainUid;
    address token;
    bytes32 depositor;
    uint64 depositNo;
    uint32 leafIndex;
    PqzPoolDigest nullifier;
    uint8 payout;
    uint64 amount;
    uint64 keyVersion;
    bytes16 salt;
    bytes32 openingsHash;
    uint64 validUntilBlock;
}

struct PqzPoolAspRoot {
    bytes32 chainUid;
    address token;
    PqzPoolDigest root;
    uint256 batch;
    uint256 nonce;
    uint64 validUntilBlock;
}

struct PqzPoolDepositRecord {
    bytes32 depositor;
    bytes32 entryRef;
    bytes16 salt;
    uint64 sendCounter;
    uint64 keyVersion;
    PqzPoolDigest commitment;
    uint32 leafIndex;
    uint8 source;
    uint8 status;
    uint64 denomination;
    bool excluded;
}

struct PqzPoolNullifierRecord {
    uint8 kind;
    uint32 changeIndex;
    uint64 w;
    uint64 fee;
    bytes16 salt;
    address outBlob;
    uint32 auditorEpoch;
    PqzPoolDigest vMemo;
    bytes32 recipient;
    bytes32 feeRecipient;
}

struct PqzPoolStepARecord {
    PqzPoolDigest cw;
    bytes32 recipient;
    bytes8 wMemo;
    uint64 feeB;
    uint32 auditorEpoch;
    bool consumed;
}

struct PqzPoolLinkRecord {
    PqzPoolDigest linkCommit;
    uint64 feeL;
    uint32 auditorEpoch;
    bool linked;
    address blob;
    uint64 auditorKeyVersion;
}

struct PqzPoolDeliveryRecord {
    uint32 leafIndex;
    uint64 depositNo;
    address pointer;
}

struct PqzPoolSpend {
    bytes32 key;
    uint8 kind;
    PqzPoolNullifierRecord nullifier;
    PqzPoolStepARecord stepA;
    PqzPoolLinkRecord link;
}
