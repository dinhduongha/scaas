// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../PqzSet.sol";
import {IPqzToken} from "../IPqzToken.sol";

/// @notice A digest of the PQZ pool's hash (PQP-0006): two field elements, each below the field's modulus. The router signs and
///         forwards it as an array member of `poolExclude`'s `path` (CTR-GOV-0034): EIP-712 `PqzPoolDigest(uint256 w0,uint256 w1)`.
///         PQP-0109's structs, their typehashes and `ctx` follow (Task 8). **UNAUDITED.**
struct PqzPoolDigest {
    uint256 w0;
    uint256 w1;
}

/// a digest lane or hash input word `>= q` (PQP-0008: one value, one encoding)
error PoolNotCanonical();
/// a set without the pool hash (`PqzSet.HAS_POOL` false; review X-9)
error PoolUnsupportedSet();

/// @notice The pool hash's ABI (PQP-0010, PQP-0011): `PqzPoolHashMds` and `PqzPoolHashP2` answer it (`pure` external library
///         functions, called by `STATICCALL`; their selectors are this interface's, `test_hashIface_selectors`). Token code
///         reaches the hash through it at the address module `O` supplies (`PqzPoolLayer._poolHash`), so no source the faces
///         import names a hash library (controller call T11-1: the release build's via-IR unit holds no permutation).
///         A word `>= q`: `compress` reverts the permutation's `NonCanonical()`, `sponge` `PoolNotCanonical()` (F-1).
interface IPqzPoolHash {
    function compress(uint256[8] memory l, uint256[8] memory r) external pure returns (uint256[8] memory);

    function sponge(uint8 tag, uint256[6] memory dom, uint256[] memory m) external pure returns (uint256[8] memory);
}

// PQP-0005: the sink, a reserved id no UA equals (no known preimage), the `toUA` of a step-1 transfer
bytes32 constant POOL_SINK = keccak256("scaas.pqz.pool.sink.v1");

/// @notice PQP-0008's packing of a digest's 8 field words: `w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`, `w1` the same
///         for `e4 … e7`; every lane `< PqzSet.Q`, else `PoolNotCanonical()`. **UNAUDITED.**
library PqzPoolDigestLib {
    function pack(uint256[8] memory e) internal pure returns (PqzPoolDigest memory d) {
        for (uint256 i; i < 8; ++i) {
            if (e[i] >= PqzSet.Q) revert PoolNotCanonical();
        }
        d.w0 = e[0] << 192 | e[1] << 128 | e[2] << 64 | e[3];
        d.w1 = e[4] << 192 | e[5] << 128 | e[6] << 64 | e[7];
    }

    function unpack(PqzPoolDigest memory d) internal pure returns (uint256[8] memory e) {
        for (uint256 i; i < 4; ++i) {
            uint256 s = 192 - 64 * i;
            e[i] = uint64(d.w0 >> s);
            e[i + 4] = uint64(d.w1 >> s);
        }
        for (uint256 i; i < 8; ++i) {
            if (e[i] >= PqzSet.Q) revert PoolNotCanonical();
        }
    }

    /// the nullifier set's key: `keccak256(abi.encode(nf))`
    function nfKey(PqzPoolDigest memory nf) internal pure returns (bytes32) {
        return keccak256(abi.encode(nf));
    }
}

/// @notice PQP-0109's `D`: a note's delivery (PQP-0081). Every `bytes` member enters `ctx` as `keccak256` of its content.
struct PqzPoolDelivery {
    uint8 kemScheme;
    bytes kemCt;
    bytes sealedNote;
    bytes creatorMemo;
}

/// PQP-0024: the public deposit, signed by the depositor (`poolAuth`)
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

/// PQP-0030: the ragequit, `ctx` of op 12, nested in `PqzPoolRagequitAuth`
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

/// PQP-0030: signed by the depositor (`poolAuth`) after the proof
struct PqzPoolRagequitAuth {
    PqzPoolRagequit op;
    bytes32 proofHash;
}

/// PQP-0038: signed by the ASP (`auth`)
struct PqzPoolAspRoot {
    bytes32 chainUid;
    address token;
    PqzPoolDigest root;
    uint256 batch;
    uint256 nonce;
    uint64 validUntilBlock;
}

/// PQP-0021: step 2, `ctx` only
struct PqzPoolNoteIn {
    bytes32 chainUid;
    address token;
    uint64 depositNo;
    PqzPoolDigest leaf;
    uint64 validUntilBlock;
}

/// PQP-0026: the public withdraw, `ctx` only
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

/// PQP-0027: the merged hidden withdraw, `ctx` only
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

/// PQP-0027: a hidden payout's ciphertext in the wire form, the token's stored form (every coefficient in `PACK_BITS`
/// bits, big-endian, coefficient 0 first; `u` `N·PACK_BITS/8` bytes, a `v` `2·PACK_BITS`); `vAuditor` present iff
/// `auditorMode ≠ NONE` (PQP-0035); the openings present iff the token is an opening token (CTR-PQZ-0040). Not in any
/// typehash: `ctx` binds `openingsHash`.
struct PqzPoolOutput {
    bytes u;
    bytes vRecipient;
    bytes vAuditor;
    IPqzToken.PqzOpening openingTo;
    IPqzToken.PqzOpening openingAuditor;
}

/// PQP-0028: step A of the two-step hidden withdraw, `ctx` only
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

/// PQP-0028: step B, `ctx` only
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

/// PPX-0041: the taxed step B, `ctx` only: the parties, the class and the term words the payer proved against. The payee is the
/// step-A record's recipient, no argument.
struct PqzPoolPayWithTax {
    bytes32 chainUid;
    address token;
    PqzPoolDigest nullifier;
    bytes16 salt;
    bytes32 taxAccount;
    bytes32 feePayee; // 0 without a fee leg, as `feeKeyVersion`, `feeRateLo` and `feeFloor`
    uint64 payeeKeyVersion;
    uint64 taxKeyVersion;
    uint64 feeKeyVersion;
    uint8 taxClass;
    uint32 taxRateLo;
    uint64 taxFloor;
    uint32 taxRateHi;
    uint64 taxCap;
    uint64 minAmt;
    uint32 feeRateLo;
    uint64 feeFloor;
    bytes32 payId;
    bytes32 openingsHash; // keccak256(abi.encode(the five openings in the output's order)), 0 without the opening
    address relayer;
    bytes32 feeRecipient; // of the record's public `feeB`
    uint64 validUntilBlock;
}

/// PPX-0041: the taxed step B's output, every ciphertext in PQP-0027's wire form; a field its form does not use is empty or 0
struct PqzPoolTaxOutput {
    bytes uPay;
    bytes vNet;
    bytes vTax;
    bytes vNetAuditor;
    bytes vTaxAuditor;
    bytes vFee;
    bytes vFeeAuditor;
    bytes uFee; // only where the fee leg is a randomness group of its own
    IPqzToken.PqzOpening openingPayee;
    IPqzToken.PqzOpening openingTax;
    IPqzToken.PqzOpening openingAuditor;
    IPqzToken.PqzOpening openingFee;
    IPqzToken.PqzOpening openingFeeAuditor;
    bytes envPayee; // a token without the opening
    uint64 envPayeeKemVersion;
    bytes envTax;
    uint64 envTaxKemVersion;
    bytes sealedRef; // an opening token
}

/// PQP-0029: the auditor link, `ctx` only
struct PqzPoolLinkOpen {
    bytes32 chainUid;
    address token;
    PqzPoolDigest nullifier;
    bytes32 linkHash;
    address relayer;
    bytes32 feeRecipient;
    uint64 validUntilBlock;
}

/// PQP-0029: the auditor link ciphertext `(u_l, v_l)` in PQP-0027's wire form (the token's stored form); `linkHash` its
/// `keccak256(abi.encode(link))`
struct PqzPoolLink {
    bytes u;
    bytes v;
}

/// PQP-0042's views of PQP-0009's records, field by field as stored (Task 21); all zero where no record is
/// the deposit record of `depositNo`
struct PqzPoolDepositRecord {
    bytes32 depositor;
    bytes32 entryRef;
    PqzPoolDigest commitment;
    bytes16 salt;
    uint64 sendCounter;
    uint64 keyVersion;
    uint64 denomination;
    uint32 leafIndex;
    uint8 source;
    uint8 status;
    bool excluded;
    bytes32 excludeRef; // the reference of its exclusion (PFS-0023), 0 for none
    bytes32 proofHash; // hidden: of step 2's proof (CTR-PQZ-0083), 0 before it
}

/// the nullifier record of `keccak256(abi.encode(nf))`
struct PqzPoolNullifierRecord {
    address outBlob;
    uint32 auditorEpoch;
    uint64 w;
    bytes16 salt;
    uint64 fee;
    uint32 changeIndex;
    uint8 kind;
    uint64[2] vMemo;
    bytes32 recipient;
    bytes32 feeRecipient;
    bytes32 proofHash; // of the spend's proof, a step A's and not its step B's (CTR-PQZ-0083)
}

/// the step-A record of `keccak256(abi.encode(nf))`
struct PqzPoolStepARecord {
    PqzPoolDigest cw;
    bytes32 recipient;
    bytes8 wMemo;
    uint64 feeB;
    uint32 auditorEpoch;
    bool consumed;
    bytes32 proofHash; // of the proof that consumed it, step B's or the taxed payment's (CTR-PQZ-0083), 0 before it
}

/// the auditor link record of `keccak256(abi.encode(nf))`
struct PqzPoolLinkRecord {
    PqzPoolDigest linkCommit;
    address blob;
    uint64 feeL;
    uint32 auditorEpoch;
    bool linked;
    uint64 keyVersion;
    bytes32 proofHash; // of the link's proof (PFS-0031, CTR-PQZ-0083)
    uint32 pqzVerifierEpoch; // of its verdict on an `OFFCHAIN` token, else 0
}

/// a delivery record and its bytes as stored (PQP-0081, read back from its SSTORE2 pointer)
struct PqzPoolDeliveryRecord {
    uint32 leafIndex;
    uint64 depositNo;
    PqzPoolDelivery delivery;
}

/// a spend log position: its full key, its event (1 withdraw, 2 ragequit, 3 step A, 4 link landed, 5 step B landed, 6 taxed step B
/// landed; with a second auditor 7 step A, 8 step B landed, 9 merged hidden withdraw, 10 taxed step B landed) and the records under the
/// key as of the block read
struct PqzPoolSpendRecord {
    bytes32 key;
    uint8 spendEvent;
    PqzPoolNullifierRecord nullifier;
    PqzPoolStepARecord stepA;
    PqzPoolLinkRecord link;
}

/// @notice PQP-0109's typehashes and the context word `ctx` of each pool struct (§6): its EIP-712 `hashStruct`, every
///         `bytes` member hashed by the token, a struct member by its own `hashStruct`, every digest member canonical
///         first (PQP-0008, `PoolNotCanonical()`). **UNAUDITED.**
library PqzPoolTyped {
    /// the pool's signing purpose (`poolAuth`, the ASP's `auth`): the registry binds a signature to it
    bytes32 internal constant PURPOSE_PQZ_POOL = keccak256("scaas.ua.purpose.pqz-pool.v1");

    string internal constant D = "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)";
    string internal constant G = "PqzPoolDigest(uint256 w0,uint256 w1)";
    string internal constant R =
        "PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)";

    bytes32 internal constant DIGEST_TYPEHASH = keccak256(bytes(G));
    bytes32 internal constant DELIVERY_TYPEHASH = keccak256(bytes(D));
    /// step 1's twin envelope (PQP-0020), op 1's strings around the pool's two members; its hash is the entry's (Task 10)
    bytes32 internal constant DEPOSIT_HIDDEN_TYPEHASH = keccak256(
        abi.encodePacked(
            "UAPqzPoolDepositHidden(bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)",
            "PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)",
            D,
            G,
            "PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)"
        )
    );
    bytes32 internal constant PUBLIC_DEPOSIT_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolPublicDeposit(bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock)",
            D,
            G
        )
    );
    bytes32 internal constant RAGEQUIT_TYPEHASH = keccak256(abi.encodePacked(R, G));
    bytes32 internal constant RAGEQUIT_AUTH_TYPEHASH =
        keccak256(abi.encodePacked("PqzPoolRagequitAuth(PqzPoolRagequit op,bytes32 proofHash)", G, R));
    bytes32 internal constant ASP_ROOT_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolAspRoot(bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock)",
            G
        )
    );
    bytes32 internal constant NOTE_IN_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolNoteIn(bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock)",
            G
        )
    );
    bytes32 internal constant WITHDRAW_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolWithdraw(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)",
            D,
            G
        )
    );
    bytes32 internal constant WITHDRAW_HIDDEN_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolWithdrawHidden(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock)",
            D,
            G
        )
    );
    bytes32 internal constant WITHDRAW_STEP_A_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolWithdrawStepA(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)",
            D,
            G
        )
    );
    bytes32 internal constant WITHDRAW_STEP_B_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolWithdrawStepB(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
            G
        )
    );
    /// PPX-0041; pinned by `PqzPoolTax.t.sol` and the `typed.json` rows
    bytes32 internal constant PAY_WITH_TAX_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolPayWithTax(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
            G
        )
    );
    bytes32 internal constant LINK_OPEN_TYPEHASH = keccak256(
        abi.encodePacked(
            "PqzPoolLinkOpen(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
            G
        )
    );

    /// PQP-0008: every lane of both words `< q`, else `PoolNotCanonical()`
    function canonical(PqzPoolDigest memory d) internal pure {
        uint256 q = PqzSet.Q;
        for (uint256 s; s < 256; s += 64) {
            if (uint64(d.w0 >> s) >= q || uint64(d.w1 >> s) >= q) revert PoolNotCanonical();
        }
    }

    function hashDigest(PqzPoolDigest memory d) internal pure returns (bytes32) {
        canonical(d);
        return keccak256(abi.encode(DIGEST_TYPEHASH, d.w0, d.w1));
    }

    function hashDelivery(PqzPoolDelivery memory d) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                DELIVERY_TYPEHASH, d.kemScheme, keccak256(d.kemCt), keccak256(d.sealedNote), keccak256(d.creatorMemo)
            )
        );
    }

    function ctxOfPublicDeposit(PqzPoolPublicDeposit memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    PUBLIC_DEPOSIT_TYPEHASH,
                    s.chainUid,
                    s.token,
                    s.depositor,
                    s.denomination,
                    s.passed,
                    hashDigest(s.precommitment)
                ),
                abi.encode(s.salt, hashDelivery(s.delivery), s.batch, s.nonce, s.validUntilBlock)
            )
        );
    }

    function ctxOfRagequit(PqzPoolRagequit memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    RAGEQUIT_TYPEHASH,
                    s.chainUid,
                    s.token,
                    s.depositor,
                    s.depositNo,
                    s.leafIndex,
                    hashDigest(s.nullifier)
                ),
                abi.encode(s.payout, s.amount, s.keyVersion, s.salt, s.openingsHash, s.validUntilBlock)
            )
        );
    }

    function ctxOfRagequitAuth(PqzPoolRagequitAuth memory s) internal pure returns (bytes32) {
        return keccak256(abi.encode(RAGEQUIT_AUTH_TYPEHASH, ctxOfRagequit(s.op), s.proofHash));
    }

    function ctxOfAspRoot(PqzPoolAspRoot memory s) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(ASP_ROOT_TYPEHASH, s.chainUid, s.token, hashDigest(s.root), s.batch, s.nonce, s.validUntilBlock)
        );
    }

    function ctxOfNoteIn(PqzPoolNoteIn memory s) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, s.depositNo, hashDigest(s.leaf), s.validUntilBlock)
        );
    }

    function ctxOfWithdraw(PqzPoolWithdraw memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_TYPEHASH,
                    s.chainUid,
                    s.token,
                    hashDigest(s.root),
                    hashDigest(s.aspRoot),
                    hashDigest(s.nullifier),
                    hashDigest(s.changeLeaf),
                    hashDigest(s.vMemo)
                ),
                abi.encode(s.salt, s.recipient, s.amount, s.relayer, s.fee, s.feeRecipient),
                abi.encode(hashDelivery(s.delivery), hashDigest(s.linkCommit), s.feeL, s.validUntilBlock)
            )
        );
    }

    function ctxOfWithdrawHidden(PqzPoolWithdrawHidden memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_HIDDEN_TYPEHASH,
                    s.chainUid,
                    s.token,
                    hashDigest(s.root),
                    hashDigest(s.nullifier),
                    hashDigest(s.changeLeaf),
                    hashDigest(s.vMemo)
                ),
                abi.encode(s.salt, s.recipient, s.recipientKeyVersion, s.relayer, s.fee, s.feeRecipient),
                abi.encode(s.openingsHash, hashDelivery(s.delivery), s.validUntilBlock)
            )
        );
    }

    function ctxOfWithdrawStepA(PqzPoolWithdrawStepA memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_STEP_A_TYPEHASH,
                    s.chainUid,
                    s.token,
                    hashDigest(s.root),
                    hashDigest(s.aspRoot),
                    hashDigest(s.nullifier),
                    hashDigest(s.changeLeaf),
                    hashDigest(s.vMemo)
                ),
                abi.encode(s.salt, s.recipient, hashDigest(s.cw), s.wMemo, s.relayer, s.fee, s.feeRecipient),
                abi.encode(s.feeB, hashDelivery(s.delivery), hashDigest(s.linkCommit), s.feeL, s.validUntilBlock)
            )
        );
    }

    function ctxOfWithdrawStepB(PqzPoolWithdrawStepB memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_STEP_B_TYPEHASH, s.chainUid, s.token, hashDigest(s.nullifier), s.recipientKeyVersion
                ),
                abi.encode(s.openingsHash, s.relayer, s.feeRecipient, s.validUntilBlock)
            )
        );
    }

    function ctxOfPayWithTax(PqzPoolPayWithTax memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(PAY_WITH_TAX_TYPEHASH, s.chainUid, s.token, hashDigest(s.nullifier), s.salt),
                abi.encode(s.taxAccount, s.feePayee, s.payeeKeyVersion, s.taxKeyVersion, s.feeKeyVersion, s.taxClass),
                abi.encode(s.taxRateLo, s.taxFloor, s.taxRateHi, s.taxCap, s.minAmt, s.feeRateLo, s.feeFloor),
                abi.encode(s.payId, s.openingsHash, s.relayer, s.feeRecipient, s.validUntilBlock)
            )
        );
    }

    function ctxOfLinkOpen(PqzPoolLinkOpen memory s) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                LINK_OPEN_TYPEHASH,
                s.chainUid,
                s.token,
                hashDigest(s.nullifier),
                s.linkHash,
                s.relayer,
                s.feeRecipient,
                s.validUntilBlock
            )
        );
    }
}
