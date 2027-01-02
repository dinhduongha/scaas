// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The contract surface the verifier reads, in its ABI form (`IPqzToken.sol`, `IPqzTaxedPayment.sol`, `IUARegistry.sol`):
//! the operation's named argument structs (the request's `op.args`, decoded with unknown fields refused), the token's
//! statement views and verifier configuration, the registry's PQZ key records and digests, and the signed `PqzVerdict`
//! (3f spec §5.1).

use std::collections::HashSet;
use std::sync::LazyLock;

use alloy::primitives::{keccak256, B256, U256};
use alloy::sol_types::sol_data::{Bytes, FixedBytes, Uint};
use alloy::sol_types::SolType;

alloy::sol! {
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzTransferArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 toUA;
        bytes32 beneficiaryUA;
        bytes16 salt;
        // group 3h (PP-3): the holder's tag of its own `(u, v_f)`, at the contract's position (`IPqzToken.sol`)
        bytes32 ownTag;
        bytes u;
        bytes vTo;
        bytes vFrom;
        bytes vAuditor;
        // the three-key model (CTR-PQZ-0038, -0040): the sender's `u_f` and the sealed openings (all empty without the opening)
        bytes uFrom;
        bytes sealedMemo;
        PqzOpening openingTo;
        PqzOpening openingAuditor;
    }

    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzOpening {
        bytes mlkemCt;
        bytes32 x25519Eph;
        bytes sealedSeed;
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzLeg {
        bytes32 ua;
        bytes v;
        bytes vAuditor;
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzMultiArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 beneficiaryUA;
        uint256 decoyFee;
        bytes16 salt;
        bytes32 ownTag;
        bytes[] u;
        PqzLeg[] legs;
        bytes vFrom;
        bytes sealedMemo;
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzBurnArgs {
        uint64 p;
        uint256 validUntilBlock;
        uint256 shieldIn;
        bytes32 fromUA;
        uint64 keyVersion;
        bytes32 beneficiaryUA;
        bytes32 ownTag;
        bytes u;
        bytes vFrom;
    }

    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Unwrap {
        address underlying;
        bytes32 recipient;
        uint256 amount;
        uint256 minOut;
    }

    // The pool's structs (`PqzPoolTypes.sol`): a request's `op.args` name them, each integer of 64 bits or more a decimal string.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolDigest {
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint256 w0;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint256 w1;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolDelivery {
        uint8 kemScheme;
        bytes kemCt;
        bytes sealedNote;
        bytes creatorMemo;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolRagequit {
        bytes32 chainUid;
        address token;
        bytes32 depositor;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 depositNo;
        uint32 leafIndex;
        PqzPoolDigest nullifier;
        uint8 payout;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 amount;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 keyVersion;
        bytes16 salt;
        bytes32 openingsHash;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    /// What the depositor of a ragequit signs (`poolAuth`), in the token's domain under `PURPOSE_PQZ_POOL`.
    #[derive(Debug)]
    struct PqzPoolRagequitAuth {
        PqzPoolRagequit op;
        bytes32 proofHash;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolNoteIn {
        bytes32 chainUid;
        address token;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 depositNo;
        PqzPoolDigest leaf;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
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
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 amount;
        address relayer;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 fee;
        bytes32 feeRecipient;
        PqzPoolDelivery delivery;
        PqzPoolDigest linkCommit;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeL;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolWithdrawHidden {
        bytes32 chainUid;
        address token;
        PqzPoolDigest root;
        PqzPoolDigest nullifier;
        PqzPoolDigest changeLeaf;
        PqzPoolDigest vMemo;
        bytes16 salt;
        bytes32 recipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 recipientKeyVersion;
        address relayer;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 fee;
        bytes32 feeRecipient;
        bytes32 openingsHash;
        PqzPoolDelivery delivery;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolOutput {
        bytes u;
        bytes vRecipient;
        bytes vAuditor;
        PqzOpening openingTo;
        PqzOpening openingAuditor;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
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
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 fee;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeB;
        PqzPoolDelivery delivery;
        PqzPoolDigest linkCommit;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeL;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolWithdrawStepB {
        bytes32 chainUid;
        address token;
        PqzPoolDigest nullifier;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 recipientKeyVersion;
        bytes32 openingsHash;
        address relayer;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolPayWithTax {
        bytes32 chainUid;
        address token;
        PqzPoolDigest nullifier;
        bytes16 salt;
        bytes32 taxAccount;
        bytes32 feePayee;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 payeeKeyVersion;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxKeyVersion;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeKeyVersion;
        uint8 taxClass;
        uint32 taxRateLo;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxFloor;
        uint32 taxRateHi;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxCap;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 minAmt;
        uint32 feeRateLo;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeFloor;
        bytes32 payId;
        bytes32 openingsHash;
        address relayer;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolTaxOutput {
        bytes uPay;
        bytes vNet;
        bytes vTax;
        bytes vNetAuditor;
        bytes vTaxAuditor;
        bytes vFee;
        bytes vFeeAuditor;
        bytes uFee;
        PqzOpening openingPayee;
        PqzOpening openingTax;
        PqzOpening openingAuditor;
        PqzOpening openingFee;
        PqzOpening openingFeeAuditor;
        bytes envPayee;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 envPayeeKemVersion;
        bytes envTax;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 envTaxKemVersion;
        bytes sealedRef;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolLinkOpen {
        bytes32 chainUid;
        address token;
        PqzPoolDigest nullifier;
        bytes32 linkHash;
        address relayer;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolLink {
        bytes u;
        bytes v;
    }
    /// The kept proof of a pool link (VS-0027): the arguments of `mtxPoolLink` by their names, and its proof.
    #[derive(Debug)]
    struct PqzPoolLinkProofWire {
        uint256 chainId;
        address token;
        PqzPoolLinkOpen l;
        PqzPoolLink link;
        bytes proof;
    }
    #[derive(Debug, Default)]
    struct DebitRecordView {
        address prevBlob;
        uint64 p;
        uint16 deltaP;
        uint8 proofStore;
        uint64 shieldIn;
        uint64 keyVersion;
        uint64 prevCounter;
        bool hasPrev;
        bytes32 proofHash;
    }
    #[derive(Debug, Default)]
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
        bytes32 excludeRef;
        bytes32 proofHash;
    }
    #[derive(Debug, Default)]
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
        bytes32 proofHash;
    }
    #[derive(Debug, Default)]
    struct PqzPoolStepARecord {
        PqzPoolDigest cw;
        bytes32 recipient;
        bytes8 wMemo;
        uint64 feeB;
        uint32 auditorEpoch;
        bool consumed;
        bytes32 proofHash;
    }
    #[derive(Debug, Default)]
    struct PqzPoolLinkRecord {
        PqzPoolDigest linkCommit;
        address blob;
        uint64 feeL;
        uint32 auditorEpoch;
        bool linked;
        uint64 keyVersion;
        bytes32 proofHash;
        uint32 pqzVerifierEpoch;
    }

    // What an entry with a second auditor C adds (`IPqzSecondAuditor.sol`, `PqzPoolSecondAuditorTypes.sol`; SAU-0030, SAU-0039), in the
    // request's form as the pool's structs are.
    /// The transfer's (op 18): the token's auditor as a payment names it, then C.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzSecondAuditorArgs {
        bytes32 auditorUA;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 auditorKeyVersion;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 secondAuditorKeyVersion;
        bytes[] vSecondAuditor;
        bytes uFrom;
        PqzOpening openingTo;
        PqzOpening openingAuditor;
        PqzOpening openingSecondAuditor;
        bytes32 payId;
        uint8 recordMode;
    }
    /// The taxed payment's (op 19).
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzTaxSecondAuditorArgs {
        bytes32 auditorUA;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 auditorKeyVersion;
        uint8 auditorCheck;
        bytes32 secondAuditorUA;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 secondAuditorKeyVersion;
        bytes vNetSecondAuditor;
        bytes uTax;
        PqzOpening openingSecondAuditor;
    }
    /// The merged hidden payout's (op 20).
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolWithdrawHiddenSecondAuditorArgs {
        bytes32 secondAuditorUA;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 secondAuditorKeyVersion;
        bytes32 payId;
        bytes vSecondAuditor;
        PqzOpening openingSecondAuditor;
    }
    /// Step A's, which fixes C and the reference for step B.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolWithdrawStepASecondAuditorArgs {
        bytes32 secondAuditorUA;
        bytes32 payId;
    }
    /// Step B's (op 21).
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolWithdrawStepBSecondAuditorArgs {
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 secondAuditorKeyVersion;
        bytes vSecondAuditor;
        PqzOpening openingSecondAuditor;
    }
    /// The taxed step B (op 22): its `ctx` fields.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolPayWithTaxSecondAuditor {
        bytes32 chainUid;
        address token;
        PqzPoolDigest nullifier;
        bytes16 salt;
        bytes32 taxAccount;
        bytes32 feePayee;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 payeeKeyVersion;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxKeyVersion;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeKeyVersion;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 secondAuditorKeyVersion;
        uint8 taxClass;
        uint32 taxRateLo;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxFloor;
        uint32 taxRateHi;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 taxCap;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 minAmt;
        uint32 feeRateLo;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 feeFloor;
        bytes32 openingsHash;
        address relayer;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 validUntilBlock;
    }
    /// The taxed step B's output.
    #[derive(Debug, Default, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PqzPoolTaxSecondAuditorOutput {
        bytes uPay;
        bytes vNet;
        bytes vTax;
        bytes vNetAuditor;
        bytes vTaxAuditor;
        bytes vNetSecondAuditor;
        bytes vFee;
        bytes vFeeAuditor;
        bytes uFee;
        bytes uTax;
        PqzOpening openingPayee;
        PqzOpening openingTax;
        PqzOpening openingAuditor;
        PqzOpening openingSecondAuditor;
        PqzOpening openingFee;
        PqzOpening openingFeeAuditor;
        bytes envPayee;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 envPayeeKemVersion;
        bytes envTax;
        #[serde(deserialize_with = "crate::lean::decimal")]
        uint64 envTaxKemVersion;
        bytes sealedRef;
    }
    /// SAU-0035: what state keeps of C on an entry; every field 0 for an entry without C, but `payId` between a payout's two steps.
    #[derive(Debug, Default)]
    struct SecondAuditorRecord {
        bytes32 secondAuditorUA;
        uint64 index;
        bool stateCopy;
        bool pool;
        uint8 legs;
        uint8 form;
        uint64 landedBlock;
        bytes32 payId;
        uint64 keyVersion;
        address blob;
        bool split;
        address other;
    }
    /// One leg of an entry with C, as the token cuts it (SAU-0038).
    #[derive(Debug, Default)]
    struct SecondAuditorLeg {
        bytes32 ua;
        bytes u;
        bytes v;
        bytes vAuditor;
        bytes vSecondAuditor;
        bytes opening;
        bytes openingAuditor;
        bytes openingSecondAuditor;
        uint64 keyVersion;
        uint64 auditorKeyVersion;
        uint64 secondAuditorKeyVersion;
    }
    /// The record of a step A made with C.
    #[derive(Debug, Default)]
    struct PqzPoolStepASecondAuditorRecord {
        PqzPoolStepARecord stepA;
        bytes32 secondAuditorUA;
        bytes32 payId;
    }

    /// The statement views, records and ids of the entries with C. `taxSecondAuditorStatement` is [`tax_second_statement_call`]'s.
    interface IPqzSecondAuditor {
        function transferSecondAuditorStatement(PqzMultiArgs t, PqzSecondAuditorArgs a, bytes accHint, bytes32 binding)
            external view returns (bytes);
        function poolWithdrawHiddenSecondAuditorStatement(PqzPoolWithdrawHidden w, PqzPoolOutput out,
            PqzPoolWithdrawHiddenSecondAuditorArgs a) external view returns (bytes);
        function poolStepASecondAuditorStatement(PqzPoolWithdrawStepA w, PqzPoolWithdrawStepASecondAuditorArgs a)
            external view returns (bytes);
        function poolStepBSecondAuditorStatement(PqzPoolWithdrawStepB b, PqzPoolOutput out,
            PqzPoolWithdrawStepBSecondAuditorArgs a) external view returns (bytes);
        function poolPayWithTaxSecondAuditorStatement(PqzPoolPayWithTaxSecondAuditor b, PqzPoolTaxSecondAuditorOutput out)
            external view returns (bytes);
        function disclosureSecondAuditorStatement(bytes32 entryRef, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion)
            external view returns (bytes);
        function secondAuditorOf(bytes32 ref) external view returns (SecondAuditorRecord);
        function secondAuditorLeg(bytes32 ref, uint256 leg) external view returns (SecondAuditorLeg);
        function poolStepASecondAuditor(PqzPoolDigest nullifier) external view returns (PqzPoolStepASecondAuditorRecord);
        function secondAuditorPsid() external view returns (bytes32);
        function poolSecondAuditorPsid() external view returns (bytes32);
        function poolTaxSecondAuditorPsid() external view returns (bytes32);
    }

    /// The refusals of an entry's second auditor (SAU-0004, SAU-0022, SAU-0036, SAU-0050), and the one of a key two parties share, which names
    /// the later of the two.
    #[derive(Debug)]
    interface ISecondAuditorRefusal {
        error SecondAuditorRequired();
        error SecondAuditorKeyMissing(bytes32 secondAuditorUA);
        error SecondAuditorKeyMoved(bytes32 secondAuditorUA, uint64 signedVersion, uint64 currentVersion);
        error SecondAuditorAsParty(bytes32 secondAuditorUA);
        error RecordModeUnsupported(uint8 recordMode);
        error SecondAuditorPayeesOverCap(uint256 payees, uint256 cap);
        error NoSecondAuditorCopy(uint8 leg);
        error KeyReused(bytes32 ua);
    }

    /// The pool's statement views, ids and records (`IPqzPool.sol`, `IPqzPoolTax.sol`; VS-0003's map).
    interface IPqzPool {
        function poolDepositHiddenStatement(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery delivery, bytes32 binding)
            external view returns (bytes);
        function poolNoteInStatement(PqzPoolNoteIn n) external view returns (bytes);
        function poolWithdrawStatement(PqzPoolWithdraw w) external view returns (bytes);
        function poolStepAStatement(PqzPoolWithdrawStepA w) external view returns (bytes);
        function poolWithdrawHiddenStatement(PqzPoolWithdrawHidden w, PqzPoolOutput out) external view returns (bytes);
        function poolStepBStatement(PqzPoolWithdrawStepB b, PqzPoolOutput out) external view returns (bytes);
        function poolRagequitStatement(PqzPoolRagequit r, PqzPoolOutput out) external view returns (bytes);
        function poolLinkStatement(PqzPoolLinkOpen l, PqzPoolLink link) external view returns (bytes);
        function poolPayWithTaxStatement(PqzPoolPayWithTax b, PqzPoolTaxOutput out) external view returns (bytes);
        function poolPsid() external view returns (bytes32);
        function poolTaxPsid() external view returns (bytes32);
        function poolDeposit(uint64 n) external view returns (PqzPoolDepositRecord);
        function poolNullifier(PqzPoolDigest nf) external view returns (PqzPoolNullifierRecord);
        function poolStepA(PqzPoolDigest nf) external view returns (PqzPoolStepARecord);
        function poolLink(PqzPoolDigest nf) external view returns (PqzPoolLinkRecord);
    }

    #[derive(Debug, Default, PartialEq, serde::Serialize)]
    struct PqzVerdict {
        address token;
        uint256 chainId;
        bytes32 proofSystemId;
        bytes32 statementHash;
        bytes32 proofHash;
        uint32 pqzVerifierEpoch;
        uint64 validUntil;
    }

    /// `UAKinds.UAAUTH_TYPEHASH`'s struct: what a native EOA UA signs, in the registry's domain. Built here from configured
    /// values only; the registry's `uaAuthDigest` view is never read (a hash an RPC returns is never signed).
    #[derive(Debug)]
    struct UAAuth {
        bytes32 ua;
        bytes32 purpose;
        bytes32 digest;
    }

    #[derive(Debug)]
    struct PqzVerifyConfig {
        uint8 pqzVerifyMode;
        bytes32 verifier;
        bool fixed_;
        uint32 pqzVerifierEpoch;
        bytes32 pending;
        uint64 eta;
        uint64 noticePeriod;
        // round 3t (CTR-PQZ-0036): the verifier fee, its cap, a live pending increase and its `eta`
        uint64 verifierFee;
        uint64 verifierFeeMax;
        uint64 verifierFeePending;
        uint64 verifierFeeEta;
        // the three-key model (CTR-PQZ-0037): the key class
        bool pqzOwnKey;
        bool pqzOpening;
    }

    #[derive(Debug)]
    struct KemKey {
        uint8 scheme;
        bytes mlkemEk;
        bytes32 x25519;
    }

    #[derive(Debug, Default, PartialEq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct InnerSig {
        uint16 index;
        bytes sig;
    }

    #[derive(Debug, Default, PartialEq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MemberSig {
        uint16 index;
        InnerSig[] members;
        bytes sig;
    }

    #[derive(Debug, Default, PartialEq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UASig {
        bytes keyData;
        bytes signature;
        MemberSig[] members;
    }

    /// ZAP-0054: a payment KEM entry of `UAAttrs` (`registrationOf` returns the list empty in every case)
    #[derive(Debug)]
    struct UAPaymentKemAttr {
        uint8 family;
        uint64 version;
        KemKey kem;
        UASig sig;
    }

    #[derive(Debug)]
    struct UAAttrs {
        bytes pqzKey;
        bytes32 pqzPopHash;
        KemKey kem;
        bytes32 kemPkHash;
        UAPaymentKemAttr[] paymentKems;
    }

    interface IPqzToken {
        // ABS-0010: a payment's statement view takes the auditor it names
        function transferStatement(PqzMultiArgs t, bytes32 auditorUA, uint64 auditorKeyVersion, uint8 auditorCheck, bytes32 binding)
            external view returns (bytes);
        function transferSingleStatement(PqzTransferArgs t, bytes32 auditorUA, uint64 auditorKeyVersion, uint8 auditorCheck,
            bytes32 binding) external view returns (bytes);
        function burnStatement(PqzBurnArgs b, uint256 amount, bytes32 recipient, bytes32 binding) external view returns (bytes);
        function unshieldUnwrapStatement(PqzBurnArgs b, Unwrap x, bytes32 binding) external view returns (bytes);
        function disclosureStatement(bytes32 entryRef, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion)
            external view returns (bytes);
        function proofSystemId() external view returns (bytes32);
        // `MetaTokenBase.kind()`, every token's: `TokenStore`'s number (which kinds have `IPqzTaxedPayment`)
        function kind() external view returns (uint8);
        // CTR-PQZ-0043: the auditor of the entry's epoch (a kind-2 disclosure's key owner, `PqzCore._legOf`)
        function auditorUAOf(bytes32 entryRef) external view returns (bytes32);
        // the shared auditor, its epoch and the token's mode of audit (0 none)
        function auditorUA() external view returns (bytes32);
        function auditorMode() external view returns (uint8);
        function auditorState() external view returns (uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status);
        function pqzVerifyConfig() external view returns (PqzVerifyConfig);
        function pqzEntryBlob(bytes32 entryRef) external view returns (bytes);
        // CTR-PQZ-0082: whether a landing may carry the proof's hash alone (1, `HASH`)
        function pqzProofCarry() external view returns (uint8);
        // CTR-PQZ-0083: a debit's record, which holds its proof's hash; `DebitRecordUnknown` without one
        function pqzDebitRecord(bytes32 ua, uint64 counter) external view returns (DebitRecordView);
    }

    /// The refusals of a payment's named auditor that a later state may lift or a key's move decides (`PqzAuditorLib.landing`,
    /// ABS-0001; `IConfidentialToken`, `IPqzToken`).
    #[derive(Debug)]
    interface IPqzAuditor {
        error AuditorNotListed(bytes32 auditorUA);
        error AuditorNotAssigned(bytes32 auditorUA, bytes32 resolved);
        error AuditorKeyMoved(bytes32 auditorUA, uint64 signedVersion, uint64 currentVersion);
    }

    /// `IPqzTaxedPayment.TaxedBlobView` (PTX-0034): the record of a taxed payment's blob; `part` 0: a blob of another op.
    #[derive(Debug, Default)]
    struct TaxedBlobView {
        uint8 part;
        bool opening;
        bool auditorOn;
        bool feeLeg;
        bool envelope0;
        bool envelope1;
        bool sealedRef;
        uint8 taxClass;
        uint32 auditorEpoch;
        bytes32 auditorUA;
        address other;
        bool pool;
        bool feeShared;
        bool shared;
        uint8 auditorCheck;
    }

    /// `IPqzTaxedPayment.TaxedLanding` (PFS-0011, PFS-0015): not read here.
    #[derive(Debug, Default)]
    struct TaxedLanding {
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
        uint64 fee;
        uint64 verifierFee;
    }

    /// The taxed payment's views (PTX-0031, PTX-0034), on the kinds 12 and 13 only.
    interface IPqzTaxedPayment {
        function proofSystemIdTax() external view returns (bytes32);
        function taxedEntry(bytes32 entryRef) external view returns (address blob, TaxedBlobView record, TaxedLanding landing);
    }

    /// A kind's verifier: its probed precompile, 0 for the Solidity path (the registry's cached key, `UAStore.noPrecompile`);
    /// a verify-only verifier's key form, 1 for the holder's cache (`IUAVerifier.KEY_FORM`, re-review FR1-1).
    interface IUAVerifyOnlyVerifier {
        function PRECOMPILE() external view returns (address);
        function KEY_FORM() external view returns (uint8);
    }
    interface IUARegistry {
        // VS-0003: the authentication of a request's subject; the error speaks of the call's gas, not of the signature
        error UAVerifyGas();
        function requireAuthorized(bytes32 ua, bytes32 purposeTag, bytes32 digest, UASig auth) external view;
        function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzKeyAt(bytes32 ua, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
        function pqzPopOf(bytes32 ua, uint64 version) external view returns (bytes);
        function pqzKeySigOf(bytes32 ua, uint64 version) external view returns (bytes);
        function keyOwner(bytes32 keyHash) external view returns (bytes32);
        function kindOf(bytes32 ua) external view returns (uint16);
        // verifier-pq-sign Task 4 (Q11): the verifier's own record at start
        function keyOf(bytes32 ua) external view returns (bytes);
        function verifierOf(uint16 kind) external view returns (address);
        function expandedKeyOf(bytes32 ua) external view returns (address[3]);
        // review CX-3: the generation holding the record, and whether this one verifies the kind for it (`requireAuthorized`)
        function holderOf(bytes32 ua) external view returns (address holder, uint16 kind, address pqzHome);
        function verifyOnly(uint16 kind) external view returns (bool);
        function registrationOf(bytes32 ua) external view
            returns (uint16 kind, bytes keyData, UAAttrs attrs, bytes pop, bytes pqzPop);
        function portableRecordDigest(bytes32 ua, uint16 kind, bytes32 pqzKeyHash, bytes32 kemRecordHash)
            external pure returns (bytes32);
        function kemRecordHash(bytes32 ua, uint64 version, KemKey kem) external pure returns (bytes32);
        // VS-0027: a served UA's public KEM keys, read only to keep them; the payment families this release lists, bit `f` for `f`
        function kemKeyOf(bytes32 ua) external view returns (uint64 version, KemKey kem, bytes sig);
        function paymentKemFamilies() external view returns (uint256);
        function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view
            returns (KemKey kem, bytes32 kemPkHash, bytes sig);
        function pqzKeyDigest(bytes32 ua, bytes32 pqzKeyHash) external pure returns (bytes32);
        function pqzKeyVersionDigest(bytes32 ua, uint64 version, bytes32 pqzKeyHash) external pure returns (bytes32);
        function uaMessage(uint16 kind, bytes32 purposeTag, bytes32 digest) external pure returns (bytes32);
        function generation() external view returns (uint8);
        function chainUid() external view returns (bytes32);
        // K3-0003 (CTR-UA-0043): the scoped records an OFFCHAIN token reads (scope 0 class 2, the token class 3)
        function pqzScopedKeyOf(bytes32 ua, address scope) external view
            returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedKeyAt(bytes32 ua, address scope, uint64 version) external view
            returns (address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedPopOf(bytes32 ua, address scope, uint64 version) external view returns (bytes);
        function pqzScopedKeyDigest(bytes32 ua, uint8 keyClass, bytes32 chainUid, address token, uint64 version,
            bytes32 pqzKeyHash) external pure returns (bytes32);
    }
}

/// An argument struct of more fields than alloy's tuples hold (24): named fields decoded as strictly as the `sol!` structs', its ABI
/// type's text, and its encoding, the head and the tails written here, each field by alloy's own.
macro_rules! long_struct {
    ($(#[$doc:meta])* $name:ident { $($f:ident: $t:ty,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(non_snake_case)]
        pub struct $name { $(pub $f: <$t as SolType>::RustType,)* }

        impl $name {
            /// The struct as a type in a signature.
            pub fn abi_type() -> String {
                let t = [$(<$t as SolType>::SOL_NAME),*].join(",");
                format!("({})", t.replace("PqzOpening", "(bytes,bytes32,bytes)")) // alloy names a struct, a signature spells it
            }

            /// Its encoding, without the offset that points to it.
            pub fn abi_encode(&self) -> Vec<u8> {
                let fields = [$((<$t as SolType>::DYNAMIC, <$t as SolType>::abi_encode(&self.$f))),*];
                let (mut head, mut tail) = (Vec::new(), Vec::new());
                for (dynamic, x) in &fields {
                    if *dynamic {
                        head.extend(U256::from(32 * fields.len() + tail.len()).to_be_bytes::<32>());
                        tail.extend(&x[32..]); // the encoding alone begins with its own offset
                    } else {
                        head.extend(x);
                    }
                }
                [head, tail].concat()
            }

            /// [`Self::abi_encode`]'s inverse; `None`: no such encoding. A dynamic field ends where the next one begins, so no byte is
            /// read twice; bytes that are not canonical decode to a value of another encoding.
            #[allow(non_snake_case)] // the ABI's names
            pub fn abi_decode(b: &[u8]) -> Option<Self> {
                let dynamic = [$(<$t as SolType>::DYNAMIC),*];
                let head = |i: usize| b.get(32 * i..32 * (i + 1));
                let mut ends: Vec<usize> = vec![];
                for (i, _) in dynamic.iter().enumerate().filter(|(_, d)| **d) {
                    ends.push(U256::from_be_slice(head(i)?).try_into().ok()?);
                }
                ends.push(b.len());
                let (mut i, mut k) = (0, 0);
                $(let $f = {
                    let at = U256::from(32).to_be_bytes::<32>();
                    let x = if dynamic[i] {
                        k += 1;
                        <$t as SolType>::abi_decode(&[&at, b.get(ends[k - 1]..ends[k])?].concat())
                    } else {
                        <$t as SolType>::abi_decode(head(i)?)
                    };
                    i += 1;
                    x.ok()?
                };)*
                let _ = (i, k);
                Some(Self { $($f),* })
            }
        }
    };
}

long_struct! {
    /// `IPqzTaxedPayment.PqzPayWithTaxArgs` (PTX-0031), every field by its name; a field its form does not use is empty or 0.
    PqzPayWithTaxArgs {
        p: Uint<64>,
        validUntilBlock: Uint<256>,
        shieldIn: Uint<256>,
        fromUA: FixedBytes<32>,
        keyVersion: Uint<64>,
        beneficiaryUA: FixedBytes<32>,
        salt: FixedBytes<16>,
        ownTag: FixedBytes<32>,
        vFrom: Bytes,
        uFrom: Bytes,
        sealedMemo: Bytes,
        payee: FixedBytes<32>,
        taxAccount: FixedBytes<32>,
        feePayee: FixedBytes<32>,
        taxClass: Uint<8>,
        taxRateLo: Uint<32>,
        taxFloor: Uint<64>,
        taxRateHi: Uint<32>,
        taxCap: Uint<64>,
        minAmt: Uint<64>,
        feeRateLo: Uint<32>,
        feeFloor: Uint<64>,
        payId: FixedBytes<32>,
        envelopePayee: Bytes,
        kemVersionPayee: Uint<64>,
        envelopeTax: Bytes,
        kemVersionTax: Uint<64>,
        sealedRef: Bytes,
        uPay: Bytes,
        vNet: Bytes,
        vTax: Bytes,
        vNetAuditor: Bytes,
        vTaxAuditor: Bytes,
        uFee: Bytes,
        vFee: Bytes,
        vFeeAuditor: Bytes,
        openingPayee: PqzOpening,
        openingTax: PqzOpening,
        openingAuditor: PqzOpening,
        openingFeePayee: PqzOpening,
        openingFeeAuditor: PqzOpening,
    }
}

/// `IPqzTaxedPayment.taxStatement(t, auditorUA, auditorKeyVersion, auditorCheck, binding)`'s calldata.
pub fn tax_statement_call(
    t: &PqzPayWithTaxArgs,
    auditor_ua: B256,
    auditor_key_version: u64,
    auditor_check: u8,
    binding: B256,
) -> Vec<u8> {
    let sig = format!(
        "taxStatement({},bytes32,uint64,uint8,bytes32)",
        PqzPayWithTaxArgs::abi_type()
    );
    [
        &keccak256(sig)[..4],
        &U256::from(5 * 32).to_be_bytes::<32>(),
        auditor_ua.as_slice(),
        &U256::from(auditor_key_version).to_be_bytes::<32>(),
        &U256::from(auditor_check).to_be_bytes::<32>(),
        binding.as_slice(),
        &t.abi_encode(),
    ]
    .concat()
}

/// `IPqzSecondAuditorTax.taxSecondAuditorStatement(t, a, binding)`'s calldata.
pub fn tax_second_statement_call(
    t: &PqzPayWithTaxArgs,
    a: &PqzTaxSecondAuditorArgs,
    binding: B256,
) -> Vec<u8> {
    let (t, a) = (t.abi_encode(), PqzTaxSecondAuditorArgs::abi_encode(a));
    [
        &keccak256(tax_second_signature())[..4],
        &U256::from(3 * 32).to_be_bytes::<32>(),
        &U256::from(3 * 32 + t.len()).to_be_bytes::<32>(),
        binding.as_slice(),
        &t,
        &a[32..], // the encoding alone begins with its own offset
    ]
    .concat()
}

/// The view's signature, both structs spelled out.
fn tax_second_signature() -> String {
    format!(
        "taxSecondAuditorStatement({},(bytes32,uint64,uint8,bytes32,uint64,bytes,bytes,(bytes,bytes32,bytes)),bytes32)",
        PqzPayWithTaxArgs::abi_type()
    )
}

/// The errors the token's and the registry's interfaces declare (`IPqzToken`, `IPqzTaxedPayment`, `IPqzSecondAuditor`, `IUARegistry`,
/// `UAKinds`), the pool's, and the language's own two. `UAVerifyGas` is not one of them: it speaks of the call's gas, never of a word of the call; nor are
/// the pool's three that speak of a hash the node did not answer, a length and a relation its own code fixes, and the three of how a
/// token takes a proof (CTR-PQZ-0082): `PqzProofCarryInvalid` and `ProofStoreNeedsProof` of a creation or `setProofStore`,
/// `PqzProofMissing` of a landing, none of which the service calls.
pub const ERRORS: &str = "Error(string) Panic(uint256) \
    BadInit() PublicWrapNeedsPool() PublicWrapNeedsKeyKind(uint16) PublicWrapNeedsPqzl() \
    UnderlyingConfidential(address) PublishEnvVerifierNoPrecompile() PublishPrecompileUnread() \
    PublishPoolScheduleNotInForce() OpUnsupported() RollOverSignedOnly() SkipRange(uint256) SkipTrivial(uint256) \
    PqzhValueUnsupported() PqzhHolderKind(bytes32,uint16) BadDisclosureMode(uint8) BadAuditorMode(uint8) \
    AccountNotRegistered(bytes32) AmountOutOfRange(uint256,uint256) AmountNotScaled(uint256,uint256) \
    BadPayload(uint256) NonCanonical() Expired(uint256) SelfTransfer() BadRecipientCount(uint256) \
    DuplicateRecipient(bytes32) ZeroRecipient() RefreshRecipient(bytes32) PendingRange(uint256,uint256,uint256) \
    InlineTooFar(uint256) UnitsInvariant() AuditorRequired() AuditorForbidden() AuditorAsParty(bytes32) \
    AuditorKeyMoved(bytes32,uint64,uint64) AuditorConsentRequired(bytes32) TransferEntryDisabled(uint8) \
    AuthRejected() ProofRejected() RollOverRange(uint256) CapReached(bytes32) RollTooYoung(uint256) \
    AccNotPrepared(bytes32) ZeroU() UnknownEntry(bytes32) DecoyFeeOutOfRange(uint256,uint256) KeyReused(bytes32) \
    StaleKeyVersion(bytes32,uint64,uint64) KeyVersionUnknown(bytes32,uint64) DebitRecordUnknown(bytes32,uint64) \
    ProofStoreInvalid(uint8) PqzVerifyModeInvalid(uint8) PqzVerifyConfigInvalid() PqzVerifierUnregistered(bytes32) \
    PqzVerifierKind(uint16) PqzVerifierGas() PqzVerifierFixed() PqzVerifierSame() PqzVerifierChanged() \
    PqzVerifierRevoked() PqzVerifierNotReady(uint64) PqzVerifierPending(bytes32) PqzVerdictRequired() \
    PqzVerdictRejected() PqzVerdictMismatch(uint8) VerifierFeeAboveMax(uint64,uint64) VerifierFeePending(uint64) \
    VerifierFeeSame() VerifierFeeNotReady(uint64) PayEnvelopeNoKey(bytes32,uint64) \
    PayEnvelopeLength(uint8,uint256) PayEnvelopeWithoutPayId() UAKindDisabled(uint16) UAVerifyOnly(uint16) \
    UAKeyData(uint16) UAIdInNativeSpace(bytes32) UAAlreadyRegistered(bytes32) UAKeyInUse(bytes32,bytes32) \
    UAMemberUnknown(bytes32) UAPqzHolder(bytes32) UAPoP() UAUnauthorized(bytes32) UAKeyCache(uint16) \
    UAKeyNotCached(bytes32) UAIndex(uint16,uint256) UANotIndexed(bytes32) UAKemHolder(bytes32) \
    UAKemVersion(bytes32,uint64) PaymentKemFamily(uint8) PageTooLarge(uint256) UAPaymentRequestChain(bytes32) \
    UAPaymentRequestToken() UAPaymentRequestVersion(bytes32,uint64) UAPaymentRequestKey(bytes32) \
    UAPaymentRequestLength(uint256) UAPaymentRequestSeq(uint32) UAKemKeyHash(bytes32) UAKemKeyLength(uint256) \
    UAKemScheme(uint8) UAKemCheck() UAPqzPopHash(bytes32) UAPqzKeySet(bytes32) UAPqzKeyVersion(bytes32,uint64) \
    UAPqzOpenKem(address) UAPqzRecordExpired(bytes32) ChainUidMismatch(bytes32,bytes32) UAMsigExpired(bytes32) \
    UAMsigVersion(bytes32,uint64) UAMsigSlots(uint256) UAMsigSlotChanged(uint16) UAMsigThreshold(bytes32) \
    UAKindUnknown(uint16) UAKindNotDerived(uint16) \
    PoolUnsupportedOnThisChain() PoolSinkKeyMismatch() PoolDisabled() PoolTokenMismatch() PoolExpired() \
    PoolSinkRequired() PoolSinkReserved() TreeFull() PoolDepositsFull() DeliveryMalformed() \
    PoolNotAdmitted(bytes32) PoolCreditUnknown(uint64) PoolCreditConsumed(uint64) PoolDenomination(uint64) \
    PoolFieldForMode() PoolNotRelayer() PoolFeeTooHigh() PoolFeeRecipient() PoolAmountRange() UnknownRoot() \
    UnknownAspRoot() NullifierSpent() PoolWithdrawForm(uint8) PoolStepAUnknown() PoolStepAConsumed() \
    PoolRecipientRefused(bytes32) PoolLinkUnknown() PoolLinkDone() PoolLinkPending() PoolPayoutKind() \
    PoolNotDepositor() PoolLeafUnknown() PoolAlreadyExcluded() PoolPathMismatch() PoolUnsupportedSet() \
    PoolNotCanonical() \
    SecondAuditorRequired() SecondAuditorKeyMissing(bytes32) SecondAuditorKeyMoved(bytes32,uint64,uint64) \
    SecondAuditorAsParty(bytes32) RecordModeUnsupported(uint8) SecondAuditorPayeesOverCap(uint256,uint256) \
    NoSecondAuditorCopy(uint8)";

/// Whether a view that reverted with `data` refused its own arguments: without data, or by an error of [`ERRORS`].
pub fn known_revert(data: &[u8]) -> bool {
    static SELECTORS: LazyLock<HashSet<[u8; 4]>> = LazyLock::new(|| {
        let selector = |e: &str| keccak256(e)[..4].try_into().unwrap_or_default();
        ERRORS.split_whitespace().map(selector).collect()
    });
    data.is_empty() || data.first_chunk().is_some_and(|s| SELECTORS.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::{SolCall, SolValue};

    /// The selector of `IPqzSecondAuditorTax.taxSecondAuditorStatement` in the built ABI.
    #[test]
    fn tax_second_call_is_the_views() {
        let c = keccak256(tax_second_signature());
        assert_eq!(c[..4], [0xbb, 0x62, 0xbb, 0x38]);
    }

    long_struct! {
        Transfer {
            p: Uint<64>, validUntilBlock: Uint<256>, shieldIn: Uint<256>, fromUA: FixedBytes<32>, keyVersion: Uint<64>,
            toUA: FixedBytes<32>, beneficiaryUA: FixedBytes<32>, salt: FixedBytes<16>, ownTag: FixedBytes<32>, u: Bytes,
            vTo: Bytes, vFrom: Bytes, vAuditor: Bytes, uFrom: Bytes, sealedMemo: Bytes, openingTo: PqzOpening,
            openingAuditor: PqzOpening,
        }
    }

    /// `long_struct!`'s encoding and type text are `sol!`'s, on a struct short enough for both, with every kind of field
    /// `PqzPayWithTaxArgs` has.
    #[test]
    fn long_struct_encodes_as_alloy() {
        let x = |n: usize| alloy::hex::encode_prefixed(vec![0x5e; n]);
        let open =
            |n| serde_json::json!({"mlkemCt": x(n), "x25519Eph": x(32), "sealedSeed": x(48)});
        let v = serde_json::json!({"p": 7, "validUntilBlock": "100", "shieldIn": "5", "fromUA": x(32), "keyVersion": 3,
            "toUA": x(32), "beneficiaryUA": x(32), "salt": x(16), "ownTag": x(32), "u": x(100), "vTo": x(32), "vFrom": x(1),
            "vAuditor": "0x", "uFrom": x(33), "sealedMemo": x(82), "openingTo": open(1568), "openingAuditor": open(0)});
        let ours: Transfer = serde_json::from_value(v.clone()).unwrap();
        let alloys: PqzTransferArgs = serde_json::from_value(v).unwrap();
        assert_eq!(ours.abi_encode(), alloys.abi_encode()[32..]);
        let again = Transfer::abi_decode(&ours.abi_encode()).unwrap();
        assert_eq!(again.abi_encode(), ours.abi_encode());
        assert!(Transfer::abi_decode(&ours.abi_encode()[..700]).is_none());
        let sig = format!(
            "transferSingleStatement({},bytes32,uint64,uint8,bytes32)",
            Transfer::abi_type()
        );
        assert_eq!(sig, IPqzToken::transferSingleStatementCall::SIGNATURE);
    }
}
