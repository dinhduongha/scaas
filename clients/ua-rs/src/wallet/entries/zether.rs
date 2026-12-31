// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! T8b: the rows on the `zether` kind (with `pqz` where the node's row names both: the shields): the rollovers, the
//! confidential transfers and unshields, the owner statements. A copy of `scaas-node/src/typed.rs` `TYPED`, held equal by
//! `tests/entries.rs`.
use super::Def;

const ZP: &[&str] = &["zether", "pqz"];
const Z: &[&str] = &["zether"];
const OWNER_ROLL_PLAN: &str = "E ua expectedPendingSeq validUntilBlock ownerSig:UASig @";
const OWNER_MODE_PLAN: &str = "E ua rollOverMode validUntilBlock ownerSig:UASig @";

pub(super) const ROWS: &[Def] = &[
    (
        "UAShield",
        "mtxShield",
        ZP,
        "bytes32 from,bytes32 toUA,uint256 amount,E",
        "",
    ),
    (
        "WrapShield",
        "mtxWrapShield",
        ZP,
        "address from,address underlying,uint256 amountIn,bytes32 toUA,E",
        "",
    ),
    (
        "UARollOver",
        "mtxRollOver",
        Z,
        "bytes32 from,bytes32 ua,uint256 n,E",
        "",
    ),
    (
        "UAZetherTransferSingle",
        "mtxConfidentialTransferSingle",
        Z,
        "bytes32 from,ZetherSingle args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E",
        "",
    ),
    (
        "UAZetherTransfer",
        "mtxConfidentialTransfer",
        Z,
        "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E",
        "",
    ),
    (
        "UAZetherTransferCompact",
        "mtxConfidentialTransferCompact",
        Z,
        "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E",
        "",
    ),
    (
        "UAZetherUnshield",
        "mtxUnshield",
        Z,
        "bytes32 from,ZetherBurn args,uint256 amount,bytes32 recipient,bytes proof,E",
        "",
    ),
    (
        "UAZetherUnshieldUnwrap",
        "mtxUnshieldUnwrap",
        Z,
        "bytes32 from,ZetherBurn args,Unwrap unwrap,bytes proof,E",
        "",
    ),
    (
        "UAZetherPayWithTax",
        "mtxConfidentialPayWithTax",
        Z,
        "bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E",
        "",
    ),
    (
        "UARollOverSigned",
        "mtxRollOverSigned",
        Z,
        "bytes32 from,bytes32 ua,uint64 expectedPendingSeq,uint64 validUntilBlock,E",
        OWNER_ROLL_PLAN,
    ),
    (
        "UASetRollOverMode",
        "mtxSetRollOverMode",
        Z,
        "bytes32 from,bytes32 ua,uint8 rollOverMode,uint64 validUntilBlock,E",
        OWNER_MODE_PLAN,
    ),
    (
        "UARollOverBatch",
        "mtxRollOverBatch",
        Z,
        "bytes32 from,bytes32[] uas,E",
        "",
    ),
    (
        "ZetherRollOver",
        "mtxRollOverSigned",
        Z,
        "bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock",
        "ua expectedPendingSeq validUntilBlock @ua",
    ),
    (
        "ZetherSetRollOverMode",
        "mtxSetRollOverMode",
        Z,
        "bytes32 ua,uint8 mode,uint64 modeNonce,uint64 validUntilBlock",
        "ua mode validUntilBlock @ua",
    ),
    // ZAP-0017, ZAP-0084 (anonymity contract spec §5.2): the public deposit, signed by the depositor; the call takes the delivery,
    // the token reads `chainUid` and hashes the delivery into `deliveryHash` itself
    (
        "ZetherPoolDepositPublic",
        "mtxPoolDepositPublic",
        Z,
        "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock",
        "depositor denomination rightPair salt nonce delivery:ZetherPoolDelivery validUntilBlock @ua",
    ),
    // ZAP-0015, ZAP-0084 (anonymity contract spec §5.1): the hidden deposit, signed by the depositor; the call takes three members
    // of the signed statement and, unsigned, the two proofs, the Σ link and the delivery; the token reads `chainUid`, derives
    // `depositor` and `label`, and hashes the delivery, the proofs and the link itself
    (
        "ZetherPoolDepositHidden",
        "mtxPoolDepositHidden",
        Z,
        "ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash",
        "statement.transfer transferProof:bytes statement.leaf sigma:ZetherPoolSigma depositProof:bytes delivery:ZetherPoolDelivery statement.validUntilBlock @ua",
    ),
    // ZAP-0022, ZAP-0084 (anonymity contract spec §5.4): the ragequit, signed by the label's depositor; the call takes five
    // members of the signed statement and, unsigned, the proof; the token reads `chainUid` and hashes the proof itself
    (
        "ZetherPoolRagequit",
        "mtxPoolRagequit",
        Z,
        "ZetherPoolRagequitStatement statement,bytes32 proofHash",
        "statement.label statement.leafIndex statement.amount statement.nullifier statement.validUntilBlock proof:bytes @ua",
    ),
    // ZAP-0026, ZAP-0084 (anonymity contract spec §5.6): an ASP root, signed by the pool's `aspUA`; the token reads `chainUid`
    (
        "ZetherPoolAspRoot",
        "mtxPoolSetAspRoot",
        Z,
        "bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock",
        "root seq validUntilBlock @ua",
    ),
    // ZPX-0003: the context the taxed pool withdraw is proven over, no entry of its own
    (
        "ZetherPoolPayWithTaxCtx",
        "",
        Z,
        "ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash",
        "",
    ),
    // set-auditor (spec §5.2): the new auditor's consent in a confidential token's domain, no entry (relayed beside the
    // holder's op, never built here)
    (
        "AuditorConsent",
        "",
        ZP,
        "address token,bytes32 auditor,uint32 epoch,bytes32 chainUid",
        "",
    ),
    // ABS-0006: an auditor's consent to a token's list, likewise
    (
        "AuditorListConsent",
        "",
        ZP,
        "address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid",
        "",
    ),
];

/// SAU-0030, SAU-0031: the two signed payments with a second auditor C, apart from [`ROWS`] until the node has their rows (SAU-0072).
/// C's copies are not in the signed struct: the proof's statement binds them, and they travel as the extra `cAud2`.
pub(super) const SECOND_AUDITOR: &[Def] = &[
    (
        "UAZetherTransferSecondAuditor",
        "mtxConfidentialTransferSecondAuditor",
        Z,
        "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes32 payId,uint8 recordMode,bytes proof,E",
        "E args (cAud2:G1[],auditorUA,auditorCheck,secondAuditorUA,payId,recordMode) proof @",
    ),
    (
        "UAZetherPayWithTaxSecondAuditor",
        "mtxConfidentialPayWithTaxSecondAuditor",
        Z,
        "bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes proof,E",
        "E args (cAud2:G1,auditorUA,auditorCheck,secondAuditorUA) proof @",
    ),
];
