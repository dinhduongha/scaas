//! The EVM named entries (typed-signing N1, owner Option B): one table, one parser. A job's `op` object is explicit JSON
//! (`{entry, contract, token, envelope, args, signature | auth}`, job-api.md); [`Op::parse`] reads it once into typed
//! values and both the typed EIP-712 struct hash and the calldata come from those values, so what is hashed is what is
//! sent (no chain view: the digest is the in-flight key, `Typed::digest_on`).
//!
//! The table is data, one generic encoder over it (as `clients/zether-prover/src/typed.rs`, C7): a row added is a row hashed,
//! encoded and allowed. `typed_ops_kat_every_entry` pins every row against `smartcontracts/vectors/typed/typed_ops.json`
//! (type string, struct hash, digest, selector, calldata); the plain rows have no vector, their selectors are pinned in
//! `guard.rs`.
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use alloy::dyn_abi::{DynSolType, DynSolValue as Val};
use alloy::primitives::{keccak256, Address, Bytes, Signature, B256, U256};
use alloy::sol_types::SolCall;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};

use crate::abi::IRelayFeeRouter;
use crate::adapter::NoReading;
use crate::mark::{self, Mark};
use crate::metatx::{
    addr, check_mode, native, uint, MODE_RESTRICT_FEE_RECIPIENT, MODE_RESTRICT_RELAYER,
};
use crate::submit::MetaRef;

/// The envelope after `from` (`MetaTxLib.Envelope` without it); `E` in a row's fields expands to it.
const ENV: [&str; 7] = [
    "batch",
    "nonce",
    "validUntil",
    "mode",
    "relayer",
    "fee",
    "feeRecipient",
];
const E_FIELDS: &str = "uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient";

const T: &[&str] = &["token", "zether", "pqz"];
/// The ordered cancel on ids (Q2): the token kinds, the mandate wallet (Q6) and the router.
const TWG: &[&str] = &["token", "zether", "pqz", "wallet", "gov_router"];
/// The chain's `GovernanceRouter` (spec 2026-11-02-governance §3.2, §12.7): its typed entries only, none on a governed contract.
const GR: &[&str] = &["gov_router"];
const ZP: &[&str] = &["zether", "pqz"];
const Z: &[&str] = &["zether"];
const P: &[&str] = &["pqz"];
const W: &[&str] = &["wallet"];
const A: &[&str] = &["account"];
const D: &[&str] = &["dex"];
const REG: &[&str] = &["registry"];
const FACT: &[&str] = &["factory"];
/// The chain's `OpenFactory` (PWR-0014): the target equals the configured `token_factory` (`guard::Rule::OpenFactory`); its one
/// row, the unsigned `createPublicWraps`. The kind `factory` stays the `SmartKeyAccountFactory`.
const OF: &[&str] = &["open_factory"];
/// `PqChat` (UA-7 P17 / P32, topics spec P45): a factory kind's thirteen writes, plain rows (each record is signed in the portable
/// domain and checked by the contract); the target is an instance of the factory's class 3 (`guard::Rule::FactoryClass`).
const PC: &[&str] = &["pqchat"];
/// `PqVault` (CTR-PQV-0011, CTR-PQV-0013): a factory kind's eight writes, plain rows (each record is signed in its vault's domain and
/// checked by the contract); the target is an instance of the factory's class 4 (`guard::Rule::FactoryClass`).
const PV: &[&str] = &["pqvault"];
/// `PqChatStore` (CTR-CHAT-0022): the store part of `PqChat` alone, its one write `storeMessage` (unsigned); the target's runtime code
/// hash is the release data's (`guard::Rule::ChatStore`).
const PCS: &[&str] = &["pqchatstore"];

/// The EIP-712 domain name of a contract kind (the `domains.<kind>` of `typed_ops.json`); `None` for a kind that signs nothing.
pub fn domain_name(contract: &str) -> Option<&'static str> {
    Some(match contract {
        "token" => "SCaaS MetaToken",
        "zether" => "SCaaS ZetherToken",
        "pqz" => "SCaaS PqzToken",
        "wallet" => "SCaaS MandateWallet",
        "account" => "SCaaS SmartKeyAccount",
        "dex" => "SCaaS Dex",
        "gov_router" => "SCaaS GovernanceRouter",
        _ => return None,
    })
}

/// Every struct a row nests. `Unwrap` here is the payout of an unshield-unwrap, not the op of that name.
const NESTED: &[(&str, &str)] = &[
    ("G1", "bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1"),
    ("ZetherSingle", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 yTo,G1 cOut,G1 dOut,G1 cDeb,G1 cAud"),
    ("ZetherLeg", "G1 yTo,G1 cOut,G1 cAud,G1 dAud"),
    ("ZetherMulti", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo"),
    ("ZetherBurn", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes32 beneficiaryUA,G1 yFrom"),
    // ZTX-0020: the taxed payment from the confidential balance (kinds 10, 11)
    ("ZetherTaxPay", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax"),
    // group 3g (KV-8): every PQZ debit names its key version after `fromUA`; group 3h (pqz-proof-path spec §3.2, §10): the holder's
    // `ownTag` after `salt` (op 1, op 7) and after `beneficiaryUA` (the burn forms), a named field like every other
    // the three-key model (CTR-PQZ-0038, -0040): `uFrom` after `vAuditor`, the two sealed openings last (all empty without the opening)
    ("PqzTransferArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor"),
    ("PqzOpening", "bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed"),
    ("PqzLeg", "bytes32 ua,bytes v,bytes vAuditor"),
    ("PqzMultiArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,uint256 decoyFee,bytes16 salt,bytes32 ownTag,bytes[] u,PqzLeg[] legs,bytes vFrom,bytes sealedMemo"),
    // PTX-0031: the taxed confidential payment of the kinds 12 and 13
    ("PqzPayWithTaxArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor"),
    ("PqzBurnArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes32 ownTag,bytes u,bytes vFrom"),
    ("Unwrap", "address underlying,bytes32 recipient,uint256 amount,uint256 minOut"),
    // group 3f (spec §5.1, §11.1): the verdict the node rebuilds (never a job's), the pair every PQZ debit takes last, and a job's
    // named `pqz_verdict` sub-object (the verifier's epoch, its `validUntil`, its signature; also a PQZ verifier's answer)
    ("PqzVerdict", "address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil"),
    ("PqzSignedVerdict", "PqzVerdict pqzVerdict,UASig sig"),
    ("PqzVerdictJob", "uint32 pqzVerifierEpoch,uint64 validUntil,UASig auth"),
    ("MetaTransfer", "address from,address to,uint256 value,bytes32 entryRef,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient"),
    ("UAMetaTransfer", "bytes32 from,bytes32 to,uint256 value,bytes32 entryRef,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient"),
    ("TradeOrder", "address from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,address relayer,address dex,address destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    ("UATradeOrder", "bytes32 from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,address relayer,address dex,bytes32 destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    ("WrapOrder", "address from,address wrappedToken,uint256 amount,uint256 minMinted,uint256 minFill,uint256 fee,address relayer,address destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    ("UAWrapOrder", "bytes32 from,address wrappedToken,uint256 amount,uint256 minMinted,uint256 minFill,uint256 fee,address relayer,bytes32 destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    ("DexOrder", "address sellToken,TradeOrder order"),
    // the calldata-only structs: `UASig`, the account's `AccountSig`, the registry's and the DEX's
    ("InnerSig", "uint16 index,bytes sig"),
    ("MemberSig", "uint16 index,InnerSig[] members,bytes sig"),
    ("UASig", "bytes keyData,bytes signature,MemberSig[] members"),
    ("AccountSig", "uint256 keyIndex,bytes32[] proof,bytes signature"),
    ("SubjectKey", "uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash"),
    ("KemKey", "uint8 scheme,bytes mlkemEk,bytes32 x25519"),
    ("UAPaymentKemAttr", "uint8 family,uint64 version,KemKey kem,UASig sig"),
    ("UAAttrs", "bytes pqzKey,bytes32 pqzPopHash,KemKey kem,bytes32 kemPkHash,UAPaymentKemAttr[] paymentKems"),
    ("MsigMember", "uint16 kind,bytes32 id,uint16 weight"),
    ("MsigStructure", "uint16 threshold,MsigMember[] members"),
    ("WebAuthnKey", "bytes32 x,bytes32 y,bytes32 rpIdHash"),
    ("MuSig2Key", "bytes aggKey,bytes[] memberKeys"),
    ("FrostMember", "bytes[] commitments,bytes r,bytes32 z"),
    ("FrostKey", "bytes groupKey,uint16 threshold,FrostMember[] members"),
    ("BlsMultiMember", "bytes key,uint16 weight"),
    ("BlsMultiKey", "bytes aggKey,uint16 threshold,BlsMultiMember[] members"),
    ("DexLeg", "address sellToken,uint8 shape,TradeOrder order,UATradeOrder uaOrder,bytes sig,UASig auth,uint256 fill"),
    ("Settlement", "bytes32 ref,DexLeg taker,DexLeg[] makers"),
    ("ExchangeLeg", "address sellToken,uint8 shape,TradeOrder order,UATradeOrder uaOrder,bytes sig,UASig auth,uint256 sellFill,uint256 receiveFill"),
    ("Interaction", "address target,bytes data"),
    ("ExchangePlan", "bytes32 ref,ExchangeLeg[] legs,address[] extraTokens"),
    ("HybridPlan", "bytes32 ref,DexLeg taker,DexLeg[] makers,uint256 outsideSell,uint256 outsideFloor,address[] extraTokens"),
    // CTR-DEX-0030: the liquidity order (signed in the DEX's domain) and its plan; three levels, the lists bounded (`LIQUIDITY_MAX`)
    ("LiquidityToken", "address token,uint256 amount"),
    ("LiquidityOrder", "bytes32 from,LiquidityToken[] inputs,LiquidityToken[] outputs,address positionManager,address positionReader,uint256 positionIn,bytes32 positionPool,int24 tickLower,int24 tickUpper,uint128 minLiquidity,bytes32 recipient,uint256 fee,address relayer,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    ("LiquidityPlan", "bytes32 ref,LiquidityOrder order,UASig auth,uint256[] pull,uint256 positionId,address[] extraTokens"),
    // `IGovernance.GrantTerms`: flat, so a decode is one level deep; its `hashStruct` is the signed word, the struct the argument
    ("GrantTerms", "uint128 min,uint128 max,uint128 total,uint128 perWindow,uint32 window,uint64 validUntil,uint32 maxUses,bool delegable,bytes32 scope"),
    // group 3l (wrap limits spec 2026-11-10 §6, §9): a leg's limits, the router's `UASetWrapLimits` takes an array of them
    ("WrapLimit", "uint24 perUser,uint64 tokenWide,uint32 period"),
    ("WrapLegLimits", "address underlying,uint8 unitExp,uint16 decayDays,WrapLimit wrapShort,WrapLimit wrapLong,WrapLimit unwrapShort,WrapLimit unwrapLong"),
    // CTR-GOV-0034: a digest of the PQZ pool's hash, the members of the router's `UAPqzPoolExclude.path`
    ("PqzPoolDigest", "uint256 w0,uint256 w1"),
    // PQP-0081: a PQZ pool entry's delivery, a member of `UAPqzPoolDepositHidden` (pqz-pool L2 Task 10)
    ("PqzPoolDelivery", "uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo"),
    // PQP-0021: the hidden deposit's step 2, unsigned (a proof over the step-1 credit; pqz-pool L2 Task 11)
    ("PqzPoolNoteIn", "bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock"),
    // PQP-0024: the public deposit's struct, signed by the depositor in the call's own arguments (`poolAuth`; pqz-pool L2 Task 12)
    ("PqzPoolPublicDeposit", "bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock"),
    // PQP-0026: the public withdraw's struct, unsigned (`ctx` binds it; pqz-pool L2 Task 13)
    ("PqzPoolWithdraw", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock"),
    // PQP-0027: the merged hidden withdraw's struct, unsigned (`ctx` binds it), and its output ciphertext in the stored form
    // (pqz-pool L2 Task 14)
    ("PqzPoolWithdrawHidden", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock"),
    ("PqzPoolOutput", "bytes u,bytes vRecipient,bytes vAuditor,PqzOpening openingTo,PqzOpening openingAuditor"),
    // PQP-0028: the two-step hidden withdraw's structs, unsigned (`ctx` binds each; pqz-pool L2 Task 15)
    ("PqzPoolWithdrawStepA", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock"),
    ("PqzPoolWithdrawStepB", "bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    // PPX-0041: the taxed step B's struct, unsigned (`ctx` binds it), and its output, on the kinds 12 and 13 only
    ("PqzPoolPayWithTax", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    ("PqzPoolTaxOutput", "bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes vFee,bytes vFeeAuditor,bytes uFee,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFee,PqzOpening openingFeeAuditor,bytes envPayee,uint64 envPayeeKemVersion,bytes envTax,uint64 envTaxKemVersion,bytes sealedRef"),
    // SAU-0030, SAU-0033, SAU-0039 (spec 2026-12-27-second-auditor.md): what a PQZ payment with a second auditor C adds to its twin's
    // arguments, one named struct per entry; the taxed step B with C has its own struct and output
    ("PqzSecondAuditorArgs", "bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode"),
    ("PqzTaxSecondAuditorArgs", "bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes vNetSecondAuditor,bytes uTax,PqzOpening openingSecondAuditor"),
    ("PqzPoolWithdrawHiddenSecondAuditorArgs", "bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,bytes vSecondAuditor,PqzOpening openingSecondAuditor"),
    ("PqzPoolWithdrawStepASecondAuditorArgs", "bytes32 secondAuditorUA,bytes32 payId"),
    ("PqzPoolWithdrawStepBSecondAuditorArgs", "uint64 secondAuditorKeyVersion,bytes vSecondAuditor,PqzOpening openingSecondAuditor"),
    ("PqzPoolPayWithTaxSecondAuditor", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint64 secondAuditorKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    ("PqzPoolTaxSecondAuditorOutput", "bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes vNetSecondAuditor,bytes vFee,bytes vFeeAuditor,bytes uFee,bytes uTax,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,PqzOpening openingFee,PqzOpening openingFeeAuditor,bytes envPayee,uint64 envPayeeKemVersion,bytes envTax,uint64 envTaxKemVersion,bytes sealedRef"),
    // PQP-0029: the link's open struct, unsigned (`ctx` binds it), and its ciphertext in the stored form (pqz-pool L2 Task 16)
    ("PqzPoolLinkOpen", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    ("PqzPoolLink", "bytes u,bytes v"),
    // PQP-0030: the ragequit's struct, signed by the depositor in the call's own arguments (`poolAuth` over
    // `PqzPoolRagequitAuth(r, proofHash)`; pqz-pool L2 Task 17)
    ("PqzPoolRagequit", "bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock"),
    // PQP-0038: the ASP's root post, signed by the pool's `aspUA` in the call's own arguments (`auth`; pqz-pool L2 Task 19)
    ("PqzPoolAspRoot", "bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock"),
    // owner 2026-11-12 (creations relayable): `IFactoryToken.TokenConfig` (CTR-TOK-0025) and `ISCaaSDex.DexConfig` by their field names, read
    // from named JSON; the node ABI-encodes them as the factory's `initArgs` and signs `initHash = keccak256(initArgs)` (`init!`)
    // round 3zb (CTR-GOV-0029): `burner` the sixth seat; round 3zc (CTR-GOV-0030): `maxWrapSupply` after `maxSupply`; a config
    // without either is refused by name (`args.config.roles.burner: missing`), never filled with a default
    ("TokenRoles", "bytes32 minter,bytes32 rateAdmin,bytes32 guardian,bytes32 issuer,bytes32 compliance,bytes32 burner"),
    ("TokenLeg", "address underlying,uint256 num,uint256 den"),
    ("TokenRate", "uint32 rateDelay,uint16 maxRateStepBps"),
    ("ConfidentialConfig", "bytes auditorKey,uint256 shieldScale,uint256 maxShielded,uint256 confidentialFee,uint8 disclosureMode,uint8 auditorMode,uint256 minDecoyFee,uint8 pqzVerifyMode,bytes32 pqzVerifierUA,bool pqzVerifierFixed,uint8 proofStore,uint64 verifierFee,uint64 verifierFeeMax,bool pqzOwnKey,bool pqzOpening,uint8 pqzProofCarry,PqzPoolConfig pqzPool,ZetherPoolConfig zetherPool"),
    // PQP-0001, ZAP-0001: the two anonymity designs' pool fields, after `pqzProofCarry` (CTR-PQZ-0082), `pqzPool` then `zetherPool`; every field named
    // (`mode` too: a config without it is refused by name, never read as 0 `DEFAULT`)
    ("PqzPoolConfig", "uint8 mode,uint8 hashMatrix,uint8 hashKind,uint8 ragequitMode,uint8 associationMode,bytes32 aspUA,bool auditorLink,uint64[] denominations,uint64 maxFee"),
    ("ZetherPoolConfig", "uint8 mode,uint64[] denominations,uint8 ragequitMode,bool auditorLink,uint8 associationMode,bytes32 aspUA,uint8 depositProofSystem"),
    // ZAP-0055: a pool entry's delivery, an unsigned argument; the token hashes it into the signed `deliveryHash` (0 for the empty form)
    ("ZetherPoolDelivery", "uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo"),
    // ZAP-0015, ZAP-0084 (anonymity contract spec §5.1): the hidden deposit's signed statement (`transfer` the `ZetherMulti` the
    // transfer entries sign), its unsigned Σ link (ZAP-0039) with the PoK of `cCp` (ZAP-0067); the token hashes the link into the
    // signed `sigmaHash`
    ("ZetherPoolDepositHiddenStatement", "bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock"),
    ("ZetherPoolOpeningPok", "G1 a,uint256 zV,uint256 zR0,uint256 zR1"),
    ("ZetherPoolSigma", "G1 cCp,G1 a1,G1 a2,uint256 zV,uint256 zS,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok"),
    // ZAP-0022, ZAP-0084 (anonymity contract spec §5.4): the ragequit's signed statement
    // ZPX-0010 (pool taxed payment): the taxed withdraw's named arguments, as its context hashes them
    ("ZetherPoolPayWithTax", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass"),
    ("ZetherPoolRagequitStatement", "bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock"),
    // ZAP-0019, ZAP-0084 (anonymity contract spec §5.3): the withdraw's own fields (unsigned: the proof is the authority) and the
    // auditor link it carries (all zero where the token takes none, ZAP-0020 (6))
    ("ZetherPoolWithdraw", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock"),
    ("ZetherPoolAuditorLink", "G1 cA,G1 dA,G1 cCp,G1 a1,G1 a2,G1 a3,uint256 zL,uint256 zT,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok"),
    // ZAP-0061, ZAP-0065, ZAP-0084 (anonymity contract spec §5.7): the hidden-amount withdraw's own fields, its credit and the
    // credit's Σ link with the PoK of `cCpW`
    ("ZetherPoolWithdrawHidden", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock"),
    ("ZetherPoolCredit", "G1 cW,G1 dW,G1 cWa,G1 dWa,G1 cCpW"),
    ("ZetherPoolCreditSigma", "G1 a1,G1 a2,G1 a3,G1 a4,G1 a5,uint256 zW,uint256 zS,uint256 zT,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok"),
    // ZPX-0004, ZPX-0010 (pool taxed payment): the taxed withdraw's credit, one leg per party, and its Σ link
    ("ZetherPoolTaxCreditLeg", "G1 c,G1 cA,G1 dA,G1 v"),
    ("ZetherPoolTaxCredit", "G1 dW,G1 cCpW,ZetherPoolTaxCreditLeg net,ZetherPoolTaxCreditLeg tax,ZetherPoolTaxCreditLeg relayFee"),
    ("ZetherPoolTaxSigmaLeg", "G1 a2,G1 a3,G1 a4,G1 a6,uint256 zV,uint256 zT,uint256 zG"),
    ("ZetherPoolTaxSigma", "G1 a1,G1 a5,ZetherPoolTaxSigmaLeg net,ZetherPoolTaxSigmaLeg tax,ZetherPoolTaxSigmaLeg relayFee,uint256 zS,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok"),
    // SAU-0030, SAU-0039: what the Zether pool's payouts with a second auditor C add to their twins' arguments
    ("ZetherPoolWithdrawHiddenSecondAuditorArgs", "bytes32 secondAuditorUA,bytes32 payId,G1 cWa2,G1 a6"),
    ("ZetherPoolPayWithTaxSecondAuditorArgs", "bytes32 secondAuditorUA,G1 cA2,G1 a7,bytes envelopePayee,bytes envelopeTax,bytes splitMemo"),
    ("RegulatedParams", "address complianceRegistry,uint64 requiredFlags,uint64 deniedFlags,bytes32 termsHash,bytes32 taxRecipient"),
    ("TokenConfig", "string name,string symbol,uint8 decimals,uint256 features,uint256 lockedFeatures,bytes32 admin,TokenRoles roles,uint256 initialSupply,address initialHolder,TokenLeg[] legs,TokenRate rate,ConfidentialConfig conf,uint64 grantDelay,address rescueTo,uint256 maxSupply,uint256 maxWrapSupply,RegulatedParams reg"),
    ("DexConfig", "bytes32 admin,uint32 relayerSharePpm,address treasury,bool listedOnly,uint64 grantDelay,address rescueTo,uint256 features,uint256 lockedFeatures"),
    // round 3r (spec 2026-11-10-admin-not-owner.md §5.4): a release env, the router's three publishes take one (bounded below)
    ("Env", "address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes"),
    // CTR-GOV-0027: `setChainEntries`' named struct (flat, one level), nested in `UASetChainEntries`
    ("ChainEntries", "address relayFeeRouter,bytes32 relayFeeRouterCodeHash,bytes32 relayFeeExecutorCodeHash,address complianceRegistry,bytes32 complianceRegistryCodeHash,address smartKeyAccountFactory,bytes32 smartKeyAccountFactoryCodeHash,address zetherStatements,bytes32 zetherStatementsCodeHash"),
    // `IPqChat`'s records (UA-7 spec §4.1, topics spec §2), by the contract's field names; `Wrap` here is a member's key wrap, not
    // the op of that name
    ("MemberKey", "bytes32 ua,uint64 keyId,bytes32 via"),
    ("Wrap", "bytes32 member,uint64 keyId,bytes mlkemCt,bytes32 x25519Eph,bytes sealedKey"),
    ("PqChatSession", "bytes32 creator,uint64 nonce,bytes32 homeChain,address homeChatContract,bytes32[] admins,MemberKey[] members,bytes32[] wrapHashes,bytes sealedInfo,uint8 groupMode,uint32 pathRefreshBound,bytes32 confirmTag,uint16 treeLeaves"),
    ("PqChatEpoch", "bytes32 sessionId,bytes32 author,uint64 nonce,uint64 epoch,bytes32 parentEpochId,bytes32[] admins,MemberKey[] members,bytes32[] wrapHashes,bytes sealedInfo"),
    ("PqChatLeave", "bytes32 sessionId,bytes32 epochId,bytes32 member,uint64 nonce"),
    ("PqChatRemove", "bytes32 sessionId,bytes32 epochId,uint64 nextEpoch,bytes32[] members,bytes32 admin,uint64 nonce"),
    ("PqChatMessage", "bytes32 sessionId,bytes32 epochId,bytes32 sender,bytes16 device,uint64 counter,bytes32[] parents,bytes ciphertext"),
    ("PqTopic", "bytes32 admin,uint64 nonce,bytes32 homeChain,address homeChatContract,string name,bytes about,bool openReplies"),
    ("PqTopicUpdate", "bytes32 topicId,uint64 seq,string name,bytes about,bool openReplies"),
    ("PqTopicWriter", "bytes32 topicId,bytes32 writer,bool granted,uint64 seq"),
    ("EntryRef", "bytes32 chainUid,address pqchat,bytes32 entryId,bytes32 contentHash"),
    ("PqTopicEntry", "bytes32 topicId,bytes32 author,uint64 nonce,bytes32 parentId,EntryRef ref,string mediaType,bytes body"),
    ("PqTopicEdit", "bytes32 entryId,bytes32 author,uint64 nonce,uint32 version,string mediaType,bytes body"),
    ("PqTopicVote", "bytes32 entryId,bytes32 voter,int8 value,uint64 seq"),
    // CTR-CHAT-0027 (spec 2026-11-23-pqchat-treekem §6): the tree records by the contract's field names; `PathList` is hashed into
    // `ctListHash`, never sent whole; the rows' lists at the contract's bounds ([`tree_lists`], [`tree_shape`])
    ("TreeAdd", "uint32 leaf,bytes32 ua,uint64 keyId,bytes32 via,bytes32 kemHash"),
    ("TreeRemove", "uint32 leaf,bytes32 ua,uint64 keyId"),
    ("PqChatCommit", "bytes32 sessionId,bytes32 author,uint64 nonce,uint64 epoch,bytes32 parentEpochId,bytes32 treeId,bytes32 parentTreeHash,uint32 leaf,uint64 keyId,uint32 leaves,bytes32[] admins,TreeRemove[] removes,TreeAdd[] adds,bytes32[] wrapHashes,bytes32[] nodeKeyHashes,uint32 ctCount,bytes32 ctListHash,bytes32 treeHash,bytes sealedInfo,bool pathless,bytes32 confirmTag"),
    ("PathList", "uint32[] ctTargets,bytes32[] ctHashes"),
    ("PathCt", "bytes mlkemCt,bytes32 x25519Eph,bytes sealedSecret"),
    ("PqChatTreeLeave", "bytes32 sessionId,bytes32 treeId,bytes32 epochId,bytes32 member,uint64 nonce"),
    ("PqChatTreeRemove", "bytes32 sessionId,bytes32 treeId,bytes32 epochId,uint64 nextEpoch,bytes32[] members,bytes32 admin,uint64 nonce"),
    // `IPqVault`'s records (pqvault spec §5.2), by the contract's field names; `MemberKey` and `Wrap` are PqChat's
    ("PqVaultCreate", "bytes32 creator,uint64 nonce,uint8 mode,bytes32 homeChain,address homeVaultContract,bytes32[] admins,MemberKey[] members,bytes32[] wrapHashes,uint16 passKdf,bytes32 passSalt,bytes sealedInfo,uint8 groupMode"),
    ("PqVaultEpoch", "bytes32 vaultId,bytes32 author,uint64 nonce,uint64 epoch,bytes32 parentEpochId,bytes32[] admins,MemberKey[] members,bytes32[] wrapHashes,uint16 passKdf,bytes32 passSalt,bytes sealedInfo"),
    ("PqVaultLeave", "bytes32 vaultId,bytes32 epochId,bytes32 member,uint64 nonce"),
    ("PqVaultRemove", "bytes32 vaultId,bytes32 epochId,uint64 nextEpoch,bytes32[] members,bytes32 admin,uint64 nonce"),
    ("PqVaultItem", "bytes32 vaultId,bytes32 epochId,bytes32 author,uint64 nonce,bytes ciphertext"),
    ("PqVaultEdit", "bytes32 itemId,bytes32 epochId,bytes32 author,uint64 nonce,uint32 version,bytes ciphertext"),
    ("PqVaultBatch", "bytes32 vaultId,bytes32 epochId,bytes32 author,uint64 nonce,PqVaultItem[] items"),
];

/// `(struct, entry, contract kinds, fields, plan)`. `E` = the envelope fields. The plan is the entry's arguments in order;
/// empty = `E`, the fields between `from` and the envelope, the signature. Tokens: `E`; a field (`a.b`: member `b` of the struct
/// field `a`, ZAP-0084); `name:Type`, an argument
/// that is not signed; `(a,b)`, a tuple of fields; `[x]`, a one-element array; `$`, the whole struct; `wrap!x`, a `UAWrapOrder`
/// field as the `UATradeOrder` it is cancelled through; `@`, the signature: `UASig` on a merged entry (a `UA*` struct, `auth`),
/// `AccountSig` on the account's own entries (`auth`), `bytes` on the address entries left (`signature`); `@bytes` / `@ua` where
/// the entry differs.
///
/// ua-mtx-merge (CTR-MTX-0030): one signed entry per operation, `mtx<Op>(UAEnvelope, …, UASig)` signing `UA<Op>`, for a native id
/// (an address zero-padded, its own key) and a derived UA alike; the address forms of merged operations and the `ua<Op>` names
/// are in `legacy/ua-mtx-merge/`. The address entries left: the five wraps (`Envelope`, `bytes`), `SmartKeyAccount`'s own, the
/// DEX's outside-token cancel and invalidation, the two Zether owner statements (signed as `UASig` of `ua`, no envelope).
const TYPED: &[(&str, &str, &[&str], &str, &str)] = &[
    ("CancelNonce", "mtxCancelNonce", A, "address from,uint256 lane,E", "E lane @bytes"),
    ("UACancelNonce", "mtxCancelNonce", TWG, "bytes32 from,uint256 lane,E", ""),
    ("UABurn", "mtxBurn", T, "bytes32 from,uint256 amount,E", ""),
    ("Wrap", "mtxWrap", T, "address from,uint256 amount,E", ""),
    ("WrapLeg", "mtxWrapLeg", T, "address from,address underlying,uint256 amount,E", ""),
    ("UAUnwrap", "mtxUnwrap", T, "bytes32 from,uint256 wrapped,address recipient,uint256 minOut,E", ""),
    ("UAUnwrapLeg", "mtxUnwrapLeg", T, "bytes32 from,address underlying,uint256 wrapped,address recipient,uint256 minOut,E", ""),
    ("AddReserve", "mtxAddReserve", T, "address from,address underlying,uint256 amount,E", ""),
    ("WrapToUA", "mtxWrapToUA", T, "address from,address underlying,uint256 amount,bytes32 to,E", ""),
    ("UAUnwrapToUA", "mtxUnwrapToUA", T, "bytes32 from,address underlying,uint256 wrapped,bytes32 to,uint256 minOut,E", ""),
    ("UAShield", "mtxShield", ZP, "bytes32 from,bytes32 toUA,uint256 amount,E", ""),
    ("WrapShield", "mtxWrapShield", ZP, "address from,address underlying,uint256 amountIn,bytes32 toUA,E", ""),
    // group 3g (KV-10): the rollover is one row per kind: Zether keeps its form; the PQZ one (`UAPqzRollOver`, its EIP-712 struct
    // `UARollOver`, [`primary_of`]) and the prepare name the key version, 100 bytes of static arguments
    ("UARollOver", "mtxRollOver", Z, "bytes32 from,bytes32 ua,uint256 n,E", ""),
    ("UAPqzRollOver", "mtxRollOver", P, "bytes32 from,bytes32 ua,uint64 keyVersion,uint256 n,E", ""),
    ("UAPrepareAcc", "mtxPrepareAcc", P, "bytes32 from,bytes32 ua,uint64 keyVersion,uint256 half,E", ""),
    // the mandate wallets in the merged form (Q6, MD-11): owner and delegate are ids
    ("UASetMandate", "mtxSetMandate", W, "bytes32 from,address token,bytes32 delegate,uint128 maxPerPayment,uint128 maxPerPeriod,uint64 periodSeconds,uint64 expiry,E", ""),
    ("UASetPayee", "mtxSetPayee", W, "bytes32 from,address token,bytes32 payee,bool allowed,E", ""),
    ("UARevokeMandate", "mtxRevokeMandate", W, "bytes32 from,address token,E", ""),
    // pay-meta-tax spec §2.4: the wallet's pay takes the `PayMeta` its signed `entryRef` commits to, last and unsigned
    ("UAPayUnderMandate", "mtxPayUnderMandate", W, "bytes32 from,address token,bytes32 payee,uint256 amount,bytes32 entryRef,uint64 epoch,E", "E token payee amount entryRef epoch @ meta:PayMeta"),
    ("UADelegateRevoke", "mtxDelegateRevoke", W, "bytes32 from,address token,uint64 epoch,E", ""),
    ("UAExecute", "mtxExecute", W, "bytes32 from,address target,uint256 value,bytes data,E", ""),
    ("AddKey", "mtxAddKey", A, "address from,uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash,E", ""),
    ("RemoveKey", "mtxRemoveKey", A, "address from,uint256 index,E", ""),
    ("RotateKey", "mtxRotateKey", A, "address from,uint256 index,uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash,E", ""),
    ("SetGuardian", "mtxSetGuardian", A, "address from,address guardian,E", ""),
    ("CancelRecovery", "mtxCancelRecovery", A, "address from,E", ""),
    ("Execute", "mtxExecute", A, "address from,address target,uint256 value,bytes data,E", ""),
    ("UAPqzTransferSingle", "mtxConfidentialTransferSingle", P, "bytes32 from,PqzTransferArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,E", PQZ_PLAN),
    ("UAPqzTransferSingleCompact", "mtxConfidentialTransferSingleCompact", P, "bytes32 from,PqzTransferArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,E", PQZ_PLAN),
    // PQP-0020 (pqz-pool L2 Task 10): the hidden deposit's step 1, op 1 to `POOL_SINK` with the commitment and the delivery
    ("UAPqzPoolDepositHidden", "mtxPoolDepositHidden", P, "bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,E", "E args commitment delivery proof pqzAuth:UASig accHint @ verdict"),
    // PTX-0030: the taxed confidential payment (op 16), declared by the kinds 12 and 13 only
    ("UAPqzPayWithTax", "mtxConfidentialPayWithTax", P, "bytes32 from,PqzPayWithTaxArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,E", PQZ_PLAN),
    ("UAPqzTransfer", "mtxConfidentialTransfer", P, "bytes32 from,PqzMultiArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,E", PQZ_PLAN),
    ("UAPqzTransferCompact", "mtxConfidentialTransferCompact", P, "bytes32 from,PqzMultiArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint,E", PQZ_PLAN),
    ("UAPqzUnshield", "mtxUnshield", P, "bytes32 from,PqzBurnArgs args,uint256 amount,bytes32 recipient,bytes proof,bytes accHint,E", PQZ_BURN_PLAN),
    ("UAPqzUnshieldUnwrap", "mtxUnshieldUnwrap", P, "bytes32 from,PqzBurnArgs args,Unwrap unwrap,bytes proof,bytes accHint,E", PQZ_UNWRAP_PLAN),
    ("UAZetherTransferSingle", "mtxConfidentialTransferSingle", Z, "bytes32 from,ZetherSingle args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E", ""),
    ("UAZetherTransfer", "mtxConfidentialTransfer", Z, "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E", ""),
    ("UAZetherTransferCompact", "mtxConfidentialTransferCompact", Z, "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E", ""),
    ("UAZetherUnshield", "mtxUnshield", Z, "bytes32 from,ZetherBurn args,uint256 amount,bytes32 recipient,bytes proof,E", ""),
    ("UAZetherUnshieldUnwrap", "mtxUnshieldUnwrap", Z, "bytes32 from,ZetherBurn args,Unwrap unwrap,bytes proof,E", ""),
    ("UAZetherPayWithTax", "mtxConfidentialPayWithTax", Z, "bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,E", ""),
    // SAU-0030, SAU-0072: the payments with a second auditor C. `cAud2`, C's copy of each leg (of the payee's leg alone on the taxed one),
    // is on the wire and bound by the proof, not a word of the signed struct (SAU-0031); the PQZ rows take C's part as `second`
    ("UAZetherTransferSecondAuditor", "mtxConfidentialTransferSecondAuditor", Z, "bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes32 payId,uint8 recordMode,bytes proof,E", "E args (cAud2:G1[],auditorUA,auditorCheck,secondAuditorUA,payId,recordMode) proof @"),
    ("UAZetherPayWithTaxSecondAuditor", "mtxConfidentialPayWithTaxSecondAuditor", Z, "bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes proof,E", "E args (cAud2:G1,auditorUA,auditorCheck,secondAuditorUA) proof @"),
    ("UAPqzTransferSecondAuditor", "mtxConfidentialTransferSecondAuditor", P, "bytes32 from,PqzMultiArgs args,PqzSecondAuditorArgs second,bytes proof,bytes accHint,E", PQZ_SECOND_PLAN),
    ("UAPqzPayWithTaxSecondAuditor", "mtxConfidentialPayWithTaxSecondAuditor", P, "bytes32 from,PqzPayWithTaxArgs args,PqzTaxSecondAuditorArgs second,bytes proof,bytes accHint,E", PQZ_SECOND_PLAN),
    ("UARollOverSigned", "mtxRollOverSigned", Z, "bytes32 from,bytes32 ua,uint64 expectedPendingSeq,uint64 validUntilBlock,E", OWNER_ROLL_PLAN),
    ("UASetRollOverMode", "mtxSetRollOverMode", Z, "bytes32 from,bytes32 ua,uint8 rollOverMode,uint64 validUntilBlock,E", OWNER_MODE_PLAN),
    ("UARollOverBatch", "mtxRollOverBatch", Z, "bytes32 from,bytes32[] uas,E", ""),
    // the pay entries (pay-meta-tax spec §2.1, §5.3): `PayMeta` last (spec §7.1: `meta` named per schema, the node builds the body);
    // `mtxPay` signs the payment `UAMetaTransfer` itself (its fields the envelope's and `to`, `value`, `entryRef`)
    ("UAMetaTransfer", "mtxPay", T, "bytes32 from,bytes32 to,uint256 value,bytes32 entryRef,E", "$ @ meta:PayMeta"),
    ("UAPayeeFee", "mtxPayWithPayeeFee", T, "UAMetaTransfer payment,uint256 fee,address feeRecipient,uint256 validUntil", "payment payerSig:UASig fee feeRecipient validUntil @ meta:PayMeta"),
    ("UAPayWithTax", "mtxPayWithTax", T, "UAMetaTransfer payment,uint8 taxMode,uint256 tax", "payment taxMode tax @ meta:PayMeta"),
    // pay-meta-tax spec §4 (O4): the payer's own lane
    ("UARelayFee", "mtxRelayFee", T, "bytes32 from,address target,bytes32 callDataHash,bytes32 payee,uint256 value,uint256 batch,uint256 nonce,uint256 validUntil,address relayer", "from target callDataHash payee value batch nonce validUntil @"),
    ("UAWrapOrder", "mtxWrapOrder", T, "bytes32 from,address wrappedToken,uint256 amount,uint256 minMinted,uint256 minFill,uint256 fee,address relayer,bytes32 destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil", "underlying:address $ @"),
    ("CancelUAOrder", "mtxCancelOrder", T, "UATradeOrder order", "order @"),
    ("CancelUAWrapOrder", "mtxCancelOrder", T, "UAWrapOrder order", "wrap!order @"),
    ("CancelDexOrder", "mtxCancelOrders", D, "DexOrder order", "[order] [@]"),
    ("ZetherRollOver", "mtxRollOverSigned", Z, "bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock", "ua expectedPendingSeq validUntilBlock @ua"),
    // CTR-PQZ-0041: the holder's rollover with skip marks on an opening token; the call takes the signed n and skip, the token reads
    // `rollSeq`, `rolled`, `entriesHash` and `chainUid` itself
    ("PqzRollOver", "mtxRollOverSigned", P, "bytes32 ua,uint64 keyVersion,uint64 rollSeq,uint64 rolled,uint64 n,uint64[] skip,bytes32 entriesHash,uint64 validUntilBlock,bytes32 chainUid", "ua keyVersion n skip validUntilBlock @ua"),
    ("ZetherSetRollOverMode", "mtxSetRollOverMode", Z, "bytes32 ua,uint8 mode,uint64 modeNonce,uint64 validUntilBlock", "ua mode validUntilBlock @ua"),
    // ZAP-0017, ZAP-0084 (anonymity contract spec §5.2): the public deposit, signed by the depositor (purpose `zether-pool`); the call takes
    // the delivery, the token reads `chainUid` and hashes the delivery into `deliveryHash` itself
    ("ZetherPoolDepositPublic", "mtxPoolDepositPublic", Z, "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock", "depositor denomination rightPair salt nonce delivery:ZetherPoolDelivery validUntilBlock @ua"),
    // ZAP-0015, ZAP-0084 (anonymity contract spec §5.1): the hidden deposit, signed by the depositor (purpose `zether-pool`); the call
    // takes three members of the signed statement (`a.b` plan tokens) and, unsigned, the two proofs, the Σ link and the delivery;
    // the token reads `chainUid`, derives `depositor` and `label`, and hashes the delivery, the proofs and the link itself
    ("ZetherPoolDepositHidden", "mtxPoolDepositHidden", Z, "ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash", "statement.transfer transferProof:bytes statement.leaf sigma:ZetherPoolSigma depositProof:bytes delivery:ZetherPoolDelivery statement.validUntilBlock @ua"),
    // ZAP-0022, ZAP-0084 (anonymity contract spec §5.4): the ragequit, signed by the label's depositor (purpose `zether-pool`); the
    // call takes five members of the signed statement and, unsigned, the proof; the token reads `chainUid` and hashes the proof itself
    ("ZetherPoolRagequit", "mtxPoolRagequit", Z, "ZetherPoolRagequitStatement statement,bytes32 proofHash", "statement.label statement.leafIndex statement.amount statement.nullifier statement.validUntilBlock proof:bytes @ua"),
    // ZAP-0026, ZAP-0084 (anonymity contract spec §5.6): an ASP root, signed by the pool's `aspUA` (purpose `zether-pool`); the
    // call takes `root`, `seq`, `validUntilBlock`; the token reads `chainUid`
    ("ZetherPoolAspRoot", "mtxPoolSetAspRoot", Z, "bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock", "root seq validUntilBlock @ua"),
    // ZPX-0003 (pool taxed payment): the context the taxed withdraw is proven over; no entry of its own, nobody signs it
    ("ZetherPoolPayWithTaxCtx", "", Z, "ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash", ""),
    // set-auditor (spec §5.2): the new auditor's `AuditorConsent` in a confidential token's domain, no entry (the node relays the
    // consent a client built beside the holder's op, it never builds one)
    ("AuditorConsent", "", ZP, "address token,bytes32 auditor,uint32 epoch,bytes32 chainUid", ""),
    // ABS-0006: an auditor's consent to a token's list, likewise
    ("AuditorListConsent", "", ZP, "address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid", ""),
    // PTX-0032: the buyer's authorization of a taxed payment, no entry of its own
    ("PqzTaxAuth", "", P, "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck", ""),
    // SAU-0030: the buyer's authorization of a payment with a second auditor, of a transfer and of a taxed one
    ("PqzSecondAuditorAuth", "", P, "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,uint8 recordMode", ""),
    ("PqzTaxSecondAuditorAuth", "", P, "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion", ""),
    ("PqzAuth", "", P, "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck", ""),
    // the `GovernanceRouter`'s closed table (spec §3.2, ua-mtx-merge T7): `mtx<Op>`, `target` the first op word, fee mode `NONE`;
    // the Change of CTR-GOV-0028 in round 3zb + 3zc (O5, O6, owner 2026-11-13): every op of a role holder and `UASetWrapLimits`
    // names the target's chain word last too (`chainUid`; a job without it is `BAD_PAYLOAD`, old rows in
    // legacy/burner-wrap-caps/typed_v3.rs)
    // CTR-GOV-0033 Change (owner 2026-11-24): the keyed cancel, `lane` in the map the router checks for an op on `target` (no
    // chain word: the router calls no target); its subject's nonce is the router's `mtxNonceFor(target, …)` as every row here
    ("UACancelNonceFor", "mtxCancelNonceFor", GR, "bytes32 from,address target,uint256 lane,E", ""),
    ("UAGrantRole", "mtxGrantRole", GR, "bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,E", ""),
    ("UARevokeRole", "mtxRevokeRole", GR, "bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,E", ""),
    ("UASetGrant", "mtxSetGrant", GR, "bytes32 from,address target,uint8 bit,bytes32 holder,GrantTerms terms,bytes32 chainUid,E", ""),
    ("UACancelGrant", "mtxCancelGrant", GR, "bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,E", ""),
    ("UADisableFeature", "mtxDisableFeature", GR, "bytes32 from,address target,uint8 bit,bytes32 chainUid,E", ""),
    // CTR-GOV-0038: who may be granted a role from now on
    ("UASetRoleHolderLevel", "mtxSetRoleHolderLevel", GR, "bytes32 from,address target,uint8 level,bytes32 chainUid,E", ""),
    ("UATransferAdmin", "mtxTransferAdmin", GR, "bytes32 from,address target,bytes32 newAdmin,bytes32 chainUid,E", ""),
    ("UAAcceptAdmin", "mtxAcceptAdmin", GR, "bytes32 from,address target,E", ""),
    ("UARenounceAdmin", "mtxRenounceAdmin", GR, "bytes32 from,address target,bytes32 chainUid,E", ""),
    ("UARenounceRole", "mtxRenounceRole", GR, "bytes32 from,address target,uint8 bit,bytes32 chainUid,E", ""), // CTR-GOV-0028, owner 2026-11-13
    ("UAMint", "mtxMint", GR, "bytes32 from,address target,address to,uint256 amount,bytes32 chainUid,E", ""),
    ("UAMintToUA", "mtxMintToUA", GR, "bytes32 from,address target,bytes32 to,uint256 amount,bytes32 chainUid,E", ""),
    ("UADisableWrap", "mtxDisableWrap", GR, "bytes32 from,address target,address leg,bytes32 reason,bytes32 chainUid,E", ""),
    ("UAProposeRate", "mtxProposeRate", GR, "bytes32 from,address target,address leg,uint96 num,uint96 den,bytes32 chainUid,E", ""),
    ("UACancelRate", "mtxCancelRate", GR, "bytes32 from,address target,bytes32 chainUid,E", ""),
    ("UAExecuteRate", "mtxExecuteRate", GR, "bytes32 from,address target,bytes32 chainUid,E", ""),
    ("UASetMarket", "mtxSetMarket", GR, "bytes32 from,address target,address base,address quote,bool listed,bytes32 chainUid,E", ""),
    ("UASetExchangeTarget", "mtxSetExchangeTarget", GR, "bytes32 from,address target,address exchangeTarget,bool listed,bytes32 chainUid,E", ""),
    ("UASetListedOnly", "mtxSetListedOnly", GR, "bytes32 from,address target,bool on,bytes32 chainUid,E", ""),
    ("UASetFeeSplit", "mtxSetFeeSplit", GR, "bytes32 from,address target,uint32 relayerSharePpm,address treasury,bytes32 chainUid,E", ""),
    // the controls of the regulated kinds 8-13 (plan T32; regulated-kinds spec §3.1, Q8): the direct entry's parameters;
    // `UAOperatorTransfer` names the moved account `account` (CTR-GOV-0020: `from` is the signer). Vectors: plan T34
    ("UAFreeze", "mtxFreeze", GR, "bytes32 from,address target,bytes32 account,bytes32 ref,bytes32 recordId,bytes32 chainUid,E", ""),
    ("UAUnfreeze", "mtxUnfreeze", GR, "bytes32 from,address target,bytes32 account,bytes32 ref,bytes32 chainUid,E", ""),
    ("UAForceTransfer", "mtxForceTransfer", GR, "bytes32 from,address target,bytes32 recordId,uint256 amount,bytes32 chainUid,E", ""),
    ("UAPause", "mtxPause", GR, "bytes32 from,address target,bytes32 ref,uint64 until,bytes32 chainUid,E", ""),
    ("UAUnpause", "mtxUnpause", GR, "bytes32 from,address target,bytes32 ref,bytes32 chainUid,E", ""),
    ("UARecordOrder", "mtxRecordOrder", GR, "bytes32 from,address target,bytes32 orderId,bytes32 documentHash,bytes32 subject,bytes32 beneficiary,uint256 maxAmount,uint64 freezeUntil,bytes32 chainUid,E", ""),
    ("UARevokeOrder", "mtxRevokeOrder", GR, "bytes32 from,address target,bytes32 recordId,bytes32 reasonRef,bytes32 chainUid,E", ""),
    ("UAOperatorTransfer", "mtxOperatorTransfer", GR, "bytes32 from,address target,bytes32 account,bytes32 to,uint256 amount,bytes32 ref,bytes32 chainUid,E", ""),
    // bit 23 `TAX` (pay-meta-tax spec §6.2): the one PERCENT rate, the recipient
    ("UASetTaxRate", "mtxSetTaxRate", GR, "bytes32 from,address target,uint32 ratePpm,bytes32 chainUid,E", ""),
    ("UASetTaxRecipient", "mtxSetTaxRecipient", GR, "bytes32 from,address target,bytes32 taxRecipient,bytes32 chainUid,E", ""),
    // the taxed confidential payment's configuration (PTX-0005 to PTX-0008; bits 23, 33, 34 of kinds 10 to 13)
    ("UASetConfTaxClass", "mtxSetConfTaxClass", GR, "bytes32 from,address target,uint8 taxClass,uint8 taxMode,uint32 rateMinPpm,uint32 rateMaxPpm,bool capped,uint64 floor,bytes32 chainUid,E", ""),
    ("UARetireConfTaxClass", "mtxRetireConfTaxClass", GR, "bytes32 from,address target,uint8 taxClass,bytes32 chainUid,E", ""),
    ("UASetConfMinAmt", "mtxSetConfMinAmt", GR, "bytes32 from,address target,uint64 minAmt,bytes32 chainUid,E", ""),
    ("UASetConfFeeFloors", "mtxSetConfFeeFloors", GR, "bytes32 from,address target,uint32 feeRatePpm,uint64 feeFloor,bytes32 chainUid,E", ""),
    ("UASetConfTaxAccount", "mtxSetConfTaxAccount", GR, "bytes32 from,address target,bytes32 account,bytes32 chainUid,E", ""),
    ("UASetTaxAccountOf", "mtxSetTaxAccountOf", GR, "bytes32 from,address target,bytes32 seller,bytes32 account,bytes32 chainUid,E", ""),
    // group 3f (spec §4.2): the owner's verifier transfer of a PQZ token (propose, confirm after the notice), its cancel, the
    // immediate revocation
    ("UAPqzSetVerifier", "mtxPqzSetVerifier", GR, "bytes32 from,address target,bytes32 next,bytes32 chainUid,E", ""),
    ("UAPqzCancelVerifier", "mtxPqzCancelVerifier", GR, "bytes32 from,address target,bytes32 chainUid,E", ""),
    ("UAPqzRevokeVerifier", "mtxPqzRevokeVerifier", GR, "bytes32 from,address target,bytes32 chainUid,E", ""),
    // group 3h (PQZ proof path spec §5): bit 24 `PQZ_PROOF`, a holder's `NONE` / `LOG` from the next debit
    ("UASetProofStore", "mtxSetProofStore", GR, "bytes32 from,address target,uint8 next,bytes32 chainUid,E", ""),
    // set-auditor (spec §8, CTR-GOV-0031): bit 32 `AUDITOR`, a holder replaces a confidential token's auditor (the propose and the
    // confirm the same op sent twice); the new auditor's consent rides unsigned beside the struct (`pop` bytes on Zether,
    // `consent` a `UASig` on PQZ), the struct signs `keccak256(newKey)` (EIP-712 `bytes`)
    ("UASetAuditorKey", "mtxSetAuditorKey", GR, "bytes32 from,address target,bytes newKey,uint32 epoch,bytes32 chainUid,E",
        "E target newKey epoch pop:bytes chainUid @"),
    ("UASetAuditorUA", "mtxSetAuditorUA", GR, "bytes32 from,address target,bytes32 newAuditor,uint32 epoch,bytes32 chainUid,E",
        "E target newAuditor epoch consent:UASig chainUid @"),
    // the auditor list (ABS-0003 to ABS-0006), bit 32 too: a PQZ enrolment names the auditor's UA, its consent unsigned beside it; a
    // Zether one signs `keccak256(key)`, the auditor's own proof of possession unsigned beside it; enable, disable and the three
    // assignments are one row for every confidential family
    ("UAEnrolAuditorUA", "mtxEnrolAuditorUA", GR, "bytes32 from,address target,bytes32 auditor,bytes32 chainUid,E", "E target auditor consent:UASig chainUid @"),
    ("UAEnrolAuditorKey", "mtxEnrolAuditorKey", GR, "bytes32 from,address target,bytes key,bytes32 chainUid,E", "E target key pop:bytes chainUid @"),
    ("UAEnableAuditor", "mtxEnableAuditor", GR, "bytes32 from,address target,bytes32 auditorUA,bytes32 chainUid,E", ""),
    ("UADisableAuditor", "mtxDisableAuditor", GR, "bytes32 from,address target,bytes32 auditorUA,bytes32 chainUid,E", ""),
    ("UASetUaAuditor", "mtxSetUaAuditor", GR, "bytes32 from,address target,bytes32 ua,bytes32 auditorUA,bytes32 chainUid,E", ""),
    ("UASetUaAuditorGroup", "mtxSetUaAuditorGroup", GR, "bytes32 from,address target,bytes32 ua,uint32 group,bytes32 chainUid,E", ""),
    ("UASetGroupAuditor", "mtxSetGroupAuditor", GR, "bytes32 from,address target,uint32 group,bytes32 auditorUA,bytes32 chainUid,E", ""),
    // round 3t (CTR-PQZ-0036): the admin's verifier fee of an `OFFCHAIN` PQZ token, no bit
    ("UASetVerifierFee", "mtxSetVerifierFee", GR, "bytes32 from,address target,uint64 next,bytes32 chainUid,E", ""),
    // group 3l (wrap limits spec §9): the owner's limits on a hybrid of the wrapped kinds and bit 26's membership
    ("UASetWrapLimits", "mtxSetWrapLimits", GR, "bytes32 from,address target,WrapLegLimits[] legs,bool netUnwrap,bool wrapList,bool unwrapList,bytes32 chainUid,E", ""),
    ("UASetWrapMember", "mtxSetWrapMember", GR, "bytes32 from,address target,bytes32 account,bool canWrap,bool canUnwrap,bytes32 chainUid,E", ""),
    // round 3zc (CTR-GOV-0030): the admin's two supply caps of the wrapped kinds (bit 31), the propose and the apply the same op
    // sent twice (two nonces; a landed one is a proposal or an apply, its event tells which)
    ("UASetMaxSupply", "mtxSetMaxSupply", GR, "bytes32 from,address target,uint256 maxSupply,bytes32 chainUid,E", ""),
    ("UASetMaxWrapSupply", "mtxSetMaxWrapSupply", GR, "bytes32 from,address target,uint256 maxWrapSupply,bytes32 chainUid,E", ""),
    // round 3s (CTR-GOV-0024, spec 2026-11-10-token-lists.md §6.2, §9): the lists of the regulated kinds 8-13 (bit 8's holder,
    // bit 9's; 1-256 accounts) and the admin's enableFeature of 8, 9 or 28; no token row (governance entries are direct)
    ("UASetAllowed", "mtxSetAllowed", GR, "bytes32 from,address target,bytes32[] accounts,bool on,bytes32 chainUid,E", ""),
    ("UASetDenied", "mtxSetDenied", GR, "bytes32 from,address target,bytes32[] accounts,bool on,bytes32 chainUid,E", ""),
    ("UAEnableFeature", "mtxEnableFeature", GR, "bytes32 from,address target,uint8 bit,bytes32 chainUid,E", ""),
    // CTR-GOV-0034: bit 5's holder relays a pool exclusion, one op per entry shape; `path` empty or 32 digests, `siblings` exactly
    // 32 words, each refused at its length before any member is read ([`parse`])
    ("UAPqzPoolExclude", "mtxPqzPoolExclude", GR, "bytes32 from,address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid,E", ""),
    ("UAZetherPoolExclude", "mtxZetherPoolExclude", GR, "bytes32 from,address target,bytes32 label,bytes32 ref,bytes32[32] siblings,bytes32 chainUid,E", ""),
    // round 3r (CTR-GOV-0023, spec §5.4; owner naming 2026-11-11): the admin of `OpenFactory` (its envs, deprecations, kind
    // switches, directory) and of a `ComplianceRegistry` (its KYC providers, the rows); the four release approvals are no row
    // (release management is not a node job, owner 2026-11-10)
    ("UAPublishTokenEnv", "mtxPublishTokenEnv", GR, "bytes32 from,address target,uint8 kind,uint16 envVersion,bytes32 chainUid,Env env,E", ""),
    ("UAPublishDexEnv", "mtxPublishDexEnv", GR, "bytes32 from,address target,uint16 envVersion,bytes32 chainUid,Env env,E", ""),
    ("UAPublishClassEnv", "mtxPublishClassEnv", GR, "bytes32 from,address target,uint16 contractClass,uint16 kind,uint16 envVersion,bytes32 chainUid,Env env,E", ""),
    ("UADeprecateToken", "mtxDeprecateToken", GR, "bytes32 from,address target,uint8 kind,uint64 version,bytes32 chainUid,string reason,E", ""),
    ("UADeprecateDex", "mtxDeprecateDex", GR, "bytes32 from,address target,uint64 version,bytes32 chainUid,string reason,E", ""),
    ("UADeprecateRelease", "mtxDeprecateRelease", GR, "bytes32 from,address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 chainUid,string reason,E", ""),
    ("UASetTokenKindEnabled", "mtxSetTokenKindEnabled", GR, "bytes32 from,address target,uint8 kind,bool on,bytes32 chainUid,E", ""),
    ("UASetClassKindEnabled", "mtxSetClassKindEnabled", GR, "bytes32 from,address target,uint16 contractClass,uint16 kind,bool on,bytes32 chainUid,E", ""),
    ("UASetKycProvider", "mtxSetKycProvider", GR, "bytes32 from,address target,bytes32 provider,bool enabled,bytes32 chainUid,E", ""),
    ("UASetCompliance", "mtxSetCompliance", GR, "bytes32 from,address target,bytes32[] accounts,uint64[] flags,uint64[] until,bytes32 chainUid,E", ""),
    // owner 2026-11-12: the factory's creations through the router (chain-neutral spec §4.4, S3), relayable at fee 0 like every
    // `mtx*`; the config is named JSON (`args.config`), the node encodes it as `initArgs` and fills the signed `initHash`.
    // owner 2026-11-12 (both the generic row and the per-class ones): `mtxCreateInstance` takes `args.init_call` (bytes, the
    // contract's `bytes initCall`) or a known class's named `args.config` the node builds it from ([`instance_init_call`])
    ("UACreateToken", "mtxCreateToken", GR, "bytes32 from,address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt,E",
        "E target kind version init!config:TokenConfig salt @"),
    ("UACreateDex", "mtxCreateDex", GR, "bytes32 from,address target,uint64 version,bytes32 initHash,bytes32 salt,E",
        "E target version init!config:DexConfig salt @"),
    ("UACreateInstance", "mtxCreateInstance", GR, "bytes32 from,address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 initHash,bytes32 salt,E",
        "E target contractClass kind version initcall! salt @"),
    ("UASetChainEntries", "mtxSetChainEntries", GR, "bytes32 from,address target,ChainEntries entries,bytes32 chainUid,E", ""),
    // not rows of the vector file: the DEX's (`dex_order_kat.json`) and the token's on ids (`uatrade_kat.json`), one name per kind
    ("InvalidateNonces", "mtxInvalidateNonces", D, "address from,uint256 batch,uint256 minNonce", "from batch minNonce @"),
    ("UAInvalidateNonces", "mtxInvalidateNonces", T, "bytes32 from,uint256 batch,uint256 minNonce", "from batch minNonce @"),
];
// group 3f (spec §5.3): every PQZ debit takes the `PqzSignedVerdict` last, outside its `UA*` struct (no typehash moved): `verdict`,
// built by the node (`crate::pqz`), never a job's field
// ABS-0010: a payment's named auditor, its key version and the check flag follow the arguments
const PQZ_PLAN: &str =
    "E args auditorUA auditorKeyVersion auditorCheck proof pqzAuth:UASig accHint @ verdict";
const PQZ_SECOND_PLAN: &str = "E args second proof pqzAuth:UASig accHint @ verdict";
const PQZ_BURN_PLAN: &str = "E args (amount,recipient) proof pqzAuth:UASig accHint @ verdict";
const PQZ_UNWRAP_PLAN: &str = "E args unwrap proof pqzAuth:UASig accHint @ verdict";
const OWNER_ROLL_PLAN: &str = "E ua expectedPendingSeq validUntilBlock ownerSig:UASig @";
const OWNER_MODE_PLAN: &str = "E ua rollOverMode validUntilBlock ownerSig:UASig @";

/// `(entry, contract kinds, arguments)`: entries that sign no typed struct of their own; every argument is named JSON.
const PLAIN: &[(&str, &[&str], &str)] = &[
    ("deploy", FACT, "SubjectKey firstKey,address guardian"),
    // `SmartKeyAccount`'s owner path; the mandate wallet's `mtxExecuteAsOwner(Raw)` and flat builders (`mtxPayUnderMandate`,
    // `mtxRevoke`) are second entries of operations with a named one (MD-11 (a)): `legacy/ua-mtx-merge/typed.rs`
    ("mtxExecuteAsOwner", A, "bytes data,uint256 nonce,uint256 validUntil,bytes sig"),
    ("register", REG, "uint16 kind,bytes keyData,UAAttrs attrs,bytes pop,bytes pqzPop"),
    ("registerMsig", REG, "MsigStructure structure,UAAttrs attrs,MemberSig[] pop,bytes pqzPop"),
    ("registerWebAuthn", REG, "WebAuthnKey key,UAAttrs attrs,bytes pop,bytes pqzPop"),
    ("registerMuSig2", REG, "uint16 kind,MuSig2Key key,UAAttrs attrs,bytes pop,bytes pqzPop"),
    ("registerFrost", REG, "uint16 kind,FrostKey key,UAAttrs attrs,bytes pop,bytes pqzPop"),
    // `bls12381-multi` (0x0121, spec 2026-11-19-bls12381-multi §2): named `key.aggKey`, `key.threshold`, `key.members[].key`,
    // `key.members[].weight`; at most 64 members (the registry's `UAKeyData(0x0121)` above)
    ("registerBlsMulti", REG, "BlsMultiKey key,UAAttrs attrs,bytes pop,bytes pqzPop"),
    ("setKemKey", REG, "bytes32 ua,uint64 version,KemKey kem,UASig sig"),
    // ZAP-0054 / PQP-0080 (Task 25a): the payment KEM record of `family` (1 zether-pool, 2 pqz-pool), anyone, no fee
    ("setPaymentKemKey", REG, "bytes32 ua,uint8 family,uint64 version,KemKey kem,UASig sig"),
    // ZAP-0054 (Task 25b): a published payment request, `aK` 32 B (family 1) or 64 B (family 2), the contract checks the rest
    ("setPaymentRequest", REG, "bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK,UASig sig"),
    // group 3g (KV-1): the PQZ key record of `version` (0: the key registered without one, R2 write-once)
    ("storePqzPop", REG, "bytes32 ua,uint64 version,bytes pqzPop"),
    ("setPqzKey", REG, "bytes32 ua,uint64 version,bytes pqzKey,bytes32 pqzPopHash,UASig sig"),
    // the three-key model (K3-0003, CTR-UA-0043): a scoped record (scope 0 class 2, the token class 3) and its stored `R_REG` proof
    ("setPqzScopedKey", REG, "bytes32 ua,address scope,uint64 version,bytes pqzKey,bytes32 pqzPopHash,KemKey openKem,uint64 validUntilBlock,UASig sig"),
    ("storePqzScopedPop", REG, "bytes32 ua,address scope,uint64 version,bytes pqzPop"),
    // NODE-JOB-0029 (CTR-UA-0023, owner 2026-11-15): one part of an ML-DSA key's expanded-key cache, derived on chain from `pk`; anyone
    // sends it (PERMISSIONLESS), no signature; `pk` of the kind's FIPS 204 length and `part` below its part count ([`cache_bounds`])
    ("cacheExpandedKey", REG, "uint16 kind,bytes pk,uint256 part"),
    // PWR-0014: the public wraps of `underlying`, anyone, no subject, no signature, no fee (`wrapKind` the `PublicWrapKind`
    // number, 0 ZETHER or 1 PQZ); direct under `params.relay_unsigned_public_wraps`, or as a relay fee's inner call
    ("createPublicWraps", OF, "address underlying,uint8 wrapKind"),
    ("acceptMembership", REG, "bytes32 ua,MemberSig memberSig"),
    // CTR-UA-0044 (TODO 3ze): an `msig`'s structure update on this registry, signed by a quorum of its stored structure; fee 0, anyone
    // submits (`chainUid` the registry's word: the contract's `chainUid_`, the JSON name without the trailing underscore)
    ("updateMsig", REG, "bytes32 ua,uint64 version,MsigStructure structure,uint256 enabled,uint64 validUntilBlock,MemberSig[] sigs,bytes32 chainUid"),
    // ZAP-0020, ZAP-0084 (zether-pool T19): the public-amount withdraw, unsigned and PERMISSIONLESS (the proof of the spend
    // secret is the authority, ruling 5); anyone sends it, `w.relayer` names the fee's payee only
    ("mtxPoolWithdraw", Z, "ZetherPoolWithdraw w,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // ZAP-0062, ZAP-0084 (zether-pool T22): the hidden-amount withdraw, unsigned and PERMISSIONLESS like `mtxPoolWithdraw`
    ("mtxPoolWithdrawHidden", Z, "ZetherPoolWithdrawHidden w,ZetherPoolCredit credit,ZetherPoolCreditSigma sigma,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // ZPX-0010, ZPX-0013: the taxed payment from a pool note (kinds 10 and 11 alone declare it), unsigned and PERMISSIONLESS
    // like `mtxPoolWithdrawHidden`
    ("mtxPoolPayWithTax", Z, "ZetherPoolPayWithTax p,ZetherPoolTaxCredit credit,ZetherPoolTaxSigma sigma,bytes rangeProofs,bytes envelopePayee,bytes envelopeTax,bytes splitMemo,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // SAU-0030, SAU-0033, SAU-0039: the two payouts of the Zether pool with a second auditor C, unsigned and PERMISSIONLESS like
    // their twins (`ctx` binds C); the taxed one on the kinds 10 and 11 alone
    ("mtxPoolWithdrawHiddenSecondAuditor", Z, "ZetherPoolWithdrawHidden w,ZetherPoolCredit credit,ZetherPoolWithdrawHiddenSecondAuditorArgs a,ZetherPoolCreditSigma sigma,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    ("mtxPoolPayWithTaxSecondAuditor", Z, "ZetherPoolPayWithTax p,ZetherPoolTaxCredit credit,ZetherPoolPayWithTaxSecondAuditorArgs a,ZetherPoolTaxSigma sigma,bytes rangeProofs,ZetherPoolDelivery delivery,ZetherPoolAuditorLink link,bytes proof"),
    // PQP-0021, PQP-0124 (pqz-pool L2 Task 11): the hidden deposit's step 2, unsigned and PERMISSIONLESS (a proof over the
    // step-1 credit; the leaf is a function of state); anyone sends it, the verdict a named argument (the empty one on a
    // `PRECOMPILE` token); the node-built pool verdict, the job kind and the relayer's checks are the node's round
    ("mtxPoolDepositComplete", P, "PqzPoolNoteIn n,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PQP-0024, PQP-0124 (pqz-pool L2 Task 12): the public deposit, SIGNED by `poolAuth` in its arguments (the struct carries
    // `batch`, `nonce`), a direct call by anyone, no envelope; the job kind and the relayer's checks are the node's round
    ("mtxPoolDepositPublic", P, "PqzPoolPublicDeposit d,UASig poolAuth"),
    // PQP-0026, PQP-0124 (pqz-pool L2 Task 13): the public withdraw, unsigned and PERMISSIONLESS (the proof of the spend secret
    // is the authority); anyone sends it unless `w.relayer` names its one sender; the job kind and the relayer's checks are the
    // node's round
    ("mtxPoolWithdraw", P, "PqzPoolWithdraw w,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PQP-0027, PQP-0124 (pqz-pool L2 Task 14): the merged hidden withdraw, unsigned and PERMISSIONLESS like `mtxPoolWithdraw`;
    // the job kind and the relayer's checks are the node's round
    ("mtxPoolWithdrawHidden", P, "PqzPoolWithdrawHidden w,PqzPoolOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PQP-0028, PQP-0124 (pqz-pool L2 Task 15): the two-step hidden withdraw's steps, both unsigned and PERMISSIONLESS (step B
    // by anyone unless `b.relayer` names its one sender); the job kind and the relayer's checks are the node's round
    ("mtxPoolWithdrawStepA", P, "PqzPoolWithdrawStepA w,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("mtxPoolWithdrawStepB", P, "PqzPoolWithdrawStepB b,PqzPoolOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PPX-0040: the taxed step B, declared by the kinds 12 and 13 only, unsigned and PERMISSIONLESS as step B; the job kind and
    // the relayer's checks are the node's round
    ("mtxPoolPayWithTax", P, "PqzPoolPayWithTax b,PqzPoolTaxOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    // SAU-0030, SAU-0033, SAU-0039: the PQZ pool's payouts with a second auditor C, unsigned and PERMISSIONLESS like their twins
    // (`ctx` binds C); the taxed step B on the kinds 12 and 13 alone
    ("mtxPoolWithdrawHiddenSecondAuditor", P, "PqzPoolWithdrawHidden w,PqzPoolOutput out,PqzPoolWithdrawHiddenSecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("mtxPoolWithdrawStepASecondAuditor", P, "PqzPoolWithdrawStepA w,PqzPoolWithdrawStepASecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("mtxPoolWithdrawStepBSecondAuditor", P, "PqzPoolWithdrawStepB b,PqzPoolOutput out,PqzPoolWithdrawStepBSecondAuditorArgs a,bytes proof,PqzSignedVerdict pqzVerdict"),
    ("mtxPoolPayWithTaxSecondAuditor", P, "PqzPoolPayWithTaxSecondAuditor b,PqzPoolTaxSecondAuditorOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PQP-0029, PQP-0124 (pqz-pool L2 Task 16): the link, unsigned and PERMISSIONLESS (anyone unless `l.relayer` names its one
    // sender); the job kind and the relayer's checks are the node's round
    ("mtxPoolLink", P, "PqzPoolLinkOpen l,PqzPoolLink link,bytes proof,PqzSignedVerdict pqzVerdict"),
    // PQP-0030, PQP-0124 (pqz-pool L2 Task 17): the ragequit, SIGNED by the depositor's `poolAuth` in its arguments (over the
    // struct and the proof's hash), a direct call by anyone, no envelope; the job kind and the relayer's checks are the node's
    // round
    ("mtxPoolRagequit", P, "PqzPoolRagequit r,PqzPoolOutput out,bytes proof,UASig poolAuth,PqzSignedVerdict pqzVerdict"),
    // PQP-0038, PQP-0124 (pqz-pool L2 Task 19): the ASP's root post (`NAMED_ASP`), SIGNED by the pool's `aspUA` (`auth` in its
    // arguments; the struct carries `batch`, `nonce`), a direct call by anyone, no envelope; the job kind and the relayer's checks
    // are the node's round
    ("mtxPoolPostAspRoot", P, "PqzPoolAspRoot a,UASig auth"),
    ("mtxSettle", D, "Settlement[] s"),
    ("mtxExchange", D, "ExchangePlan p,Interaction[] interactions"),
    ("mtxExchangeVia", D, "ExchangePlan p,address executor,bytes data"),
    ("mtxExchangeBatch", D, "ExchangePlan[] ps,Interaction[][] interactions"),
    ("mtxHybrid", D, "HybridPlan p,Interaction[] interactions"),
    ("mtxHybridVia", D, "HybridPlan p,address executor,bytes data"),
    ("mtxLiquidity", D, "LiquidityPlan p,Interaction[] interactions"),
    ("mtxCancelOrders", D, "DexOrder[] orders,bytes[] sigs"),
    // `PqChat` (T93; `remove`, UA-7 P48, owner 2026-11-10): the eleven signed writes take their record and its `UASig`; `addWraps` and `storeMessage` carry none (the
    // guard's unsigned-write rule, P17)
    ("createSession", PC, "PqChatSession s,Wrap[] wraps,UASig sig"),
    ("rekey", PC, "PqChatEpoch e,Wrap[] wraps,UASig sig"),
    ("addWraps", PC, "bytes32 epochId,uint32 first,Wrap[] wraps"),
    ("leave", PC, "PqChatLeave l,UASig sig"),
    ("remove", PC, "PqChatRemove r,UASig sig"),
    ("postMessage", PC, "PqChatMessage m,UASig sig"),
    // CTR-CHAT-0027 (spec 2026-11-23-pqchat-treekem §6): the tree writes; `commit`, `treeLeave`, `treeRemove` signed, the three
    // pieces unsigned (the guard's unsigned-write rule, `params.relay_unsigned_pqchat`, as `addWraps`); `createSession`,
    // `addWraps` and `postMessage` serve both modes
    ("commit", PC, "PqChatCommit c,uint32[] ctTargets,bytes32[] ctHashes,bytes[] nodeKeys,PathCt[] cts,Wrap[] wraps,UASig sig"),
    // ARCH-POS-0033 (owner 2026-11-30): the list in pages of `PATH_PAGE`, each with the signed list of page hashes
    ("addPathList", PC, "bytes32 epochId,uint32 page,bytes32[] pageHashes,uint32[] ctTargets,bytes32[] ctHashes"),
    ("addPathKeys", PC, "bytes32 epochId,bytes[] nodeKeys"),
    ("addPath", PC, "bytes32 epochId,uint32 firstCt,PathCt[] cts"),
    ("treeLeave", PC, "PqChatTreeLeave l,UASig sig"),
    ("treeRemove", PC, "PqChatTreeRemove r,UASig sig"),
    ("storeMessage", PC, "uint8 v,bytes8 hint,bytes env"),
    ("storeMessage", PCS, "uint8 v,bytes8 hint,bytes env"),
    ("createTopic", PC, "PqTopic t,UASig sig"),
    ("updateTopic", PC, "PqTopicUpdate u,UASig sig"),
    ("setTopicWriter", PC, "PqTopicWriter w,UASig sig"),
    ("postEntry", PC, "PqTopicEntry e,UASig sig"),
    ("editEntry", PC, "PqTopicEdit e,UASig sig"),
    ("voteEntry", PC, "PqTopicVote v,UASig sig"),
    // `PqVault` (CTR-PQV-0011): the seven signed writes take their record and its `UASig`; `addVaultWraps` carries none (the guard's
    // unsigned-write rule, `params.relay_unsigned_pqvault`)
    ("createVault", PV, "PqVaultCreate v,Wrap[] wraps,UASig sig"),
    ("rekeyVault", PV, "PqVaultEpoch e,Wrap[] wraps,UASig sig"),
    ("addVaultWraps", PV, "bytes32 epochId,uint32 first,Wrap[] wraps"),
    ("leaveVault", PV, "PqVaultLeave l,UASig sig"),
    ("removeVaultMembers", PV, "PqVaultRemove r,UASig sig"),
    ("createItem", PV, "PqVaultItem it,UASig sig"),
    ("editItem", PV, "PqVaultEdit d,UASig sig"),
    ("createItems", PV, "PqVaultBatch b,UASig sig"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sig {
    Bytes,
    Ua,
    Account,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Env,
    Field(String),
    Extra(String, String),
    /// A tuple of fields, and of values the job names outside the signed struct (`cAud2:G1[]`).
    Group(Vec<Tok>),
    List(Box<Tok>),
    Whole,
    WrapAsTrade(String),
    Sign(Sig),
    /// Group 3f: the `PqzSignedVerdict` the node builds (empty until `crate::pqz` fills it).
    Verdict,
    /// `init!name:Struct` (owner 2026-11-12, the creations): the named struct `args.name`, sent ABI-encoded as `bytes`; the
    /// row's `initHash` field is its keccak, filled by the node.
    Init(String, String),
    /// `initcall!` (owner 2026-11-12, `mtxCreateInstance`): the class's initializer call, `bytes`: `args.init_call` or built from a
    /// known class's `args.config` ([`instance_init_call`]); the row's `initHash` is its keccak, filled by the node.
    InitCall,
}

#[derive(Debug)]
pub struct Row {
    /// The struct (typed), or the entry (plain).
    pub name: &'static str,
    pub entry: &'static str,
    pub contracts: &'static [&'static str],
    /// `(type, name)`, envelope expanded.
    pub fields: Vec<(String, String)>,
    /// The fields end with the envelope, `from` first: `envelope` in the job.
    pub enveloped: bool,
    pub typed: bool,
    plan: Vec<Tok>,
    pub sig: Option<Sig>,
    /// The entry's own selector.
    pub selector: [u8; 4],
    /// What the node sends: the router's `relay` / `uaRelay` for a relay fee, else `selector`.
    pub sent: [u8; 4],
}

impl Row {
    /// The entry's canonical ABI signature (`name(type,…)`, tuples expanded): what [`Row::selector`] hashes.
    pub fn signature(&self) -> String {
        signature(self.entry, &self.plan, &self.fields)
    }

    /// A merged entry (CTR-MTX-0030): a `UA*` struct, its subject a `bytes32` id, `UASig`; a `ua_metatx` job (R43). The address
    /// entries left (the wraps, `SmartKeyAccount`'s, the DEX's, the Zether owner statements) are `metatx` jobs.
    pub fn ua(&self) -> bool {
        self.typed && (self.name.starts_with("UA") || self.name.starts_with("CancelUA"))
    }

    /// The number of the entry's arguments.
    pub fn plan_len(&self) -> usize {
        self.plan.len()
    }

    fn relay_fee(&self) -> bool {
        self.name == "UARelayFee"
    }

    /// The EIP-712 `encodeType` string.
    pub fn type_string(&self) -> String {
        type_string(primary_of(self.name), &self.fields)
    }
}

fn fields_of(s: &str) -> Vec<(String, String)> {
    let s = s
        .strip_suffix(",E")
        .map_or(s.to_string(), |h| format!("{h},{E_FIELDS}"));
    s.split(',')
        .map(|f| {
            let (t, n) = f.split_once(' ').unwrap_or_else(|| panic!("field {f:?}"));
            (t.to_string(), n.to_string())
        })
        .collect()
}

fn tok(t: &str, sig: Sig) -> Tok {
    if t == "E" {
        return Tok::Env;
    }
    if t == "$" {
        return Tok::Whole;
    }
    if t == "verdict" {
        return Tok::Verdict;
    }
    if let Some(n) = t.strip_prefix("wrap!") {
        return Tok::WrapAsTrade(n.into());
    }
    if t == "initcall!" {
        return Tok::InitCall;
    }
    if let Some((n, ty)) = t.strip_prefix("init!").and_then(|x| x.split_once(':')) {
        return Tok::Init(n.into(), ty.into());
    }
    if let Some(l) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return Tok::List(Box::new(tok(l, sig)));
    }
    if let Some(g) = t.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        return Tok::Group(g.split(',').map(|t| tok(t, sig)).collect());
    }
    match t {
        "@" => Tok::Sign(sig),
        "@bytes" => Tok::Sign(Sig::Bytes),
        "@ua" => Tok::Sign(Sig::Ua),
        _ => match t.split_once(':') {
            Some((n, ty)) => Tok::Extra(n.into(), ty.into()),
            None => Tok::Field(t.into()),
        },
    }
}

fn abi_type(ty: &str) -> String {
    if let Some(el) = ty.strip_suffix("[]") {
        return format!("{}[]", abi_type(el));
    }
    if let Some((el, k)) = sized(ty) {
        return format!("{}[{k}]", abi_type(el));
    }
    if ty == "PayMeta" {
        return PAY_META_ABI.into();
    }
    match nested(ty) {
        Some(f) => format!(
            "({})",
            f.iter()
                .map(|x| abi_type(&x.0))
                .collect::<Vec<_>>()
                .join(",")
        ),
        None => ty.to_string(),
    }
}

fn sig_type(s: Sig) -> &'static str {
    match s {
        Sig::Bytes => "bytes",
        Sig::Ua => "UASig",
        Sig::Account => "AccountSig",
    }
}

fn tok_abi(t: &Tok, fields: &[(String, String)]) -> String {
    let of = |n: &str| abi_type(&field_type(fields, n).unwrap_or_else(|| panic!("no field {n}")));
    match t {
        Tok::Env => format!(
            "({},uint256,uint256,uint256,uint32,address,uint256,address)",
            fields[0].0
        ),
        Tok::Field(n) => of(n),
        Tok::Extra(_, ty) => abi_type(ty),
        Tok::Group(g) => {
            let g: Vec<_> = g.iter().map(|t| tok_abi(t, fields)).collect();
            format!("({})", g.join(","))
        }
        Tok::List(x) => format!("{}[]", tok_abi(x, fields)),
        Tok::Whole => format!(
            "({})",
            fields
                .iter()
                .map(|f| abi_type(&f.0))
                .collect::<Vec<_>>()
                .join(",")
        ),
        // `TradeOrder` / `UATradeOrder`, 13 words: `dex` = the wrapper
        Tok::WrapAsTrade(n) => abi_type(if of(n).starts_with("(bytes32") {
            "UATradeOrder"
        } else {
            "TradeOrder"
        }),
        Tok::Sign(s) => abi_type(sig_type(*s)),
        Tok::Verdict => abi_type("PqzSignedVerdict"),
        Tok::Init(..) | Tok::InitCall => "bytes".into(),
    }
}

fn signature(entry: &str, plan: &[Tok], fields: &[(String, String)]) -> String {
    let args: Vec<String> = plan.iter().map(|t| tok_abi(t, fields)).collect();
    format!("{entry}({})", args.join(","))
}

fn selector(entry: &str, plan: &[Tok], fields: &[(String, String)]) -> [u8; 4] {
    keccak256(signature(entry, plan, fields))[..4]
        .try_into()
        .expect("4 bytes")
}

fn build() -> Vec<Row> {
    let mut rows = Vec::new();
    for (name, entry, contracts, f, plan) in TYPED {
        let fields = fields_of(f);
        let enveloped = fields.len() > ENV.len()
            && fields[fields.len() - ENV.len()..]
                .iter()
                .map(|x| x.1.as_str())
                .eq(ENV);
        let sig = if name.starts_with("UA") || name.starts_with("CancelUA") {
            Sig::Ua
        } else if *contracts == A {
            Sig::Account
        } else {
            Sig::Bytes
        };
        let plan: Vec<Tok> = if entry.is_empty() {
            vec![]
        } else if plan.is_empty() {
            let mid = fields[1..fields.len() - ENV.len()]
                .iter()
                .map(|x| Tok::Field(x.1.clone()));
            std::iter::once(Tok::Env)
                .chain(mid)
                .chain([Tok::Sign(sig)])
                .collect()
        } else {
            plan.split(' ').map(|t| tok(t, sig)).collect()
        };
        let s = selector(entry, &plan, &fields);
        let sent = match *name {
            "UARelayFee" => IRelayFeeRouter::relayCall::SELECTOR,
            _ => s,
        };
        let sig = plan.iter().find_map(|t| match t {
            Tok::Sign(s) => Some(*s),
            Tok::List(x) => match **x {
                Tok::Sign(s) => Some(s),
                _ => None,
            },
            _ => None,
        });
        rows.push(Row {
            name,
            entry,
            contracts,
            fields,
            enveloped,
            typed: true,
            plan,
            sig,
            selector: s,
            sent,
        });
    }
    for (entry, contracts, f) in PLAIN {
        let fields = fields_of(f);
        let plan: Vec<Tok> = fields.iter().map(|x| Tok::Field(x.1.clone())).collect();
        let s = selector(entry, &plan, &fields);
        rows.push(Row {
            name: entry,
            entry,
            contracts,
            fields,
            enveloped: false,
            typed: false,
            plan,
            sig: None,
            selector: s,
            sent: s,
        });
    }
    rows
}

static ROWS: LazyLock<Vec<Row>> = LazyLock::new(build);
static NESTED_MAP: LazyLock<HashMap<&'static str, Vec<(String, String)>>> =
    LazyLock::new(|| NESTED.iter().map(|(n, f)| (*n, fields_of(f))).collect());

pub fn rows() -> &'static [Row] {
    &ROWS
}

/// The fields of a nested struct, `(type, name)`.
pub fn nested(ty: &str) -> Option<&'static Vec<(String, String)>> {
    NESTED_MAP.get(ty)
}

fn deps(fields: &[(String, String)], out: &mut BTreeSet<&'static str>) {
    for (t, _) in fields {
        let base = t.trim_end_matches("[]");
        if let Some((name, f)) = NESTED_MAP.get_key_value(base) {
            if out.insert(name) {
                deps(f, out);
            }
        }
    }
}

/// The EIP-712 primary type of a row: its name, except a per-kind row of one struct name (group 3g: `UAPqzRollOver` signs
/// `UARollOver`, the PQZ form with `keyVersion`; typed_ops.json's `primaryType`).
pub fn primary_of(name: &str) -> &str {
    match name {
        "UAPqzRollOver" => "UARollOver",
        n => n,
    }
}

fn type_string(name: &str, fields: &[(String, String)]) -> String {
    let one = |n: &str, f: &[(String, String)]| {
        format!(
            "{n}({})",
            f.iter()
                .map(|(t, x)| format!("{t} {x}"))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let mut d = BTreeSet::new();
    deps(fields, &mut d);
    let mut s = one(name, fields);
    for n in d {
        s += &one(n, &NESTED_MAP[n]);
    }
    s
}

/// `encodeData` of one value: a nested struct by its hash, an array by the hash of its words, `bytes` by its keccak.
pub(crate) fn word(ty: &str, v: &Val) -> B256 {
    if let Some(el) = ty
        .strip_suffix("[]")
        .or_else(|| sized(ty).map(|(el, _)| el))
    {
        let a = v
            .as_array()
            .or_else(|| v.as_fixed_array())
            .expect("parsed as an array");
        return keccak256(a.iter().flat_map(|x| word(el, x).0).collect::<Vec<u8>>());
    }
    if let Some(f) = nested(ty) {
        return hash_tuple(ty, f, v.as_tuple().expect("parsed as a tuple"));
    }
    match v {
        Val::Bytes(b) => keccak256(b),
        Val::String(t) => keccak256(t.as_bytes()), // EIP-712: a string by its bytes' keccak (round 3r's `reason`)
        other => B256::from_slice(&other.abi_encode()),
    }
}

fn pos(fields: &[(String, String)], n: &str) -> Option<usize> {
    fields.iter().position(|f| f.1 == n)
}

/// The type of field `n`; a dotted `a.b` (a plan token, ZAP-0084) is member `b` of the struct field `a`.
fn field_type(fields: &[(String, String)], n: &str) -> Option<String> {
    let mut parts = n.split('.');
    let mut ty = &fields[pos(fields, parts.next()?)?].0;
    for k in parts {
        let f = nested(ty)?;
        ty = &f[pos(f, k)?].0;
    }
    Some(ty.clone())
}

/// The value of field `n` among a row's parsed `vals`, a dotted `a.b` as [`field_type`].
pub(crate) fn field_val(
    fields: &[(String, String)],
    vals: &HashMap<String, Val>,
    n: &str,
) -> Option<Val> {
    let mut parts = n.split('.');
    let head = parts.next()?;
    let (mut ty, mut v) = (&fields[pos(fields, head)?].0, vals.get(head)?);
    for k in parts {
        let f = nested(ty)?;
        let i = pos(f, k)?;
        (ty, v) = (&f[i].0, v.as_tuple()?.get(i)?);
    }
    Some(v.clone())
}

/// A record or a list of type `ty` given as one string, at any level of `v`; the type bounds the walk.
fn hexed(ty: &str, v: &Value) -> bool {
    match (ty.strip_suffix("[]"), nested(ty), v) {
        (Some(_), _, Value::String(_)) | (_, Some(_), Value::String(_)) => true,
        (Some(el), _, Value::Array(a)) => a.iter().any(|x| hexed(el, x)),
        (_, Some(f), Value::Object(o)) => {
            f.iter().any(|(t, n)| o.get(n).is_some_and(|x| hexed(t, x)))
        }
        _ => false,
    }
}

/// `hashStruct`: `MetaTxLib.canon` is here, one place for an envelope and a nested payment: a struct with `mode`, `relayer`
/// and `feeRecipient` hashes the fields its mode does not bind as 0.
fn hash_tuple(name: &str, fields: &[(String, String)], vals: &[Val]) -> B256 {
    let canon = match (
        pos(fields, "mode"),
        pos(fields, "relayer"),
        pos(fields, "feeRecipient"),
    ) {
        (Some(m), Some(r), Some(f)) => Some((
            vals[m].as_uint().map_or(0u32, |x| x.0.saturating_to()),
            r,
            f,
        )),
        _ => None,
    };
    let mut buf = keccak256(type_string(name, fields)).to_vec();
    for (i, (ty, _)) in fields.iter().enumerate() {
        let unbound = canon.is_some_and(|(m, r, f)| {
            (i == r && m & MODE_RESTRICT_RELAYER == 0)
                || (i == f && m & MODE_RESTRICT_FEE_RECIPIENT == 0)
        });
        buf.extend(if unbound {
            B256::ZERO
        } else {
            word(ty, &vals[i])
        });
    }
    keccak256(buf)
}

/// `msig` has at most 16 members (CTR-UA-0009), so a `MemberSig[]` or an `InnerSig[]` has at most 16 slots. The two levels of the type bound the
/// depth of a decode; this bounds its width: the registry copies a list to memory before its first index check, 16 × 16 at most here.
const MSIG_MAX_SLOTS: usize = 16;
/// CTR-UA-0044: an `msig` structure has at most 256 slots (`updateMsig`, disabled ones included), 16 at registration (`registerMsig`,
/// [`register_msig_bounds`]). A `MsigMember` is flat, so this bounds the decode's width; its depth is the type's.
const MSIG_MAX_MEMBERS: usize = 256;
/// C9 (spec 2026-11-10-dex-liquidity.md §4.1, §11): at most eight inputs, eight outputs and eight extra tokens per liquidity plan.
const LIQUIDITY_MAX: usize = 8;
/// Round 3r (spec §5.4, Fable P3): an `Env`'s bounds, the factory's (`ChainEnvCode.MAX_DEPS`, `MAX_PARAMS`, `MAX_LIBS`), and a
/// `UASetCompliance`'s rows (the registry's `TooManyRows`, spec §5.3.1), so the node and the contract refuse the same.
const ENV_MAX_DEPS: usize = 7; // the Zether taxed payment (ZTX-0025; was 5)
const ENV_MAX_PARAMS: usize = 2;
const ENV_MAX_LIBS: usize = 48; // the factory's `MAX_LIBS` (was 32)
const COMPLIANCE_MAX_ROWS: usize = 256;

fn arr_len(v: &Val) -> usize {
    match v {
        Val::Array(a) => a.len(),
        _ => usize::MAX,
    }
}

/// An `Env` (fields in declaration order: `registry, smartKeyAccountImpl, hedera, deps, params, libs, libCodeHashes`).
fn env_bounds(t: &[Val], path: &str) -> Result<()> {
    if arr_len(&t[3]) > ENV_MAX_DEPS {
        bail!("BAD_PAYLOAD: {path}.deps: more than {ENV_MAX_DEPS}");
    }
    if arr_len(&t[4]) > ENV_MAX_PARAMS {
        bail!("BAD_PAYLOAD: {path}.params: more than {ENV_MAX_PARAMS}");
    }
    if arr_len(&t[5]) > ENV_MAX_LIBS || arr_len(&t[5]) != arr_len(&t[6]) {
        bail!("BAD_PAYLOAD: {path}.libs: at most {ENV_MAX_LIBS}, one libCodeHashes each");
    }
    Ok(())
}

/// Round 3s (spec 2026-11-10-token-lists.md §6.1, §9): a list edit's `accounts`, flat, `1 ≤ length ≤ 256`, refused by name
/// before any simulation as the token refuses it (`ListBatchInvalid`).
const LIST_MAX_BATCH: usize = 256;

fn list_bounds(fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let n = pos(fields, "accounts").map_or(usize::MAX, |i| arr_len(&vals[i]));
    if n == 0 || n > LIST_MAX_BATCH {
        bail!("BAD_PAYLOAD: args.accounts: 1 to {LIST_MAX_BATCH} accounts (ListBatchInvalid)");
    }
    Ok(())
}

/// CTR-PQZ-0041 (NODE-JOB-0028): the signed rollover's `skip` marks, strictly ascending, at most `ROLL_MAX_ANY` (the largest `ROLL_MAX`
/// of any set, n2048-kmax1024's 80 since the signed rollover's fit (decision 2026-11-14 on CTR-PQZ-0041; was 96); the token checks
/// its own set's, the range and that each marks a credit), refused by name before any simulation.
const ROLL_MAX_ANY: usize = 80;

fn skip_bounds(fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let skip: Vec<U256> = pos(fields, "skip")
        .and_then(|i| vals[i].as_array())
        .map(|a| a.iter().filter_map(|v| v.as_uint().map(|x| x.0)).collect())
        .unwrap_or_default();
    if skip.len() > ROLL_MAX_ANY {
        bail!("BAD_PAYLOAD: args.skip: at most {ROLL_MAX_ANY} marks (RollOverRange)");
    }
    if skip.windows(2).any(|w| w[0] >= w[1]) {
        bail!("BAD_PAYLOAD: args.skip: strictly ascending (SkipRange)");
    }
    Ok(())
}

/// `registerMsig`'s structure: at most 16 members (CTR-UA-0009), as the registry's `validateKeyData` refuses more.
fn register_msig_bounds(fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let n = pos(fields, "structure").map_or(usize::MAX, |i| match &vals[i] {
        Val::Tuple(t) => arr_len(&t[1]),
        _ => usize::MAX,
    });
    if n > MSIG_MAX_SLOTS {
        bail!("BAD_PAYLOAD: args.structure.members: more than 16 members");
    }
    Ok(())
}

/// NODE-JOB-0029: a cache part's `kind` is an ML-DSA kind, `pk` its FIPS 204 length (1,312 / 1,952 / 2,592 B), `part` below its part
/// count (1 / 2 / 3, `PqUA.mldsaParts`), refused by name before any simulation, as the registry refuses them (`UAKeyCache`,
/// `UAKeyData`). The fields are flat, so the decode's depth is the type's.
fn cache_bounds(fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let at = |n: &str| pos(fields, n).map(|i| &vals[i]);
    let kind = at("kind")
        .and_then(Val::as_uint)
        .and_then(|(k, _)| u16::try_from(k).ok())
        .unwrap_or(0);
    let Some((len, parts)) = crate::guard::mldsa_cache(kind) else {
        bail!("BAD_PAYLOAD: args.kind: {kind:#06x} is no ML-DSA kind (0x0130, 0x0131, 0x0134): no expanded-key cache");
    };
    let n = at("pk")
        .and_then(Val::as_bytes)
        .map_or(usize::MAX, <[u8]>::len);
    if n != len {
        bail!("BAD_PAYLOAD: args.pk: {n} bytes, kind {kind:#06x} takes a {len}-byte FIPS 204 public key");
    }
    if at("part")
        .and_then(Val::as_uint)
        .is_none_or(|(p, _)| p >= U256::from(parts))
    {
        bail!(
            "BAD_PAYLOAD: args.part: kind {kind:#06x} has {parts} part(s), 0 to {}",
            parts - 1
        );
    }
    Ok(())
}

/// A `UASetCompliance`'s three arrays: one length, at most 256.
fn compliance_bounds(fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let n: Vec<usize> = ["accounts", "flags", "until"]
        .iter()
        .map(|k| pos(fields, k).map_or(usize::MAX, |i| arr_len(&vals[i])))
        .collect();
    if n[0] > COMPLIANCE_MAX_ROWS || n.iter().any(|x| *x != n[0]) {
        bail!("BAD_PAYLOAD: args.accounts: at most {COMPLIANCE_MAX_ROWS} rows, one flags and one until each");
    }
    Ok(())
}

/// CTR-CHAT-0027 (spec 2026-11-23-pqchat-treekem §2 C10, C14, C21, C24, §13): `PqChatCore`'s tree bounds and `PqGroupTree`'s
/// sizes, so the node refuses what the contract refuses and nothing it accepts. A path holds at most `depth(TREE_LEAVES_MAX)`
/// node keys and `TREE_LEAVES_MAX - 1` ciphertexts (`ctCount < leaves`). ARCH-POS-0033 (owner 2026-11-30): the size per session,
/// 512 or 1,024 (`treeLeaves`); these are the bounds of the largest, a commit's own session checked by the contract.
const TREE_SIZES: [u64; 2] = [512, 1024];
const TREE_LEAVES_MAX: u64 = 1024; // R8: 256 -> 512 (owner 2026-11-25); ARCH-POS-0033: 1,024, depth 10
const TREE_ADMINS_MAX: usize = 32;
const TREE_CHANGES_MAX: usize = 20; // C10: 32 -> 20 (owner 2026-11-25)
const TREE_INFO_MAX: usize = 4124;
const TREE_DEPTH_MAX: usize = 10;
const TREE_CTS_MAX: usize = TREE_LEAVES_MAX as usize - 1;
/// ARCH-POS-0033 (owner 2026-11-30): `PqChatTypes.PATH_PAGE`, the entries of one page of a commit's target list; page `p` holds
/// the entries `p * PATH_PAGE..`, the last fewer.
pub(crate) const PATH_PAGE: usize = 128;
/// The pages of the longest list.
const TREE_PAGES_MAX: usize = TREE_CTS_MAX.div_ceil(PATH_PAGE);
/// A node key (`0x01 ‖ ek ‖ pk_X`), a path ciphertext's ML-KEM ciphertext and its sealed secret.
const KEM_PK: usize = 1601;
const MLKEM_CT: usize = 1568;
const SEALED_SECRET: usize = 48;
/// The lists of the tree entries at their caps, read off the JSON before any element is parsed (C24, C10, C14). A
/// `treeRemove` names UAs that each hold a live leaf or are admins of the head: at most `TREE_CHANGES_MAX` leafy UAs (C21:
/// the leaves owed at a head) plus `TREE_ADMINS_MAX` admins.
const TREE_LISTS: &[(&str, &str, usize)] = &[
    ("commit", "/c/admins", TREE_ADMINS_MAX),
    ("commit", "/c/removes", TREE_CHANGES_MAX),
    ("commit", "/c/adds", TREE_CHANGES_MAX),
    ("commit", "/c/wrapHashes", TREE_CHANGES_MAX),
    ("commit", "/c/nodeKeyHashes", TREE_DEPTH_MAX),
    ("commit", "/ctTargets", TREE_CTS_MAX),
    ("commit", "/ctHashes", TREE_CTS_MAX),
    ("commit", "/nodeKeys", TREE_DEPTH_MAX),
    ("commit", "/cts", TREE_CTS_MAX),
    ("commit", "/wraps", TREE_CHANGES_MAX),
    ("addPathList", "/pageHashes", TREE_PAGES_MAX),
    ("addPathList", "/ctTargets", PATH_PAGE),
    ("addPathList", "/ctHashes", PATH_PAGE),
    ("addPathKeys", "/nodeKeys", TREE_DEPTH_MAX),
    ("addPath", "/cts", TREE_CTS_MAX),
    (
        "treeRemove",
        "/r/members",
        TREE_CHANGES_MAX + TREE_ADMINS_MAX,
    ),
];

fn tree_lists(entry: &str, args: &Value) -> Result<()> {
    for (_, p, max) in TREE_LISTS.iter().filter(|t| t.0 == entry) {
        if args
            .pointer(p)
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > *max)
        {
            bail!(
                "BAD_PAYLOAD: args{}: more than {max} (PqChat's tree bound)",
                p.replace('/', ".")
            );
        }
    }
    Ok(())
}

/// The shapes of a parsed tree entry that the contract refuses on the record or the piece alone (C24, §8): the sums and the
/// relations between its lists, `leaves` and the path's depth, `ctCount < leaves`, `sealedInfo`'s size, each node key and
/// path ciphertext of its exact size. What needs the chain's state (the head, the tree, the hashes) is the contract's.
fn tree_shape(entry: &str, fields: &[(String, String)], vals: &[Val]) -> Result<()> {
    let bad = |what: &str| Err(anyhow!("BAD_PAYLOAD: args.{what} (PqChat's tree bound)"));
    let at = |n: &str| pos(fields, n).map(|i| &vals[i]);
    let len = |v: Option<&Val>| v.map_or(0, arr_len);
    let num = |v: Option<&Val>| {
        v.and_then(Val::as_uint)
            .map_or(u64::MAX, |x| x.0.saturating_to())
    };
    let sized = |v: Option<&Val>, n: usize| {
        v.and_then(Val::as_array)
            .is_some_and(|a| a.iter().all(|x| x.as_bytes().is_some_and(|b| b.len() == n)))
    };
    let cts_sized = |v: Option<&Val>| {
        v.and_then(Val::as_array).is_some_and(|a| {
            a.iter().all(|x| {
                x.as_tuple().is_some_and(|t| {
                    t[0].as_bytes().is_some_and(|b| b.len() == MLKEM_CT)
                        && t[2].as_bytes().is_some_and(|b| b.len() == SEALED_SECRET)
                })
            })
        })
    };
    match entry {
        "commit" => {
            let Some(Val::Tuple(c)) = at("c") else {
                return bad("c: not a record");
            };
            let cf = &NESTED_MAP["PqChatCommit"];
            let cv = |n: &str| pos(cf, n).map(|i| &c[i]);
            let (leaves, ct_count) = (num(cv("leaves")), num(cv("ctCount")));
            let (adds, keys) = (len(cv("adds")), len(cv("nodeKeyHashes")));
            let depth = leaves.max(1).next_power_of_two().trailing_zeros() as usize;
            let info = cv("sealedInfo")
                .and_then(Val::as_bytes)
                .map_or(0, <[u8]>::len);
            let list = len(at("ctTargets"));
            if len(cv("removes")) + adds > TREE_CHANGES_MAX {
                return bad(&format!("c: removes plus adds above {TREE_CHANGES_MAX}"));
            }
            if leaves > TREE_LEAVES_MAX {
                return bad(&format!("c.leaves: above {TREE_LEAVES_MAX}"));
            }
            if ct_count >= leaves || keys > depth || (ct_count == 0) != (keys == 0) {
                return bad("c: ctCount below leaves, at most depth(leaves) nodeKeyHashes, none exactly when no ciphertext");
            }
            if len(cv("wrapHashes")) != adds {
                return bad("c.wrapHashes: one per add");
            }
            if info == 0 || info > TREE_INFO_MAX {
                return bad(&format!("c.sealedInfo: 1 to {TREE_INFO_MAX} bytes"));
            }
            if list != len(at("ctHashes")) || (list != 0 && list as u64 != ct_count) {
                return bad("ctTargets: absent, or ctCount entries with one ctHashes each");
            }
            let nk = len(at("nodeKeys"));
            if (nk != 0 && nk != keys) || !sized(at("nodeKeys"), KEM_PK) {
                return bad(&format!(
                    "nodeKeys: absent, or one per nodeKeyHashes of {KEM_PK} bytes"
                ));
            }
            let cts = len(at("cts"));
            if cts as u64 > ct_count || (cts != 0 && list == 0) || !cts_sized(at("cts")) {
                return bad("cts: at most ctCount, only with the list, each of its sizes");
            }
            if len(at("wraps")) > adds {
                return bad("wraps: at most one per add");
            }
            // the path-less delta §5.1 items 2, 3 (C42, R19), the stateless part: Adds only and no path; the head's admins,
            // `owed` and the bound need the chain's state and are the contract's
            if matches!(cv("pathless"), Some(Val::Bool(true)))
                && (adds == 0 || keys != 0 || ct_count != 0 || len(cv("removes")) != 0)
            {
                return bad("c.pathless: Adds only, no nodeKeyHashes, ctCount 0 and no removes");
            }
        }
        "addPathList" => {
            let n = len(at("ctTargets"));
            if n == 0 || n != len(at("ctHashes")) {
                return bad(&format!("ctTargets: 1 to {PATH_PAGE}, one ctHashes each"));
            }
            // ARCH-POS-0033: `page` one of the signed pages, a page before the last full; the last page's exact size, the
            // hashes and the order need the stored record and the state (`crate::tree_set::piece`, the contract)
            let (page, pages) = (num(at("page")), len(at("pageHashes")) as u64);
            if page >= pages || (page + 1 < pages && n != PATH_PAGE) {
                return bad(&format!(
                    "page: one of pageHashes, a page before the last of {PATH_PAGE} entries"
                ));
            }
        }
        "addPathKeys" => {
            if len(at("nodeKeys")) == 0 || !sized(at("nodeKeys"), KEM_PK) {
                return bad(&format!("nodeKeys: 1 or more, each of {KEM_PK} bytes"));
            }
        }
        "addPath" => {
            // D-7 (C40): an empty piece writes nothing, as `_landCts` refuses it
            if len(at("cts")) == 0 {
                return bad("cts: 1 or more");
            }
            if num(at("firstCt")).saturating_add(len(at("cts")) as u64) > TREE_CTS_MAX as u64
                || !cts_sized(at("cts"))
            {
                return bad(&format!(
                    "cts: firstCt plus the count at most {TREE_CTS_MAX}, each of its sizes"
                ));
            }
        }
        "createSession" => {
            // D-4 (C10, C24 at creation): a tree session's record within the tree's bounds; mode 0 has none of these
            let Some(Val::Tuple(t)) = at("s") else {
                return bad("s: not a record");
            };
            let sf = &NESTED_MAP["PqChatSession"];
            let sv = |n: &str| pos(sf, n).map(|i| &t[i]);
            // the path-less delta §3.1 (C41, C43) and ARCH-POS-0033 (the tree's size): the three 0 in mode 0; in the tree
            // modes 1 and 2 the size 512 or 1,024, the bound at most the size - 2
            let (mode, bound, size) = (
                num(sv("groupMode")),
                num(sv("pathRefreshBound")),
                num(sv("treeLeaves")),
            );
            let tag_zero = sv("confirmTag")
                .and_then(Val::as_fixed_bytes)
                .is_some_and(|b| b.0.iter().all(|x| *x == 0));
            if mode == 0 && (bound != 0 || !tag_zero || size != 0) {
                return bad("s: pathRefreshBound, confirmTag and treeLeaves 0 in mode 0");
            }
            if matches!(mode, 1 | 2) {
                if !TREE_SIZES.contains(&size) {
                    return bad("s.treeLeaves: 512 or 1024 in a tree session");
                }
                if bound > size - 2 {
                    return bad("s.pathRefreshBound: above treeLeaves - 2 in a tree session");
                }
                if len(sv("members")) as u64 > size {
                    return bad("s.members: above treeLeaves in a tree session");
                }
                if len(sv("admins")) > TREE_ADMINS_MAX {
                    return bad(&format!(
                        "s.admins: above {TREE_ADMINS_MAX} in a tree session"
                    ));
                }
                if sv("sealedInfo")
                    .and_then(Val::as_bytes)
                    .map_or(0, <[u8]>::len)
                    > TREE_INFO_MAX
                {
                    return bad(&format!(
                        "s.sealedInfo: above {TREE_INFO_MAX} bytes in a tree session"
                    ));
                }
            }
        }
        "treeRemove" => {
            let Some(Val::Tuple(r)) = at("r") else {
                return bad("r: not a record");
            };
            if len(pos(&NESTED_MAP["PqChatTreeRemove"], "members").map(|i| &r[i])) == 0 {
                return bad("r.members: 1 or more");
            }
        }
        _ => {}
    }
    Ok(())
}

fn fixed(v: &[u8]) -> Val {
    let mut w = B256::ZERO;
    w[..v.len()].copy_from_slice(v);
    Val::FixedBytes(w, v.len())
}

/// CTR-GOV-0034: a pool exclusion's `path` holds the tree's 32 levels (PQP-0037), or none (`poolAssocStep() = 2`).
pub const POOL_PATH_LEN: usize = 32;

/// `T[k]`: the item type and k; a dynamic `T[]` or any other type is `None`.
fn sized(ty: &str) -> Option<(&str, usize)> {
    let (el, k) = ty.strip_suffix(']')?.rsplit_once('[')?;
    Some((el, k.parse().ok()?))
}

/// One JSON value as its Solidity type, strictly: canonical decimal strings (small uints may be numbers), `0x`-hex of the
/// exact length, addresses of 20 bytes (a dirty word is refused here, never forwarded), every field of a struct and no other.
pub fn parse(ty: &str, j: &Value, path: &str) -> Result<Val> {
    let bad = |what: &str| anyhow!("BAD_PAYLOAD: {path}: {what}");
    let text = || j.as_str().ok_or_else(|| bad("not a string"));
    let hex = || -> Result<Vec<u8>> {
        let s = text()?
            .strip_prefix("0x")
            .ok_or_else(|| bad("not 0x-hex"))?;
        alloy::hex::decode(s).map_err(|_| bad("not 0x-hex"))
    };
    if let Some(el) = ty.strip_suffix("[]") {
        let a = j.as_array().ok_or_else(|| bad("not an array"))?;
        if matches!(el, "MemberSig" | "InnerSig") && a.len() > MSIG_MAX_SLOTS {
            return Err(bad("more than 16 slots"));
        }
        if el == "MsigMember" && a.len() > MSIG_MAX_MEMBERS {
            return Err(bad("more than 256 members"));
        }
        // ZAP-0054: bounded before any read at 256, the `uint8` family space (one entry per family), not the release's limit:
        // the registry takes one entry per family it lists (`paymentKemFamilies()`) and refuses the rest itself
        if el == "UAPaymentKemAttr" && a.len() > 256 {
            return Err(bad("more than 256 entries"));
        }
        if el == "BlsMultiMember" && a.len() > BLS_MULTI_MAX {
            return Err(bad("more than 64 members"));
        }
        // CTR-DEX-0030 (C9): a liquidity order's inputs and outputs and its plan's extra tokens, at most eight each
        if el == "LiquidityToken" && a.len() > LIQUIDITY_MAX {
            return Err(bad(&format!("more than {LIQUIDITY_MAX}")));
        }
        // CTR-TOK-0025: a wrapped kind's legs, 1..8 (the token refuses more; bounded here before any read)
        if el == "TokenLeg" && a.len() > 8 {
            return Err(bad("more than 8 legs"));
        }
        // CTR-GOV-0034: a pool exclusion's `path`, empty or the tree's 32 levels (the token checks the rest)
        if el == "PqzPoolDigest" && !matches!(a.len(), 0 | POOL_PATH_LEN) {
            return Err(bad(&format!("empty or {POOL_PATH_LEN} digests")));
        }
        let v: Result<Vec<Val>> = a
            .iter()
            .enumerate()
            .map(|(i, x)| parse(el, x, &format!("{path}[{i}]")))
            .collect();
        return Ok(Val::Array(v?));
    }
    // `T[k]` (CTR-GOV-0034's `bytes32[32] siblings`): exactly k items, the length read before any item
    if let Some((el, k)) = sized(ty) {
        let a = j.as_array().ok_or_else(|| bad("not an array"))?;
        if a.len() != k {
            return Err(bad(&format!("not {k} items")));
        }
        let v: Result<Vec<Val>> = a
            .iter()
            .enumerate()
            .map(|(i, x)| parse(el, x, &format!("{path}[{i}]")))
            .collect();
        return Ok(Val::FixedArray(v?));
    }
    if ty == "UASig" && j.get("signers").is_some() {
        return bls_multi_sig(j, path);
    }
    // a `bls12381-multi` group as an `msig` member (Fable build review B2): its slot `{index, [members,] sig: σ, signers}`, the
    // node packing `sig = σ ‖ bitmap`; an `InnerSig` `{index, sig: σ, signers}` likewise
    if (ty == "MemberSig" || ty == "InnerSig") && j.get("signers").is_some() {
        let allowed: &[&str] = if ty == "MemberSig" {
            &["index", "members", "sig", "signers"]
        } else {
            &["index", "sig", "signers"]
        };
        let packed = bls_multi_packed(j, path, "sig", allowed)?;
        let mut o = j.as_object().cloned().unwrap_or_default();
        o.remove("signers");
        o.insert(
            "sig".into(),
            Value::String(format!("0x{}", alloy::hex::encode(&packed))),
        );
        return parse(ty, &Value::Object(o), path);
    }
    if let Some(f) = nested(ty) {
        let o = j.as_object().ok_or_else(|| bad("not an object"))?;
        let t = take(f, o, path)?;
        if ty == "LiquidityPlan" {
            liquidity_plan(&t, path)?;
        }
        if ty == "Env" {
            env_bounds(&t, path)?;
        }
        return Ok(Val::Tuple(t));
    }
    if ty == "PayMeta" {
        return pay_meta(j, path);
    }
    Ok(match ty {
        "address" => Val::Address(addr(text()?).map_err(|e| bad(&e.to_string()))?),
        "string" => Val::String(text()?.to_string()),
        "bool" => Val::Bool(j.as_bool().ok_or_else(|| bad("not a bool"))?),
        "bytes" => Val::Bytes(hex()?),
        _ => {
            if let Some(n) = ty.strip_prefix("bytes") {
                let b = hex()?;
                if n.parse() != Ok(b.len()) {
                    return Err(bad(&format!("not {ty}")));
                }
                fixed(&b)
            } else if let Some(bits) = ty
                .strip_prefix("int")
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|b| (8..=64).contains(b))
            {
                // `int8` (a `PqChat` vote): a JSON number in range
                let n = j.as_i64().ok_or_else(|| bad("not a number"))?;
                if bits < 64 && n >> (bits - 1) != 0 && n >> (bits - 1) != -1 {
                    return Err(bad(&format!("outside {ty}")));
                }
                Val::Int(
                    alloy::primitives::I256::try_from(n).expect("64 bits"),
                    bits as usize,
                )
            } else {
                let bits: usize = ty
                    .strip_prefix("uint")
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| bad("unknown type"))?;
                let v = match j.as_u64() {
                    Some(n) if bits <= 32 => U256::from(n),
                    _ => uint(text()?).map_err(|e| bad(&e.to_string()))?,
                };
                if bits < 256 && v >> bits != U256::ZERO {
                    return Err(bad(&format!("above {ty}")));
                }
                Val::Uint(v, bits)
            }
        }
    })
}

/// `bls12381-multi`'s member cap (spec 2026-11-19-bls12381-multi §2, §8.3): `n ≤ 64`.
const BLS_MULTI_MAX: usize = 64;

/// A `bls12381-multi` (0x0121) `UASig` by name (spec 2026-11-19-bls12381-multi §5.1, §9; NODE-JOB placeholder, N7): `{signature,
/// signers}`, nothing else. `signers` first, before any other check: at most 64 member indices, JSON integers, strictly increasing,
/// each `< 64` (`< n` is the chain's check: the node knows no `n` without a chain read); then `signature`, the 128-byte σ
/// (G1, EIP-2537): the packed 160 bytes `σ ‖ bitmap` are `HEX_ARGS_REFUSED`, any other length `BAD_PAYLOAD`. The node builds
/// `signature = σ ‖ uint256(bitmap)` with `keyData` and `members` empty (a stored kind). A `UASig` without `signers` is every other
/// kind's: the node cannot tell a 0x0121 signer from its id, so a packed 160-byte `signature` there reaches the chain, which refuses
/// what does not verify.
fn bls_multi_sig(j: &Value, path: &str) -> Result<Val> {
    let full = bls_multi_packed(j, path, "signature", &["signers", "signature"])?;
    Ok(Val::Tuple(vec![
        Val::Bytes(vec![]),
        Val::Bytes(full),
        Val::Array(vec![]),
    ]))
}

/// The packed `σ ‖ uint256(bitmap)` of a `bls12381-multi` signature by name (spec 2026-11-19-bls12381-multi §5.1, N7): `signers`
/// first (1 to 64 JSON integers, strictly increasing, each `< 64`), then the 128-byte σ under `sig_field` (the packed 160 bytes
/// `HEX_ARGS_REFUSED`, another length `BAD_PAYLOAD`); a key outside `allowed` is `BAD_PAYLOAD`.
fn bls_multi_packed(j: &Value, path: &str, sig_field: &str, allowed: &[&str]) -> Result<Vec<u8>> {
    let o = j
        .as_object()
        .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}: not an object"))?;
    let a = o["signers"]
        .as_array()
        .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.signers: not an array"))?;
    if a.is_empty() || a.len() > BLS_MULTI_MAX {
        bail!("BAD_PAYLOAD: {path}.signers: 1 to {BLS_MULTI_MAX} member indices");
    }
    let mut bitmap = U256::ZERO;
    let mut last: Option<u64> = None;
    for (k, v) in a.iter().enumerate() {
        let i = v
            .as_u64()
            .filter(|i| *i < BLS_MULTI_MAX as u64)
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.signers[{k}]: an integer member index below {BLS_MULTI_MAX}"))?;
        if last.is_some_and(|l| l >= i) {
            bail!("BAD_PAYLOAD: {path}.signers: strictly increasing");
        }
        last = Some(i);
        bitmap |= U256::from(1u8) << i as usize;
    }
    if let Some(k) = o.keys().find(|k| !allowed.contains(&k.as_str())) {
        bail!(
            "BAD_PAYLOAD: {path}.{k}: a bls12381-multi signature names only {}",
            allowed.join(", ")
        );
    }
    let sig = match parse(
        "bytes",
        o.get(sig_field).unwrap_or(&Value::Null),
        &format!("{path}.{sig_field}"),
    )? {
        Val::Bytes(b) => b,
        _ => unreachable!("bytes"),
    };
    if sig.len() == 160 {
        bail!("HEX_ARGS_REFUSED: {path}.{sig_field}: σ alone (128 B); the signers by name, the node builds σ ‖ bitmap");
    }
    if sig.len() != 128 {
        bail!(
            "BAD_PAYLOAD: {path}.{sig_field}: {} bytes, σ is 128 (G1, EIP-2537)",
            sig.len()
        );
    }
    let mut full = sig;
    full.extend_from_slice(&bitmap.to_be_bytes::<32>());
    Ok(full)
}

/// A `LiquidityPlan`'s own shape (spec 2026-11-10-dex-liquidity.md §11): at most eight extra tokens, one `pull` per input
/// (fields in declaration order: `ref, order, auth, pull, positionId, extraTokens`; `order.inputs` its second field).
fn liquidity_plan(t: &[Val], path: &str) -> Result<()> {
    let len = |v: &Val| match v {
        Val::Array(a) => a.len(),
        _ => usize::MAX,
    };
    let inputs = match &t[1] {
        Val::Tuple(o) => len(&o[1]),
        _ => usize::MAX,
    };
    if len(&t[5]) > LIQUIDITY_MAX {
        bail!("BAD_PAYLOAD: {path}.extraTokens: more than {LIQUIDITY_MAX}");
    }
    if len(&t[3]) != inputs {
        bail!("BAD_PAYLOAD: {path}.pull: one per input");
    }
    Ok(())
}

const PAY_META_ABI: &str = "(bytes32,bytes32,bool,uint16,bytes)";

/// A job's `meta` (pay-meta-tax spec §7.1, plan T83): `{salt, payNo, save, schema, body}`; `payNo` a `0x` + 64-hex `bytes32`
/// (absent = 0, none; recommended a right-aligned UUIDv7; a text `payNo` is refused `BAD_PAYLOAD`), `save` a JSON bool
/// (absent = false), `body` **named per schema** (0 absent, 1 `{note}`, 2 `{creditorRef, dueDate}`, 3 `{chainId, target,
/// callHash}`, 4 `{ciphertext}` hex, the one crypto object); the node builds the bytes (spec §3.1). A hex `body` is refused
/// `HEX_ARGS_REFUSED`; the shape by name (`check_pay_meta`).
fn pay_meta(j: &Value, path: &str) -> Result<Val> {
    let o = j
        .as_object()
        .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}: not an object"))?;
    if let Some(k) = o
        .keys()
        .find(|k| !matches!(k.as_str(), "salt" | "payNo" | "save" | "schema" | "body"))
    {
        bail!("BAD_PAYLOAD: {path}.{k}: unknown field");
    }
    let salt = parse(
        "bytes32",
        o.get("salt")
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.salt: missing"))?,
        &format!("{path}.salt"),
    )?;
    let pay_no = match o.get("payNo") {
        None => B256::ZERO,
        Some(v) => B256::from_slice(
            parse("bytes32", v, &format!("{path}.payNo"))?
                .as_fixed_bytes()
                .expect("bytes32")
                .0,
        ),
    };
    let save = match o.get("save") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.save: not a bool"))?,
    };
    let schema = match o.get("schema") {
        None => 0u16,
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.schema: not a uint16"))?,
    };
    let body = o.get("body").filter(|b| !b.is_null());
    if body.is_some_and(Value::is_string) {
        bail!("HEX_ARGS_REFUSED: {path}.body: named fields per schema, the node builds the bytes");
    }
    let f = |k: &str| {
        body.and_then(|b| b.get(k))
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.body.{k}: missing"))
    };
    let only = |keys: &[&str]| -> Result<()> {
        match body.and_then(Value::as_object) {
            Some(b) => match b.keys().find(|k| !keys.contains(&k.as_str())) {
                Some(k) => bail!("BAD_PAYLOAD: {path}.body.{k}: unknown field"),
                None => Ok(()),
            },
            None if keys.is_empty() => Ok(()),
            None => bail!("BAD_PAYLOAD: {path}.body: missing"),
        }
    };
    let bytes = match schema {
        0 => {
            only(&[])?;
            Vec::new()
        }
        1 => {
            only(&["note"])?;
            f("note")?
                .as_str()
                .ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}.body.note: not a string"))?
                .as_bytes()
                .to_vec()
        }
        2 => {
            only(&["creditorRef", "dueDate"])?;
            let c = parse(
                "string",
                f("creditorRef")?,
                &format!("{path}.body.creditorRef"),
            )?;
            let d = parse("uint64", f("dueDate")?, &format!("{path}.body.dueDate"))?;
            Val::Tuple(vec![c, d]).abi_encode_params()
        }
        3 => {
            only(&["chainId", "target", "callHash"])?;
            let v: Result<Vec<Val>> = [
                ("chainId", "uint256"),
                ("target", "bytes32"),
                ("callHash", "bytes32"),
            ]
            .iter()
            .map(|(k, t)| parse(t, f(k)?, &format!("{path}.body.{k}")))
            .collect();
            Val::Tuple(v?).abi_encode_params()
        }
        4 => {
            only(&["ciphertext"])?;
            match parse(
                "bytes",
                f("ciphertext")?,
                &format!("{path}.body.ciphertext"),
            )? {
                Val::Bytes(b) => b,
                _ => unreachable!(),
            }
        }
        n => bail!("BAD_PAYLOAD: {path}.schema {n}: not one of 0-4"),
    };
    let m = crate::abi::PayMeta {
        salt: salt
            .as_fixed_bytes()
            .map(|x| B256::from_slice(x.0))
            .unwrap_or_default(),
        payNo: pay_no,
        save,
        schema,
        body: bytes.into(),
    };
    crate::metatx::check_pay_meta(&m)?;
    Ok(Val::Tuple(vec![
        salt,
        fixed(m.payNo.as_slice()),
        Val::Bool(m.save),
        Val::Uint(U256::from(m.schema), 16),
        Val::Bytes(m.body.to_vec()),
    ]))
}

/// The parsed `PayMeta` value as `abi::PayMeta`.
pub fn pay_meta_of(v: &Val) -> Option<crate::abi::PayMeta> {
    let t = v.as_tuple()?;
    Some(crate::abi::PayMeta {
        salt: B256::from_slice(t[0].as_fixed_bytes()?.0),
        payNo: B256::from_slice(t[1].as_fixed_bytes()?.0),
        save: t[2].as_bool()?,
        schema: t[3].as_uint()?.0.saturating_to(),
        body: t[4].as_bytes()?.to_vec().into(),
    })
}

/// The inverse of [`pay_meta`]: the body decoded to its named fields (an undecodable body as `null`).
fn pay_meta_json(v: &Val) -> Option<Value> {
    let m = pay_meta_of(v)?;
    let w = |i: usize| m.body.get(32 * i..32 * i + 32);
    let body = match m.schema {
        0 => Value::Null,
        1 => json!({"note": String::from_utf8(m.body.to_vec()).ok()?}),
        2 => {
            let t = DynSolType::Tuple(vec![DynSolType::String, DynSolType::Uint(64)])
                .abi_decode_params(&m.body)
                .ok()?;
            let t = t.as_tuple()?;
            json!({"creditorRef": t[0].as_str()?, "dueDate": t[1].as_uint()?.0.to_string()})
        }
        3 => {
            json!({"chainId": U256::from_be_slice(w(0)?).to_string(), "target": format!("0x{}", alloy::hex::encode(w(1)?)),
            "callHash": format!("0x{}", alloy::hex::encode(w(2)?))})
        }
        _ => json!({"ciphertext": format!("0x{}", alloy::hex::encode(&m.body))}),
    };
    let mut o = json!({"salt": format!("{:#x}", m.salt), "payNo": format!("{:#x}", m.payNo), "save": m.save, "schema": m.schema});
    if !body.is_null() {
        o["body"] = body;
    }
    Some(o)
}

pub(crate) fn take(
    fields: &[(String, String)],
    o: &Map<String, Value>,
    path: &str,
) -> Result<Vec<Val>> {
    if let Some(k) = o.keys().find(|k| pos(fields, k).is_none()) {
        bail!("BAD_PAYLOAD: {path}.{k}: unknown field");
    }
    fields
        .iter()
        .map(|(t, n)| {
            let p = format!("{path}.{n}");
            parse(
                t,
                o.get(n)
                    .ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,
                &p,
            )
        })
        .collect()
}

/// The inverse of [`parse`]: a value as the explicit JSON of its type.
pub fn to_json(ty: &str, v: &Val) -> Value {
    json_of(ty, v, 32)
}

/// [`to_json`] with every `uint` of at most 64 bits a JSON number (the serde form of the sol types: a PQZ verifier's request,
/// group 3f); wider ones decimal strings.
pub fn to_serde_json(ty: &str, v: &Val) -> Value {
    json_of(ty, v, 64)
}

fn json_of(ty: &str, v: &Val, number_bits: usize) -> Value {
    if ty == "PayMeta" {
        return pay_meta_json(v).unwrap_or(Value::Null);
    }
    if let Some(el) = ty
        .strip_suffix("[]")
        .or_else(|| sized(ty).map(|(el, _)| el))
    {
        return Value::Array(
            v.as_array()
                .or_else(|| v.as_fixed_array())
                .unwrap_or_default()
                .iter()
                .map(|x| json_of(el, x, number_bits))
                .collect(),
        );
    }
    if let Some(f) = nested(ty) {
        let t = v.as_tuple().unwrap_or_default();
        return Value::Object(
            f.iter()
                .zip(t)
                .map(|((ty, n), x)| (n.clone(), json_of(ty, x, number_bits)))
                .collect(),
        );
    }
    match v {
        Val::Address(a) => json!(format!("{a:#x}")),
        Val::Bool(b) => json!(b),
        Val::Bytes(b) => json!(format!("0x{}", alloy::hex::encode(b))),
        Val::FixedBytes(w, n) => json!(format!("0x{}", alloy::hex::encode(&w[..*n]))),
        Val::Uint(u, bits) if *bits <= number_bits => json!(u.saturating_to::<u64>()),
        Val::Uint(u, _) => json!(u.to_string()),
        Val::Int(i, _) => i64::try_from(*i).map_or(Value::Null, |n| json!(n)),
        Val::String(t) => json!(t),
        _ => Value::Null,
    }
}

/// A plain entry's calldata as its named op, `{entry, contract, token, args, validUntil}`: what the venue hands the client.
pub fn call_op(contract: &str, target: Address, data: &[u8], valid_until: &str) -> Result<Value> {
    let sel = data.get(..4).ok_or_else(|| anyhow!("no selector"))?;
    let row = rows()
        .iter()
        .find(|r| !r.typed && r.selector == sel && r.contracts.contains(&contract))
        .ok_or_else(|| anyhow!("no plain {contract} entry 0x{}", alloy::hex::encode(sel)))?;
    let args = decode_args(&row.fields, &data[4..])?;
    let mut op = json!({"entry": row.entry, "contract": contract, "token": format!("{target:#x}"), "args": args, "validUntil": valid_until});
    if rows()
        .iter()
        .filter(|r| r.entry == row.entry && r.contracts.contains(&contract))
        .count()
        > 1
    {
        op["struct"] = json!(row.name);
    }
    Ok(op)
}

fn decode_args(fields: &[(String, String)], data: &[u8]) -> Result<Value> {
    let sig = format!(
        "({})",
        fields
            .iter()
            .map(|f| abi_type(&f.0))
            .collect::<Vec<_>>()
            .join(",")
    );
    let v = DynSolType::parse(&sig)?.abi_decode_sequence(data)?;
    let t = v.as_tuple().ok_or_else(|| anyhow!("not a tuple"))?;
    Ok(Value::Object(
        fields
            .iter()
            .zip(t)
            .map(|((ty, n), x)| (n.clone(), to_json(ty, x)))
            .collect(),
    ))
}

/// One row's values, parsed once; the hash and the calldata below read only these.
#[derive(Debug)]
pub struct Assembled {
    vals: HashMap<String, Val>,
    sig: Option<Val>,
    pub struct_hash: Option<B256>,
    /// The entry's calldata (a relay fee's direct `mtxRelayFee`: the node sends the router's, [`router_call`]).
    pub data: Vec<u8>,
}

pub(crate) fn word_of(v: &Val) -> Option<B256> {
    match v {
        Val::Address(a) => Some(a.into_word()),
        Val::FixedBytes(w, 32) => Some(*w),
        _ => None,
    }
}

/// An unbound `relayer` is sent as 0, an unbound `feeRecipient` as this node's (R84, NODE-LANE-0010): the digest ignores both.
fn normalize(
    fields: &[(String, String)],
    vals: &mut [Val],
    fee_recipient: Option<Address>,
) -> Result<()> {
    let (Some(m), Some(r), Some(f)) = (
        pos(fields, "mode"),
        pos(fields, "relayer"),
        pos(fields, "feeRecipient"),
    ) else {
        return Ok(());
    };
    let mode: u32 = vals[m].as_uint().map_or(0, |x| x.0.saturating_to());
    check_mode(mode).map_err(|e| anyhow!("BAD_PAYLOAD: {e}"))?;
    if mode & MODE_RESTRICT_RELAYER == 0 {
        vals[r] = Val::Address(Address::ZERO);
    }
    if mode & MODE_RESTRICT_FEE_RECIPIENT == 0 {
        vals[f] = Val::Address(fee_recipient.unwrap_or(Address::ZERO));
    }
    Ok(())
}

fn emit(t: &Tok, row: &Row, a: &Assembled) -> Result<Val> {
    let get = |n: &str| {
        a.vals
            .get(n)
            .cloned()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {n}: missing"))
    };
    Ok(match t {
        Tok::Env => {
            let mut e = vec![get("from")?];
            for n in ENV {
                e.push(get(n)?);
            }
            Val::Tuple(e)
        }
        Tok::Field(n) => field_val(&row.fields, &a.vals, n)
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: {n}: missing"))?,
        Tok::Extra(n, _) => get(n)?,
        Tok::Group(g) => Val::Tuple(g.iter().map(|t| emit(t, row, a)).collect::<Result<_>>()?),
        Tok::List(x) => Val::Array(vec![emit(x, row, a)?]),
        Tok::Whole => Val::Tuple(
            row.fields
                .iter()
                .map(|f| get(&f.1))
                .collect::<Result<_>>()?,
        ),
        Tok::WrapAsTrade(n) => {
            let mut w = get(n)?
                .as_tuple()
                .ok_or_else(|| anyhow!("wrap order"))?
                .to_vec();
            w.insert(7, w[1].clone());
            Val::Tuple(w)
        }
        Tok::Sign(_) => a
            .sig
            .clone()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: no signature"))?,
        Tok::Verdict => empty_verdict(),
        Tok::Init(n, _) => Val::Bytes(get(n)?.abi_encode()),
        Tok::InitCall => get(INIT_CALL)?,
    })
}

/// Where the built initializer call waits in [`Assembled::vals`] (no struct field has this name).
const INIT_CALL: &str = "initCall";

/// Owner 2026-11-12: a job's `init_call` is at most this long (a class's initializer takes named, mostly static arguments;
/// `PqChat`'s is 68 bytes).
pub const MAX_INIT_CALL: usize = 4096;

/// The classes whose `mtxCreateInstance` a job may name by fields (`args.config`): `(contractClass, kind)`, the initializer.
pub const INSTANCE_CONFIGS: &[(u16, u16, &str)] = &[
    (
        crate::guard::CLASS_PQCHAT,
        0,
        "PqChat initialize(bytes32 owner,uint8 sigStore)",
    ),
    (
        crate::guard::CLASS_PQVAULT,
        0,
        "PqVault initialize(bytes32 owner)",
    ),
];

/// Owner 2026-11-12 (`mtxCreateInstance`, both forms): the initializer call of a generic creation, either `args.init_call` (bytes,
/// at most [`MAX_INIT_CALL`]) or built from a known class's named `args.config` ([`INSTANCE_CONFIGS`]), never both. `PqChat`
/// (class 3, kind 0) and `PqVault` (class 4, kind 0, CTR-PQV-0002): `{owner}`, 0 or the creator (`envelope.from`; the instance
/// refuses any other, `PqChatOwnerNotCreator` / `PqVaultOwnerNotCreator`); `PqChat` also `sigStore` (CTR-CHAT-0023, owner
/// 2026-11-23): absent 2 (`sstore2`, the default), else 0 (`none`) or 2, as the instance takes (`PqChatSigStore`).
fn instance_init_call(a: &Map<String, Value>, e: &Map<String, Value>) -> Result<Vec<u8>> {
    match (a.get("config"), a.get("init_call")) {
        (Some(_), Some(_)) => {
            bail!("BAD_PAYLOAD: args.config and args.init_call: a creation names one of them")
        }
        (None, None) => {
            bail!("BAD_PAYLOAD: args.init_call: missing (or a known class's args.config)")
        }
        (None, Some(v)) => {
            let b = parse("bytes", v, "args.init_call")?
                .as_bytes()
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            if b.len() > MAX_INIT_CALL {
                bail!(
                    "INIT_CALL_TOO_LONG: args.init_call is {} bytes, at most {MAX_INIT_CALL}",
                    b.len()
                );
            }
            Ok(b)
        }
        (Some(c), None) => {
            let id = |k: &str| -> Result<u64> {
                let p = format!("args.{k}");
                let v = parse(
                    "uint16",
                    a.get(k)
                        .ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,
                    &p,
                )?;
                Ok(v.as_uint().map_or(0, |(u, _)| u.to::<u64>()))
            };
            let (class, kind) = (id("contractClass")?, id("kind")?);
            let c = c
                .as_object()
                .ok_or_else(|| anyhow!("BAD_PAYLOAD: args.config: not an object"))?;
            match (class, kind) {
                (3, 0) | (4, 0) => {
                    let (name, takes) = if class == 3 {
                        ("PqChat", "owner, sigStore")
                    } else {
                        ("PqVault", "owner")
                    };
                    if let Some(k) = c.keys().find(|k| *k != "owner" && !(class == 3 && *k == "sigStore")) {
                        bail!("BAD_PAYLOAD: args.config.{k}: unknown field ({name} takes {takes})");
                    }
                    let owner = parse("bytes32", c.get("owner").ok_or_else(|| anyhow!("BAD_PAYLOAD: args.config.owner: missing"))?,
                        "args.config.owner")?;
                    let from = parse("bytes32", e.get("from").ok_or_else(|| anyhow!("BAD_PAYLOAD: envelope.from: missing"))?, "envelope.from")?;
                    let owner = owner.as_fixed_bytes().map(|(b, _)| B256::from_slice(b)).unwrap_or_default();
                    if !owner.is_zero() && Some(owner.as_slice()) != from.as_fixed_bytes().map(|(b, _)| b) {
                        bail!("BAD_PAYLOAD: args.config.owner: 0 or the creator (envelope.from), the instance refuses another");
                    }
                    if class == 4 {
                        alloy::sol! { function initialize(bytes32 ownerUA) external; }
                        return Ok(initializeCall { ownerUA: owner }.abi_encode());
                    }
                    let sig_store = match c.get("sigStore") {
                        None => 2,
                        Some(v) => parse("uint8", v, "args.config.sigStore")?
                            .as_uint()
                            .map_or(u64::MAX, |(u, _)| u.saturating_to::<u64>()),
                    };
                    if sig_store != 0 && sig_store != 2 {
                        bail!("BAD_PAYLOAD: args.config.sigStore: 0 (none) or 2 (sstore2, the default)");
                    }
                    mod chat {
                        alloy::sol! { function initialize(bytes32 ownerUA, uint8 sigStore) external; }
                    }
                    Ok(chat::initializeCall { ownerUA: owner, sigStore: sig_store as u8 }.abi_encode())
                }
                _ => bail!("INSTANCE_CONFIG_UNKNOWN: class {class} kind {kind} has no named config; send args.init_call"),
            }
        }
    }
}

/// Group 3f (spec §5.1): the empty verdict, every field 0 and an empty `UASig` (what a `PRECOMPILE` token takes).
fn empty_verdict() -> Val {
    let z = Val::FixedBytes(B256::ZERO, 32);
    Val::Tuple(vec![
        Val::Tuple(vec![
            Val::Address(Address::ZERO),
            Val::Uint(U256::ZERO, 256),
            z.clone(),
            z.clone(),
            z,
            Val::Uint(U256::ZERO, 32),
            Val::Uint(U256::ZERO, 64),
        ]),
        Val::Tuple(vec![
            Val::Bytes(vec![]),
            Val::Bytes(vec![]),
            Val::Array(vec![]),
        ]),
    ])
}

fn extras(row: &Row) -> Vec<(&str, &str)> {
    fn of<'a>(plan: &'a [Tok], out: &mut Vec<(&'a str, &'a str)>) {
        for t in plan {
            match t {
                Tok::Extra(n, ty) | Tok::Init(n, ty) => out.push((n, ty)),
                Tok::Group(g) => of(g, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    of(&row.plan, &mut out);
    out
}

/// Reads `envelope`, `args` and the signature of a row, every field once, and builds what it signs and what it sends.
pub fn assemble(
    row: &Row,
    envelope: Option<&Value>,
    args: &Value,
    sig: Option<&Value>,
    fee_recipient: Option<Address>,
) -> Result<Assembled> {
    let a = args
        .as_object()
        .ok_or_else(|| anyhow!("BAD_PAYLOAD: args is not an object"))?;
    let empty = Map::new();
    let e = match (row.enveloped, envelope) {
        (true, Some(e)) => e
            .as_object()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: envelope is not an object"))?,
        (true, None) => bail!("BAD_PAYLOAD: {} needs an envelope", row.entry),
        (false, Some(_)) => bail!("BAD_PAYLOAD: {} takes no envelope", row.entry),
        (false, None) => &empty,
    };
    let in_env = |n: &str| row.enveloped && (n == "from" || ENV.contains(&n));
    let ext = extras(row);
    if let Some(k) = e.keys().find(|k| !in_env(k)) {
        bail!("BAD_PAYLOAD: envelope.{k}: unknown field");
    }
    let init_call = row.plan.contains(&Tok::InitCall);
    if let Some(k) = a.keys().find(|k| {
        in_env(k)
            || !(pos(&row.fields, k).is_some()
                || ext.iter().any(|x| x.0 == *k)
                || (init_call && (*k == "init_call" || *k == "config")))
    }) {
        if matches!(k.as_str(), "data" | "calldata") {
            bail!(
                "HEX_DATA_REFUSED: args.{k}: {} takes explicit named fields",
                row.entry
            );
        }
        bail!("BAD_PAYLOAD: args.{k}: unknown field");
    }
    // owner 2026-11-12 (the creations): `initHash` is the keccak of the encoded named struct, never the job's
    let init_hash = match row.plan.iter().find_map(|t| match t {
        Tok::Init(n, ty) => Some((n, ty)),
        _ => None,
    }) {
        Some((n, ty)) => {
            if a.contains_key("initHash") {
                bail!("BAD_PAYLOAD: args.initHash: the node hashes args.{n}");
            }
            let p = format!("args.{n}");
            let v = parse(
                ty,
                a.get(n.as_str())
                    .ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,
                &p,
            )?;
            Some(json!(format!("{:#x}", keccak256(v.abi_encode()))))
        }
        None => None,
    };
    let init_call = match init_call {
        true => {
            if a.contains_key("initHash") {
                bail!("BAD_PAYLOAD: args.initHash: the node hashes args.init_call (or the call it builds from args.config)");
            }
            Some(instance_init_call(a, e)?)
        }
        false => None,
    };
    let init_hash = init_hash.or_else(|| {
        init_call
            .as_ref()
            .map(|c| json!(format!("{:#x}", keccak256(c))))
    });
    if row.contracts == PC {
        tree_lists(row.entry, args)?;
    }
    let mut vals: Vec<Val> = Vec::new();
    for (ty, n) in &row.fields {
        let (src, p) = match &init_hash {
            Some(h) if n == "initHash" => (Some(h), "args"),
            _ if in_env(n) => (e.get(n), "envelope"),
            _ => (a.get(n), "args"),
        };
        let p = format!("{p}.{n}");
        vals.push(parse(
            ty,
            src.ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,
            &p,
        )?);
    }
    if row.name == "UASetCompliance" {
        compliance_bounds(&row.fields, &vals)?;
    }
    if row.name == "UASetAllowed" || row.name == "UASetDenied" {
        list_bounds(&row.fields, &vals)?;
    }
    if row.name == "PqzRollOver" {
        skip_bounds(&row.fields, &vals)?;
    }
    if row.name == "registerMsig" {
        register_msig_bounds(&row.fields, &vals)?;
    }
    if row.name == "cacheExpandedKey" {
        cache_bounds(&row.fields, &vals)?;
    }
    // PWR-0003: the entry's `PublicWrapKind` has two values; another fails the contract's ABI decoding
    if row.name == "createPublicWraps"
        && pos(&row.fields, "wrapKind")
            .and_then(|i| vals[i].as_uint())
            .is_none_or(|(k, _)| k > U256::from(1))
    {
        bail!("BAD_PAYLOAD: args.wrapKind: 0 (zether) or 1 (pqz), the PublicWrapKind number");
    }
    if row.contracts == PC {
        tree_shape(row.entry, &row.fields, &vals)?;
    }
    // A-5 of the Fable fix check (the contracts' A-15, as C40): an empty wraps list writes nothing; both contracts refuse it
    // first (`PqChatShape`, `PqVaultShape`)
    if matches!(row.entry, "addWraps" | "addVaultWraps")
        && pos(&row.fields, "wraps").is_none_or(|i| arr_len(&vals[i]) == 0)
    {
        bail!("BAD_PAYLOAD: args.wraps: 1 or more (the contract's shape)");
    }
    if row.typed {
        normalize(&row.fields, &mut vals, fee_recipient)?;
    }
    if let Some(i) = pos(&row.fields, "payment") {
        let (pty, _) = &row.fields[i];
        if let Val::Tuple(t) = &mut vals[i] {
            normalize(&NESTED_MAP[pty.as_str()], t, fee_recipient)?;
        }
    }
    let struct_hash = row
        .typed
        .then(|| hash_tuple(primary_of(row.name), &row.fields, &vals));
    let mut map: HashMap<String, Val> = row.fields.iter().map(|f| f.1.clone()).zip(vals).collect();
    // ABS-0015: the token refuses any other flag (`BadAuditorCheck`)
    if let Some(p) = auditor_path(row).map(|p| format!("{p}auditorCheck")) {
        let flag = field_val(&row.fields, &map, &p).and_then(|v| v.as_uint());
        if flag.is_none_or(|(k, _)| k > U256::from(2)) {
            bail!("BAD_PAYLOAD: args.{p}: 0, 1 or 2");
        }
    }
    for (n, ty) in ext {
        let p = format!("args.{n}");
        map.insert(
            n.to_string(),
            parse(
                ty,
                a.get(n)
                    .ok_or_else(|| anyhow!("BAD_PAYLOAD: {p}: missing"))?,
                &p,
            )?,
        );
    }
    if let Some(c) = init_call {
        map.insert(INIT_CALL.into(), Val::Bytes(c));
    }
    let sig = match (row.sig, sig) {
        (Some(s), Some(v)) => Some(parse(sig_type(s), v, "signature")?),
        (None, None) => None,
        (Some(_), None) => bail!("BAD_PAYLOAD: {} without its signature", row.entry),
        (None, Some(_)) => bail!("BAD_PAYLOAD: {} takes its signature in args", row.entry),
    };
    let mut out = Assembled {
        vals: map,
        sig,
        struct_hash,
        data: Vec::new(),
    };
    let params: Vec<Val> = row
        .plan
        .iter()
        .map(|t| emit(t, row, &out))
        .collect::<Result<_>>()?;
    out.data = [
        &row.selector[..],
        &Val::Tuple(params).abi_encode_sequence().unwrap_or_default(),
    ]
    .concat();
    Ok(out)
}

/// The relay-fee router's call of an assembled `RelayFee` / `UARelayFee` (CTR-MTX-0027): `relay` / `uaRelay(target, callData,
/// token, from, payee, value, batch, nonce, validUntil, sig)` (pay-meta-tax spec §4: the payer's own lane).
pub fn router_call(
    row: &Row,
    a: &Assembled,
    target: Address,
    call_data: Bytes,
    token: Address,
) -> Result<Vec<u8>> {
    let tail = Val::Tuple(vec![
        Val::Address(target),
        Val::Bytes(call_data.to_vec()),
        Val::Address(token),
        a.vals["from"].clone(),
        a.vals["payee"].clone(),
        a.vals["value"].clone(),
        a.vals["batch"].clone(),
        a.vals["nonce"].clone(),
        a.vals["validUntil"].clone(),
        a.sig
            .clone()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: no signature"))?,
    ]);
    Ok([
        &row.sent[..],
        &tail.abi_encode_sequence().unwrap_or_default(),
    ]
    .concat())
}

/// What the guard and the in-flight set need of a built op; made only with its calldata, in [`Op::parse`] or for the transfer
/// structs from the same parsed struct as the calldata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typed {
    /// The contract kind (`domains.<kind>`): names the rule and the EIP-712 domain.
    pub contract: &'static str,
    /// The domain's `verifyingContract`: the target; a wrap order's underlying; a relay fee's fee token.
    pub domain_of: Address,
    /// `None`: a plain entry, no typed digest.
    pub struct_hash: Option<B256>,
    /// The struct `MetaTransactionExecuted` reports when it is not `struct_hash`: a payee fee's payment.
    pub lane_hash: Option<B256>,
    /// `(native signer, signature)` when the signer is known here (the guard recovers a 65-byte one, any other length is the
    /// contract's); `None`: a derived UA, a member set, a key of an account.
    pub signer: Option<(Address, Bytes)>,
    /// A payment's payee as an id: never the relay-fee router or executor.
    pub payee: Option<B256>,
    /// Filled by `Chain`-side code from `digest_on` (`Work` is built without a chain).
    pub digest: Option<B256>,
    /// The subject (`from`, an order's, a payment's payer) is a derived UA: it signs merged entries only (B, `_uaAllowed`).
    pub derived_signer: bool,
    /// A derived `from` or `to` (the subject, a `to`, a payment's payer or payee): the token's UA ledger must be on (R44, step
    /// 7a); an all-native op runs at `registry() == 0` (R9).
    pub derived_side: bool,
    /// A pay entry's `body` bytes (pay-meta-tax spec §7.1, `max_pay_meta_bytes`; plan T83: `payNo` is a fixed word, like
    /// `salt`); 0 for any other op.
    pub pay_meta_len: usize,
    /// Group 3g (KV-7): a PQZ debit's receivers (op 1's `toUA`, every op 7 leg's `ua`), the parties whose pending version the
    /// intake refuses (`PQZ_KEY_ROTATION_PENDING`) and whose `UAPqzKeyCurrent` makes a `ProofRejected` `PQZ_KEY_ROTATED`.
    pub pqz_parties: Vec<B256>,
    /// The debit carries auditor copies: the token's `auditorUA()` is a party too.
    pub pqz_auditor: bool,
    /// Group 3f (spec §11.1): a PQZ debit's verdict as the job named it (`args.pqz_verdict`) or as fetched; the `PqzVerdict` it
    /// signs is rebuilt by the node ([`crate::pqz`]), never taken from the job.
    pub pqz_verdict: Option<PqzVerdictArgs>,
    /// Round 3t (CTR-PQZ-0036, NODE-JOB-0022's Change): a PQZ debit's proved fee word as the job named it (`args.pqz_fee`, a
    /// `uint64` decimal string): required on an `OFFCHAIN` token, optional on a `PRECOMPILE` one; [`crate::pqz`] checks it
    /// against word 256 of the statement the token's own view builds (`PQZ_FEE_MISMATCH`), never sends it.
    pub pqz_fee: Option<u64>,
    /// CTR-PQZ-0082: the proof's hash as the job named it (`args.proof_hash`), required on a `HASH` token, refused on any other
    /// ([`crate::pqz`]); `args.proof` may then be left out. A relay fee's is its inner call's.
    pub proof_hash: Option<B256>,
}

/// Group 3f: a job's named `pqz_verdict: {pqzVerifierEpoch, validUntil, auth}` (or a PQZ verifier's answer of that shape): the
/// verifier's epoch, its `validUntil` (unix seconds) and its `UASig` over the `PqzVerdict` the node rebuilds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqzVerdictArgs {
    pub epoch: u32,
    pub valid_until: u64,
    pub auth: crate::abi::UASig,
}

impl Typed {
    /// The typed digest in the salted domain `(name, "1", chainId, domain_of, chain_uid)`, computed here, no chain view.
    pub fn digest_on(&self, chain_id: u64, chain_uid: B256) -> Option<B256> {
        self.hashed(self.struct_hash?, chain_id, chain_uid)
    }

    /// The digest the op's lane reports on chain, what `classify` compares: the payment's for a payee fee.
    pub fn lane_digest_on(&self, chain_id: u64, chain_uid: B256) -> Option<B256> {
        self.hashed(self.lane_hash.or(self.struct_hash)?, chain_id, chain_uid)
    }

    fn hashed(&self, h: B256, chain_id: u64, chain_uid: B256) -> Option<B256> {
        Some(salted_digest(
            domain_name(self.contract)?,
            chain_id,
            self.domain_of,
            chain_uid,
            h,
        ))
    }

    /// The typed digest in the salted domain named `name` (a `service` job's pull, whose token kind is read from the chain:
    /// [`crate::guard::fill_digest`]).
    pub fn digest_in(&self, name: &str, chain_id: u64, chain_uid: B256) -> Option<B256> {
        Some(salted_digest(
            name,
            chain_id,
            self.domain_of,
            chain_uid,
            self.struct_hash?,
        ))
    }
}

pub(crate) fn salted_digest(
    name: &str,
    chain_id: u64,
    contract: Address,
    chain_uid: B256,
    h: B256,
) -> B256 {
    let sep = crate::dex::domain(name, chain_id, contract, chain_uid).separator();
    keccak256([&[0x19, 0x01][..], sep.as_slice(), h.as_slice()].concat())
}

/// The 65-byte native signature `sig` recovers to `who` over `digest`.
pub fn recovers(digest: B256, sig: &[u8], who: Address) -> bool {
    Signature::from_raw(sig)
        .ok()
        .and_then(|s| s.recover_address_from_prehash(&digest).ok())
        == Some(who)
}

/// `MandateWallet.mandatePayLane(entryRef)`.
pub fn mandate_pay_lane(entry_ref: &[u8]) -> U256 {
    U256::from_be_bytes(keccak256([&b"scaas.mandate.pay"[..], entry_ref].concat()).0)
}

/// `MandateWallet.mandateRevokeLane(token, epoch)`.
pub fn mandate_revoke_lane(token: Address, epoch: u64) -> U256 {
    U256::from_be_bytes(
        keccak256(
            [
                &b"scaas.mandate.revoke"[..],
                token.as_slice(),
                &epoch.to_be_bytes(),
            ]
            .concat(),
        )
        .0,
    )
}

/// A deadline the chain enforces, inclusive (NODE-LANE-0009): a block past it refuses the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// `block.timestamp`, seconds.
    Time(u64),
    /// `block.number` (`validUntilBlock`: a pool entry, a registry record).
    Block(u64),
    /// Both, whichever the chain reaches first (a PQZ or Zether statement under its envelope).
    First { time: u64, block: u64 },
}

impl Bound {
    /// Whether the block of this timestamp and number is past it.
    pub fn past(self, time: u64, number: u64) -> bool {
        match self {
            Self::Time(t) => time > t,
            Self::Block(n) => number > n,
            Self::First { time: t, block: n } => time > t || number > n,
        }
    }
}

impl std::fmt::Display for Bound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Time(t) => write!(f, "{t}"),
            Self::Block(n) => write!(f, "block {n}"),
            Self::First { time, block } => write!(f, "{time} or block {block}"),
        }
    }
}

/// One op read: the target, the bytes sent and what was signed, from one parse.
#[derive(Debug)]
pub struct Op {
    pub row: &'static Row,
    pub to: Address,
    pub data: Bytes,
    pub typed: Typed,
    /// `(from as an id, batch, nonce)` of a nonce envelope: the subject the node reads back (R80).
    pub lane: Option<(B256, U256, U256)>,
    pub valid_until: u64,
    /// The deadline the chain enforces on these bytes, whatever the job's own says (`None`: none, a cancel).
    pub enforced_until: Option<Bound>,
    /// A `gov_router` op's `target` (G1, CTR-GOV-0033): a derived subject's nonce is the router's `mtxNonceFor(target, …)`.
    pub gov_target: Option<Address>,
    /// The one-shot marks of an op without a `lane` ([`crate::mark`]): its own, and a relay fee's inner call's after the fee's.
    pub marks: Vec<Mark>,
}

const OP_KEYS: [&str; 10] = [
    "entry",
    "contract",
    "struct",
    "token",
    "envelope",
    "args",
    "signature",
    "auth",
    "call",
    "validUntil",
];

fn find(
    entry: &str,
    contract: Option<&str>,
    name: Option<&str>,
) -> Result<(&'static Row, &'static str)> {
    let hits: Vec<&'static Row> = rows()
        .iter()
        .filter(|r| !entry.is_empty() && r.entry == entry)
        .filter(|r| contract.is_none_or(|c| r.contracts.contains(&c)))
        .filter(|r| name.is_none_or(|n| r.name == n))
        .collect();
    match hits[..] {
        // of another release, maybe: an operation whose nonce this build cannot find
        [] => Err(NoReading::new(format!(
            "UNKNOWN_ENTRY: {entry:?} (contract {contract:?}, struct {name:?}) is no named entry"
        ))
        .into()),
        [r] => match (contract, r.contracts) {
            (Some(c), l) => Ok((r, l.iter().find(|x| **x == c).expect("filtered"))),
            (None, [c]) => Ok((r, c)),
            (None, _) => {
                bail!("ENTRY_AMBIGUOUS: {entry} is on several contract kinds: name op.contract")
            }
        },
        _ => bail!("ENTRY_AMBIGUOUS: {entry} is several structs: name op.struct or op.contract"),
    }
}

/// The row of every `service` job (proposed NODE-JOB-0025): its entries are the chain's `[[chains.services]]`, not this table; a
/// `ua_metatx` job (its signature a `UASig`), never a relay fee.
pub static SERVICE_ROW: LazyLock<Row> = LazyLock::new(|| Row {
    name: "UAServicePull",
    entry: "",
    contracts: &["service"],
    fields: vec![],
    enveloped: false,
    typed: true,
    plan: vec![],
    sig: Some(Sig::Ua),
    selector: [0; 4],
    sent: [0; 4],
});

/// An op that this node refuses by a rule of its own though it reads: with what it says, for the read of its nonce alone.
#[derive(Debug)]
pub struct OpRefused {
    pub why: String,
    pub op: Box<Op>,
}

impl std::fmt::Display for OpRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for OpRefused {}

impl Op {
    /// The op's lane, as the node reads its nonce and its event. An op is signed for `domain_of`: its target, or for a service pull
    /// the pulled token, whose nonce and `UAMetaTransactionExecuted` they are (spec §8).
    pub fn meta(&self) -> Option<MetaRef> {
        let (from, batch, nonce) = self.lane?;
        Some(MetaRef {
            token: self.typed.domain_of,
            from,
            batch,
            nonce,
            digest: None,
            ua: self.row.ua(),
            addr_nonce: self.typed.contract == "account",
            gov_target: self.gov_target,
        })
    }

    /// `op` as job-api.md: the only way a named entry reaches a lane or the gateway. No `service` entry: [`Op::parse_with`].
    pub fn parse(op: &Value, fee_recipient: Option<Address>) -> Result<Self> {
        Self::parse_with(op, fee_recipient, &crate::service::Types::default())
    }

    /// [`Op::parse`] with the chain's services (`contract: "service"`, [`crate::service::op`]), on the direct path and as a
    /// relay fee's inner call. An op that this build refuses to build may be one that a later release lands, so its refusal carries what
    /// it says of its mark ([`OpRefused`], [`unbuilt`]), else it is [`NoReading`]: never that there is no operation (NODE-LANE-0009).
    pub fn parse_with(
        op: &Value,
        fee_recipient: Option<Address>,
        services: &crate::service::Types,
    ) -> Result<Self> {
        Self::build(op, fee_recipient, services).map_err(|e| {
            if e.is::<OpRefused>() || e.is::<NoReading>() {
                return e;
            }
            let why = format!("{e:#}");
            match unbuilt(op, services) {
                Some(op) => OpRefused {
                    why,
                    op: Box::new(op),
                }
                .into(),
                None => NoReading::whole(why).into(),
            }
        })
    }

    fn build(
        op: &Value,
        fee_recipient: Option<Address>,
        services: &crate::service::Types,
    ) -> Result<Self> {
        if op.is_string() {
            return Err(hex_refused("op"));
        }
        let o = op
            .as_object()
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: op is not an object"))?;
        if o.get("call").is_some_and(Value::is_string) {
            return Err(hex_refused("op.call"));
        }
        for k in o.keys() {
            if matches!(k.as_str(), "data" | "calldata") {
                bail!("HEX_DATA_REFUSED: op.{k}: name the entry and its fields, the node builds the calldata");
            }
            if !OP_KEYS.contains(&k.as_str()) {
                bail!("BAD_PAYLOAD: op.{k}: unknown field");
            }
        }
        let text = |k: &str| {
            o.get(k)
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| anyhow!("BAD_PAYLOAD: op.{k} is not a string"))
                })
                .transpose()
        };
        let entry = text("entry")?.ok_or_else(|| anyhow!("BAD_PAYLOAD: op.entry missing"))?;
        if entry == "mtxPayMeta" {
            let why = "ENTRY_RETIRED: mtxPayMeta: a pay is mtxPay(t, auth, meta) with its PayMeta (pay-meta-tax spec §7.1)";
            // it signs the payment that `mtxPay` signs
            let mut pay = op.clone();
            pay["entry"] = json!("mtxPay");
            let op = match Self::parse_with(&pay, fee_recipient, services) {
                Ok(op) => Box::new(op),
                Err(e) => {
                    let e = e.downcast::<OpRefused>();
                    e.map_err(|_| NoReading::new(why))?.op
                }
            };
            return Err(OpRefused {
                why: why.into(),
                op,
            }
            .into());
        }
        if text("contract")? == Some("service") {
            return crate::service::op(o, entry, services);
        }
        let (row, contract) = find(entry, text("contract")?, text("struct")?)?;
        // T93 (topics P45): a `PqChat` job is its records' named fields; `args`, a record, a list or `sig` as one hex string is the
        // old hex form; a `PqVault` job the same (CTR-PQV-0011, no old form: a hex form is refused alike), and a `PqChatStore` job;
        // PWR-0014: `OpenFactory`'s `createPublicWraps` (`args` as one hex string)
        if matches!(
            contract,
            "pqchat" | "pqvault" | "pqchatstore" | "open_factory"
        ) {
            let args = o.get("args");
            let hexed = |t: &str, n: &str| {
                (t.ends_with("[]") || nested(t).is_some())
                    && args.and_then(|a| a.get(n)).is_some_and(Value::is_string)
            };
            if args.is_some_and(Value::is_string) || row.fields.iter().any(|(t, n)| hexed(t, n)) {
                bail!("HEX_ARGS_REFUSED: {entry}: name each record's fields in args, the node builds the calldata");
            }
        }
        // PTX-0040: a PQZ debit's `args`, a record or a list at any level of it, of `pqzAuth` or of `auth` as one hex string is
        // refused alike (the verdict's below); ZTX-0021, ZPX-0015: a taxed Zether entry's too; SAU-0072: every row's with a second auditor
        if verdict_slot(row).is_some() || taxed(row) || second_auditor(row) {
            let args = o.get("args");
            let of =
                |(t, n): (&str, &str)| args.and_then(|a| a.get(n)).is_some_and(|v| hexed(t, v));
            let mut named = row.fields.iter().map(|(t, n)| (t.as_str(), n.as_str()));
            if args.is_some_and(Value::is_string)
                || named.any(of)
                || extras(row).into_iter().any(|(n, t)| of((t, n)))
                || o.get("auth").is_some_and(|v| hexed("UASig", v))
            {
                bail!("HEX_ARGS_REFUSED: {entry}: name each record's fields, the node builds the calldata");
            }
        }
        let token = addr(text("token")?.ok_or_else(|| anyhow!("BAD_PAYLOAD: op.token missing"))?)
            .map_err(|e| anyhow!("BAD_PAYLOAD: op.token: {e}"))?;
        let empty = json!({});
        let mut args = o.get("args").unwrap_or(&empty).clone();
        let mut envelope = o.get("envelope").cloned();
        // spec §7.1: a pay entry's signed payment is `args.t`: the `payment` member, or `mtxPay`'s envelope and fields (an entry
        // whose own argument is `t`, `PqChat`'s `createTopic`, keeps it)
        if let Some(t) = args
            .as_object_mut()
            .filter(|_| pos(&row.fields, "t").is_none())
            .and_then(|a| a.remove("t"))
        {
            if pos(&row.fields, "payment").is_some() {
                args["payment"] = t;
            } else if row.name == "UAMetaTransfer" {
                if envelope.is_some() {
                    bail!("BAD_PAYLOAD: mtxPay takes args.t or an envelope, not both");
                }
                let t = t
                    .as_object()
                    .ok_or_else(|| anyhow!("BAD_PAYLOAD: args.t is not an object"))?;
                let mut e = Map::new();
                for (k, v) in t {
                    if k == "from" || ENV.contains(&k.as_str()) {
                        e.insert(k.clone(), v.clone());
                    } else {
                        args[k] = v.clone();
                    }
                }
                envelope = Some(Value::Object(e));
            } else {
                bail!("BAD_PAYLOAD: args.t: {entry} takes no payment struct");
            }
        }
        // group 3f (spec §11.1): a PQZ debit's verdict is the named `pqz_verdict` sub-object, read into `Typed`, never into the
        // bytes (the node rebuilds the `PqzVerdict` and appends it, `crate::pqz`); a hex verdict in either name, or a record or a list
        // of it as hex, is refused by name
        for k in ["pqz_verdict", "pqzVerdict"] {
            if args.get(k).is_some_and(|v| hexed("PqzVerdictJob", v)) {
                bail!("HEX_ARGS_REFUSED: args.{k}: a PQZ verdict is the named pqz_verdict {{pqzVerifierEpoch, validUntil, auth}}; the \
                    node rebuilds the PqzVerdict it signs");
            }
        }
        // round 3t: `args.pqz_fee` on a debit, a decimal string `< 2^64`, read into `Typed`, never into the bytes
        let pqz_fee = match (
            verdict_slot(row),
            args.as_object_mut().and_then(|a| a.remove("pqz_fee")),
        ) {
            (_, None | Some(Value::Null)) => None,
            (None, Some(_)) => bail!("BAD_PAYLOAD: args.pqz_fee: {entry} is no PQZ debit"),
            (Some(_), Some(Value::String(x))) if x.starts_with("0x") || x.starts_with("0X") => {
                bail!("HEX_ARGS_REFUSED: args.pqz_fee: the proved fee word as a decimal string")
            }
            (Some(_), Some(Value::String(x))) => Some(x.parse::<u64>().map_err(|_| {
                anyhow!(
                    "BAD_PAYLOAD: args.pqz_fee: a uint64 \
                decimal string (below 2^64), got {x:?}"
                )
            })?),
            (Some(_), Some(x)) => {
                bail!("BAD_PAYLOAD: args.pqz_fee: a uint64 decimal string, got {x}")
            }
        };
        let pqz_verdict = match verdict_slot(row) {
            Some(_) => match args.as_object_mut().and_then(|a| a.remove("pqz_verdict")) {
                None | Some(Value::Null) => None,
                Some(v) => Some(pqz_verdict_of(&v, "args.pqz_verdict")?),
            },
            None => None,
        };
        let mut proof_hash = named_proof(row, &mut args)?;
        let sig = o.get(if row.sig == Some(Sig::Bytes) {
            "signature"
        } else {
            "auth"
        });
        if o.contains_key(if row.sig == Some(Sig::Bytes) {
            "auth"
        } else {
            "signature"
        }) {
            bail!(
                "BAD_PAYLOAD: {entry} takes its signature as {}",
                if row.sig == Some(Sig::Bytes) {
                    "signature"
                } else {
                    "auth"
                }
            );
        }
        let mut refused = None;
        let inner = match (row.relay_fee(), o.get("call")) {
            (true, Some(c)) => {
                if args.get("target").is_some() || args.get("callDataHash").is_some() {
                    bail!("BAD_PAYLOAD: args.target and args.callDataHash come from op.call");
                }
                // no `fee_recipient`: the payer hashed these bytes (`callDataHash`), the lane must not rewrite them; an unbound
                // `relayer` / `feeRecipient` of the inner call goes as 0, which is what the client hashes (job-api.md §5.3)
                // Fable E N-5: a nested relay fee is refused by name before the recursion, never bounded by depth alone
                if names_relay_fee(c) {
                    bail!("BAD_PAYLOAD: a relay fee does not relay a relay fee");
                }
                let c = match Op::parse_with(c, None, services) {
                    Ok(c) => c,
                    Err(e) => {
                        let r = e.downcast::<OpRefused>()?;
                        refused = Some(r.why);
                        *r.op
                    }
                };
                if c.row.relay_fee() {
                    bail!("BAD_PAYLOAD: a relay fee does not relay a relay fee");
                }
                // Fable E N-4: a PQZ debit takes its verdict last, which the payer's `callDataHash` would have to cover before the
                // node could fetch or rebuild it; the combination is not supported, refused by name
                if verdict_slot(c.row).is_some() {
                    bail!("BAD_PAYLOAD: a PQZ debit ({}) is no relay fee's call: its verdict is rebuilt by the node, after the payer \
                        hashed the call; send it as its own job", c.row.entry);
                }
                args["target"] = json!(format!("{:#x}", c.to));
                args["callDataHash"] = json!(format!("{:#x}", keccak256(&c.data)));
                proof_hash = c.typed.proof_hash;
                Some(c)
            }
            (true, None) => bail!("BAD_PAYLOAD: a relay fee needs op.call"),
            (false, Some(_)) => bail!("BAD_PAYLOAD: {entry} takes no op.call"),
            (false, None) => None,
        };
        let a = assemble(row, envelope.as_ref(), &args, sig, fee_recipient)?;
        if let Some(c) = &inner {
            crate::service::fee_nonce(
                c,
                token,
                &a.vals["from"],
                &a.vals["batch"],
                &a.vals["nonce"],
            )?;
        }
        if let Some(m) = a.vals.get("meta") {
            // spec §7.1: `entryRef == metaPayId(meta)` before any simulation (`PAY_META_MISMATCH`), the contract's own check
            let id = crate::metatx::meta_pay_id(
                &pay_meta_of(m).ok_or_else(|| anyhow!("BAD_PAYLOAD: meta"))?,
            );
            let entry_ref = a
                .vals
                .get("entryRef")
                .cloned()
                .or_else(|| {
                    a.vals
                        .get("payment")
                        .and_then(|p| p.as_tuple().and_then(|t| t.get(3).cloned()))
                })
                .and_then(|v| v.as_fixed_bytes().map(|x| B256::from_slice(x.0)))
                .ok_or_else(|| anyhow!("BAD_PAYLOAD: no entryRef"))?;
            if entry_ref != id {
                refused = Some(format!(
                    "PAY_META_MISMATCH: entryRef {entry_ref:#x} is not metaPayId(meta) {id:#x}"
                ));
            }
        }
        let (data, to) = match &inner {
            Some(c) => {
                let router = a.vals["relayer"].as_address().expect("address");
                (router_call(row, &a, c.to, c.data.clone(), token)?, router)
            }
            None => (a.data.clone(), token),
        };
        let (valid_until, enforced_until) = deadline(o, &a, row)?;
        let at = |t: &Val, i: usize| t.as_tuple().and_then(|x| x.get(i).cloned());
        let order = a.vals.get("order");
        // who signed: `from`, `ua`, the order's `from` (a `DexOrder`'s inner order), the payment's payee
        let order_from = order.and_then(|t| match at(t, 0) {
            Some(x @ (Val::Address(_) | Val::FixedBytes(..))) if row.name != "CancelDexOrder" => {
                Some(x)
            }
            _ => at(t, 1).and_then(|x| at(&x, 0)),
        });
        // spec §7.1 (C2): `UAPayWithTax`'s signer is the payer `payment.from`; `UAPayeeFee`'s the payee `payment.to`
        let payment_signer = if row.name == "UAPayWithTax" { 0 } else { 1 };
        let who = a
            .vals
            .get("from")
            .cloned()
            .or_else(|| a.vals.get("ua").filter(|_| !row.enveloped).cloned())
            .or_else(|| order_from.clone())
            .or_else(|| a.vals.get("payment").and_then(|p| at(p, payment_signer)));
        let native_sig = match (row.sig, a.sig.as_ref()) {
            (Some(Sig::Bytes), Some(Val::Bytes(b))) => Some(Bytes::from(b.clone())),
            (Some(Sig::Ua), Some(Val::Tuple(t)))
                if t[0] == Val::Bytes(vec![]) && t[2] == Val::Array(vec![]) =>
            {
                t[1].as_bytes().map(|b| Bytes::from(b.to_vec()))
            }
            _ => None,
        };
        let signer = who
            .as_ref()
            .and_then(word_of)
            .and_then(|w| native(&w))
            .zip(native_sig);
        let payee = a
            .vals
            .get("payment")
            .and_then(|p| at(p, 1))
            .as_ref()
            .and_then(word_of);
        // R44 / B: which sides are derived ids (an address is native by type)
        let derived = |v: Option<Val>| {
            v.as_ref()
                .and_then(word_of)
                .is_some_and(|w| native(&w).is_none())
        };
        let derived_signer = derived(a.vals.get("from").cloned())
            || derived(order_from)
            || derived(a.vals.get("payment").and_then(|p| at(p, 0)));
        let derived_side = derived_signer
            || derived(a.vals.get("to").cloned())
            || payee.is_some_and(|w| native(&w).is_none());
        // the outer digest is the job's identity for `UAPayWithTax` (spec §7.1, Codex #1); a payee fee reports its payment's
        let lane_hash = pos(&row.fields, "payment")
            .filter(|_| row.name == "UAPayeeFee")
            .and_then(|i| {
                let ty = row.fields[i].0.as_str();
                Some(hash_tuple(ty, nested(ty)?, a.vals["payment"].as_tuple()?))
            });
        let lane = if row.enveloped {
            lane_of(&a.vals)
        } else {
            a.vals.get("payment").and_then(payment_lane)
        };
        if matches!(row.name, "UAPayUnderMandate" | "UADelegateRevoke") {
            mandate_shape(row, &a)?;
        }
        let domain_of = match extras(row).iter().any(|x| x.0 == "underlying") {
            true => a.vals["underlying"].as_address().expect("address"),
            false => token,
        };
        let pay_meta_len = a
            .vals
            .get("meta")
            .and_then(pay_meta_of)
            .map_or(0, |m| m.body.len());
        let (pqz_parties, pqz_auditor) = pqz_parties(row, &a.vals);
        let typed = Typed {
            contract,
            domain_of,
            struct_hash: a.struct_hash,
            lane_hash,
            signer,
            payee,
            digest: None,
            derived_signer,
            derived_side,
            pay_meta_len,
            pqz_parties,
            pqz_auditor,
            pqz_verdict,
            pqz_fee,
            proof_hash,
        };
        let own = match (lane, row.name) {
            (Some(_), _) => None,
            (_, "UAWrapOrder") => a.struct_hash.map(|h| mark::of_wrap_order(domain_of, h)),
            _ => mark::of_row(row, &a.vals, token),
        };
        let mut marks: Vec<Mark> = own.into_iter().collect();
        if let Some(c) = &inner {
            marks.extend(c.meta().as_ref().map(Mark::nonce));
            marks.extend(c.marks.iter().cloned());
        }
        let gov_target = match contract {
            "gov_router" => a.vals.get("target").and_then(|v| v.as_address()),
            _ => None,
        };
        let op = Op {
            row,
            to,
            data: data.into(),
            typed,
            lane,
            valid_until,
            enforced_until,
            gov_target,
            marks,
        };
        match refused {
            Some(why) => Err(OpRefused {
                why,
                op: Box::new(op),
            }
            .into()),
            None => Ok(op),
        }
    }
}

/// Whether `op` names a relay fee.
fn names_relay_fee(op: &Value) -> bool {
    let entry = op.get("entry").and_then(Value::as_str);
    entry.is_some_and(|e| rows().iter().any(|r| r.relay_fee() && r.entry == e))
}

/// `v` without the fields that this build does not know, at any level; the type bounds the walk.
fn known(ty: &str, v: &Value) -> Value {
    match (ty.strip_suffix("[]"), nested(ty), v) {
        (Some(el), _, Value::Array(a)) => a.iter().map(|x| known(el, x)).collect(),
        (_, Some(f), Value::Object(o)) => {
            let of = |(t, n): &(String, String)| Some((n.clone(), known(t, o.get(n)?)));
            Value::Object(f.iter().filter_map(of).collect())
        }
        _ => v.clone(),
    }
}

/// What an op that [`Op::build`] refuses says of its mark, whatever else is wrong with it: a field of another release, hex where a record
/// belongs, a lane or a contract kind that this node does not take. Never sent: no signature, no digest, `data` for its selector
/// alone. `None`: no entry of this build, or none that says one mark, whichever of its structs and contracts it is.
fn unbuilt(op: &Value, services: &crate::service::Types) -> Option<Op> {
    let text = |k: &str| op.get(k).and_then(Value::as_str);
    let token = addr(text("token")?).ok()?;
    let (contract, name) = (text("contract"), text("struct"));
    if contract == Some("service") {
        let args = op.get("args")?;
        let pull = addr(args.get("pullToken")?.as_str()?).ok()?;
        let t = parse(
            "UAMetaTransfer",
            &known("UAMetaTransfer", args.get("t")?),
            "t",
        )
        .ok()?;
        let lane = Some(payment_lane(&t)?);
        return Some(Op::of_marks(&SERVICE_ROW, "service", token, pull, lane));
    }
    let entry = text("entry").filter(|e| !e.is_empty())?;
    let rows = rows().iter().filter(|r| r.entry == entry);
    let mut read = rows
        .filter(|r| name.is_none_or(|n| r.name == n))
        .flat_map(|r| r.contracts.iter().map(move |c| (r, *c)))
        .filter(|(_, c)| contract.is_none_or(|x| x == *c))
        .map(|(row, c)| unbuilt_row(op, row, c, token, services));
    let first = read.next()??;
    let marks = |op: &Op| {
        let own = op.meta().as_ref().map(Mark::nonce);
        own.into_iter()
            .chain(op.marks.iter().cloned())
            .collect::<Vec<_>>()
    };
    read.all(|x| x.is_some_and(|x| marks(&x) == marks(&first)))
        .then_some(first)
}

/// [`unbuilt`] of one row on one contract kind.
fn unbuilt_row(
    op: &Value,
    row: &'static Row,
    contract: &'static str,
    token: Address,
    services: &crate::service::Types,
) -> Option<Op> {
    let args = op.get("args");
    let arg = |n: &str| args.and_then(|a| a.get(n));
    // a pay's signed payment as `args.t`, as `Op::build` takes it
    let t = arg("t").filter(|_| pos(&row.fields, "t").is_none());
    let envelope = match (op.get("envelope"), t) {
        (Some(_), Some(_)) => return None,
        (e, t) => e.or(t),
    };
    let mut vals = HashMap::new();
    for (ty, n) in &row.fields {
        let v = match n.as_str() {
            n if row.enveloped && (n == "from" || ENV.contains(&n)) => {
                envelope.and_then(|e| e.get(n))
            }
            "payment" => t.or(arg("payment")),
            n => arg(n),
        };
        if let Some(Ok(v)) = v.map(|v| parse(ty, &known(ty, v), n)) {
            vals.insert(n.clone(), v);
        }
    }
    let lane = match row.enveloped {
        true => lane_of(&vals),
        false => vals.get("payment").and_then(payment_lane),
    };
    let domain_of = match extras(row).iter().any(|x| x.0 == "underlying") {
        true => addr(arg("underlying")?.as_str()?).ok()?,
        false => token,
    };
    let own = match lane {
        Some(_) => None,
        // the order's hash, which a field unknown here is part of
        None if row.name == "UAWrapOrder" || row.entry == "mtxLiquidity" => return None,
        None => mark::of_row(row, &vals, token),
    };
    if lane.is_none() && own.is_none() && !mark::no_mark(row.entry) {
        return None;
    }
    let mut out = Op::of_marks(row, contract, token, domain_of, lane);
    out.marks.extend(own);
    // the nonce of a derived subject is kept by target
    if contract == "gov_router" && pos(&row.fields, "target").is_some() {
        out.gov_target = Some(vals.get("target")?.as_address()?);
    }
    let until = match vals.get("payment").and_then(Val::as_tuple) {
        Some(p) => p.get(6).and_then(Val::as_uint),
        None => vals.get("validUntil").and_then(Val::as_uint),
    };
    if let Some((until, _)) = until {
        out.valid_until = until.saturating_to();
        out.enforced_until = Some(Bound::Time(out.valid_until));
    }
    if row.relay_fee() {
        // the fee's nonce alone does not say how the call ended
        let call = op.get("call").filter(|c| !names_relay_fee(c))?;
        let call = match Op::parse_with(call, None, services) {
            Ok(c) => c,
            Err(e) => *e.downcast::<OpRefused>().ok()?.op,
        };
        out.marks.extend(call.meta().as_ref().map(Mark::nonce));
        out.marks.extend(call.marks);
        out.data = call.data;
    }
    Some(out)
}

impl Op {
    /// An op for the read of its marks alone.
    fn of_marks(
        row: &'static Row,
        contract: &'static str,
        to: Address,
        domain_of: Address,
        lane: Option<(B256, U256, U256)>,
    ) -> Self {
        let typed = Typed {
            contract,
            domain_of,
            struct_hash: None,
            lane_hash: None,
            signer: None,
            payee: None,
            digest: None,
            derived_signer: false,
            derived_side: false,
            pay_meta_len: 0,
            pqz_parties: vec![],
            pqz_auditor: false,
            pqz_verdict: None,
            pqz_fee: None,
            proof_hash: None,
        };
        Self {
            row,
            to,
            data: row.selector.to_vec().into(),
            typed,
            lane,
            valid_until: u64::MAX,
            enforced_until: None,
            gov_target: None,
            marks: vec![],
        }
    }
}

/// CTR-PQZ-0082 (job-api.md#pqz-proof-carry): `args.proof_hash` of an entry that takes a PQZ verdict, taken out of `args`: with it
/// `args.proof` is optional (absent: the call's `proof` is empty). A carried proof, or the verdict a pool entry carries, of another hash is
/// refused here, before any read; whether the token takes the field is its own setting ([`crate::pqz`]). On any other entry the field
/// stays and is unknown.
fn named_proof(row: &Row, args: &mut Value) -> Result<Option<B256>> {
    let own = pos(&row.fields, "pqzVerdict").is_some();
    let Some(a) = args
        .as_object_mut()
        .filter(|_| own || verdict_slot(row).is_some())
    else {
        return Ok(None);
    };
    let Some(h) = a.remove("proof_hash").filter(|h| !h.is_null()) else {
        return Ok(None);
    };
    let h = word_of(&parse("bytes32", &h, "args.proof_hash")?).expect("a bytes32");
    let proof = a.entry("proof").or_insert(json!("0x"));
    let proof = parse("bytes", proof, "args.proof")?;
    let carried = proof.as_bytes().filter(|p| !p.is_empty()).map(keccak256);
    let in_verdict = a
        .get("pqzVerdict")
        .and_then(|v| v["pqzVerdict"]["proofHash"].as_str()?.parse().ok());
    for (what, got) in [("args.proof", carried), ("args.pqzVerdict", in_verdict)] {
        if let Some(got) = got.filter(|x| *x != h) {
            bail!("PROOF_HASH_MISMATCH: {what} is of the proof {got:#x}, args.proof_hash {h:#x}");
        }
    }
    Ok(Some(h))
}

/// Group 3g (KV-7): the receivers of a PQZ debit's `args` and whether it has auditor copies; none for any other op (a burn has no
/// receiver and no copies). A second auditor is none of them: a payment with C lands at the version of C's key it names while that is
/// the current one, so a pending version of C refuses nothing (SAU-0004, SAU-0072), and a moved one answers by its own name.
fn pqz_parties(row: &Row, vals: &HashMap<String, Val>) -> (Vec<B256>, bool) {
    let Some(ty) = pos(&row.fields, "args").map(|i| row.fields[i].0.as_str()) else {
        return (vec![], false);
    };
    let (Some(f), Some(t)) = (nested(ty), vals.get("args").and_then(Val::as_tuple)) else {
        return (vec![], false);
    };
    let field = |n: &str| pos(f, n).and_then(|i| t.get(i));
    let non_empty = |v: Option<&Val>| v.and_then(Val::as_bytes).is_some_and(|b| !b.is_empty());
    match ty {
        "PqzTransferArgs" => (
            field("toUA").and_then(word_of).into_iter().collect(),
            non_empty(field("vAuditor")),
        ),
        // PTX-0033: the payee, the tax account and, with a fee leg, the fee payee
        "PqzPayWithTaxArgs" => (
            ["payee", "taxAccount", "feePayee"]
                .into_iter()
                .filter_map(|n| field(n).and_then(word_of))
                .filter(|w| !w.is_zero())
                .collect(),
            non_empty(field("vNetAuditor")),
        ),
        "PqzMultiArgs" => {
            let legs = field("legs").and_then(Val::as_array).unwrap_or_default();
            fn leg(l: &Val, i: usize) -> Option<&Val> {
                l.as_tuple().and_then(|x| x.get(i))
            }
            (
                legs.iter()
                    .filter_map(|l| leg(l, 0).and_then(word_of))
                    .collect(),
                legs.iter().any(|l| non_empty(leg(l, 2))),
            )
        }
        _ => (vec![], false),
    }
}

/// `UAPayUnderMandate` on `mandatePayLane(entryRef)`, `UADelegateRevoke` on `mandateRevokeLane(token, epoch)`, both nonce 0 (C5 review):
/// a revoke is the kill switch, it must not queue behind a pending nonce on a shared lane.
fn mandate_shape(row: &Row, a: &Assembled) -> Result<()> {
    let u = |n: &str| a.vals[n].as_uint().map_or(U256::ZERO, |x| x.0);
    let lane = if row.name == "UAPayUnderMandate" {
        mandate_pay_lane(a.vals["entryRef"].as_fixed_bytes().map_or(&[][..], |x| x.0))
    } else {
        mandate_revoke_lane(
            a.vals["token"].as_address().expect("address"),
            u("epoch").saturating_to(),
        )
    };
    if u("batch") != lane || u("nonce") != U256::ZERO {
        bail!(
            "MANDATE_LANE: {} runs on its own lane at nonce 0 (batch {lane})",
            row.name
        );
    }
    Ok(())
}

fn lane_of(v: &HashMap<String, Val>) -> Option<(B256, U256, U256)> {
    Some((
        word_of(v.get("from")?)?,
        v.get("batch")?.as_uint()?.0,
        v.get("nonce")?.as_uint()?.0,
    ))
}

fn payment_lane(p: &Val) -> Option<(B256, U256, U256)> {
    let t = p.as_tuple()?;
    Some((word_of(&t[0])?, t[4].as_uint()?.0, t[5].as_uint()?.0))
}

/// A job's deadline: what the chain enforces on the op (the envelope, a fee's, the sooner of a payee fee and its payment, a verdict's)
/// and `op.validUntil`, the job's own, whichever comes first: a job deadline narrows a signed one, never extends it. A cancel
/// has no enforced deadline, so its order's `validUntil` is used only when the job names none. With it, the enforced one alone:
/// the job's stops new sends, only the chain's ends the bytes (NODE-LANE-0009).
fn deadline(o: &Map<String, Value>, a: &Assembled, row: &Row) -> Result<(u64, Option<Bound>)> {
    let job = o
        .get("validUntil")
        .map(|v| {
            let s = v
                .as_str()
                .ok_or_else(|| anyhow!("BAD_PAYLOAD: op.validUntil is not a string"))?;
            uint(s).map_err(|e| anyhow!("BAD_PAYLOAD: op.validUntil: {e}"))
        })
        .transpose()?;
    let nested = |k: &str, i: usize| {
        a.vals
            .get(k)
            .and_then(|t| t.as_tuple())
            .and_then(|t| t.get(i))
            .and_then(|v| v.as_uint())
            .map(|x| x.0)
    };
    let own = a
        .vals
        .get("validUntil")
        .and_then(|v| v.as_uint())
        .map(|x| x.0);
    // a liquidity plan's signed order, `p.order.validUntil` (spec 2026-11-10-dex-liquidity.md §11 "validUntil ahead")
    let plan = (row.entry == "mtxLiquidity")
        .then(|| {
            a.vals
                .get("p")?
                .as_tuple()?
                .get(1)?
                .as_tuple()?
                .get(16)?
                .as_uint()
                .map(|x| x.0)
        })
        .flatten();
    // the verdict a pool entry carries, `pqzVerdict.pqzVerdict.validUntil`: the token refuses it past that time; an empty one (a
    // `PRECOMPILE` token's) names none
    let verdict = a
        .vals
        .get("pqzVerdict")
        .and_then(|v| v.as_tuple()?.first()?.as_tuple()?.get(6)?.as_uint())
        .map(|x| x.0)
        .filter(|t| !t.is_zero());
    let enforced = own
        .into_iter()
        .chain(nested("payment", 6))
        .chain(plan)
        .chain(verdict)
        .min();
    let t = match (enforced, job) {
        (Some(x), Some(y)) => x.min(y),
        (Some(x), None) | (None, Some(x)) => x,
        (None, None) => nested("order", 12)
            .or(nested("order", 11))
            .ok_or_else(|| anyhow!("BAD_PAYLOAD: op.validUntil missing"))?,
    };
    let time = enforced.or_else(|| legs_until(row.entry, &a.vals));
    let of = |(ty, n): &(String, String)| block_until(ty, n, a.vals.get(n)?);
    let block = row.fields.iter().filter_map(of).min();
    let bound = match (time.map(|x| x.saturating_to()), block) {
        (Some(time), Some(block)) => Some(Bound::First { time, block }),
        (Some(t), None) => Some(Bound::Time(t)),
        (None, n) => n.map(Bound::Block),
    };
    Ok((t.saturating_to(), bound))
}

/// The latest instant a call of signed orders may still land (`SCaaSDex`: every pull refuses an order past it). A plan
/// (`mtxHybrid`, `mtxExchange`) or a settlement is all or nothing, so it ends with its first order; `mtxSettle` and
/// `mtxExchangeBatch` are refused only when none of theirs lands, so they end with the last one.
fn legs_until(entry: &str, vals: &HashMap<String, Val>) -> Option<U256> {
    // `(sellToken, shape, order, uaOrder, …)`: shape 0 signs `order`, 1 `uaOrder`; `validUntil` is either's last word
    let order = |leg: &Val| {
        let t = leg.as_tuple()?;
        let i = 2 + usize::from(!t.get(1)?.as_uint()?.0.is_zero());
        Some(t.get(i)?.as_tuple()?.last()?.as_uint()?.0)
    };
    // `(ref, taker, makers, …)`
    let item = |p: &Val| {
        let t = p.as_tuple()?;
        let makers = t.get(2)?.as_array()?;
        let legs = std::iter::once(t.get(1)?).chain(makers).map(order);
        legs.collect::<Option<Vec<_>>>()?.into_iter().min()
    };
    // `(ref, legs, extraTokens)`
    let exchange = |p: &Val| {
        let legs = p.as_tuple()?.get(1)?.as_array()?.iter().map(order);
        legs.collect::<Option<Vec<_>>>()?.into_iter().min()
    };
    match entry {
        "mtxExchange" | "mtxExchangeVia" => exchange(vals.get("p")?),
        "mtxExchangeBatch" => {
            let all = vals.get("ps")?.as_array()?.iter().map(exchange);
            all.collect::<Option<Vec<_>>>()?.into_iter().max()
        }
        "mtxSettle" => {
            let all = vals.get("s")?.as_array()?.iter().map(item);
            all.collect::<Option<Vec<_>>>()?.into_iter().max()
        }
        "mtxHybrid" | "mtxHybridVia" => item(vals.get("p")?),
        _ => None,
    }
}

/// The `validUntilBlock` of a value, its own or a nested struct's (the soonest).
fn block_until(ty: &str, name: &str, v: &Val) -> Option<u64> {
    if name == "validUntilBlock" {
        return Some(v.as_uint()?.0.saturating_to());
    }
    nested(ty)?
        .iter()
        .zip(v.as_tuple()?)
        .filter_map(|((t, n), v)| block_until(t, n, v))
        .min()
}

/// `hashStruct` of a nested struct's value (`PqzVerdict`: what a verifier signs, the tests' and vectors' check).
pub fn struct_hash_of(ty: &str, v: &Val) -> Option<B256> {
    Some(hash_tuple(ty, nested(ty)?, v.as_tuple()?))
}

/// The ABI type of a field type or a nested struct (`PqzTransferArgs` as its tuple).
pub fn abi_of(ty: &str) -> String {
    abi_type(ty)
}

fn plan_abi(row: &Row) -> String {
    format!(
        "({})",
        row.plan
            .iter()
            .map(|t| tok_abi(t, &row.fields))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// A row's calldata read back into its arguments, in plan order.
pub fn call_values(row: &Row, data: &[u8]) -> Result<Vec<Val>> {
    if data.get(..4) != Some(&row.selector[..]) {
        bail!("BAD_PAYLOAD: not {}'s selector", row.entry);
    }
    let v = DynSolType::parse(&plan_abi(row))?.abi_decode_sequence(&data[4..])?;
    Ok(v.as_tuple()
        .ok_or_else(|| anyhow!("BAD_PAYLOAD: not a tuple"))?
        .to_vec())
}

/// The inverse of [`call_values`]: the row's calldata of `vals`.
pub fn call_data(row: &Row, vals: Vec<Val>) -> Vec<u8> {
    [
        &row.selector[..],
        &Val::Tuple(vals).abi_encode_sequence().unwrap_or_default(),
    ]
    .concat()
}

/// Group 3f (spec §5.3): the plan position of a PQZ debit's trailing `PqzSignedVerdict`, which the node builds (never a job's
/// field); `None` for any other row.
pub fn verdict_slot(row: &Row) -> Option<usize> {
    row.plan.iter().position(|t| *t == Tok::Verdict)
}

/// A taxed payment of a confidential family, from a balance or from a pool.
pub fn taxed(row: &Row) -> bool {
    let twin = row.entry.strip_suffix(SECOND_AUDITOR).unwrap_or(row.entry);
    matches!(twin, "mtxConfidentialPayWithTax" | "mtxPoolPayWithTax")
}

const SECOND_AUDITOR: &str = "SecondAuditor";

/// A payment with a second auditor C (SAU-0030): each has an entry of its own, its twin's name and this suffix.
pub fn second_auditor(row: &Row) -> bool {
    row.entry.ends_with(SECOND_AUDITOR)
}

/// Where `row` names the payment's own auditor and its check flag (ABS-0001): fields of their own, or members of `second` (the PQZ rows
/// with C). `None`: the row names no auditor (the pool's, every other entry).
pub fn auditor_path(row: &Row) -> Option<&'static str> {
    let has = |f: &[(String, String)]| pos(f, "auditorCheck").is_some();
    if has(&row.fields) {
        return Some("");
    }
    let second = field_type(&row.fields, "second")?;
    has(nested(&second)?).then_some("second.")
}

/// The value of argument `name` in a row's [`call_values`] (a field, a member of a tuple of fields, an envelope field; `a.b`: member
/// `b` of the struct `a`) with its type.
pub fn arg_of(row: &Row, vals: &[Val], name: &str) -> Option<(String, Val)> {
    if let Some((head, member)) = name.rsplit_once('.') {
        let (ty, v) = arg_of(row, vals, head)?;
        let f = nested(&ty)?;
        let i = pos(f, member)?;
        return Some((f[i].0.clone(), v.as_tuple()?.get(i)?.clone()));
    }
    let ty = |n: &str| field_type(&row.fields, n);
    for (t, v) in row.plan.iter().zip(vals) {
        let at = match t {
            Tok::Field(n) if n == name => return Some((ty(n)?, v.clone())),
            Tok::Group(g) => g
                .iter()
                .position(|t| matches!(t, Tok::Field(n) if n == name)),
            Tok::Env if name == "from" => Some(0),
            Tok::Env => ENV.iter().position(|n| *n == name).map(|i| i + 1),
            _ => None,
        };
        if let Some(j) = at {
            return Some((ty(name)?, v.as_tuple()?.get(j)?.clone()));
        }
    }
    None
}

/// A value of `ty` from its Solidity ABI encoding (`SolValue::abi_encode` of the struct of that name).
pub fn value_of(ty: &str, abi: &[u8]) -> Result<Val> {
    Ok(DynSolType::parse(&abi_type(ty))?.abi_decode(abi)?)
}

/// Group 3f (spec §11.1): a `pqz_verdict` sub-object `{pqzVerifierEpoch, validUntil, auth}`, strictly (every field, no other):
/// `auth` through the bounded `UASig` decoder (two levels by type, 16 slots).
pub fn pqz_verdict_of(v: &Value, path: &str) -> Result<PqzVerdictArgs> {
    let t = parse("PqzVerdictJob", v, path)?;
    let t = t.as_tuple().ok_or_else(|| anyhow!("BAD_PAYLOAD: {path}"))?;
    let n = |i: usize| t[i].as_uint().map_or(U256::ZERO, |x| x.0);
    let auth = <crate::abi::UASig as alloy::sol_types::SolValue>::abi_decode(&t[2].abi_encode())?;
    Ok(PqzVerdictArgs {
        epoch: n(0).saturating_to(),
        valid_until: n(1).saturating_to(),
        auth,
    })
}

/// Hex `data` / `calldata` outside a named field: the name of the refusal every job kind and the gateway share.
pub fn hex_refused(what: &str) -> anyhow::Error {
    anyhow!("HEX_DATA_REFUSED: {what}: send a named op, the node builds the calldata")
}

#[cfg(test)]
pub mod testkit {
    use super::*;

    /// Fable E N-6: a fake RPC's answer to `eip712Domain()` (`input`, `0x` hex) on `to`: the vector's token kinds by address
    /// (`0x…a1` token, `a2` zether, `a3` pqz), any other address `SCaaS MetaToken`; and to `kind()`, that family's regulated kind;
    /// `None` for another call.
    pub fn domain_answer(input: &str, to: Address) -> Option<String> {
        let asks = |sel: [u8; 4]| input.starts_with(&format!("0x{}", alloy::hex::encode(sel)));
        let (kind, number) = match to.0[19] {
            0xa2 if to.0[0] == 0x5c => ("zether", 10),
            0xa3 if to.0[0] == 0x5c => ("pqz", 12),
            _ => ("token", 8),
        };
        if asks(crate::abi::IToken::kindCall::SELECTOR) {
            return Some(format!("{:#x}", B256::from(U256::from(number))));
        }
        if !asks(crate::abi::IToken::eip712DomainCall::SELECTOR) {
            return None;
        }
        let r = crate::abi::IToken::eip712DomainReturn {
            fields: alloy::primitives::FixedBytes([0x1f]),
            name: domain_name(kind).expect("a token kind").into(),
            version: "1".into(),
            chainId: U256::ZERO,
            verifyingContract: to,
            salt: B256::ZERO,
            extensions: vec![],
        };
        Some(format!(
            "0x{}",
            alloy::hex::encode(crate::abi::IToken::eip712DomainCall::abi_encode_returns(&r))
        ))
    }

    /// ua-mtx-merge T76: the router's three creations have vector rows; owner 2026-11-12: `UACreateToken` and `UACreateDex` are node
    /// rows taking a named config, which the vector's filler `initArgs` is not, so the walkers over the vector leave them out
    /// (`creation_rows_encode_the_named_config` pins them); `UACreateInstance` is walked (its `init_call` is the vector's bytes; the
    /// named form: `instance_rows_take_init_call_or_a_named_config`). The two must be in the file.
    /// Round 3r (spec §5.6, Q3): the four release approvals too (release management is not a node job, owner 2026-11-10).
    pub const NO_NODE_ROW: [&str; 6] = [
        "UACreateToken",
        "UACreateDex",
        "UAApproveTokenRelease",
        "UAApproveDexRelease",
        "UAApproveRelease",
        "UARevokeApproval",
    ];

    /// Group 3f: the PQZ debit rows, each taking the node-built `PqzSignedVerdict` last (spec §5.3): read off the table, so a new
    /// debit row enters every walk over them (`pqz::tests::views_are_the_contracts` pins the list).
    pub fn pqz_debits() -> Vec<&'static str> {
        let l = rows().iter().filter(|r| verdict_slot(r).is_some());
        l.map(|r| r.name).collect()
    }

    /// ZAP-0084: the hidden deposit's signed words the call does not carry (the token reads `chainUid`, derives `depositor` and
    /// `label`, hashes the delivery, the two proofs and the Σ link); `a.b` is member `b` of `args.a`.
    pub const DEPOSIT_HIDDEN_OFF: [&str; 7] = [
        "statement.chainUid",
        "statement.depositor",
        "statement.label",
        "statement.deliveryHash",
        "transferProofHash",
        "sigmaHash",
        "depositProofHash",
    ];

    /// ZAP-0084: the ragequit's signed words the call does not carry (the token reads `chainUid` and hashes the proof).
    pub const RAGEQUIT_OFF: [&str; 2] = ["statement.chainUid", "proofHash"];

    /// `args` given back the `off` words of `op` (signed, not on the wire), each a field or a dotted `a.b`.
    pub fn with_off(args: &mut Value, op: &Value, off: &[&str]) {
        for k in off {
            let ptr = |p: &str| p.split('.').map(|x| format!("/{x}")).collect::<String>();
            let (parent, leaf) = k
                .rsplit_once('.')
                .map_or(("".into(), *k), |(p, l)| (ptr(p), l));
            if let Some(x) = op["args"].pointer(&ptr(k)) {
                args.pointer_mut(&parent).expect("the parent object")[leaf] = x.clone();
            }
        }
    }

    pub fn vectors() -> Value {
        // ua-mtx-merge T14: the regenerated rows (MD-7 as amended: 68 structs; T34: 76); the old ones are in the vectors' legacy place
        let mut v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/typed/typed_ops.json"
        ))
        .unwrap();
        let ops = v["ops"].as_object_mut().unwrap();
        for n in NO_NODE_ROW {
            assert!(ops.remove(n).is_some(), "{n}: the vector's row");
        }
        // SAU-0074: the payments with a second auditor, in files of their own
        for f in [
            include_str!("../../smartcontracts/vectors/typed/typed_ops_second_auditor.json"),
            include_str!("../../smartcontracts/vectors/typed/typed_ops_second_auditor_pqz.json"),
        ] {
            let mut more: Value = serde_json::from_str(f).unwrap();
            assert_eq!(more["key"], v["key"]);
            for (n, op) in more["ops"].as_object_mut().unwrap() {
                v["ops"][n] = op.take();
            }
        }
        v
    }

    pub fn row_of(name: &str, contract: &str) -> &'static Row {
        rows()
            .iter()
            .find(|r| r.typed && r.name == name && r.contracts.contains(&contract))
            .unwrap_or_else(|| panic!("no row {name} on {contract}"))
    }

    /// `(envelope, args, signature value)` of a vector row, as a client sends them.
    pub fn split(
        row: &Row,
        name: &str,
        kind: &str,
        v: &Value,
    ) -> (Option<Value>, Value, Option<Value>) {
        let o = &v["ops"][name];
        let d = &o["domains"][kind];
        // a domain's own message (`AuditorConsent` names its token), else the op's
        let mut args = d
            .get("message")
            .unwrap_or(&o["message"])
            .as_object()
            .unwrap()
            .clone();
        let mut env = Map::new();
        if row.enveloped {
            for k in ["from"].into_iter().chain(ENV) {
                env.insert(k.to_string(), args.remove(k).unwrap());
            }
        }
        if let Some(x) = d.get("extra").and_then(Value::as_object) {
            args.extend(x.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        // owner 2026-11-12: a generic creation names its initializer call `init_call`; the node hashes it
        if row.plan.contains(&Tok::InitCall) {
            let c = args
                .remove("initCall")
                .expect("the vector's extra.initCall");
            args.insert("init_call".into(), c);
            args.remove("initHash");
        }
        // group 3f: the vector's `PqzSignedVerdict` is the node's to build, never a job's argument
        args.remove("pqzVerdict");
        // clientkeys writes a pay row's `PayMeta` with its body as hex; a job names the body's fields (spec §7.1)
        if let Some(m) = args.get("meta").cloned() {
            args.insert("meta".into(), named_meta(&m));
        }
        if row.name == "UAPayeeFee" {
            let s = args["payerSig"].clone();
            args.insert(
                "payerSig".into(),
                json!({"keyData": "0x", "signature": s, "members": []}),
            );
        }
        if extras(row).iter().any(|x| x.0 == "underlying") {
            args.insert(
                "underlying".into(),
                d["domain"]["verifyingContract"].clone(),
            );
        }
        let s = d["signature"].clone();
        let sig = row.sig.map(|k| match k {
            Sig::Bytes => s.clone(),
            Sig::Ua => json!({"keyData": "0x", "signature": s, "members": []}),
            Sig::Account => json!({"keyIndex": "0", "proof": [], "signature": s}),
        });
        (
            row.enveloped.then_some(Value::Object(env)),
            Value::Object(args),
            sig,
        )
    }

    /// A `PayMeta` `{salt, payNo, save, schema, body: hex}` (the vectors' form) as a job's named one.
    pub fn named_meta(m: &Value) -> Value {
        let h =
            |k: &str| alloy::hex::decode(m[k].as_str().unwrap().trim_start_matches("0x")).unwrap();
        let v = Val::Tuple(vec![
            fixed(&h("salt")),
            fixed(&h("payNo")),
            Val::Bool(m["save"].as_bool().unwrap()),
            Val::Uint(U256::from(m["schema"].as_u64().unwrap()), 16),
            Val::Bytes(h("body")),
        ]);
        pay_meta_json(&v).unwrap()
    }

    /// A vector row as a job's `op`; `None`: no entry (`PqzAuth`) or the router's rows (`relay_fee_call_object`).
    pub fn op_of(name: &str, kind: &str, v: &Value) -> Option<Value> {
        let row = row_of(name, kind);
        if row.entry.is_empty() || row.relay_fee() {
            return None;
        }
        let (env, args, sig) = split(row, name, kind, v);
        let d = &v["ops"][name]["domains"][kind];
        let mut op = json!({"entry": row.entry, "contract": kind, "struct": row.name,
            "token": d["domain"]["verifyingContract"], "args": args, "validUntil": "1800000300"});
        if let Some(e) = env {
            op["envelope"] = e;
        }
        if let Some(s) = sig {
            op[if row.sig == Some(Sig::Bytes) {
                "signature"
            } else {
                "auth"
            }] = s;
        }
        Some(op)
    }

    /// The calldata read back into the op that built it, by the row's plan alone (the digest-only fields stay out).
    pub fn op_from_calldata(row: &Row, data: &[u8]) -> (Option<Value>, Value, Option<Value>) {
        let tys: Vec<String> = row.plan.iter().map(|t| tok_abi(t, &row.fields)).collect();
        let v = DynSolType::parse(&format!("({})", tys.join(",")))
            .unwrap()
            .abi_decode_sequence(&data[4..])
            .unwrap();
        let vals = v.as_tuple().unwrap();
        let (mut env, mut args, mut sig) = (Map::new(), Map::new(), None);
        let ty_of = |n: &str| row.fields.iter().find(|f| f.1 == n).unwrap().0.clone();
        for (t, x) in row.plan.iter().zip(vals) {
            let list0 = |x: &Val| x.as_array().unwrap()[0].clone();
            match t {
                Tok::Env => {
                    let e = x.as_tuple().unwrap();
                    env.insert("from".into(), to_json(&row.fields[0].0, &e[0]));
                    for (i, n) in ENV.iter().enumerate() {
                        env.insert(n.to_string(), to_json(&ty_of(n), &e[i + 1]));
                    }
                }
                Tok::Field(n) => {
                    // a dotted `a.b` (ZAP-0084) lands in the object `args.a`
                    let j = to_json(&field_type(&row.fields, n).unwrap(), x);
                    let mut parts: Vec<&str> = n.split('.').collect();
                    let last = parts.pop().unwrap();
                    let mut at = &mut args;
                    for k in parts {
                        at = at
                            .entry(k)
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .unwrap();
                    }
                    at.insert(last.into(), j);
                }
                Tok::Extra(n, ty) => {
                    args.insert(n.clone(), to_json(ty, x));
                }
                Tok::Init(n, ty) => {
                    let v = DynSolType::parse(&abi_type(ty))
                        .unwrap()
                        .abi_decode(x.as_bytes().unwrap())
                        .unwrap();
                    args.insert(n.clone(), to_json(ty, &v));
                    args.remove("initHash");
                }
                Tok::InitCall => {
                    args.insert("init_call".into(), to_json("bytes", x));
                    args.remove("initHash");
                }
                Tok::Group(g) => {
                    for (t, y) in g.iter().zip(x.as_tuple().unwrap()) {
                        let (n, ty) = match t {
                            Tok::Field(n) => (n, ty_of(n)),
                            Tok::Extra(n, ty) => (n, ty.clone()),
                            t => panic!("{t:?} in a group"),
                        };
                        args.insert(n.clone(), to_json(&ty, y));
                    }
                }
                Tok::Whole => {
                    for ((ty, n), y) in row.fields.iter().zip(x.as_tuple().unwrap()) {
                        args.insert(n.clone(), to_json(ty, y));
                    }
                }
                Tok::WrapAsTrade(n) => {
                    let mut w = x.as_tuple().unwrap().to_vec();
                    assert_eq!(w.remove(7), w[1], "dex = the wrapper");
                    args.insert(n.clone(), to_json(&ty_of(n), &Val::Tuple(w)));
                }
                Tok::List(b) => match &**b {
                    Tok::Field(n) => {
                        args.insert(n.clone(), to_json(&ty_of(n), &list0(x)));
                    }
                    _ => sig = Some(to_json("bytes", &list0(x))),
                },
                Tok::Sign(s) => sig = Some(to_json(sig_type(*s), x)),
                Tok::Verdict => {}
            }
        }
        (
            row.enveloped.then_some(Value::Object(env)),
            Value::Object(args),
            sig,
        )
    }

    pub fn hex(s: &Value) -> Vec<u8> {
        alloy::hex::decode(&s.as_str().unwrap()[2..]).unwrap()
    }

    /// T93: a `PqChat` job of `entry` on `instance`, every argument named, each value from its type and a running counter (a
    /// list holds one element, an `int8` is -1), so no two fields carry the same bytes.
    pub fn pqchat_op(entry: &str, instance: Address) -> Value {
        let mut o = factory_kind_op("pqchat", entry, instance);
        // CTR-CHAT-0027: a tree entry's sample in the contract's shapes (`tree_shape`): a commit at 2 leaves with one path
        // ciphertext, node keys and path ciphertexts of their sizes
        let a = &mut o["args"];
        let b = |n: usize, x: u8| json!(format!("0x{}", alloy::hex::encode(vec![x; n])));
        if entry == "commit" {
            // a path commit (the path-less delta C42: the sample's `true` would be a path-less commit with a path)
            (a["c"]["leaves"], a["c"]["ctCount"], a["c"]["pathless"]) =
                (json!(2), json!(1), json!(false));
        }
        if entry == "addPathList" {
            // ARCH-POS-0033: page 0 of a one-page list (the sample's one page hash)
            a["page"] = json!(0);
        }
        for k in a
            .get_mut("nodeKeys")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            *k = b(super::KEM_PK, 0x01);
        }
        for c in a
            .get_mut("cts")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            (c["mlkemCt"], c["sealedSecret"]) =
                (b(super::MLKEM_CT, 0xc7), b(super::SEALED_SECRET, 0x5e));
        }
        o
    }

    /// A `PqVault` job of `entry` on `instance`, as [`pqchat_op`].
    pub fn pqvault_op(entry: &str, instance: Address) -> Value {
        factory_kind_op("pqvault", entry, instance)
    }

    /// A job of a factory kind (`pqchat`, `pqvault`), every argument named, each value from its type and a running counter, but each
    /// `validUntil`, at any depth: what the chain takes the job until is as far off as the job's own.
    pub fn factory_kind_op(kind: &str, entry: &str, instance: Address) -> Value {
        const UNTIL: &str = "4000000000";
        fn named((ty, k): &(String, String), n: &mut u8) -> (String, Value) {
            let v = sample(ty, n);
            let until = k == "validUntil";
            (k.clone(), if until { json!(UNTIL) } else { v })
        }
        fn sample(ty: &str, n: &mut u8) -> Value {
            *n = n.wrapping_add(1);
            if let Some(el) = ty.strip_suffix("[]") {
                return json!([sample(el, n)]);
            }
            if let Some((el, len)) = ty.strip_suffix(']').and_then(|t| t.split_once('[')) {
                let len: usize = len.parse().unwrap();
                return (0..len).map(|_| sample(el, n)).collect();
            }
            if let Some(f) = nested(ty) {
                return Value::Object(f.iter().map(|f| named(f, n)).collect());
            }
            let b = |len: usize| json!(format!("0x{}", alloy::hex::encode(vec![*n; len])));
            match ty {
                "address" => b(20),
                "bytes" => b(3),
                "string" => json!(format!("text {n}")),
                "bool" => json!(true),
                "int8" => json!(-1),
                t if t.starts_with("bytes") => b(t[5..].parse().unwrap()),
                t if t[4..].parse::<usize>().unwrap() <= 32 => json!(*n),
                _ => json!(n.to_string()),
            }
        }
        let row = rows()
            .iter()
            .find(|r| r.entry == entry && r.contracts == [kind])
            .unwrap_or_else(|| panic!("no {kind} {entry}"));
        let mut n = 0;
        json!({"entry": entry, "contract": kind, "token": format!("{instance:#x}"), "validUntil": UNTIL,
            "args": Value::Object(row.fields.iter().map(|f| named(f, &mut n)).collect())})
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    const FEE: Option<Address> = None;

    fn domain_of(d: &Value) -> (u64, Address, B256) {
        let g = |k: &str| d["domain"][k].as_str().unwrap();
        (
            g("chainId").parse().unwrap(),
            g("verifyingContract").parse().unwrap(),
            g("salt").parse().unwrap(),
        )
    }

    fn typed(contract: &'static str, domain_of: Address, h: B256) -> Typed {
        Typed {
            pay_meta_len: 0,
            pqz_parties: vec![],
            pqz_auditor: false,
            pqz_verdict: None,
            pqz_fee: None,
            proof_hash: None,
            contract,
            domain_of,
            struct_hash: Some(h),
            lane_hash: None,
            signer: None,
            payee: None,
            digest: None,
            derived_signer: false,
            derived_side: false,
        }
    }

    /// CTR-PQZ-0082: the digest of every PQZ operation the node relays, as a `HASH` token takes it, its `proof` empty. The calldata
    /// stands apart: the vector's verdict names the hash of a proof the job does not carry.
    #[test]
    fn typed_ops_pqz_without_proof_digests() {
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/typed/typed_ops_pqz_hash.json"
        ))
        .unwrap();
        let mut n = 0;
        for (name, o) in v["ops"].as_object().unwrap() {
            // the second auditor's two have no row here yet (SAU-0072)
            if name.ends_with("SecondAuditor") {
                continue;
            }
            let row = row_of(name, "pqz");
            let (env, args, sig) = split(row, name, "pqz", &v);
            assert_eq!(args["proof"], "0x", "{name}");
            let h = assemble(row, env.as_ref(), &args, sig.as_ref(), FEE)
                .unwrap()
                .struct_hash
                .unwrap();
            let d = &o["domains"]["pqz"];
            let (chain_id, at, uid) = domain_of(d);
            let digest = typed("pqz", at, h).digest_on(chain_id, uid).unwrap();
            assert_eq!(format!("{digest:#x}"), d["digest"], "{name}");
            n += 1;
        }
        assert_eq!(n, 8);
    }

    /// Every row and domain of `typed_ops.json`: encodeType, struct hash, digest, entry selector, calldata; the signature
    /// recovers to the vector's key over the node's digest. Counted, so a row the walk skips fails here.
    #[test]
    fn typed_ops_kat_every_entry() {
        let v = vectors();
        let key: Address = v["key"]["address"].as_str().unwrap().parse().unwrap();
        let (mut structs, mut domains, mut calldata) = (0, 0, 0);
        for (name, o) in v["ops"].as_object().unwrap() {
            structs += 1;
            for (kind, d) in o["domains"].as_object().unwrap() {
                let row = row_of(name, kind);
                let (env, args, sig) = split(row, name, kind, &v);
                assert_eq!(
                    row.type_string(),
                    o["typeString"].as_str().unwrap(),
                    "{name}"
                );
                let a = assemble(row, env.as_ref(), &args, sig.as_ref(), FEE)
                    .unwrap_or_else(|e| panic!("{name} on {kind}: {e:#}"));
                let h = a.struct_hash.unwrap();
                assert_eq!(
                    format!("{h:#x}"),
                    d.get("structHash")
                        .unwrap_or(&o["structHash"])
                        .as_str()
                        .unwrap(),
                    "{name}"
                );
                let (chain_id, at, uid) = domain_of(d);
                let contract = row.contracts.iter().find(|c| *c == kind).unwrap();
                let digest = typed(contract, at, h).digest_on(chain_id, uid).unwrap();
                assert_eq!(
                    format!("{digest:#x}"),
                    d["digest"].as_str().unwrap(),
                    "{name} on {kind}"
                );
                assert!(
                    recovers(digest, &hex(&d["signature"]), key),
                    "{name} on {kind}"
                );
                domains += 1;
                if row.entry.is_empty() {
                    continue;
                }
                assert_eq!(
                    format!("0x{}", alloy::hex::encode(row.selector)),
                    d["selector"].as_str().unwrap(),
                    "{name} on {kind}: {}",
                    d["abi"]
                );
                assert_eq!(
                    alloy::hex::encode(&a.data),
                    &d["calldata"].as_str().unwrap()[2..],
                    "{name} on {kind}: {}",
                    d["abi"]
                );
                calldata += 1;
            }
        }
        // plan T34: (68, 101, 100) -> (76, 109, 108), the router's eight regulated controls' vector rows; pay-meta-tax T41 / T42:
        // -> (79, 114, 113), UAPayWithTax (three domains) and the router's two tax ops
        // group 3g T54 / T55: -> (80, 114, 113), the rollover's two domains on two rows (`UARollOver` Zether, `UAPqzRollOver` PQZ)
        // group 3f T46 / T47: -> (83, 117, 116), the router's three verifier ops (`UAPqz{Set,Cancel,Revoke}Verifier`)
        // group 3h T61: -> (84, 118, 117), the router's `UASetProofStore` (bit 24); group 3l: -> (86, 120, 119), the router's
        // `UASetWrapLimits`, `UASetWrapMember`; round 3r (CTR-GOV-0023): -> (97, 131, 130), the router's eleven admin rows (the
        // four release approvals, like the creations, left out by vectors()); round 3s (CTR-GOV-0024): -> (100, 134, 133), the
        // router's `UASetAllowed`, `UASetDenied`, `UAEnableFeature`; round 3t: -> (101, 135, 134), the router's `UASetVerifierFee`
        // owner 2026-11-12: -> (102, 136, 135), `UACreateInstance` (its `init_call` the vector's bytes)
        // the three-key model (CTR-PQZ-0041): -> (103, 137, 136), `PqzRollOver` (`mtxRollOverSigned` on the PQZ token)
        // round 3zc (CTR-GOV-0030): -> (105, 139, 138), the router's `UASetMaxSupply`, `UASetMaxWrapSupply`
        // set-auditor (CTR-GOV-0031): -> (108, 143, 140), the router's `UASetAuditorKey`, `UASetAuditorUA` and the raw
        // `AuditorConsent` (two token domains, no entry); CTR-GOV-0033 Change: -> (109, 144, 141), the router's `UACancelNonceFor`
        // CTR-GOV-0034: -> (111, 146, 143), the router's `UAPqzPoolExclude`, `UAZetherPoolExclude`
        // zether-pool T17 (ZAP-0084): -> (112, 147, 144), `ZetherPoolDepositPublic` (one Zether domain in the vectors)
        // zether-pool T18 (ZAP-0084): -> (113, 148, 145), `ZetherPoolDepositHidden`; T20: -> (114, 149, 146), `ZetherPoolRagequit`
        // zether-pool T23 (ZAP-0084): -> (115, 150, 147), `ZetherPoolAspRoot`
        // pqz-pool L2 T10 (PQP-0020): -> (116, 151, 148), `UAPqzPoolDepositHidden`
        // pqz-tax C7: -> (122, 157, 154), the router's six ops of the confidential tax configuration
        // zether-pool-tax P3 (ZPX-0003): -> (123, 158, 154), the context `ZetherPoolPayWithTaxCtx` (no entry)
        assert_eq!(
            (structs, domains, calldata),
            // zether-tax Z13 (ZTX-0020): -> (124, 159, 155), `UAZetherPayWithTax`
            // pqz-tax C9, C10: -> (126, 161, 156), `UAPqzPayWithTax` and the raw `PqzTaxAuth` (no entry)
            // CTR-GOV-0038: -> (127, 162, 157), the router's `UASetRoleHolderLevel`
            // ABS-0003 to ABS-0006: -> (135, 171, 164), the router's seven ops of the auditor list and the raw `AuditorListConsent` (both domains)
            // SAU-0072: -> (141, 177, 168), the four payments with a second auditor and the two raw authorizations (no entry)
            (141, 177, 168),
            "every row was walked (two creations and the approvals left out by vectors())"
        );
        // plan T32: 70 -> 78, the router's eight regulated controls; pay-meta-tax T42: -> 82, + UAPayWithTax, the two tax ops and
        // mtxPay (its struct `UAMetaTransfer`, no row of the vector file: paymeta.json and pay_job_named_meta_builds_body pin it)
        // group 3g T55: -> 83, `UAPqzRollOver`
        // group 3f T47: -> 86, the router's three verifier ops; group 3h T61: -> 87, `UASetProofStore`; group 3l: -> 89, the
        // router's `UASetWrapLimits`, `UASetWrapMember`
        // round 3r (CTR-GOV-0023): -> 100, the router's eleven admin rows; round 3s: -> 103, the router's three list / enable rows
        // round 3t: -> 104, `UASetVerifierFee`; owner 2026-11-12: -> 106, `UACreateToken`, `UACreateDex` (their vector rows stay out
        // of the walk: filler `initArgs`, `creation_rows_encode_the_named_config`)
        // owner 2026-11-12: -> 107, `UACreateInstance`
        // the three-key model (CTR-PQZ-0041): -> 108, `PqzRollOver`; round 3zc (CTR-GOV-0030): -> 110, `UASetMaxSupply`,
        // `UASetMaxWrapSupply`; set-auditor (CTR-GOV-0031): -> 113, `UASetAuditorKey`, `UASetAuditorUA`, `AuditorConsent`
        // CTR-GOV-0033 Change: -> 114, `UACancelNonceFor`; CTR-GOV-0034: -> 116, the two pool exclusions; zether-pool T17 (ZAP-0084):
        // -> 117, `ZetherPoolDepositPublic`; zether-pool T18 (ZAP-0084): -> 118, `ZetherPoolDepositHidden`; T20: -> 119,
        // `ZetherPoolRagequit`; T23: -> 120, `ZetherPoolAspRoot`; pqz-pool L2 T10 (PQP-0020): -> 121, `UAPqzPoolDepositHidden`
        // pqz-tax C7: -> 127, the router's six ops of the confidential tax configuration; C9: -> 129, `UAPqzPayWithTax`,
        // `PqzTaxAuth`
        assert_eq!(
            rows().iter().filter(|r| r.typed).count(),
            // CTR-GOV-0038: 131 -> 132, `UASetRoleHolderLevel`; ABS-0003 to ABS-0006: 132 -> 140, the router's seven ops of the auditor
            // list and `AuditorListConsent`
            // SAU-0072: 140 -> 146, the four payments with a second auditor, `PqzSecondAuditorAuth`, `PqzTaxSecondAuditorAuth`
            146, // zether-pool-tax P3 (ZPX-0003): 129 -> 130, `ZetherPoolPayWithTaxCtx`; zether-tax Z13: 130 -> 131, `UAZetherPayWithTax`
            "141 vector rows, mtxPay, the two invalidations (DEX, token), the two named creations"
        );
        // T93: 18 -> 30, `PqChat`'s twelve writes; UA-7 P48: -> 31, `remove`; ua-mtx-liquidity L6: -> 32, the DEX's `mtxLiquidity`
        // (CTR-DEX-0030)
        // the three-key model (K3-0003): -> 34, the registry's `setPqzScopedKey`, `storePqzScopedPop`
        // CTR-UA-0044 (TODO 3ze): -> 35, the registry's `updateMsig`; NODE-JOB-0029 (TODO 3zh MD-14): -> 36, the registry's `cacheExpandedKey`
        // bls-multi Task 10: -> 37, the registry's `registerBlsMulti`; PqVault plan V8 (CTR-PQV-0011): -> 45, `PqVault`'s eight writes;
        // chains-arweave T9: -> 46, `PqChatStore`'s `storeMessage` (contract kind `pqchatstore`); PqChat TreeKEM T4 (CTR-CHAT-0027):
        // 46 -> 52, `PqChat`'s six tree writes; ZAP-0054 (plan 2026-12-05-pqz-anonymity-l2 Task 25a): 52 -> 53, the registry's
        // `setPaymentKemKey`; Task 25b: 53 -> 54, the registry's `setPaymentRequest`; zether-pool T19 (ZAP-0084): 54 -> 55, the
        // Zether kinds' `mtxPoolWithdraw` (PERMISSIONLESS); zether-pool T22: 55 -> 56, `mtxPoolWithdrawHidden` (PERMISSIONLESS);
        // pqz-pool L2 T11 (PQP-0021): 56 -> 57, the PQZ kinds' `mtxPoolDepositComplete` (PERMISSIONLESS); T12 (PQP-0024):
        // 57 -> 58, the PQZ kinds' `mtxPoolDepositPublic` (SIGNED in its arguments); T13 (PQP-0026): 58 -> 59, the PQZ kinds'
        // `mtxPoolWithdraw` (PERMISSIONLESS); T14 (PQP-0027): 59 -> 60, the PQZ kinds' `mtxPoolWithdrawHidden` (PERMISSIONLESS);
        // T15 (PQP-0028): 60 -> 62, the PQZ kinds' `mtxPoolWithdrawStepA`, `mtxPoolWithdrawStepB` (PERMISSIONLESS); T16
        // (PQP-0029): 62 -> 63, the PQZ kinds' `mtxPoolLink` (PERMISSIONLESS); T17 (PQP-0030): 63 -> 64, the PQZ kinds'
        // `mtxPoolRagequit` (SIGNED in its arguments); T19 (PQP-0038): 64 -> 65, the PQZ kinds' `mtxPoolPostAspRoot` (SIGNED
        // in its arguments)
        // public wraps A7 (PWR-0014): 65 -> 66, `OpenFactory`'s `createPublicWraps` (contract kind `open_factory`)
        // pqz-tax PC3 (PPX-0040): 66 -> 67, the PQZ kinds' `mtxPoolPayWithTax` (PERMISSIONLESS, on 12 and 13)
        assert_eq!(
            rows().iter().filter(|r| !r.typed).count(),
            // SAU-0072: 68 -> 74, the pools' payouts with a second auditor, two of Zether's and four of PQZ's (PERMISSIONLESS)
            74, // zether-pool-tax P6 (ZPX-0013): 67 -> 68, the kinds 10 and 11's `mtxPoolPayWithTax` (PERMISSIONLESS)
            "the wallet's three flat builders are gone (MD-11 (a))"
        );
    }

    /// CTR-GOV-0034: the router's two pool exclusions, built from named fields (`path` 32 `PqzPoolDigest` objects, `siblings` 32
    /// words), each row's struct hash, digest and calldata equal to `typed_ops.json`'s; fee mode `NONE` leaves `relayer` and
    /// `feeRecipient` unbound, so the job with both non-zero signs the same digest (`MetaTxLib.canon`).
    #[test]
    fn gov_router_pool_exclude_rows() {
        let v = vectors();
        for (name, list, n) in [
            ("UAPqzPoolExclude", "path", 32),
            ("UAZetherPoolExclude", "siblings", 32),
        ] {
            let kind = "gov_router";
            let (o, d) = (&v["ops"][name], &v["ops"][name]["domains"][kind]);
            let row = row_of(name, kind);
            assert_eq!(
                row.type_string(),
                o["typeString"].as_str().unwrap(),
                "{name}"
            );
            let (env, args, sig) = split(row, name, kind, &v);
            assert_eq!(
                args[list].as_array().unwrap().len(),
                n,
                "{name}: the row's {list}"
            );
            let a = assemble(row, env.as_ref(), &args, sig.as_ref(), FEE).unwrap();
            let h = a.struct_hash.unwrap();
            assert_eq!(
                format!("{h:#x}"),
                o["structHash"].as_str().unwrap(),
                "{name}"
            );
            let (chain_id, at, uid) = domain_of(d);
            let digest = typed(kind, at, h).digest_on(chain_id, uid).unwrap();
            assert_eq!(
                format!("{digest:#x}"),
                d["digest"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                alloy::hex::encode(&a.data),
                &d["calldata"].as_str().unwrap()[2..],
                "{name}"
            );
            let mut open = env.clone().unwrap();
            open["relayer"] = json!(format!("0x{}", "ba".repeat(20)));
            open["feeRecipient"] = json!(format!("0x{}", "bb".repeat(20)));
            let b = assemble(row, Some(&open), &args, sig.as_ref(), FEE).unwrap();
            assert_eq!(
                b.struct_hash,
                Some(h),
                "{name}: an unbound relayer and fee recipient hash as 0"
            );
        }
    }

    /// Group 3g (KV-10): the rollover is one row per kind (Zether's form kept; the PQZ one with `keyVersion`, its EIP-712 struct
    /// `UARollOver`), the prepare names the version; a job's entry and kind pick the row.
    #[test]
    fn rollover_rows_per_kind() {
        let on = |kind: &str| {
            rows()
                .iter()
                .filter(|r| r.entry == "mtxRollOver" && r.contracts.contains(&kind))
                .map(|r| r.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            (on("zether"), on("pqz")),
            (vec!["UARollOver"], vec!["UAPqzRollOver"])
        );
        let (z, p) = (
            row_of("UARollOver", "zether"),
            row_of("UAPqzRollOver", "pqz"),
        );
        assert!(
            z.type_string()
                .starts_with("UARollOver(bytes32 from,bytes32 ua,uint256 n,uint256 batch,"),
            "{}",
            z.type_string()
        );
        assert!(
            p.type_string().starts_with(
                "UARollOver(bytes32 from,bytes32 ua,uint64 keyVersion,uint256 n,uint256 batch,"
            ),
            "{}",
            p.type_string()
        );
        assert_ne!(z.selector, p.selector, "two entries of one name");
        let prep = row_of("UAPrepareAcc", "pqz");
        assert!(
            prep.type_string().starts_with(
                "UAPrepareAcc(bytes32 from,bytes32 ua,uint64 keyVersion,uint256 half,"
            ),
            "{}",
            prep.type_string()
        );
        // a job names the entry and the kind: each kind its own row, never the other's
        let v = vectors();
        for (name, kind) in [("UARollOver", "zether"), ("UAPqzRollOver", "pqz")] {
            let mut o = op_of(name, kind, &v).unwrap();
            o.as_object_mut().unwrap().remove("struct");
            assert_eq!(Op::parse(&o, FEE).unwrap().row.name, name, "{kind}");
        }
    }

    /// NODE-JOB-0028 (spec 2026-11-13-pqz-three-keys §14 item 22): the signed rollover's `skip` at the length and depth bounds:
    /// 96 ascending marks pass, 97 are refused, as are a descending pair, a repeated mark and a nested array, all by name and
    /// before any chain read; the vector row itself passes.
    #[test]
    fn rollover_signed_skip_bounds() {
        let v = vectors();
        let base = op_of("PqzRollOver", "pqz", &v).unwrap();
        assert_eq!(Op::parse(&base, FEE).unwrap().row.name, "PqzRollOver");
        let with = |skip: Value| {
            let mut o = base.clone();
            o["args"]["skip"] = skip;
            Op::parse(&o, FEE)
        };
        let marks =
            |n: u64| Value::Array((0..n).map(|i| json!((10 + 2 * i).to_string())).collect());
        assert!(with(marks(80)).is_ok(), "ROLL_MAX_ANY marks pass");
        assert!(with(json!([])).is_ok(), "no mark");
        for (bad, why) in [
            (marks(81), "at most 80"),
            (json!(["7", "5"]), "strictly ascending"),
            (json!(["5", "5"]), "strictly ascending"),
        ] {
            let e = with(bad).unwrap_err().to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD: args.skip") && e.contains(why),
                "{e}"
            );
        }
        let e = with(json!([["5"]])).unwrap_err().to_string();
        assert!(e.starts_with("BAD_PAYLOAD"), "a nested array: {e}");
    }

    /// ua-mtx-merge fix (the clientkeys `checkOp` finding, same class): a row whose struct name is not its row name
    /// (`UAPqzRollOver` signs `UARollOver`) still needs every field of its own struct: an omitted one is refused by name, never
    /// read as zero; its hash is the struct's (control: the vector's job parses to the vector's digest).
    #[test]
    fn row_named_apart_from_its_struct_refuses_an_omitted_field() {
        let v = vectors();
        let envelope: Vec<&str> = E_FIELDS
            .split(',')
            .filter_map(|x| x.split(' ').nth(1))
            .chain(["from"])
            .collect();
        let named: Vec<_> = rows()
            .iter()
            .filter(|r| primary_of(r.name) != r.name)
            .collect();
        assert!(named.iter().any(|r| r.name == "UAPqzRollOver"));
        for r in named {
            for kind in r.contracts.iter() {
                let good = op_of(r.name, kind, &v).unwrap();
                Op::parse(&good, FEE).unwrap();
                for (_, f) in r
                    .fields
                    .iter()
                    .filter(|(_, f)| !envelope.contains(&f.as_str()))
                {
                    let mut o = good.clone();
                    assert!(
                        o["args"].as_object_mut().unwrap().remove(f).is_some(),
                        "{} {kind}: args.{f}",
                        r.name
                    );
                    let e = Op::parse(&o, FEE).unwrap_err().to_string();
                    assert!(
                        e.contains(&format!("args.{f}: missing")),
                        "{} {kind} without {f}: {e}",
                        r.name
                    );
                }
            }
        }
        assert_eq!(primary_of("UAPqzRollOver"), "UARollOver");
    }

    /// Group 3g (KV-8, spec §7.3): every PQZ debit's `keyVersion` is a named field after `fromUA`, rebuilt into the calldata at its
    /// word; a job without it, or with the args as hex, is refused by name.
    #[test]
    fn pqz_key_version_named() {
        let v = vectors();
        for (name, word) in [
            ("UAPqzTransferSingle", 4),
            ("UAPqzTransfer", 4),
            ("UAPqzUnshield", 4),
        ] {
            let good = op_of(name, "pqz", &v).unwrap();
            let mut o = good.clone();
            o["args"]["args"]["keyVersion"] = json!("7");
            let a = Op::parse(&o, FEE).unwrap();
            // the args struct is the first dynamic argument after the 8-word envelope: its offset, then its words
            let d = &a.data[4..];
            let at = usize::try_from(U256::from_be_slice(&d[8 * 32..9 * 32])).unwrap();
            assert_eq!(
                U256::from_be_slice(&d[at + 32 * word..at + 32 * (word + 1)]),
                U256::from(7),
                "{name}: keyVersion at word {word}"
            );
            assert_ne!(
                a.data,
                Op::parse(&good, FEE).unwrap().data,
                "{name}: the version is in the bytes"
            );
            let mut o = good.clone();
            o["args"]["args"]
                .as_object_mut()
                .unwrap()
                .remove("keyVersion");
            assert!(
                Op::parse(&o, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("BAD_PAYLOAD"),
                "{name}: no keyVersion"
            );
        }
    }

    #[test]
    fn pqz_hex_refused() {
        let v = vectors();
        let good = op_of("UAPqzTransferSingle", "pqz", &v).unwrap();
        let mut o = good.clone();
        o["args"]["args"] = json!("0x1234");
        let e = Op::parse(&o, FEE).unwrap_err().to_string();
        assert!(
            e.starts_with("HEX_ARGS_REFUSED") || e.starts_with("BAD_PAYLOAD"),
            "{e}"
        );
        let mut o = good;
        o["args"]["data"] = json!("0x1234");
        assert!(Op::parse(&o, FEE)
            .unwrap_err()
            .to_string()
            .starts_with("HEX_DATA_REFUSED"));
    }

    /// Round 3t (CTR-PQZ-0036, NODE-JOB-0022's Change): a PQZ debit's proved fee word is `args.pqz_fee`, a `uint64` decimal string,
    /// read into `Typed` and never into the bytes; hex `HEX_ARGS_REFUSED`, `2^64` or a number `BAD_PAYLOAD`; no other row takes it.
    #[test]
    fn pqz_fee_named() {
        let v = vectors();
        for name in pqz_debits() {
            let good = op_of(name, "pqz", &v).unwrap();
            let plain = Op::parse(&good, FEE).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(
                plain.typed.pqz_fee, None,
                "{name}: optional at the parse (pqz.rs requires it on OFFCHAIN)"
            );
            let with = |x: Value| {
                let mut o = good.clone();
                o["args"]["pqz_fee"] = x;
                Op::parse(&o, FEE)
            };
            let p = with(json!("7")).unwrap();
            assert_eq!(p.typed.pqz_fee, Some(7), "{name}");
            assert_eq!(
                (p.data, p.typed.struct_hash),
                (plain.data.clone(), plain.typed.struct_hash),
                "{name}: not in the bytes"
            );
            assert_eq!(
                with(json!(u64::MAX.to_string())).unwrap().typed.pqz_fee,
                Some(u64::MAX)
            );
            let e = with(json!("0x07")).unwrap_err().to_string();
            assert!(e.starts_with("HEX_ARGS_REFUSED"), "{name}: {e}");
            let e = with(json!("18446744073709551616")).unwrap_err().to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD") && e.contains("pqz_fee"),
                "{name}: 2^64: {e}"
            );
            let e = with(json!(7)).unwrap_err().to_string();
            assert!(e.starts_with("BAD_PAYLOAD"), "{name}: a number: {e}");
        }
        for (name, kind) in [
            ("UAShield", "pqz"),
            ("UAPqzRollOver", "pqz"),
            ("UAZetherTransferSingle", "zether"),
        ] {
            let mut o = op_of(name, kind, &v).unwrap();
            o["args"]["pqz_fee"] = json!("7");
            assert!(
                Op::parse(&o, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("BAD_PAYLOAD"),
                "{name} takes no pqz_fee"
            );
        }
    }

    /// Group 3f (spec §11.1): a PQZ debit's verdict is the named sub-object `pqz_verdict: {pqzVerifierEpoch, validUntil, auth}`,
    /// read once into `Typed` and never into the bytes the parse builds (the node rebuilds the `PqzVerdict` and appends it); a hex
    /// or packed verdict is `HEX_ARGS_REFUSED`; the struct itself (`pqzVerdict`, or its fields inside `pqz_verdict`) is refused
    /// by name, never taken from the job; the signature takes the bounded `UASig` decoder; no other row takes one.
    #[test]
    fn pqz_verdict_hex_refused() {
        use alloy::sol_types::SolValue;
        let v = vectors();
        let auth =
            json!({"keyData": "0x", "signature": format!("0x{}", "7e".repeat(65)), "members": []});
        let sub = json!({"pqzVerifierEpoch": 7, "validUntil": "1800000000", "auth": auth.clone()});
        for name in pqz_debits() {
            let good = op_of(name, "pqz", &v).unwrap();
            let row = row_of(name, "pqz");
            assert_eq!(
                verdict_slot(row),
                Some(row.plan.len() - 1),
                "{name}: the verdict last"
            );
            let plain = Op::parse(&good, FEE).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(plain.typed.pqz_verdict, None);
            let mut o = good.clone();
            o["args"]["pqz_verdict"] = sub.clone();
            let p = Op::parse(&o, FEE).unwrap();
            let want =
                crate::abi::UASig::abi_decode(&parse("UASig", &auth, "auth").unwrap().abi_encode())
                    .unwrap();
            assert_eq!(
                p.typed.pqz_verdict,
                Some(PqzVerdictArgs {
                    epoch: 7,
                    valid_until: 1_800_000_000,
                    auth: want
                }),
                "{name}"
            );
            assert_eq!(
                (p.data, p.typed.struct_hash),
                (plain.data, plain.typed.struct_hash),
                "{name}: not signed, not in the parsed bytes"
            );
            let refused = |args: &dyn Fn(&mut Value)| {
                let mut o = good.clone();
                args(&mut o["args"]);
                Op::parse(&o, FEE).unwrap_err().to_string()
            };
            for hex in [json!("0x1234"), json!(format!("0x{}", "00".repeat(224)))] {
                let e = refused(&|a| a["pqz_verdict"] = hex.clone());
                assert!(e.starts_with("HEX_ARGS_REFUSED"), "{name}: {e}");
                let e = refused(&|a| a["pqzVerdict"] = hex.clone());
                assert!(e.starts_with("HEX_ARGS_REFUSED"), "{name}: {e}");
            }
            let full = json!({"pqzVerdict": {"token": format!("{:#x}", Address::ZERO), "chainId": "1", "proofSystemId": format!("{:#x}", B256::ZERO),
                "statementHash": format!("{:#x}", B256::ZERO), "proofHash": format!("{:#x}", B256::ZERO), "pqzVerifierEpoch": 7,
                "validUntil": "1800000000"}, "sig": auth.clone()});
            let e = refused(&|a| a["pqzVerdict"] = full.clone());
            assert!(
                e.starts_with("BAD_PAYLOAD"),
                "{name}: the struct is the node's: {e}"
            );
            for k in [
                "statementHash",
                "proofHash",
                "token",
                "chainId",
                "proofSystemId",
            ] {
                let e = refused(&|a| {
                    a["pqz_verdict"] = sub.clone();
                    a["pqz_verdict"][k] = json!(format!("{:#x}", B256::ZERO));
                });
                assert!(
                    e.starts_with("BAD_PAYLOAD") && e.contains(k),
                    "{name}: {k} is rebuilt, never the job's: {e}"
                );
            }
            for k in ["pqzVerifierEpoch", "validUntil", "auth"] {
                let e = refused(&|a| {
                    a["pqz_verdict"] = sub.clone();
                    a["pqz_verdict"].as_object_mut().unwrap().remove(k);
                });
                assert!(e.starts_with("BAD_PAYLOAD") && e.contains(k), "{name}: {e}");
            }
            let slot = json!({"index": 0, "members": [], "sig": "0x01"});
            let e = refused(&|a| {
                a["pqz_verdict"] = sub.clone();
                a["pqz_verdict"]["auth"]["members"] = json!(vec![slot.clone(); 17]);
            });
            assert!(e.contains("more than 16 slots"), "{name}: {e}");
            let e = refused(&|a| {
                a["pqz_verdict"] = sub.clone();
                a["pqz_verdict"]["pqzVerifierEpoch"] = json!(1u64 << 32);
            });
            assert!(e.starts_with("BAD_PAYLOAD"), "{name}: a uint32: {e}");
        }
        for (name, kind) in [
            ("UAShield", "pqz"),
            ("UAPqzRollOver", "pqz"),
            ("UAZetherTransferSingle", "zether"),
        ] {
            let mut o = op_of(name, kind, &v).unwrap();
            assert_eq!(verdict_slot(row_of(name, kind)), None, "{name}");
            o["args"]["pqz_verdict"] = sub.clone();
            assert!(
                Op::parse(&o, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("BAD_PAYLOAD"),
                "{name} takes no verdict"
            );
        }
    }

    /// ua-mtx-merge T14 (Q2, R19): the `mtxCancelNonce` row is per kind: the ordered `UACancelNonce` (`bytes32 from`, `UASig`) on the
    /// three token domains, the mandate wallet and the router; `CancelNonce` (`address from`, `bytes`) on `SmartKeyAccount` only.
    #[test]
    fn cancel_row_split_per_kind() {
        let on = |kind: &str| {
            rows()
                .iter()
                .filter(|r| r.entry == "mtxCancelNonce" && r.contracts.contains(&kind))
                .map(|r| r.name)
                .collect::<Vec<_>>()
        };
        for k in ["token", "zether", "pqz", "wallet", "gov_router"] {
            assert_eq!(on(k), ["UACancelNonce"], "{k}");
        }
        assert_eq!(on("account"), ["CancelNonce"]);
        assert!(on("dex").is_empty() && on("registry").is_empty());
        let (ua, a) = (
            row_of("UACancelNonce", "token"),
            row_of("CancelNonce", "account"),
        );
        assert_eq!(
            (ua.fields[0].0.as_str(), ua.sig, ua.ua()),
            ("bytes32", Some(Sig::Ua), true)
        );
        assert_eq!(
            (a.fields[0].0.as_str(), a.sig, a.ua()),
            ("address", Some(Sig::Bytes), false)
        );
    }

    /// ua-mtx-merge T14 (R12, R38): `mtxInvalidateNonces` per kind: the token's on ids (`bytes32 from`, `UASig`), the DEX's on addresses
    /// (`address from`, `bytes`); one entry name, two rows, never the other kind's.
    #[test]
    fn invalidate_row_split_per_kind() {
        let on = |kind: &str| {
            rows()
                .iter()
                .filter(|r| r.entry == "mtxInvalidateNonces" && r.contracts.contains(&kind))
                .map(|r| r.name)
                .collect::<Vec<_>>()
        };
        for k in ["token", "zether", "pqz"] {
            assert_eq!(on(k), ["UAInvalidateNonces"], "{k}");
        }
        assert_eq!(on("dex"), ["InvalidateNonces"]);
        let (t, d) = (
            row_of("UAInvalidateNonces", "token"),
            row_of("InvalidateNonces", "dex"),
        );
        assert_eq!((t.fields[0].0.as_str(), t.sig), ("bytes32", Some(Sig::Ua)));
        assert_eq!(
            (d.fields[0].0.as_str(), d.sig),
            ("address", Some(Sig::Bytes))
        );
        let cast = |s: &str| -> [u8; 4] { keccak256(s)[..4].try_into().unwrap() };
        assert_eq!(t.selector, cast("mtxInvalidateNonces(bytes32,uint256,uint256,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"));
        assert_eq!(
            d.selector,
            cast("mtxInvalidateNonces(address,uint256,uint256,bytes)")
        );
    }

    /// Regulated-kinds spec §3.1, §7 (plan T35): the router's eight control rows are the ops `scaas_ua::regulated` signs, each way
    /// — the same `UA<Op>` type string (`UAOperatorTransfer` with `account`, CTR-GOV-0020), the entry `mtx<Op>`, a merged `UASig`
    /// entry with an envelope on `gov_router` alone, and a `typed_ops.json` row in the router's domain; no other `gov_router` row
    /// is a regulated control, and none of the eight is a row of a token kind (the direct controls are `BIT` entries).
    #[test]
    fn router_control_rows() {
        use scaas_ua::regulated::{type_string as ua_type, REGULATED_OPS};
        let v = vectors();
        for (op, _) in REGULATED_OPS {
            let r = row_of(op, "gov_router");
            assert_eq!(r.type_string(), ua_type(op).unwrap(), "{op}");
            assert_eq!(r.entry, format!("mtx{}", &op[2..]), "{op}");
            assert_eq!(r.contracts, ["gov_router"], "{op}: the router's alone");
            assert!(r.ua() && r.enveloped && r.sig == Some(Sig::Ua), "{op}");
            assert!(
                v["ops"][op]["domains"]["gov_router"].is_object(),
                "{op}: no typed_ops.json row"
            );
        }
        let controls = [
            "mtxFreeze",
            "mtxUnfreeze",
            "mtxForceTransfer",
            "mtxPause",
            "mtxUnpause",
            "mtxRecordOrder",
            "mtxRevokeOrder",
            "mtxOperatorTransfer",
        ];
        let ours: BTreeSet<&str> = rows()
            .iter()
            .filter(|r| controls.contains(&r.entry))
            .map(|r| r.name)
            .collect();
        assert_eq!(
            ours,
            REGULATED_OPS.iter().map(|(n, _)| *n).collect(),
            "the router's control rows, both directions"
        );
        assert_eq!(
            row_of("UAOperatorTransfer", "gov_router").fields[2],
            ("bytes32".into(), "account".into())
        );
    }

    /// CTR-GOV-0033 Change (owner 2026-11-24): the keyed cancel is a row of `gov_router` alone, the contract's struct, and its
    /// `target` is the op's `gov_target`, so a derived subject's nonce is read as `mtxNonceFor(target, …)` like every router row.
    #[test]
    fn keyed_cancel_row() {
        let r = row_of("UACancelNonceFor", "gov_router");
        assert_eq!((r.contracts, r.entry), (GR, "mtxCancelNonceFor"));
        assert_eq!(
            r.type_string(),
            format!("UACancelNonceFor(bytes32 from,address target,uint256 lane,{E_FIELDS})")
        );
        assert!(r.ua() && r.enveloped && r.sig == Some(Sig::Ua));
        let v = vectors();
        let op = Op::parse(&op_of("UACancelNonceFor", "gov_router", &v).unwrap(), FEE).unwrap();
        let t: Address = v["ops"]["UACancelNonceFor"]["message"]["target"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(op.gov_target, Some(t));
        assert_eq!(
            rows()
                .iter()
                .filter(|x| x.entry == "mtxCancelNonceFor")
                .count(),
            1
        );
    }

    /// ZTX-0025: the node's cap is the factory's, read from the contract's source, both directions.
    #[test]
    fn env_max_deps_equals_factory() {
        let src = include_str!("../../smartcontracts/evm/src/factory/ChainEnvCode.sol");
        let n = src
            .split_once("uint256 internal constant MAX_DEPS = ")
            .and_then(|(_, r)| r.split_once(';'))
            .and_then(|(n, _)| n.parse::<usize>().ok());
        assert_eq!(n, Some(ENV_MAX_DEPS));
    }

    /// Round 3r (spec §5.4, Fable P3): the node refuses what the factory and the registry refuse: an `Env` of more than 7 deps
    /// (the Zether taxed payment, ZTX-0025; was 5), 2 params or 48 libs (was 32), or libs and code hashes of two lengths; `UASetCompliance`
    /// arrays of two lengths or over 256.
    #[test]
    fn admin_decode_bounds() {
        let a =
            |n: usize| Value::Array((0..n).map(|i| json!(format!("0x{:040x}", i + 1))).collect());
        let h =
            |n: usize| Value::Array((0..n).map(|i| json!(format!("0x{:064x}", i + 1))).collect());
        let env = |d: usize, p: usize, l: usize, c: usize| {
            json!({"registry": format!("0x{:040x}", 0), "smartKeyAccountImpl":
            format!("0x{:040x}", 0), "hedera": false, "deps": a(d), "params": h(p), "libs": a(l), "libCodeHashes": h(c)})
        };
        assert!(
            parse("Env", &env(7, 2, 48, 48), "env").is_ok(),
            "the bounds themselves pass"
        );
        for (bad, what) in [
            (env(8, 2, 1, 1), "deps"),
            (env(1, 3, 1, 1), "params"),
            (env(1, 1, 49, 49), "libs"),
            (env(1, 1, 2, 1), "libs"),
        ] {
            let e = parse("Env", &bad, "env").unwrap_err().to_string();
            assert!(e.starts_with("BAD_PAYLOAD") && e.contains(what), "{e}");
        }
        let f: Vec<(String, String)> = [
            ("bytes32[]", "accounts"),
            ("uint64[]", "flags"),
            ("uint64[]", "until"),
        ]
        .iter()
        .map(|(t, n)| (t.to_string(), n.to_string()))
        .collect();
        let arr = |n: usize| Val::Array(vec![Val::Uint(U256::ZERO, 64); n]);
        assert!(compliance_bounds(&f, &[arr(256), arr(256), arr(256)]).is_ok());
        assert!(compliance_bounds(&f, &[arr(257), arr(257), arr(257)]).is_err());
        assert!(compliance_bounds(&f, &[arr(2), arr(1), arr(2)]).is_err());
        // round 3s (spec 2026-11-10-token-lists.md §9): a list edit's accounts, 1 to 256, as the token refuses
        let l: Vec<(String, String)> = [("bytes32[]", "accounts"), ("bool", "on")]
            .iter()
            .map(|(t, n)| (t.to_string(), n.to_string()))
            .collect();
        let on = Val::Bool(true);
        assert!(
            list_bounds(&l, &[arr(256), on.clone()]).is_ok()
                && list_bounds(&l, &[arr(1), on.clone()]).is_ok()
        );
        for n in [0, 257] {
            let e = list_bounds(&l, &[arr(n), on.clone()])
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD") && e.contains("ListBatchInvalid"),
                "{n}: {e}"
            );
        }
        // and the three rows are the router's alone, each with the type string `scaas_ua::regulated` signs
        for op in ["UASetAllowed", "UASetDenied", "UAEnableFeature"] {
            let r = row_of(op, "gov_router");
            assert_eq!(r.contracts, ["gov_router"], "{op}");
            let ua = if op == "UAEnableFeature" {
                scaas_ua::regulated::enable_feature_type()
            } else {
                scaas_ua::regulated::set_list_type(op == "UASetAllowed")
            };
            assert_eq!(r.type_string(), ua, "{op}");
        }
    }

    /// Round 3r (spec §5.4, §7): the router's admin rows are the ops `scaas_ua::admin` signs, each way: the same type string,
    /// the entry `mtx<Op>` on `gov_router` alone; the four release approvals are `scaas_ua::admin` ops and no row.
    #[test]
    fn router_admin_rows() {
        use scaas_ua::admin::{type_string as ua_type, ADMIN_OPS};
        for (op, _) in ADMIN_OPS {
            if NO_NODE_ROW.contains(&op) {
                assert!(
                    rows().iter().all(|r| r.name != op),
                    "{op}: release management is not a node job"
                );
                continue;
            }
            let r = row_of(op, "gov_router");
            assert_eq!(r.type_string(), ua_type(op).unwrap(), "{op}");
            assert_eq!(r.entry, format!("mtx{}", &op[2..]), "{op}");
            assert_eq!(r.contracts, ["gov_router"], "{op}: the router's alone");
        }
    }

    /// The selectors a list of `MandateWallet.sol` names, read from its source (T66b: `mtxSelectors` answers from its body
    /// `_mtxSelectorsBody`, which the wallet overrides): `X.selector` (its last segment) and the `_REVOKE_*`
    /// constants, in the body of `function <f>` (to its closing brace at four spaces).
    fn wallet_list(src: &str, f: &str) -> BTreeSet<String> {
        let i = src.find(f).unwrap_or_else(|| panic!("{f}"));
        let body = &src[i..i + src[i..].find("\n    }\n").unwrap()];
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
        body.split(|c: char| !ident(c))
            .filter_map(|t| match t.strip_suffix(".selector") {
                Some(x) => x.rsplit('.').next().map(str::to_string),
                None => t.starts_with("_REVOKE_").then(|| t.to_string()),
            })
            .collect()
    }

    /// Q6 / MD-11 (d), both directions against the wallet's own lists: every wallet row is a merged `UA<Op>` entry (`ua_metatx`, `UASig`,
    /// `bytes32 from`) whose operation is on `mtxSelectors()` (`_mtxRule`, a native subject), and every row but the cancel on `_uaAllowed`
    /// (a derived subject, B); every operation on either list has its row. No address row and no plain row is left on the wallet.
    #[test]
    fn wallet_rows_are_ua_structs() {
        let src = std::fs::read_to_string(format!(
            "{}/../smartcontracts/evm/src/wallet/MandateWallet.sol",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let (native, derived) = (
            wallet_list(&src, "function _mtxSelectorsBody()"),
            wallet_list(&src, "function _uaAllowed("),
        );
        assert_eq!(native.len(), 7, "{native:?}");
        // the row's operation: what `mtx<Op>` self-calls (`MandateWallet.sol`); the cancel bumps the lane itself
        let op_of_row = |n: &str| match n {
            "UAPayUnderMandate" => "payUnderMandate",
            "UADelegateRevoke" => "_REVOKE_SIGNED",
            "UASetMandate" => "setMandate",
            "UASetPayee" => "setPayee",
            "UARevokeMandate" => "_REVOKE_OWNER",
            "UAExecute" => "execute",
            "UACancelNonce" => "cancelNonce",
            other => panic!("{other}: a wallet row the wallet does not list"),
        };
        let wallet: Vec<&Row> = rows()
            .iter()
            .filter(|r| !r.entry.is_empty() && r.contracts.contains(&"wallet"))
            .collect();
        for r in &wallet {
            assert!(
                r.typed
                    && r.ua()
                    && r.enveloped
                    && r.sig == Some(Sig::Ua)
                    && r.fields[0] == ("bytes32".into(), "from".into()),
                "{}",
                r.name
            );
        }
        let ops = |skip: &str| {
            wallet
                .iter()
                .filter(|r| r.name != skip)
                .map(|r| op_of_row(r.name).to_string())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(ops(""), native, "_mtxRule, both directions");
        assert_eq!(ops("UACancelNonce"), derived, "_uaAllowed, both directions");
        assert_eq!(wallet.len(), 7);
    }

    /// MD-11 (a): the wallet's flat builders and `mtxExecuteAsOwner(Raw)` are second entries of operations that have their named entry:
    /// no row, refused by name, never built. The account keeps `mtxExecuteAsOwner`.
    #[test]
    fn wallet_flat_builders_refused_by_name() {
        let w = format!("{:#x}", Address::repeat_byte(0x77));
        let z = format!("{:#x}", Address::ZERO);
        let s = format!("0x{}", "11".repeat(65));
        let err = |op: Value| Op::parse(&op, FEE).unwrap_err().to_string();
        let flat = json!({"token": z, "payee": z, "amount": "5", "entryRef": format!("{:#x}", B256::repeat_byte(1)), "epoch": "2", "validUntil": "1800000300", "sig": s});
        assert!(err(json!({"entry": "mtxPayUnderMandate", "struct": "mtxPayUnderMandate", "token": w, "args": flat})).starts_with("UNKNOWN_ENTRY"));
        assert!(
            err(json!({"entry": "mtxPayUnderMandate", "token": w, "args": flat}))
                .contains("needs an envelope"),
            "the named entry's shape"
        );
        assert!(err(json!({"entry": "mtxRevoke", "token": w, "args": {"token": z, "epoch": "2", "validUntil": "1800000300", "sig": s}})).starts_with("UNKNOWN_ENTRY"));
        let own = |entry: &str, contract: &str| {
            json!({"entry": entry, "contract": contract, "token": w,
            "args": {"data": "0x", "nonce": "0", "validUntil": "1800000300", "sig": s}})
        };
        assert!(err(own("mtxExecuteAsOwnerRaw", "wallet")).starts_with("UNKNOWN_ENTRY"));
        assert!(err(own("mtxExecuteAsOwner", "wallet")).starts_with("UNKNOWN_ENTRY"));
        Op::parse(&own("mtxExecuteAsOwner", "account"), FEE).unwrap();
        assert!(
            rows()
                .iter()
                .all(|r| r.typed || !r.contracts.contains(&"wallet")),
            "no plain wallet row"
        );
    }

    /// `SmartKeyAccount` keeps its address entries (Q6): `Envelope` with `address from`, `AccountSig` (the cancel: `bytes`), a `metatx`
    /// job; `mtxExecuteAsOwner` on the account only; none of its structs on another kind.
    #[test]
    fn account_keeps_address_rows() {
        let acct: BTreeSet<&str> = rows()
            .iter()
            .filter(|r| r.contracts.contains(&"account"))
            .map(|r| r.name)
            .collect();
        assert_eq!(
            acct,
            [
                "AddKey",
                "CancelNonce",
                "CancelRecovery",
                "Execute",
                "RemoveKey",
                "RotateKey",
                "SetGuardian",
                "mtxExecuteAsOwner"
            ]
            .into_iter()
            .collect()
        );
        for r in rows().iter().filter(|r| r.contracts.contains(&"account")) {
            assert_eq!(r.contracts, ["account"], "{}: the account's alone", r.name);
            assert!(!r.ua(), "{}", r.name);
            if r.typed {
                assert_eq!(r.fields[0], ("address".into(), "from".into()), "{}", r.name);
                assert_eq!(
                    r.sig,
                    Some(if r.name == "CancelNonce" {
                        Sig::Bytes
                    } else {
                        Sig::Account
                    }),
                    "{}",
                    r.name
                );
            }
        }
    }

    /// One parse, two outputs: every field of every op moves the digest exactly when it moves the bytes sent (an unbound
    /// `relayer` / `feeRecipient` moves neither), and the bytes read back parse to the same digest. The two digest-only fields
    /// are named, and they are why the in-flight key is held with the bytes.
    #[test]
    fn digest_and_calldata_cannot_diverge() {
        let v = vectors();
        fn leaves(j: &Value, at: String, out: &mut Vec<String>) {
            match j {
                Value::Object(o) => o
                    .iter()
                    .for_each(|(k, x)| leaves(x, format!("{at}/{k}"), out)),
                Value::Array(a) => a
                    .iter()
                    .enumerate()
                    .for_each(|(i, x)| leaves(x, format!("{at}/{i}"), out)),
                _ => out.push(at),
            }
        }
        fn nudge(j: &Value) -> Value {
            match j {
                Value::Bool(b) => json!(!b),
                Value::Number(n) => json!(n.as_u64().unwrap() ^ 1),
                Value::String(s) if s.starts_with("0x") && s.len() > 2 => {
                    let mut c: Vec<char> = s.chars().collect();
                    let l = c.len() - 1;
                    c[l] = if c[l] == '0' { '1' } else { '0' };
                    json!(c.into_iter().collect::<String>())
                }
                Value::String(s) if s == "0x" => json!("0x00"),
                Value::String(s) if uint(s).is_err() => json!(format!("{s}.")), // a `string` (round 3r's `reason`)
                Value::String(s) => {
                    json!(uint(s).unwrap().saturating_add(U256::from(1)).to_string())
                }
                x => x.clone(),
            }
        }
        let mut walked = 0;
        for (name, o) in v["ops"].as_object().unwrap() {
            for kind in o["domains"].as_object().unwrap().keys() {
                let Some(mut op) = op_of(name, kind, &v) else {
                    continue;
                };
                let row = row_of(name, kind);
                if name == "UAPayUnderMandate" || name == "UADelegateRevoke" {
                    continue; // their lanes: `mandate_ops_run_on_their_own_lane_at_nonce_zero`
                }
                let base = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{name}: {e:#}"));
                let (env, args, sig) = op_from_calldata(row, &base.data);
                assert_eq!(env.as_ref(), op.get("envelope"), "{name}");
                let mut back = args.clone();
                // signed, not on the wire (the token reads them): Zether's `accSeq` / `modeNonce`; the PQZ rollover's `rollSeq`,
                // `rolled`, `entriesHash`, `chainUid` (CTR-PQZ-0041); the pool's public deposit's `chainUid` and `deliveryHash` (the
                // token hashes the delivery on the wire; ZAP-0084); the hidden deposit's seven (`DEPOSIT_HIDDEN_OFF`, ZAP-0084)
                let off = if name == "PqzRollOver" {
                    &["rollSeq", "rolled", "entriesHash", "chainUid"][..]
                } else if name == "ZetherPoolDepositPublic" {
                    &["chainUid", "deliveryHash"][..]
                } else if name == "ZetherPoolDepositHidden" {
                    &DEPOSIT_HIDDEN_OFF[..]
                } else if name == "ZetherPoolRagequit" {
                    &RAGEQUIT_OFF[..]
                } else if name == "ZetherPoolAspRoot" {
                    &["chainUid"][..]
                } else {
                    &["accSeq", "modeNonce"][..]
                };
                with_off(&mut back, &op, off);
                assert_eq!(
                    back.to_string().to_lowercase(),
                    op["args"].to_string().to_lowercase(),
                    "{name} args from the bytes"
                );
                assert_eq!(
                    sig.as_ref(),
                    op.get("signature").or(op.get("auth")),
                    "{name} signature from the bytes"
                );
                // what the entry takes unsigned moves the bytes alone, by definition: `pqzAuth`, `ownerSig`, `payerSig`, `underlying`
                let unsigned = extras(row);
                let mut ls = Vec::new();
                for (k, part) in [("envelope", op.get("envelope")), ("args", op.get("args"))] {
                    let Some(Value::Object(o)) = part else {
                        continue;
                    };
                    o.iter()
                        .filter(|(n, _)| !unsigned.iter().any(|x| x.0 == n.as_str()))
                        .for_each(|(n, x)| leaves(x, format!("/{k}/{n}"), &mut ls));
                }
                for l in ls {
                    let saved = op.pointer(&l).unwrap().clone();
                    *op.pointer_mut(&l).unwrap() = nudge(&saved);
                    let moved = Op::parse(&op, FEE);
                    *op.pointer_mut(&l).unwrap() = saved;
                    // a nudge the parser refuses (a mode bit) sends nothing
                    let Ok(m) = moved else { continue };
                    walked += 1;
                    // signed, not on the wire: the token reads them (Zether's sequence words; the PQZ rollover's, CTR-PQZ-0041; the
                    // pool's public deposit's `chainUid`, ZAP-0084; the hidden deposit's `DEPOSIT_HIDDEN_OFF`)
                    let digest_only = matches!(
                        row.name,
                        "ZetherRollOver"
                            | "ZetherSetRollOverMode"
                            | "PqzRollOver"
                            | "ZetherPoolDepositPublic"
                            | "ZetherPoolDepositHidden"
                            | "ZetherPoolRagequit"
                            | "ZetherPoolAspRoot"
                    ) && m.data == base.data;
                    assert!(
                        digest_only
                            || (m.typed.struct_hash != base.typed.struct_hash)
                                == (m.data != base.data),
                        "{name}: {l} moved one output only"
                    );
                }
            }
        }
        assert!(walked > 1_200, "{walked}"); // 1,238 leaves over the 68 merged rows (ua-mtx-merge T14; 1,500 over the 112 before)
    }

    /// ZAP-0084: the hidden deposit's plan reads three members of its signed `statement` (`a.b` tokens) into the call, each at
    /// its place, and a job without one is refused by its path; the signed words the call does not carry are
    /// `DEPOSIT_HIDDEN_OFF` (`digest_and_calldata_cannot_diverge`, `job_api_explicit_json_roundtrip`).
    #[test]
    fn deposit_hidden_plan_reads_statement_members() {
        let v = vectors();
        let row = row_of("ZetherPoolDepositHidden", "zether");
        let op = op_of("ZetherPoolDepositHidden", "zether", &v).unwrap();
        let vals = call_values(row, &Op::parse(&op, FEE).unwrap().data).unwrap();
        let st = &op["args"]["statement"];
        for (i, ty, n) in [
            (0, "ZetherMulti", "transfer"),
            (2, "bytes32", "leaf"),
            (6, "uint64", "validUntilBlock"),
        ] {
            assert_eq!(
                vals[i],
                parse(ty, &st[n], n).unwrap(),
                "argument {i}: statement.{n}"
            );
            let mut o = op.clone();
            o["args"]["statement"].as_object_mut().unwrap().remove(n);
            let e = Op::parse(&o, FEE).unwrap_err().to_string();
            assert!(e.contains(&format!("args.statement.{n}: missing")), "{e}");
        }
    }

    /// Nested `msig` (spec 2026-11-02-msig-nested): a slot is `{index, members: [{index, sig}], sig}`. The old `keyData` and a list under an
    /// inner slot are refused by the type: its two levels are the depth bound of the decode, the parse recurses over the type, not the JSON.
    #[test]
    fn member_sig_json_is_two_levels() {
        let good = json!({"index": 0, "members": [{"index": 1, "sig": "0x01"}], "sig": "0x"});
        assert_eq!(
            to_json("MemberSig", &parse("MemberSig", &good, "s").unwrap()),
            good
        );
        let flat = json!({"index": 3, "members": [], "sig": "0xab"});
        assert_eq!(
            to_json("MemberSig", &parse("MemberSig", &flat, "s").unwrap()),
            flat
        );
        let err = |j: &Value| parse("MemberSig", j, "s").unwrap_err().to_string();
        assert_eq!(
            err(&json!({"index": 0, "keyData": "0x", "sig": "0x"})),
            "BAD_PAYLOAD: s.keyData: unknown field"
        );
        assert_eq!(
            err(
                &json!({"index": 0, "members": [{"index": 0, "members": [], "sig": "0x"}], "sig": "0x"})
            ),
            "BAD_PAYLOAD: s.members[0].members: unknown field"
        );
        assert_eq!(
            err(&json!({"index": 0, "members": "0x", "sig": "0x"})),
            "BAD_PAYLOAD: s.members: not an array",
            "a packed list"
        );
        let mut deep = json!({"index": 0, "sig": "0x"});
        for _ in 0..100_000 {
            let mut o = Map::new();
            o.insert("index".into(), json!(0));
            o.insert("members".into(), Value::Array(vec![deep]));
            o.insert("sig".into(), json!("0x"));
            deep = Value::Object(o);
        }
        assert!(
            err(&deep).ends_with("unknown field"),
            "a hostile depth stops at the type's"
        );
        std::mem::forget(deep); // serde_json's drop recurses over the 100,000 levels
    }

    /// At most 16 slots at each level (`msig` has 16 members), checked before the elements are read: a list past that can only be refused on
    /// chain, after its calldata was copied to memory.
    #[test]
    fn member_sig_lists_are_bounded() {
        let inner =
            |n: usize| Value::Array((0..n).map(|i| json!({"index": i, "sig": "0x"})).collect());
        let outer = |n: usize, l: Value| {
            Value::Array(
                (0..n)
                    .map(|i| json!({"index": i, "members": l, "sig": "0x"}))
                    .collect(),
            )
        };
        parse("MemberSig[]", &outer(16, inner(16)), "m").unwrap();
        let err = |j: Value| parse("MemberSig[]", &j, "m").unwrap_err().to_string();
        assert_eq!(
            err(outer(17, inner(0))),
            "BAD_PAYLOAD: m: more than 16 slots"
        );
        assert_eq!(
            err(outer(1, inner(17))),
            "BAD_PAYLOAD: m[0].members: more than 16 slots"
        );
        let bad = Value::Array(vec![json!("not a slot"); 17]);
        assert_eq!(
            err(bad),
            "BAD_PAYLOAD: m: more than 16 slots",
            "before any element is read"
        );
    }

    fn ua_vectors(file: &str) -> Value {
        let p = format!(
            "{}/../smartcontracts/vectors/ua/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// ZAP-0054: `attrs.paymentKems` is a named list of `{family, version, kem, sig}`; an entry encodes as the `sol!` struct's, and
    /// attrs without the field are refused by name (a registration job carries `"paymentKems": []` when it has no entry).
    #[test]
    fn ua_attrs_payment_kems_named() {
        use crate::abi::IUARegistry::{KemKey, UAAttrs, UAPaymentKemAttr};
        use alloy::primitives::{Bytes, B256};
        let z = format!("{:#x}", B256::ZERO);
        let ek = format!("0x{}", "ab".repeat(1568));
        let mut j = json!({"pqzKey": "0x", "pqzPopHash": z, "kem": {"scheme": 0, "mlkemEk": "0x", "x25519": z},
            "kemPkHash": z, "paymentKems": [{"family": 2, "version": "7", "kem": {"scheme": 1, "mlkemEk": ek,
            "x25519": format!("{:#x}", B256::repeat_byte(3))}, "sig": {"keyData": "0x", "signature": "0xcd",
            "members": [{"index": 1, "members": [{"index": 2, "sig": "0xef"}], "sig": "0x"}]}}]});
        let kem0 = KemKey {
            scheme: 0,
            mlkemEk: Bytes::new(),
            x25519: B256::ZERO,
        };
        let want = UAAttrs {
            pqzKey: Bytes::new(),
            pqzPopHash: B256::ZERO,
            kem: kem0,
            kemPkHash: B256::ZERO,
            paymentKems: vec![UAPaymentKemAttr {
                family: 2,
                version: 7,
                kem: KemKey {
                    scheme: 1,
                    mlkemEk: vec![0xab; 1568].into(),
                    x25519: B256::repeat_byte(3),
                },
                sig: crate::abi::UASig {
                    keyData: Bytes::new(),
                    signature: vec![0xcd].into(),
                    members: vec![crate::abi::MemberSig {
                        index: 1,
                        members: vec![crate::abi::InnerSig {
                            index: 2,
                            sig: vec![0xef].into(),
                        }],
                        sig: Bytes::new(),
                    }],
                },
            }],
        };
        assert_eq!(
            parse("UAAttrs", &j, "attrs").unwrap().abi_encode(),
            alloy::sol_types::SolValue::abi_encode(&want)
        );
        let e = j["paymentKems"][0].clone();
        // review B-2: 256 entries, the bound itself, decode (the registry refuses past one per listed family)
        j["paymentKems"] = Value::Array(vec![e.clone(); 256]);
        assert_eq!(
            <UAAttrs as alloy::sol_types::SolValue>::abi_decode(
                &parse("UAAttrs", &j, "attrs").unwrap().abi_encode()
            )
            .unwrap()
            .paymentKems
            .len(),
            256
        );
        j["paymentKems"] = Value::Array(vec![e; 257]);
        assert_eq!(
            parse("UAAttrs", &j, "attrs").unwrap_err().to_string(),
            "BAD_PAYLOAD: attrs.paymentKems: more than 256 entries"
        );
        j.as_object_mut().unwrap().remove("paymentKems");
        assert_eq!(
            parse("UAAttrs", &j, "attrs").unwrap_err().to_string(),
            "BAD_PAYLOAD: attrs.paymentKems: missing"
        );
    }

    /// Review C-3: payment_request.json's `mldsaRegistration` attrs (clientkeys' form, which ua-rs's `attrs_json` now
    /// writes too: an entry's `uint64` version as decimal digits) parse as the registry's `UAAttrs`; the same entry
    /// with `version` a JSON number is `BAD_PAYLOAD` (the node takes a number only up to 32 bits).
    #[test]
    fn ua_attrs_payment_kems_vector_row() {
        use crate::abi::IUARegistry::UAAttrs;
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../smartcontracts/vectors/ua/payment_request.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let mut j = v["mldsaRegistration"]["attrs"].clone();
        let a = <UAAttrs as alloy::sol_types::SolValue>::abi_decode(
            &parse("UAAttrs", &j, "attrs").unwrap().abi_encode(),
        )
        .unwrap();
        assert_eq!(a.paymentKems.len(), 1);
        assert_eq!((a.paymentKems[0].family, a.paymentKems[0].version), (2, 0));
        j["paymentKems"][0]["version"] = json!(0);
        assert!(parse("UAAttrs", &j, "attrs")
            .unwrap_err()
            .to_string()
            .starts_with("BAD_PAYLOAD: attrs.paymentKems[0].version"));
    }

    /// Zether pool L3 Task 9 (plan review U-18; ZAP-0079's ABI-calldata row): portable.json's `registrationCalldata` rows,
    /// the six registration entries with 0, 1 and 2 payment KEM entries, assembled from their named `args` byte for byte;
    /// `UARegistered`'s topic 0 is the `sol!` event's.
    #[test]
    fn typed_registration_calldata_rows() {
        use alloy::sol_types::SolEvent;
        let p = ua_vectors("portable.json");
        let rc = &p["registrationCalldata"];
        let h = |v: &Value| alloy::hex::decode(v.as_str().unwrap()).unwrap();
        let list = rc["rows"].as_array().unwrap();
        assert_eq!(list.len(), 18);
        for r in list {
            let name = r["entry"].as_str().unwrap();
            let row = rows().iter().find(|x| x.name == name).unwrap();
            let mut args = r["args"].clone();
            args.as_object_mut().unwrap().remove("entry");
            let a = assemble(row, None, &args, None, None).unwrap();
            assert_eq!(a.data, h(&r["calldata"]), "{name} {}", r["paymentKemCount"]);
        }
        assert_eq!(
            crate::abi::IUARegistry::UARegistered::SIGNATURE_HASH.to_vec(),
            h(&rc["uaRegistered"]["topic0"])
        );
    }

    /// bls-multi Task 10 (spec 2026-11-19-bls12381-multi §2): `registerBlsMulti` from portable.json's named `args` builds the
    /// registry's calldata, the same as the `sol!` encoder's of the row's values; at most 64 members, by name.
    #[test]
    fn typed_register_bls_multi_row() {
        use alloy::sol_types::SolCall;
        let p = ua_vectors("portable.json");
        let row = rows()
            .iter()
            .find(|r| r.name == "registerBlsMulti")
            .unwrap();
        assert_eq!(row.contracts, &["registry"]);
        for r in p["blsMultiRegistrations"].as_array().unwrap() {
            let mut args = r["args"].clone();
            args.as_object_mut().unwrap().remove("entry");
            let a = assemble(row, None, &args, None, None).unwrap();
            let h = |v: &Value| alloy::hex::decode(v.as_str().unwrap()).unwrap();
            let members = args["key"]["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| crate::abi::IUARegistry::BlsMultiMember {
                    key: h(&m["key"]).into(),
                    weight: m["weight"].as_u64().unwrap() as u16,
                })
                .collect();
            let want = crate::abi::IUARegistry::registerBlsMultiCall {
                key: crate::abi::IUARegistry::BlsMultiKey {
                    aggKey: h(&args["key"]["aggKey"]).into(),
                    threshold: args["key"]["threshold"].as_u64().unwrap() as u16,
                    members,
                },
                attrs:
                    <crate::abi::IUARegistry::UAAttrs as alloy::sol_types::SolValue>::abi_decode(
                        &parse("UAAttrs", &args["attrs"], "attrs")
                            .unwrap()
                            .abi_encode(),
                    )
                    .unwrap(),
                pop: h(&args["pop"]).into(),
                pqzPop: h(&args["pqzPop"]).into(),
            }
            .abi_encode();
            assert_eq!(a.data, want, "{}", r["name"]);
        }
        let m = json!({"key": format!("0x{}", "11".repeat(256)), "weight": 1});
        parse("BlsMultiMember[]", &Value::Array(vec![m.clone(); 64]), "m").unwrap();
        assert_eq!(
            parse("BlsMultiMember[]", &Value::Array(vec![m; 65]), "m")
                .unwrap_err()
                .to_string(),
            "BAD_PAYLOAD: m: more than 64 members"
        );
    }

    /// groups.json `blsMulti` signature rows (ua-rs): `{signature: σ, signers: [indices]}` builds exactly the row's 160 bytes
    /// `σ ‖ bitmap` in `UASig.signature`, `keyData` and `members` empty (spec §5.1, N7).
    #[test]
    fn bls_multi_uasig_from_named_fields() {
        let g = ua_vectors("groups.json");
        let mut n = 0;
        for r in g["blsMulti"]["signatures"].as_array().unwrap() {
            let sig = alloy::hex::decode(r["signature"].as_str().unwrap()).unwrap();
            let bitmap = U256::from_be_slice(&sig[sig.len().saturating_sub(32)..]);
            if sig.len() != 160
                || bitmap == U256::ZERO
                || bitmap >> 64 != U256::ZERO
                || sig[..128] == [0u8; 128]
            {
                continue; // the rows the node refuses or cannot name (length, no signer, a bit ≥ 64, σ = O is the chain's)
            }
            let signers: Vec<u64> = (0..64).filter(|i| bitmap.bit(*i as usize)).collect();
            let j = json!({"signature": format!("0x{}", alloy::hex::encode(&sig[..128])), "signers": signers});
            let v = parse("UASig", &j, "auth").unwrap();
            let u = <crate::abi::UASig as alloy::sol_types::SolValue>::abi_decode(&v.abi_encode())
                .unwrap();
            assert_eq!(u.signature.to_vec(), sig, "{}", r["name"]);
            assert!(u.keyData.is_empty() && u.members.is_empty());
            n += 1;
        }
        assert!(n >= 20, "{n} rows");
    }

    /// The packed 160 bytes beside `signers` are `HEX_ARGS_REFUSED`; a `UASig` naming `keyData` or `members` with `signers` is
    /// refused; one without `signers` is every other kind's, unchanged.
    /// Fable build review B2: a `bls12381-multi` group as an `msig` member names its slot `{index, members, sig: σ, signers}`
    /// (an `InnerSig` `{index, sig: σ, signers}`); the node packs `sig = σ ‖ bitmap`; the packed 160 bytes beside `signers`
    /// are `HEX_ARGS_REFUSED`, an unknown field or a bad list `BAD_PAYLOAD`. A slot without `signers` is unchanged.
    #[test]
    fn bls_multi_member_slot_named() {
        let sigma = format!("0x{}", "11".repeat(128));
        let mut want = vec![0x11u8; 128];
        want.extend_from_slice(&(U256::from(0b101u8)).to_be_bytes::<32>());
        let slot = json!({"index": 1, "members": [], "sig": sigma, "signers": [0, 2]});
        let v = parse("MemberSig", &slot, "pop[0]").unwrap();
        let Val::Tuple(t) = v else { panic!("tuple") };
        assert_eq!(t[2], Val::Bytes(want.clone()));
        let inner = json!({"index": 0, "sig": sigma, "signers": [0, 2]});
        let Val::Tuple(t) = parse("InnerSig", &inner, "m").unwrap() else {
            panic!("tuple")
        };
        assert_eq!(t[1], Val::Bytes(want));
        let packed = json!({"index": 1, "members": [], "sig": format!("0x{}", "11".repeat(160)), "signers": [0, 2]});
        assert!(parse("MemberSig", &packed, "p")
            .unwrap_err()
            .to_string()
            .starts_with("HEX_ARGS_REFUSED"));
        let extra =
            json!({"index": 1, "members": [], "sig": sigma, "signers": [0, 2], "keyData": "0x"});
        assert!(parse("MemberSig", &extra, "p")
            .unwrap_err()
            .to_string()
            .starts_with("BAD_PAYLOAD"));
        let unsorted = json!({"index": 1, "members": [], "sig": sigma, "signers": [2, 0]});
        assert!(parse("MemberSig", &unsorted, "p")
            .unwrap_err()
            .to_string()
            .starts_with("BAD_PAYLOAD"));
        // the control: a slot without `signers` keeps its bytes
        let plain = json!({"index": 1, "members": [], "sig": sigma});
        let Val::Tuple(t) = parse("MemberSig", &plain, "p").unwrap() else {
            panic!("tuple")
        };
        assert_eq!(t[2], Val::Bytes(vec![0x11u8; 128]));
    }

    #[test]
    fn bls_multi_hex_blob_refused() {
        let s128 = format!("0x{}", "22".repeat(128));
        let s160 = format!("0x{}", "22".repeat(160));
        let err = |j: Value| parse("UASig", &j, "auth").unwrap_err().to_string();
        assert!(err(json!({"signature": s160, "signers": [0, 1]}))
            .starts_with("HEX_ARGS_REFUSED: auth.signature"));
        assert!(
            err(json!({"signature": s128, "signers": [0], "keyData": "0x"}))
                .starts_with("BAD_PAYLOAD: auth.keyData")
        );
        assert!(
            err(json!({"signature": s128, "signers": [0], "members": []}))
                .starts_with("BAD_PAYLOAD: auth.members")
        );
        assert!(
            err(json!({"signature": format!("0x{}", "22".repeat(127)), "signers": [0]}))
                .starts_with("BAD_PAYLOAD: auth.signature")
        );
        parse("UASig", &json!({"signature": s128, "signers": [0]}), "auth").unwrap();
        // without `signers`: the generic UASig (a 160-byte `schnorr-bls12381` R ‖ z is one)
        parse(
            "UASig",
            &json!({"keyData": "0x", "signature": s160, "members": []}),
            "auth",
        )
        .unwrap();
    }

    /// Review Focus 4 (spec §9, N7): `signers` checked first, before the signature: at most 64 strictly increasing integer indices,
    /// each < 64; unsorted, duplicate, empty, 65 entries, an index ≥ 64 or a non-integer: each `BAD_PAYLOAD` by name.
    #[test]
    fn bls_multi_signers_refusals() {
        let bad_sig = json!("not even hex");
        let err = |signers: Value| {
            parse(
                "UASig",
                &json!({"signature": bad_sig, "signers": signers}),
                "auth",
            )
            .unwrap_err()
            .to_string()
        };
        for (signers, want) in [
            (
                json!([1, 0]),
                "BAD_PAYLOAD: auth.signers: strictly increasing",
            ),
            (
                json!([2, 2]),
                "BAD_PAYLOAD: auth.signers: strictly increasing",
            ),
            (
                json!([]),
                "BAD_PAYLOAD: auth.signers: 1 to 64 member indices",
            ),
            (
                json!((0..65).collect::<Vec<u64>>()),
                "BAD_PAYLOAD: auth.signers: 1 to 64 member indices",
            ),
            (
                json!([64]),
                "BAD_PAYLOAD: auth.signers[0]: an integer member index below 64",
            ),
            (
                json!([0, "1"]),
                "BAD_PAYLOAD: auth.signers[1]: an integer member index below 64",
            ),
            (
                json!([0.5]),
                "BAD_PAYLOAD: auth.signers[0]: an integer member index below 64",
            ),
            (
                json!([-1]),
                "BAD_PAYLOAD: auth.signers[0]: an integer member index below 64",
            ),
            (json!("0x03"), "BAD_PAYLOAD: auth.signers: not an array"),
        ] {
            assert_eq!(err(signers.clone()), want, "{signers}");
        }
        // the boundary: 64 indices 0..63 pass the signers check (and reach the signature's)
        assert!(
            err(json!((0..64).collect::<Vec<u64>>())).starts_with("BAD_PAYLOAD: auth.signature")
        );
    }

    /// CTR-UA-0044: a structure's members, at most 256 before any element is read (`updateMsig`), and at most 16 for `registerMsig`, refused
    /// by name before any simulation.
    #[test]
    fn msig_members_are_bounded() {
        let members = |n: usize| {
            Value::Array((0..n).map(|i| json!({"kind": 1, "id": format!("{:#x}", B256::with_last_byte(i as u8)), "weight": 1})).collect())
        };
        parse("MsigMember[]", &members(256), "m").unwrap();
        let err = |j: Value| parse("MsigMember[]", &j, "m").unwrap_err().to_string();
        assert_eq!(err(members(257)), "BAD_PAYLOAD: m: more than 256 members");
        assert_eq!(
            err(Value::Array(vec![json!("not a member"); 257])),
            "BAD_PAYLOAD: m: more than 256 members",
            "before any element"
        );
        let f = fields_of("MsigStructure structure");
        let st = |n: usize| {
            parse(
                "MsigStructure",
                &json!({"threshold": 1, "members": members(n)}),
                "s",
            )
            .unwrap()
        };
        assert!(register_msig_bounds(&f, &[st(16)]).is_ok());
        assert_eq!(
            register_msig_bounds(&f, &[st(17)]).unwrap_err().to_string(),
            "BAD_PAYLOAD: args.structure.members: more than 16 members"
        );
    }

    /// NODE-JOB-0029: a cache part's `kind`, `pk` length and `part`, each kind's boundary accepted and one past it refused by name,
    /// before any simulation.
    #[test]
    fn cache_parts_are_bounded() {
        let f = fields_of("uint16 kind,bytes pk,uint256 part");
        let v = |k: u64, n: usize, p: u64| {
            [
                Val::Uint(U256::from(k), 16),
                Val::Bytes(vec![1; n]),
                Val::Uint(U256::from(p), 256),
            ]
        };
        let err = |k: u64, n: usize, p: u64| cache_bounds(&f, &v(k, n, p)).unwrap_err().to_string();
        for (k, n, parts) in [(0x0130, 1312, 1), (0x0131, 1952, 2), (0x0134, 2592, 3)] {
            assert!(cache_bounds(&f, &v(k, n, parts - 1)).is_ok(), "{k:#x}");
            assert!(
                err(k, n, parts).starts_with("BAD_PAYLOAD: args.part: "),
                "{k:#x}"
            );
            assert!(
                err(k, n - 1, 0).starts_with("BAD_PAYLOAD: args.pk: "),
                "{k:#x}"
            );
            assert!(
                err(k, n + 1, 0).starts_with("BAD_PAYLOAD: args.pk: "),
                "{k:#x}"
            );
        }
        for k in [0x0132, 0x0133, 0x0135, 0x0101, 0] {
            assert!(
                err(k, 1952, 0).starts_with("BAD_PAYLOAD: args.kind: "),
                "{k:#x}"
            );
        }
        // through the parser: the named op builds the contract's calldata
        let pk = vec![7u8; 1952];
        let op =
            crate::guard::cache_part_op(Address::repeat_byte(0x5e), 0x0131, &pk, 1, 4_000_000_000);
        let p = Op::parse(&op, None).unwrap();
        assert_eq!(
            p.data.to_vec(),
            crate::abi::IUARegistry::cacheExpandedKeyCall {
                kind: 0x0131,
                pk: pk.into(),
                part: U256::from(1)
            }
            .abi_encode()
        );
        let mut bad = op.clone();
        bad["args"]["part"] = json!("2");
        assert!(Op::parse(&bad, None)
            .unwrap_err()
            .to_string()
            .starts_with("BAD_PAYLOAD: args.part: "));
    }

    /// PWR-0014 (public wraps plan A7): the plain row `createPublicWraps {underlying, wrapKind}` on `open_factory` builds
    /// `public_wraps.json`'s `calldata` column from the named fields; the job object of PWR-0014 parses as written (the target in
    /// `op.token`, the job's own `validUntil`), and is refused by name with `args.target`, without `validUntil`, with `args` as
    /// hex, a `wrapKind` above 1 (the `PublicWrapKind` numbers 0 / 1, never the token kind 3 / 5), or on another contract kind.
    #[test]
    fn create_public_wraps_row_builds_the_vector_calldata() {
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/factory/public_wraps.json"
        ))
        .unwrap();
        let factory = v["factory"].as_str().unwrap();
        let op = |c: &Value| {
            json!({"entry": "createPublicWraps", "contract": "open_factory", "token": factory,
                "validUntil": "4000000000", "args": {"underlying": c["underlying"], "wrapKind": c["wrap_kind"]}})
        };
        let calls = v["calls"].as_array().unwrap();
        assert_eq!(calls.len(), 4);
        for c in calls {
            let p = Op::parse(&op(c), None).unwrap();
            assert_eq!(
                format!("0x{}", alloy::hex::encode(&p.data)),
                c["calldata"].as_str().unwrap(),
                "{c}"
            );
            assert_eq!(
                format!("{:#x}", p.to),
                factory.to_lowercase(),
                "the target is op.token"
            );
        }
        let err = |f: &dyn Fn(&mut Value)| {
            let mut o = op(&calls[0]);
            f(&mut o);
            Op::parse(&o, None).unwrap_err().to_string()
        };
        let target = err(&|o| o["args"]["target"] = json!(factory));
        assert!(target.starts_with("BAD_PAYLOAD"), "args.target: {target}");
        let until = err(&|o| {
            o.as_object_mut().unwrap().remove("validUntil");
        });
        assert!(until.contains("validUntil"), "no validUntil: {until}");
        let hexed = err(&|o| o["args"] = json!(calls[0]["calldata"]));
        assert!(
            hexed.starts_with("HEX_ARGS_REFUSED"),
            "args as hex: {hexed}"
        );
        for k in [2, 3, 5] {
            let e = err(&|o| o["args"]["wrapKind"] = json!(k));
            assert!(
                e.starts_with("BAD_PAYLOAD: args.wrapKind"),
                "wrapKind {k}: {e}"
            );
        }
        for kind in ["factory", "token", "registry"] {
            let e = err(&|o| o["contract"] = json!(kind));
            assert!(e.starts_with("UNKNOWN_ENTRY"), "{kind}: {e}");
        }
    }

    /// The typed bytes a job builds are `abi.encode(MemberSig[])`, the stored form, nested too, and a blob that claims more than it holds
    /// is an error, not a walk: `abi_decode` follows the same two levels.
    #[test]
    fn nested_sig_bytes_are_the_stored_form() {
        use alloy::sol_types::SolValue;
        let slots = json!([{"index": 0, "members": [{"index": 1, "sig": "0x01"}, {"index": 2, "sig": "0x02"}], "sig": "0x"},
            {"index": 3, "members": [], "sig": "0xab"}]);
        let sig = json!({"keyData": "0x", "signature": "0x", "members": slots});
        let auth =
            crate::abi::UASig::abi_decode(&parse("UASig", &sig, "auth").unwrap().abi_encode())
                .unwrap();
        let ours = scaas_ua::ua_portable::encode_member_sigs(&[
            scaas_ua::ua_portable::MemberSig {
                index: 0,
                members: vec![
                    scaas_ua::ua_portable::InnerSig {
                        index: 1,
                        sig: vec![1],
                    },
                    scaas_ua::ua_portable::InnerSig {
                        index: 2,
                        sig: vec![2],
                    },
                ],
                sig: vec![],
            },
            scaas_ua::ua_portable::MemberSig {
                index: 3,
                members: vec![],
                sig: vec![0xab],
            },
        ]);
        assert_eq!(auth.members.abi_encode(), ours);
        let mut hostile = ours.clone();
        hostile[32 + 31] = 0xff; // 255 slots claimed
        assert!(<Vec<crate::abi::MemberSig>>::abi_decode(&hostile).is_err());
    }

    #[test]
    fn hex_fields_are_refused_by_name_and_a_declared_bytes_field_is_not() {
        let v = vectors();
        let good = op_of("UAUnwrap", "token", &v).unwrap();
        Op::parse(&good, FEE).unwrap();
        for k in ["data", "calldata"] {
            let mut o = good.clone();
            o[k] = json!("0x1234");
            assert!(
                Op::parse(&o, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("HEX_DATA_REFUSED"),
                "op.{k}"
            );
            let mut o = good.clone();
            o["args"][k] = json!("0x1234");
            assert!(
                Op::parse(&o, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("HEX_DATA_REFUSED"),
                "args.{k}"
            );
        }
        Op::parse(&op_of("UAExecute", "wallet", &v).unwrap(), FEE).unwrap();
        Op::parse(&op_of("Execute", "account", &v).unwrap(), FEE).unwrap();
    }

    /// CTR-GOV-0027: every node row signing a `chainUid` (`mtxTransferAdmin`, `mtxRenounceAdmin`, the three env publishes, the
    /// three deprecations, the two kind switches, `mtxSetChainEntries`; `UARevokeApproval` has no node row, `NO_NODE_ROW`) takes
    /// it as a named field; a job without it is refused by name; `ChainEntries` is one named object (a packed blob is refused),
    /// its struct hash nested in the signed one; the vector rows parse (the positive control).
    #[test]
    fn chain_word_rows_refuse_a_missing_word() {
        let v = vectors();
        let rows: Vec<&str> = TYPED
            .iter()
            .filter(|r| r.2 == GR && r.3.contains("bytes32 chainUid"))
            .map(|r| r.0)
            .collect();
        // owner 2026-11-13: + UARenounceRole; round 3zb + 3zc: 24 -> 51 (the 25 rows of O5 / O6, the two cap setters);
        // set-auditor (CTR-GOV-0031): -> 53, `UASetAuditorKey`, `UASetAuditorUA`; CTR-GOV-0034: -> 55, the two pool exclusions; pqz-tax C7:
        // -> 61, the six ops of the confidential tax configuration; CTR-GOV-0038: -> 62, `UASetRoleHolderLevel`;
        // ABS-0003 to ABS-0006: -> 69, the seven ops of the auditor list
        assert_eq!(rows.len(), 69, "{rows:?}");
        for op in rows {
            let good = op_of(op, "gov_router", &v).unwrap();
            Op::parse(&good, FEE).unwrap();
            let mut o = good.clone();
            o["args"]
                .as_object_mut()
                .unwrap()
                .remove("chainUid")
                .unwrap();
            let e = Op::parse(&o, FEE).unwrap_err().to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD") && e.contains("args.chainUid: missing"),
                "{op}: {e}"
            );
        }
        let mut o = op_of("UASetChainEntries", "gov_router", &v).unwrap();
        o["args"]["entries"] = json!(format!("0x{}", "00".repeat(9 * 32)));
        assert_eq!(
            Op::parse(&o, FEE).unwrap_err().to_string(),
            "BAD_PAYLOAD: args.entries: not an object",
            "a packed blob"
        );
    }

    /// The router's rows (spec 2026-11-02-governance §3.2): every op is named JSON, `target` a named field the node signs and sends; a
    /// hex form is refused by name, and no generic entry, no governed contract and no other domain takes a router struct.
    #[test]
    fn router_ops_are_named_and_refuse_hex() {
        let v = vectors();
        let good = op_of("UASetGrant", "gov_router", &v).unwrap();
        let p = Op::parse(&good, FEE).unwrap();
        assert_eq!(
            (p.typed.contract, p.row.entry),
            ("gov_router", "mtxSetGrant")
        );
        assert_eq!(
            p.to,
            good["token"].as_str().unwrap().parse::<Address>().unwrap(),
            "sent to the router"
        );
        let err = |f: &dyn Fn(&mut Value)| {
            let mut o = good.clone();
            f(&mut o);
            Op::parse(&o, FEE).unwrap_err().to_string()
        };
        for k in ["data", "calldata"] {
            assert!(
                err(&|o| o[k] = json!("0x1234")).starts_with("HEX_DATA_REFUSED"),
                "op.{k}"
            );
            assert!(
                err(&|o| o["args"][k] = json!("0x1234")).starts_with("HEX_DATA_REFUSED"),
                "args.{k}"
            );
        }
        assert!(
            Op::parse(&json!("0xdeadbeef"), FEE)
                .unwrap_err()
                .to_string()
                .starts_with("HEX_DATA_REFUSED"),
            "op as hex"
        );
        let packed = format!("0x{}", "00".repeat(9 * 32));
        assert_eq!(
            err(&|o| o["args"]["terms"] = json!(packed)),
            "BAD_PAYLOAD: args.terms: not an object",
            "GrantTerms as a blob"
        );
        assert!(
            err(&|o| o["contract"] = json!("token")).starts_with("UNKNOWN_ENTRY"),
            "no governed contract has the entry"
        );
        assert!(err(&|o| o["contract"] = json!("dex")).starts_with("UNKNOWN_ENTRY"));
        for generic in [
            "mtxExecute",
            "mtxBatch",
            "uaExecute",
            "uaBatch",
            "executeMetaTransaction",
        ] {
            assert!(
                err(&|o| o["entry"] = json!(generic)).starts_with("UNKNOWN_ENTRY"),
                "{generic} is no row"
            );
        }
        assert!(err(&|o| {
            o["args"].as_object_mut().unwrap().remove("target");
        })
        .contains("args.target: missing"));
        let other = Address::repeat_byte(0x42);
        let mut moved = good.clone();
        moved["args"]["target"] = json!(format!("{other:#x}"));
        let m = Op::parse(&moved, FEE).unwrap();
        assert_ne!(
            m.typed.struct_hash, p.typed.struct_hash,
            "target is a signed word"
        );
        assert_eq!(m.to, p.to, "and never where the job is sent");
        // every router struct is on the router's domain only
        for r in rows()
            .iter()
            .filter(|r| r.contracts.contains(&"gov_router"))
        {
            assert!(
                r.contracts == GR || matches!(r.name, "CancelNonce" | "UACancelNonce"),
                "{}",
                r.name
            );
        }
    }

    /// `GrantTerms` is decoded by its type: one level, nine named fields, each bounded by its width; a hostile depth or length stops at
    /// the first field that is not its type, before anything is built.
    #[test]
    fn grant_terms_decode_is_bounded() {
        let v = vectors();
        let terms = v["ops"]["UASetGrant"]["message"]["terms"].clone();
        assert_eq!(
            to_json("GrantTerms", &parse("GrantTerms", &terms, "t").unwrap()),
            terms
        );
        let err = |f: &dyn Fn(&mut Value)| {
            let mut t = terms.clone();
            f(&mut t);
            parse("GrantTerms", &t, "t").unwrap_err().to_string()
        };
        assert_eq!(
            err(&|t| t["extra"] = json!(1)),
            "BAD_PAYLOAD: t.extra: unknown field"
        );
        assert_eq!(
            err(&|t| {
                t.as_object_mut().unwrap().remove("scope");
            }),
            "BAD_PAYLOAD: t.scope: missing"
        );
        assert_eq!(
            err(&|t| t["min"] = json!("340282366920938463463374607431768211456")),
            "BAD_PAYLOAD: t.min: above uint128"
        );
        assert_eq!(
            err(&|t| t["window"] = json!(1u64 << 32)),
            "BAD_PAYLOAD: t.window: above uint32"
        );
        assert_eq!(
            err(&|t| t["validUntil"] = json!("18446744073709551616")),
            "BAD_PAYLOAD: t.validUntil: above uint64"
        );
        assert_eq!(
            err(&|t| t["scope"] = json!(format!("0x{}", "11".repeat(33)))),
            "BAD_PAYLOAD: t.scope: not bytes32"
        );
        assert_eq!(
            err(&|t| t["delegable"] = json!("true")),
            "BAD_PAYLOAD: t.delegable: not a bool"
        );
        let mut deep = json!("0x");
        for _ in 0..100_000 {
            let mut o = Map::new();
            o.insert("scope".into(), deep); // never `json!`: it serializes its argument, a recursion over every level
            deep = Value::Object(o);
        }
        let mut t = terms.clone();
        t["scope"] = deep;
        assert_eq!(
            parse("GrantTerms", &t, "t").unwrap_err().to_string(),
            "BAD_PAYLOAD: t.scope: not a string",
            "a hostile depth stops at the type's"
        );
        std::mem::forget(t); // serde_json's drop recurses over the 100,000 levels
    }

    /// Review C-5: the pool entries both confidential families now name, accepted before without `contract` as the Zether
    /// rows they were alone: without it `ENTRY_AMBIGUOUS`, with either kind named that kind's row. The list is the table's.
    #[test]
    fn a_shared_pool_entry_names_its_contract() {
        let kinds_of = |e: &str| -> BTreeSet<&str> {
            let l = rows().iter().filter(|r| r.entry == e);
            l.flat_map(|r| r.contracts.iter().copied()).collect()
        };
        let mut shared: Vec<&str> = rows().iter().map(|r| r.entry).collect();
        // `mtxConfidentialPayWithTax` beside them, both families' taxed payment, and the payments with a second auditor (SAU-0072)
        let named = |e: &str| {
            e.starts_with("mtxPool")
                || e == "mtxConfidentialPayWithTax"
                || e.ends_with(SECOND_AUDITOR)
        };
        shared.retain(|e| named(e) && kinds_of(e).len() == 2);
        shared.sort();
        shared.dedup();
        assert_eq!(
            shared,
            [
                "mtxConfidentialPayWithTax",
                "mtxConfidentialPayWithTaxSecondAuditor",
                "mtxConfidentialTransferSecondAuditor",
                "mtxPoolDepositHidden",
                "mtxPoolDepositPublic",
                "mtxPoolPayWithTax",
                "mtxPoolPayWithTaxSecondAuditor",
                "mtxPoolRagequit",
                "mtxPoolWithdraw",
                "mtxPoolWithdrawHidden",
                "mtxPoolWithdrawHiddenSecondAuditor",
            ]
        );
        for e in shared {
            let err = find(e, None, None).err().unwrap().to_string();
            assert!(err.starts_with("ENTRY_AMBIGUOUS"), "{e}: {err}");
            for k in ["zether", "pqz"] {
                let (r, kind) = find(e, Some(k), None).unwrap();
                assert_eq!((r.entry, kind, r.contracts), (e, k, &[k][..]), "{e}");
            }
        }
    }

    /// NODE-LANE-0009: an op with a field of another release is refused with the mark it still names; one that names two marks, or whose
    /// mark hashes what this build does not know, is no reading. Neither says that there is no operation.
    #[test]
    fn a_refused_op_says_its_mark_or_that_it_has_no_reading() {
        let v = vectors();
        let further = |mut op: Value| {
            op["args"]["further"] = json!("1");
            op
        };
        let without = |mut op: Value, at: &str, k: &str| {
            let o = op.pointer_mut(at).unwrap().as_object_mut().unwrap();
            o.remove(k).unwrap();
            op
        };
        let of = |name: &str, kind: &str| op_of(name, kind, &v).unwrap();
        // both rows of the entry read: the envelope's lane, and the account's own count
        let own = of("ZetherSetRollOverMode", "zether");
        let mut both = of("UASetRollOverMode", "zether");
        both["args"]["modeNonce"] = own["args"]["modeNonce"].clone();
        both["args"]["mode"] = own["args"]["mode"].clone();
        let two = without(both.clone(), "", "struct");
        let fee = {
            let sub = json!({"from": format!("{:#x}", B256::repeat_byte(1)), "payee": format!("{:#x}", B256::repeat_byte(2)),
                "value": "1", "batch": "0", "nonce": "0", "validUntil": "1800000300", "relayer": format!("{:#x}", Address::ZERO)});
            let token = format!("{:#x}", Address::repeat_byte(3));
            json!({"entry": "mtxRelayFee", "contract": "token", "token": token, "args": sub, "call": further(of("UABurn", "token"))})
        };
        let mut nested = fee.clone();
        nested["call"] = fee.clone();
        let cancel = of("UACancelNonceFor", "gov_router");
        let liquidity = json!({"entry": "mtxLiquidity", "contract": "dex",
            "token": format!("{:#x}", Address::repeat_byte(4)), "args": {"p": {}, "interactions": []}});
        for (op, marks) in [
            (further(of("UABurn", "token")), 1),
            (further(both), 1),
            (further(own), 1),
            (fee, 2),
            (further(cancel.clone()), 1),
            (two, 0),
            (nested, 0),
            (without(further(cancel), "/args", "target"), 0),
            (further(of("UAWrapOrder", "token")), 0),
            (liquidity, 0),
        ] {
            let e = Op::parse(&op, FEE).unwrap_err();
            match e.downcast_ref::<OpRefused>() {
                Some(r) => {
                    let read = r.op.marks.len() + usize::from(r.op.meta().is_some());
                    assert_eq!(read, marks, "{op}: {e:#}");
                }
                None => assert!(marks == 0 && e.is::<NoReading>(), "{op}: {e:#}"),
            }
        }
    }

    /// One change from a passing op, one named error each.
    #[test]
    fn an_op_is_exact() {
        let v = vectors();
        let good = op_of("UAUnwrap", "token", &v).unwrap();
        let err = |f: &dyn Fn(&mut Value)| {
            let mut o = good.clone();
            f(&mut o);
            Op::parse(&o, FEE).unwrap_err().to_string()
        };
        assert!(err(&|o| o["entry"] = json!("mtxNoSuch")).starts_with("UNKNOWN_ENTRY"));
        assert!(
            err(&|o| o["entry"] = json!("")).starts_with("UNKNOWN_ENTRY"),
            "PqzAuth is no entry"
        );
        assert!(err(&|o| o["contract"] = json!("wallet")).starts_with("UNKNOWN_ENTRY"));
        assert!(err(&|o| {
            o.as_object_mut().unwrap().remove("contract");
        })
        .starts_with("ENTRY_AMBIGUOUS"));
        // review P3-6: `storeMessage` is on `pqchat` and `pqchatstore`: without `contract` ambiguous, with either it parses
        let mut sm = testkit::pqchat_op("storeMessage", Address::repeat_byte(0x5c));
        Op::parse(&sm, FEE).unwrap();
        sm["contract"] = json!("pqchatstore");
        Op::parse(&sm, FEE).unwrap();
        sm.as_object_mut().unwrap().remove("contract");
        let e = Op::parse(&sm, FEE).unwrap_err().to_string();
        assert!(e.starts_with("ENTRY_AMBIGUOUS"), "{e}");
        assert!(
            err(&|o| o["args"]["underlying"] = json!(format!("{:#x}", Address::ZERO)))
                .contains("args.underlying: unknown field"),
            "mtxUnwrapLeg's field"
        );
        assert!(err(&|o| {
            o["args"].as_object_mut().unwrap().remove("minOut");
        })
        .contains("args.minOut: missing"));
        assert!(err(&|o| o["envelope"]["mode"] = json!(4)).contains("unknown mode"));
        assert!(
            err(&|o| o["envelope"]["extra"] = json!(1)).contains("envelope.extra: unknown field")
        );
        assert!(
            err(&|o| o["args"]["batch"] = json!("1")).contains("args.batch: unknown field"),
            "an envelope field in args"
        );
        assert!(err(&|o| o["args"]["wrapped"] = json!("0x10")).contains("not a canonical uint256"));
        assert!(
            err(&|o| o["args"]["wrapped"] = json!(16)).contains("args.wrapped"),
            "a uint256 is a string"
        );
        // the dirty word of a padded address never reaches a leg
        let dirty = format!("0x{:0>64}", "ff");
        assert!(err(&|o| o["args"]["recipient"] = json!(dirty)).contains("args.recipient"));
        assert!(err(&|o| {
            o["signature"] = o.as_object_mut().unwrap().remove("auth").unwrap();
        })
        .contains("takes its signature as auth"));
        assert!(err(&|o| {
            o.as_object_mut().unwrap().remove("auth");
        })
        .contains("without its signature"));
        assert!(
            err(&|o| o["auth"] = json!(format!("0x{}", "11".repeat(65))))
                .contains("signature: not an object"),
            "a UASig, never bytes"
        );
        assert!(err(&|o| o["call"] = json!({})).contains("takes no op.call"));
    }

    /// `MetaTxLib.canon` for the envelope and for a nested payment; an unbound relayer is never sent as the wire value.
    #[test]
    fn unbound_fields_stay_out_of_the_digest_and_off_the_wire() {
        let v = vectors();
        let mut op = op_of("UAUnwrap", "token", &v).unwrap();
        op["envelope"]["mode"] = json!(0x20);
        let ours = Address::repeat_byte(0x99);
        let a = Op::parse(&op, Some(ours)).unwrap();
        op["envelope"]["relayer"] = json!(format!("{:#x}", Address::repeat_byte(0x66)));
        op["envelope"]["feeRecipient"] = json!(format!("{:#x}", Address::repeat_byte(0x77)));
        let b = Op::parse(&op, Some(ours)).unwrap();
        assert_eq!(a.typed.struct_hash, b.typed.struct_hash);
        assert_eq!(a.data, b.data, "the wire value is overwritten");
        let (env, ..) = op_from_calldata(a.row, &a.data);
        let env = env.unwrap();
        assert_eq!(env["relayer"], json!(format!("{:#x}", Address::ZERO)));
        assert_eq!(env["feeRecipient"], json!(format!("{ours:#x}")));
        let mut op = op_of("UAPayeeFee", "token", &v).unwrap();
        let base = Op::parse(&op, FEE).unwrap().typed.struct_hash;
        op["args"]["payment"]["feeRecipient"] = json!(format!("{:#x}", Address::repeat_byte(0x77)));
        assert_eq!(
            Op::parse(&op, FEE).unwrap().typed.struct_hash,
            base,
            "mode 1 does not bind it"
        );
    }

    /// C5 review: pay on `mandatePayLane(ref)`, revoke on `mandateRevokeLane(token, epoch)`, nonce 0. The lanes are forge's
    /// (`mandate_kat.json`, the merged entries: `batch` beside the signed `args`), not this file's formula.
    #[test]
    fn mandate_ops_run_on_their_own_lane_at_nonce_zero() {
        let k: Value = serde_json::from_str(
            &std::fs::read_to_string(format!(
                "{}/../smartcontracts/evm/test/vectors/mandate_kat.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap(),
        )
        .unwrap();
        let word = |k: &Value, i: usize| hex(&k["args"])[32 * i..32 * (i + 1)].to_vec();
        // `payUnderMandate(token, payee, amount, entryRef, epoch)`
        assert_eq!(
            mandate_pay_lane(&word(&k["pay"], 3)).to_string(),
            k["pay"]["batch"].as_str().unwrap()
        );
        // `revoke(token, epoch)`
        let token = Address::from_slice(&word(&k["revoke"], 0)[12..]);
        let epoch = u64::from_be_bytes(word(&k["revoke"], 1)[24..].try_into().unwrap());
        assert_eq!(
            mandate_revoke_lane(token, epoch).to_string(),
            k["revoke"]["batch"].as_str().unwrap()
        );
        let v = vectors();
        let lane_of = |op: &Value| mandate_pay_lane(&hex(&op["args"]["entryRef"])).to_string();
        let mut pay = op_of("UAPayUnderMandate", "wallet", &v).unwrap();
        assert!(
            Op::parse(&pay, FEE)
                .unwrap_err()
                .to_string()
                .starts_with("MANDATE_LANE"),
            "the vector's lane 7"
        );
        pay["envelope"]["batch"] = json!(lane_of(&pay));
        pay["envelope"]["nonce"] = json!("0");
        Op::parse(&pay, FEE).unwrap();
        pay["envelope"]["nonce"] = json!("1");
        assert!(
            Op::parse(&pay, FEE)
                .unwrap_err()
                .to_string()
                .starts_with("MANDATE_LANE"),
            "nonce 0 only"
        );
        let mut rev = op_of("UADelegateRevoke", "wallet", &v).unwrap();
        let token: Address = rev["args"]["token"].as_str().unwrap().parse().unwrap();
        let epoch: u64 = rev["args"]["epoch"].as_str().unwrap().parse().unwrap();
        assert!(Op::parse(&rev, FEE)
            .unwrap_err()
            .to_string()
            .starts_with("MANDATE_LANE"));
        rev["envelope"]["batch"] = json!(mandate_revoke_lane(token, epoch).to_string());
        rev["envelope"]["nonce"] = json!("0");
        Op::parse(&rev, FEE).unwrap();
        rev["args"]["epoch"] = json!((epoch + 1).to_string());
        assert!(
            Op::parse(&rev, FEE)
                .unwrap_err()
                .to_string()
                .starts_with("MANDATE_LANE"),
            "another epoch is another lane"
        );
        // forge's pay calldata is what the node builds from the same fields: `mtxPayUnderMandate(UAEnvelope, …, UASig)`
        let p = &k["pay"];
        let s = |f: &str| p[f].as_str().unwrap().to_string();
        let op = json!({"entry": "mtxPayUnderMandate", "contract": "wallet", "token": k["verifying_contract"], "envelope": {"from": s("from"),
            "batch": s("batch"), "nonce": s("nonce"), "validUntil": s("valid_until"), "mode": s("mode").parse::<u32>().unwrap(),
            "relayer": s("relayer"), "fee": s("fee"), "feeRecipient": s("fee_recipient")},
            "args": {"token": format!("{token:#x}", token = Address::from_slice(&word(p, 0)[12..])), "payee": format!("0x{}", alloy::hex::encode(word(p, 1))),
                "amount": U256::from_be_slice(&word(p, 2)).to_string(), "entryRef": format!("0x{}", alloy::hex::encode(word(p, 3))),
                "epoch": U256::from_be_slice(&word(p, 4)).to_string(),
                "meta": named_meta(&json!({"salt": p["meta_salt"], "payNo": p["meta_pay_no"], "save": p["meta_save"], "schema": p["meta_schema"],
                    "body": p["meta_body"]}))},
            "auth": {"keyData": "0x", "signature": s("signature"), "members": []}});
        let built = Op::parse(&op, FEE).unwrap();
        assert_eq!(
            format!("0x{}", alloy::hex::encode(&built.data)),
            s("calldata"),
            "forge's calldata"
        );
        assert_eq!(
            format!("{:#x}", built.typed.struct_hash.unwrap()),
            s("struct_hash")
        );
    }

    /// forge's digests of the two invalidations, which `typed_ops.json` has no row for: the DEX's (`dex_order_kat.json`, the bytes
    /// too) and the token's on ids (`uatrade_kat.json`, R12 / R38).
    #[test]
    fn invalidate_digests_match_the_vectors() {
        use crate::abi::ISCaaSDex;
        let file = |f: &str| -> Value {
            serde_json::from_str(
                &std::fs::read_to_string(format!(
                    "{}/../smartcontracts/{f}",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap(),
            )
            .unwrap()
        };
        let chain = |k: &Value| k["chain_id"].as_str().unwrap().parse::<u64>().unwrap();
        let d = file("evm/test/vectors/dex_order_kat.json");
        let data = &d["invalidate_calldata"];
        let c = ISCaaSDex::mtxInvalidateNoncesCall::abi_decode(&hex(data)).unwrap();
        let op = json!({"entry": "mtxInvalidateNonces", "contract": "dex", "token": d["dex"],
            "args": {"from": format!("{:#x}", c.from), "batch": c.batch.to_string(), "minNonce": c.newMin.to_string()},
            "signature": format!("0x{}", alloy::hex::encode(&c.sig)), "validUntil": "1800000300"});
        let p = Op::parse(&op, FEE).unwrap();
        assert_eq!(p.data.to_vec(), hex(data), "the bytes too");
        assert_eq!(
            format!(
                "{:#x}",
                p.typed
                    .digest_on(chain(&d), d["salt"].as_str().unwrap().parse().unwrap())
                    .unwrap()
            ),
            d["invalidate_digest"].as_str().unwrap().to_lowercase()
        );
        let u = file("vectors/ua/uatrade_kat.json");
        let rows_ = u["rows"].as_array().unwrap();
        assert!(!rows_.is_empty());
        for r in rows_ {
            let m = &r["invalidate"]["message"];
            let op = json!({"entry": "mtxInvalidateNonces", "contract": "token", "token": r["invalidate"]["domain"]["verifyingContract"],
                "args": m, "auth": {"keyData": "0x", "signature": "0x", "members": []}, "validUntil": "1800000300"});
            let p = Op::parse(&op, FEE).unwrap();
            assert_eq!(p.data[..4], crate::guard::SEL_TOKEN_INVALIDATE_NONCES);
            let h = p.typed.digest_on(
                u["chainId"].as_u64().unwrap(),
                u["chainUid"].as_str().unwrap().parse().unwrap(),
            );
            assert_eq!(
                format!("{:#x}", h.unwrap()),
                r["invalidateDigest"].as_str().unwrap(),
                "{}",
                r["name"]
            );
        }
    }

    /// `liquidity_kat.json` (spec 2026-11-10-dex-liquidity.md §12): each row as a named-field `mtxLiquidity` job builds the
    /// generator's calldata byte for byte, the node's digest of the order is the row's `h` (the negative tick included), and the
    /// liquidity lists are bounded by type (nine inputs, nine extra tokens, a `pull` short of the inputs).
    #[test]
    fn liquidity_rows_match_the_vectors() {
        let path = format!(
            "{}/../smartcontracts/vectors/ua/liquidity_kat.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let k: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let rows_ = k["rows"].as_array().unwrap();
        assert_eq!(rows_.len(), 7);
        let job = |r: &Value| {
            json!({"entry": "mtxLiquidity", "contract": "dex", "token": k["dex"],
            "args": {"p": {"ref": r["plan"]["ref"], "order": r["order"], "auth": r["auth"], "pull": r["plan"]["pull"],
                           "positionId": r["plan"]["positionId"], "extraTokens": r["plan"]["extraTokens"]},
                     "interactions": r["interactions"]},
            "validUntil": r["order"]["validUntil"]})
        };
        for r in rows_ {
            let p = Op::parse(&job(r), FEE).unwrap();
            assert_eq!(
                format!("0x{}", alloy::hex::encode(&p.data)),
                r["mtxLiquidityCalldata"].as_str().unwrap(),
                "{}",
                r["name"]
            );
            let c = crate::abi::ISCaaSDex::mtxLiquidityCall::abi_decode(&p.data).unwrap();
            let d = crate::dex::domain(
                "SCaaS Dex",
                k["chainId"].as_u64().unwrap(),
                k["dex"].as_str().unwrap().parse().unwrap(),
                k["chainUid"].as_str().unwrap().parse().unwrap(),
            );
            assert_eq!(
                format!("{:#x}", crate::dex::liquidity_order_hash(&d, &c.p.order)),
                r["h"].as_str().unwrap(),
                "{}",
                r["name"]
            );
        }
        let err = |f: &dyn Fn(&mut Value)| -> String {
            let mut j = job(&rows_[0]);
            f(&mut j);
            format!("{}", Op::parse(&j, FEE).err().unwrap())
        };
        let nine = |x: &Value| Value::Array(vec![x.clone(); 9]);
        assert!(err(
            &|j| j["args"]["p"]["order"]["inputs"] = nine(&j["args"]["p"]["order"]["inputs"][0])
        )
        .contains("p.order.inputs: more than 8"));
        assert!(
            err(&|j| j["args"]["p"]["extraTokens"] = nine(&json!(k["lp"])))
                .contains("p.extraTokens: more than 8")
        );
        assert!(err(&|j| j["args"]["p"]["pull"] = json!(["1"])).contains("p.pull: one per input"));
        assert!(
            err(&|j| j["args"]["p"]["order"]["tickLower"] = json!(8_388_608))
                .contains("outside int24")
        );
        // L6d (spec §11 "validUntil ahead"): the job's deadline narrows to the signed order's, never past it
        let signed: u64 = rows_[0]["order"]["validUntil"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let mut j = job(&rows_[0]);
        j["validUntil"] = json!((signed + 100).to_string());
        assert_eq!(
            Op::parse(&j, FEE).unwrap().valid_until,
            signed,
            "the order's validUntil"
        );
        j["validUntil"] = json!((signed - 100).to_string());
        assert_eq!(
            Op::parse(&j, FEE).unwrap().valid_until,
            signed - 100,
            "the job's, sooner"
        );
    }

    /// A job deadline narrows what is signed, never extends it; a cancel has none of its own.
    #[test]
    fn a_job_deadline_never_outlives_the_signed_one() {
        let v = vectors();
        let mut op = op_of("UAUnwrap", "token", &v).unwrap();
        let signed = 1_800_000_300u64;
        for (job, want) in [(signed + 100, signed), (signed - 100, signed - 100)] {
            op["validUntil"] = json!(job.to_string());
            let p = Op::parse(&op, FEE).unwrap();
            assert_eq!(p.valid_until, want, "{job}");
            let bound = Some(Bound::Time(signed));
            assert_eq!(p.enforced_until, bound, "{job}: what the chain enforces");
            let (w, _) = crate::submit::work_of_op(Some(1), &op, FEE).unwrap();
            assert_eq!(
                (w.valid_until, w.envelope_until, w.enforced_until),
                (want, want, bound)
            );
        }
        op.as_object_mut().unwrap().remove("validUntil");
        assert_eq!(Op::parse(&op, FEE).unwrap().valid_until, signed);
        let mut fee = op_of("UAPayeeFee", "token", &v).unwrap();
        fee.as_object_mut().unwrap().remove("validUntil");
        let outer: u64 = fee["args"]["validUntil"].as_str().unwrap().parse().unwrap();
        fee["args"]["payment"]["validUntil"] = json!((outer + 5).to_string());
        assert_eq!(
            Op::parse(&fee, FEE).unwrap().valid_until,
            outer,
            "the sooner: the fee's"
        );
        fee["args"]["payment"]["validUntil"] = json!((outer - 5).to_string());
        assert_eq!(
            Op::parse(&fee, FEE).unwrap().valid_until,
            outer - 5,
            "the sooner: the payment's"
        );
        let mut c = op_of("CancelUAOrder", "token", &v).unwrap();
        c["validUntil"] = json!((signed + 100).to_string());
        let p = Op::parse(&c, FEE).unwrap();
        assert_eq!(
            (p.valid_until, p.enforced_until),
            (signed + 100, None),
            "the chain enforces no deadline on a cancel"
        );
    }

    /// NODE-LANE-0009, class 2: bytes that sign a `validUntilBlock`, their own or a nested statement's, are judged on it as a
    /// block number, beside their time where they sign one. The list of every such row: a new one is a decision.
    #[test]
    fn a_signed_block_number_is_a_deadline_in_blocks() {
        fn named(ty: &str, n: &str) -> bool {
            let of = |f: &Vec<(String, String)>| f.iter().any(|(t, n)| named(t, n));
            n == "validUntilBlock" || nested(ty).is_some_and(of)
        }
        let mut plain: Vec<_> = rows().iter().filter(|r| !r.enveloped).collect();
        plain.retain(|r| !r.entry.is_empty() && r.fields.iter().any(|(t, n)| named(t, n)));
        let mut plain: Vec<_> = plain.iter().map(|r| r.entry).collect();
        plain.sort();
        plain.dedup();
        assert_eq!(
            plain,
            [
                "mtxPoolDepositComplete",
                "mtxPoolDepositHidden",
                "mtxPoolDepositPublic",
                "mtxPoolLink",
                "mtxPoolPayWithTax",
                "mtxPoolPayWithTaxSecondAuditor",
                "mtxPoolPostAspRoot",
                "mtxPoolRagequit",
                "mtxPoolSetAspRoot",
                "mtxPoolWithdraw",
                "mtxPoolWithdrawHidden",
                "mtxPoolWithdrawHiddenSecondAuditor",
                "mtxPoolWithdrawStepA",
                "mtxPoolWithdrawStepASecondAuditor",
                "mtxPoolWithdrawStepB",
                "mtxPoolWithdrawStepBSecondAuditor",
                "mtxRollOverSigned",
                "mtxSetRollOverMode",
                "setPqzScopedKey",
                "updateMsig",
            ]
        );
        let v = vectors();
        for name in [
            "ZetherRollOver",
            "ZetherPoolDepositPublic",
            "ZetherPoolDepositHidden",
            "ZetherPoolRagequit",
            "ZetherPoolAspRoot",
        ] {
            let op = op_of(name, "zether", &v).unwrap();
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            let got = p.enforced_until;
            assert!(
                matches!(got, Some(Bound::Block(n)) if n > 0),
                "{name}: {got:?}"
            );
        }
        // a statement under an envelope: the first of the two
        let op = op_of("UAZetherUnshield", "zether", &v).unwrap();
        let got = Op::parse(&op, FEE).unwrap().enforced_until;
        assert!(
            matches!(got, Some(Bound::First { time, block }) if time > 0 && block > 0 && time != block),
            "{got:?}"
        );
        let first = Bound::First { time: 9, block: 5 };
        assert_eq!(
            [(9, 5), (10, 5), (9, 6)].map(|(t, n)| first.past(t, n)),
            [false, true, true]
        );
    }

    /// NODE-LANE-0009: a DEX call of signed orders ends with its soonest order (`mtxHybrid`, one settlement), several settlements
    /// or exchange plans with the last of them (the DEX settles those it can). The job's own deadline changes none.
    #[test]
    fn a_dex_call_ends_with_the_orders_it_carries() {
        use crate::abi::ISCaaSDex as D;
        let kat: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/evm/test/vectors/dex_order_kat.json"
        ))
        .unwrap();
        let settle = alloy::hex::decode(kat["settle_calldata"].as_str().unwrap()).unwrap();
        let one = D::mtxSettleCall::abi_decode(&settle).unwrap().s.remove(0);
        // the maker signs `order` (shape 0), the taker `uaOrder` (shape 1); the other field's word is no deadline
        let with = |maker: u64, taker: u64| {
            let mut s = one.clone();
            s.makers[0].order.validUntil = U256::from(maker);
            s.makers[0].uaOrder.validUntil = U256::from(1);
            s.taker.uaOrder.validUntil = U256::from(taker);
            s.taker.order.validUntil = U256::from(1);
            s
        };
        let until = |entry: &str, data: Vec<u8>| {
            let (row, kind) = find(entry, Some("dex"), None).unwrap();
            let (_, args, _) = op_from_calldata(row, &data);
            let op = json!({"entry": entry, "contract": kind, "token": format!("{:#x}", Address::repeat_byte(1)),
                "args": args, "validUntil": "50"});
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{entry}: {e:#}"));
            assert_eq!(p.valid_until, 50, "{entry}: the job's own");
            p.enforced_until
        };
        for (s, want) in [
            (vec![with(100, 300)], 100),
            (vec![with(300, 100)], 100),
            (vec![with(100, 300), with(400, 200)], 200),
        ] {
            let got = until("mtxSettle", D::mtxSettleCall { s }.abi_encode());
            assert_eq!(got, Some(Bound::Time(want)));
        }
        let s = with(100, 300);
        let p = crate::abi::HybridPlan {
            r#ref: s.r#ref,
            taker: s.taker,
            makers: s.makers,
            outsideSell: U256::ZERO,
            outsideFloor: U256::ZERO,
            extraTokens: vec![],
        };
        let data = D::mtxHybridCall {
            p,
            interactions: vec![],
        };
        assert_eq!(
            until("mtxHybrid", data.abi_encode()),
            Some(Bound::Time(100))
        );
        // an exchange plan's orders are pulled under the same check: the soonest ends it, the last of a batch's plans the batch
        let raw = |k: &str| alloy::hex::decode(kat[k].as_str().unwrap()).unwrap();
        let (one, xs) = {
            let c = D::mtxExchangeCall::abi_decode(&raw("exchange_calldata")).unwrap();
            (c.p, c.interactions)
        };
        let plan = |deadlines: &[u64]| {
            let mut p = one.clone();
            p.legs = deadlines
                .iter()
                .map(|t| {
                    let mut leg = one.legs[0].clone();
                    leg.order.validUntil = U256::from(if leg.shape == 0 { *t } else { 1 });
                    leg.uaOrder.validUntil = U256::from(if leg.shape == 0 { 1 } else { *t });
                    leg
                })
                .collect();
            p
        };
        let single = D::mtxExchangeCall {
            p: plan(&[300, 100]),
            interactions: xs.clone(),
        };
        let mut via = D::mtxExchangeViaCall::abi_decode(&raw("exchange_via_calldata")).unwrap();
        via.p = plan(&[100, 300]);
        let batch = D::mtxExchangeBatchCall {
            ps: vec![plan(&[100, 300]), plan(&[200, 400])],
            interactions: vec![xs.clone(), xs],
        };
        for (entry, data, want) in [
            ("mtxExchange", single.abi_encode(), 100),
            ("mtxExchangeVia", via.abi_encode(), 100),
            ("mtxExchangeBatch", batch.abi_encode(), 200),
        ] {
            assert_eq!(until(entry, data), Some(Bound::Time(want)), "{entry}");
        }
    }

    /// `classify` compares what the chain emits: a payee fee lands as its payment's `MetaTransfer`, not the outer struct.
    #[test]
    fn a_payee_fee_is_recognised_by_its_payment_digest() {
        let v = vectors();
        let d = &v["ops"]["UAPayeeFee"]["domains"]["token"];
        let op = op_of("UAPayeeFee", "token", &v).unwrap();
        let p = Op::parse(&op, FEE).unwrap();
        let (chain, at, uid) = domain_of(d);
        let wire = v["ops"]["UAPayeeFee"]["message"]["payment"].clone();
        let m = crate::metatx::UaMtx::from_wire(None, &wire).unwrap();
        let dom = crate::metatx::Domain {
            name: "SCaaS MetaToken".into(),
            version: "1".into(),
            chain_id: chain,
            verifying_contract: at,
            salt: uid,
        };
        assert_eq!(
            p.typed.lane_digest_on(chain, uid),
            Some(m.digest(&dom)),
            "the sol! struct, another path"
        );
        assert_ne!(
            p.typed.lane_digest_on(chain, uid),
            p.typed.digest_on(chain, uid),
            "the in-flight key stays the outer op"
        );
        let plain = Op::parse(&op_of("UAUnwrap", "token", &v).unwrap(), FEE).unwrap();
        assert_eq!(
            plain.typed.lane_digest_on(chain, uid),
            plain.typed.digest_on(chain, uid)
        );
    }

    /// Owner 2026-11-12 (every state-changing `mtx*` relayable): `mtxCreateToken` / `mtxCreateDex` take the config as named JSON
    /// (`args.config`); the node sends it ABI-encoded as the factory's `initArgs` and signs `initHash = keccak256(initArgs)`, the
    /// vector's type string and selector; the named config's encoding is the forge-checked `create_config.json`. Refused by name: a
    /// job's own `initHash`, a missing field, a hex config, nine legs.
    #[test]
    fn creation_rows_encode_the_named_config() {
        let raw: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/typed/typed_ops.json"
        ))
        .unwrap();
        let z = |b: u8| format!("{:#x}", B256::repeat_byte(b));
        // Fable recheck 2 P3-7: the named configs and their `initArgs` are `smartcontracts/vectors/factory/create_config.json`, which
        // forge's `CreateConfigKat.t.sol` checks against the contracts' structs field by field
        let kat: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/factory/create_config.json"
        ))
        .unwrap();
        let bytes_of =
            |k: &str| alloy::hex::decode(&kat[k]["initArgs"].as_str().unwrap()[2..]).unwrap();
        let (token, want_token, dex, want_dex) = (
            kat["token"]["config"].clone(),
            bytes_of("token"),
            kat["dex"]["config"].clone(),
            bytes_of("dex"),
        );
        for k in ["token", "dex"] {
            assert_eq!(
                format!("{:#x}", keccak256(bytes_of(k))),
                kat[k]["initHash"].as_str().unwrap(),
                "{k}: the vector's initHash"
            );
        }
        for (name, config, want, init_at) in [
            ("UACreateToken", token, want_token, 4usize),
            ("UACreateDex", dex, want_dex, 3),
        ] {
            let o = &raw["ops"][name];
            let d = &o["domains"]["gov_router"];
            let row = row_of(name, "gov_router");
            assert_eq!(
                row.type_string(),
                o["typeString"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                format!("0x{}", alloy::hex::encode(row.selector)),
                d["selector"].as_str().unwrap(),
                "{name}: {}",
                d["abi"]
            );
            let mut args = o["message"].as_object().unwrap().clone();
            let mut env = Map::new();
            for k in ["from"].into_iter().chain(ENV) {
                env.insert(k.to_string(), args.remove(k).unwrap());
            }
            args.remove("initHash");
            args.insert("config".into(), config.clone());
            let sig = json!({"keyData": "0x", "signature": d["signature"], "members": []});
            let (env, args) = (Value::Object(env), Value::Object(args));
            let built = assemble(row, Some(&env), &args, Some(&sig), FEE)
                .unwrap_or_else(|e| panic!("{name}: {e:#}"));
            // the struct hash, by hand: the vector's typehash over the message's words with `initHash = keccak256(initArgs)`
            let m = &o["message"];
            let word = |k: &str| -> [u8; 32] {
                let v = &m[k];
                match v.as_str() {
                    Some(x) if x.starts_with("0x") => {
                        let b = alloy::hex::decode(&x[2..]).unwrap();
                        let mut w = [0u8; 32];
                        w[32 - b.len()..].copy_from_slice(&b);
                        w
                    }
                    Some(x) => U256::from_str_radix(x, 10).unwrap().to_be_bytes(),
                    None => U256::from(v.as_u64().unwrap()).to_be_bytes(),
                }
            };
            let mut enc = alloy::hex::decode(&o["typehash"].as_str().unwrap()[2..]).unwrap();
            for (_, k) in &row.fields {
                enc.extend_from_slice(&if k == "initHash" {
                    keccak256(&want).0
                } else {
                    word(k)
                });
            }
            assert_eq!(
                built.struct_hash,
                Some(keccak256(&enc)),
                "{name}: initHash is the keccak of the encoded named config"
            );
            let tys: Vec<String> = row.plan.iter().map(|t| tok_abi(t, &row.fields)).collect();
            let call = DynSolType::parse(&format!("({})", tys.join(",")))
                .unwrap()
                .abi_decode_sequence(&built.data[4..])
                .unwrap();
            assert_eq!(
                call.as_tuple().unwrap()[init_at].as_bytes(),
                Some(&want[..]),
                "{name}: initArgs = abi.encode(config)"
            );
            let (_, back, _) = op_from_calldata(row, &built.data);
            assert_eq!(
                back["config"], config,
                "{name}: the calldata reads back to the named config"
            );
            // refused by name
            let refused = |mutate: &dyn Fn(&mut Value)| {
                let mut x = args.clone();
                mutate(&mut x);
                assemble(row, Some(&env), &x, Some(&sig), FEE)
                    .unwrap_err()
                    .to_string()
            };
            assert!(
                refused(&|x| x["initHash"] = json!(z(1)))
                    .starts_with("BAD_PAYLOAD: args.initHash: the node hashes args.config"),
                "{name}"
            );
            assert!(
                refused(&|x| {
                    x["config"].as_object_mut().unwrap().remove("admin");
                })
                .contains("args.config.admin: missing"),
                "{name}"
            );
            assert!(
                refused(&|x| x["config"] = json!(format!("0x{}", alloy::hex::encode(&want))))
                    .contains("args.config: not an object"),
                "{name}"
            );
            if name == "UACreateToken" {
                let nine =
                    refused(&|x| x["config"]["legs"] = json!(vec![config["legs"][0].clone(); 9]));
                assert!(nine.contains("more than 8 legs"), "{nine}");
                let mut eight = args.clone();
                eight["config"]["legs"] = json!(vec![config["legs"][0].clone(); 8]);
                assemble(row, Some(&env), &eight, Some(&sig), FEE).expect("control: eight legs");
            }
        }
    }

    /// The vector's token creation as a job: the row, its envelope, its args with `config` replaced by `config`.
    fn token_creation(config: Value) -> Result<Assembled> {
        let raw: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/typed/typed_ops.json"
        ))
        .unwrap();
        let o = &raw["ops"]["UACreateToken"];
        let mut args = o["message"].as_object().unwrap().clone();
        let mut env = Map::new();
        for k in ["from"].into_iter().chain(ENV) {
            env.insert(k.to_string(), args.remove(k).unwrap());
        }
        args.remove("initHash");
        args.insert("config".into(), config);
        let sig = json!({"keyData": "0x", "signature": o["domains"]["gov_router"]["signature"], "members": []});
        assemble(
            row_of("UACreateToken", "gov_router"),
            Some(&Value::Object(env)),
            &Value::Object(args),
            Some(&sig),
            FEE,
        )
    }

    fn token_kat() -> (Value, Vec<u8>) {
        let kat: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/factory/create_config.json"
        ))
        .unwrap();
        let want = alloy::hex::decode(&kat["token"]["initArgs"].as_str().unwrap()[2..]).unwrap();
        (kat["token"]["config"].clone(), want)
    }

    /// PQP-0001, ZAP-0001 (Part S, Task 3): `conf.pqzPool` and `conf.zetherPool` are named objects, every field by its name, after
    /// `pqzOpening`; the vector's config (every pool field set) encodes to the forge-checked `initArgs` and reads back from the
    /// calldata to the same named objects. A pool given as a tuple array or carrying an unknown field is refused by name.
    #[test]
    fn token_config_pool_objects_named() {
        let (config, want) = token_kat();
        let row = row_of("UACreateToken", "gov_router");
        assert_eq!(
            NESTED.iter().find(|(n, _)| *n == "PqzPoolConfig").unwrap().1,
            "uint8 mode,uint8 hashMatrix,uint8 hashKind,uint8 ragequitMode,uint8 associationMode,bytes32 aspUA,bool auditorLink,uint64[] denominations,uint64 maxFee"
        );
        assert_eq!(
            NESTED.iter().find(|(n, _)| *n == "ZetherPoolConfig").unwrap().1,
            "uint8 mode,uint64[] denominations,uint8 ragequitMode,bool auditorLink,uint8 associationMode,bytes32 aspUA,uint8 depositProofSystem"
        );
        assert!(NESTED
            .iter()
            .find(|(n, _)| *n == "ConfidentialConfig")
            .unwrap()
            .1
            .ends_with(",bool pqzOpening,uint8 pqzProofCarry,PqzPoolConfig pqzPool,ZetherPoolConfig zetherPool"));
        let built = token_creation(config.clone()).unwrap();
        let tys: Vec<String> = row.plan.iter().map(|t| tok_abi(t, &row.fields)).collect();
        let call = DynSolType::parse(&format!("({})", tys.join(",")))
            .unwrap()
            .abi_decode_sequence(&built.data[4..])
            .unwrap();
        assert_eq!(
            call.as_tuple().unwrap()[4].as_bytes(),
            Some(&want[..]),
            "initArgs = abi.encode(config)"
        );
        let (_, back, _) = op_from_calldata(row, &built.data);
        for p in ["pqzPool", "zetherPool"] {
            assert_eq!(
                back["config"]["conf"][p], config["conf"][p],
                "{p} reads back by name"
            );
        }
        let refused = |f: &dyn Fn(&mut Value)| {
            let mut c = config.clone();
            f(&mut c);
            token_creation(c).unwrap_err().to_string()
        };
        let e = refused(&|c| c["conf"]["pqzPool"] = json!([1, 2, 3, 1, 2, "0x00", true, [], "11"]));
        assert!(e.contains("args.config.conf.pqzPool: not an object"), "{e}");
        let e = refused(&|c| c["conf"]["zetherPool"]["hashKind"] = json!(1));
        assert!(
            e.contains("args.config.conf.zetherPool.hashKind: unknown field"),
            "{e}"
        );
    }

    /// PWR-0001's node half (Part S, Task 3): a config without `pqzPool`, `zetherPool` or either `mode` is refused by name, never
    /// read as 0 (`DEFAULT`); the full-shape job is the control.
    #[test]
    fn token_config_without_mode_is_refused() {
        let (config, _) = token_kat();
        token_creation(config.clone()).expect("control: the full shape");
        for (p, f) in [
            ("pqzPool", None),
            ("zetherPool", None),
            ("pqzPool", Some("mode")),
            ("zetherPool", Some("mode")),
        ] {
            let mut c = config.clone();
            let conf = c["conf"].as_object_mut().unwrap();
            let path = match f {
                None => {
                    conf.remove(p);
                    format!("args.config.conf.{p}")
                }
                Some(k) => {
                    conf[p].as_object_mut().unwrap().remove(k);
                    format!("args.config.conf.{p}.{k}")
                }
            };
            let e = token_creation(c).unwrap_err().to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD") && e.contains(&format!("{path}: missing")),
                "{path}: {e}"
            );
        }
    }

    /// Owner 2026-11-12 (`mtxCreateInstance`: both the generic row and the per-class ones): a creation names `args.init_call`
    /// (bytes) or a known class's `args.config`, never both; the node hashes the call into the signed `initHash`. The vector row
    /// `create_config.json` `instance` (forge `test_instanceInitCallKat`): `PqChat`'s named config builds the row's `initCall`,
    /// byte for byte the raw form's calldata and struct hash. Refused by name: both, neither, a job's `initHash`, a config of a
    /// class without one, an unknown config field, an owner neither 0 nor the creator, an `init_call` above [`MAX_INIT_CALL`].
    #[test]
    fn instance_rows_take_init_call_or_a_named_config() {
        let raw: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/typed/typed_ops.json"
        ))
        .unwrap();
        let kat: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/factory/create_config.json"
        ))
        .unwrap();
        let k = &kat["instance"];
        let o = &raw["ops"]["UACreateInstance"];
        let d = &o["domains"]["gov_router"];
        let row = row_of("UACreateInstance", "gov_router");
        assert_eq!(row.type_string(), o["typeString"].as_str().unwrap());
        assert_eq!(
            format!("0x{}", alloy::hex::encode(row.selector)),
            d["selector"].as_str().unwrap(),
            "{}",
            d["abi"]
        );
        let mut args = o["message"].as_object().unwrap().clone();
        let mut env = Map::new();
        for n in ["from"].into_iter().chain(ENV) {
            env.insert(n.to_string(), args.remove(n).unwrap());
        }
        env.insert("from".into(), k["creator"].clone());
        args.remove("initHash");
        args.insert("contractClass".into(), k["contractClass"].clone());
        args.insert("kind".into(), k["kind"].clone());
        let sig = json!({"keyData": "0x", "signature": d["signature"], "members": []});
        let env = Value::Object(env);
        let z32 = |b: u8| format!("{:#x}", B256::repeat_byte(b));
        let on = |base: &Map<String, Value>, extra: &[(&str, Value)]| {
            let mut x = base.clone();
            x.extend(extra.iter().map(|(n, v)| (n.to_string(), v.clone())));
            assemble(row, Some(&env), &Value::Object(x), Some(&sig), FEE)
        };
        let with = |extra: &[(&str, Value)]| on(&args, extra);
        let raw_form = with(&[("init_call", k["initCall"].clone())]).unwrap();
        let named = with(&[("config", k["config"].clone())]).unwrap();
        assert_eq!(
            (&named.data, named.struct_hash),
            (&raw_form.data, raw_form.struct_hash),
            "the named config builds the same call"
        );
        assert_eq!(
            raw_form.vals["initHash"],
            Val::FixedBytes(k["initHash"].as_str().unwrap().parse::<B256>().unwrap(), 32),
            "initHash"
        );
        let (_, back, _) = op_from_calldata(row, &named.data);
        assert_eq!(
            back["init_call"], k["initCall"],
            "the calldata carries the vector's initCall"
        );
        with(&[("config", json!({"owner": z32(0)}))]).expect("control: owner 0");
        // CTR-CHAT-0023 (owner 2026-11-23): `sigStore` absent is 2 (sstore2, the vector's), 0 builds `none`, any other refused
        assert_eq!(k["config"]["sigStore"], json!(2));
        let owner_only = json!({"owner": k["config"]["owner"].clone()});
        assert_eq!(
            with(&[("config", owner_only.clone())]).unwrap().data,
            raw_form.data,
            "the default is sstore2"
        );
        let none = with(&[(
            "config",
            json!({"owner": k["config"]["owner"].clone(), "sigStore": 0}),
        )])
        .unwrap();
        let (_, nb, _) = op_from_calldata(row, &none.data);
        let want = k["initCall"].as_str().unwrap();
        assert_eq!(
            nb["init_call"],
            json!(format!("{}00", &want[..want.len() - 2])),
            "none: the setting's word 0"
        );
        for v in [1, 3, 255] {
            assert!(
                with(&[(
                    "config",
                    json!({"owner": k["config"]["owner"].clone(), "sigStore": v})
                )])
                .unwrap_err()
                .to_string()
                .contains("args.config.sigStore: 0 (none) or 2"),
                "sigStore {v}"
            );
        }
        let refused = |extra: &[(&str, Value)]| with(extra).unwrap_err().to_string();
        let other = json!({"owner": format!("{:#x}", B256::repeat_byte(0x0b))});
        assert!(refused(&[("config", other)]).contains("args.config.owner: 0 or the creator"));
        assert!(refused(&[
            ("config", k["config"].clone()),
            ("init_call", k["initCall"].clone())
        ])
        .starts_with("BAD_PAYLOAD: args.config and args.init_call"));
        assert!(refused(&[]).starts_with("BAD_PAYLOAD: args.init_call: missing"));
        assert!(refused(&[
            ("init_call", k["initCall"].clone()),
            ("initHash", k["initHash"].clone())
        ])
        .starts_with("BAD_PAYLOAD: args.initHash: the node hashes"));
        assert!(
            refused(&[("config", json!({"owner": z32(0), "admin": z32(0)}))])
                .contains("args.config.admin: unknown field")
        );
        assert!(refused(&[("config", json!("0x00"))]).contains("args.config: not an object"));
        let long = json!(format!("0x{}", "ab".repeat(MAX_INIT_CALL + 1)));
        assert!(refused(&[("init_call", long)]).starts_with("INIT_CALL_TOO_LONG"));
        with(&[(
            "init_call",
            json!(format!("0x{}", "ab".repeat(MAX_INIT_CALL))),
        )])
        .expect("control: at the bound");
        let mut seven = args.clone();
        seven.insert("contractClass".into(), json!(7));
        assert!(on(&seven, &[("config", k["config"].clone())])
            .unwrap_err()
            .to_string()
            .starts_with("INSTANCE_CONFIG_UNKNOWN: class 7 kind 0"));
        on(&seven, &[("init_call", k["initCall"].clone())])
            .expect("control: any class by init_call");
        // PqVault plan V8 (CTR-PQV-0002): class 4, kind 0 names `initialize(bytes32 owner)`, the same owner rule, no setting
        let mut four = args.clone();
        four.insert("contractClass".into(), json!(4));
        let named4 = on(&four, &[("config", owner_only.clone())]).expect("PqVault's named config");
        let v4 = format!(
            "0x{}{}",
            alloy::hex::encode(&alloy::primitives::keccak256("initialize(bytes32)")[..4]),
            &k["config"]["owner"].as_str().unwrap()[2..]
        );
        let raw4 = on(&four, &[("init_call", json!(v4))]).unwrap();
        assert_eq!(
            named4.data, raw4.data,
            "class 4: the named config builds initialize(bytes32)"
        );
        let bad4 = |c: Value| on(&four, &[("config", c)]).unwrap_err().to_string();
        assert!(bad4(json!({"owner": z32(0), "admin": z32(0)})).contains("(PqVault takes owner)"));
        assert!(bad4(k["config"].clone())
            .contains("args.config.sigStore: unknown field (PqVault takes owner)"));
        assert!(
            bad4(json!({"owner": format!("{:#x}", B256::repeat_byte(0x0b))}))
                .contains("args.config.owner: 0 or the creator")
        );
        four.insert("kind".into(), json!(1));
        assert!(on(&four, &[("config", owner_only)])
            .unwrap_err()
            .to_string()
            .starts_with("INSTANCE_CONFIG_UNKNOWN: class 4 kind 1"));
    }

    /// CTR-MTX-0027: `call` is a named op, not hex: the router's calldata carries its bytes, `callDataHash` their hash, and the
    /// row's own vector calldata is the router's. Refused: no `call`, a `call` beside the hash, a hex `call`.
    #[test]
    fn relay_fee_call_object() {
        let v = vectors();
        for (name, kind) in [
            ("UARelayFee", "token"),
            ("UARelayFee", "pqz"),
            ("UARelayFee", "zether"),
        ] {
            let d = &v["ops"][name]["domains"][kind];
            let row = row_of(name, kind);
            let (_, args, sig) = split(row, name, kind, &v);
            let a = assemble(row, None, &args, sig.as_ref(), FEE).unwrap();
            let (target, token) = (
                args["target"].as_str().unwrap().parse().unwrap(),
                d["domain"]["verifyingContract"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let call = hex(&d["relayedCall"]);
            let r = router_call(row, &a, target, call.into(), token).unwrap();
            assert_eq!(
                alloy::hex::encode(r),
                &d["routerCalldata"].as_str().unwrap()[2..],
                "{name} on {kind}"
            );
            // the job: the inner op is a named entry; hash, target and the bytes follow it
            let inner = op_of("UABurn", "token", &v).unwrap();
            let burn = Op::parse(&inner, FEE).unwrap();
            let mut a2 = args.clone();
            let o = a2.as_object_mut().unwrap();
            o.remove("target");
            o.remove("callDataHash");
            let mut op = json!({"entry": row.entry, "contract": kind, "token": format!("{token:#x}"), "args": a2, "call": inner});
            op["auth"] = sig.clone().unwrap();
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(
                p.to,
                args["relayer"]
                    .as_str()
                    .unwrap()
                    .parse::<Address>()
                    .unwrap(),
                "the signed router"
            );
            assert_eq!(p.data[..4], row.sent);
            assert_ne!(p.data[..4], row.selector, "never the direct entry");
            let c = IRelayFeeRouter::relayCall::abi_decode(&p.data).unwrap();
            assert_eq!(
                (c.target, c.callData.to_vec(), c.token),
                (burn.to, burn.data.to_vec(), token)
            );
            // the payer hashed the inner bytes: a node's `fee_recipient` leaves them alone
            let ours = Some(Address::repeat_byte(0x99));
            let mut open_inner = inner.clone();
            open_inner["envelope"]["mode"] = json!(0);
            let hashed = Op::parse(&open_inner, None).unwrap().data;
            assert_ne!(
                Op::parse(&open_inner, ours).unwrap().data,
                hashed,
                "the control: a top-level op takes the lane's feeRecipient"
            );
            let mut unbound = op.clone();
            unbound["call"] = open_inner;
            let sent = Op::parse(&unbound, ours).unwrap();
            assert_eq!(
                sent.data,
                Op::parse(&unbound, None).unwrap().data,
                "the relayed bytes do not follow the lane's fee_recipient"
            );
            assert!(
                sent.data.windows(hashed.len()).any(|w| w == &hashed[..]),
                "the router carries the bytes the payer hashed"
            );
            let moved = {
                let mut o2 = op.clone();
                o2["call"]["args"]["amount"] = json!("1");
                Op::parse(&o2, FEE).unwrap()
            };
            assert_ne!(
                moved.typed.struct_hash, p.typed.struct_hash,
                "the signed hash follows the inner bytes"
            );
            assert_ne!(moved.data, p.data);
            let mut bad = op.clone();
            bad.as_object_mut().unwrap().remove("call");
            assert!(Op::parse(&bad, FEE)
                .unwrap_err()
                .to_string()
                .contains("needs op.call"));
            let mut bad = op.clone();
            bad["args"]["callDataHash"] = args["callDataHash"].clone();
            assert!(Op::parse(&bad, FEE)
                .unwrap_err()
                .to_string()
                .contains("come from op.call"));
            let mut bad = op.clone();
            bad["call"] = json!({"target": "0x01", "calldata": "0x1234"});
            assert!(Op::parse(&bad, FEE)
                .unwrap_err()
                .to_string()
                .starts_with("HEX_DATA_REFUSED"));
            bad["call"] = json!("0x1234");
            assert!(
                Op::parse(&bad, FEE)
                    .unwrap_err()
                    .to_string()
                    .starts_with("HEX_DATA_REFUSED"),
                "op.call as hex"
            );
            // Fable E N-5: a nested relay fee is refused by name before its body is parsed (its own fields need not be valid)
            bad["call"] = json!({"entry": row.entry, "call": {"entry": row.entry}});
            assert_eq!(
                Op::parse(&bad, FEE).unwrap_err().to_string(),
                "BAD_PAYLOAD: a relay fee does not relay a relay fee"
            );
            // Fable E N-4: a PQZ debit (a verdict slot) is no relay fee's call, refused by name; the control: the debit alone parses
            for debit in ["UAPqzTransferSingle", "UAPqzUnshield"] {
                let d = op_of(debit, "pqz", &v).unwrap_or_else(|| panic!("{debit}"));
                Op::parse(&d, FEE).unwrap_or_else(|e| panic!("{debit} alone: {e:#}"));
                bad["call"] = d;
                let e = Op::parse(&bad, FEE).unwrap_err().to_string();
                assert!(
                    e.starts_with("BAD_PAYLOAD: a PQZ debit")
                        && e.contains("is no relay fee's call"),
                    "{debit}: {e}"
                );
            }
        }
    }

    /// A signer the node can check, by row shape; a bad signature recovers to someone else.
    #[test]
    fn the_signer_is_found_where_the_row_keeps_it() {
        let v = vectors();
        let key: Address = v["key"]["address"].as_str().unwrap().parse().unwrap();
        let payee = Address::from_word(
            v["ops"]["UAPayeeFee"]["message"]["payment"]["to"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        );
        for (name, kind, who) in [
            ("Wrap", "token", Some(key)),
            ("UAUnwrap", "token", Some(key)),
            ("CancelUAOrder", "token", Some(key)),
            ("CancelDexOrder", "dex", Some(key)),
            ("UAWrapOrder", "token", Some(key)),
            ("UAPayeeFee", "token", Some(payee)),
            ("UACancelNonce", "token", Some(key)),
            ("UASetPayee", "wallet", Some(key)),
            ("AddKey", "account", None),
        ] {
            let op = op_of(name, kind, &v).unwrap();
            let s = Op::parse(&op, FEE)
                .unwrap_or_else(|e| panic!("{name}: {e:#}"))
                .typed
                .signer;
            assert_eq!(s.as_ref().map(|x| x.0), who, "{name}");
        }
    }

    /// PTX-0033, KV-7: the receivers of a taxed confidential payment whose key versions intake reads: the payee, the tax account
    /// and a fee payee that is not 0, in that order; the auditor when its copy of the net amount is present.
    #[test]
    fn taxed_payment_parties() {
        let v = vectors();
        let mut op = op_of("UAPqzPayWithTax", "pqz", &v).unwrap();
        let args = op["args"]["args"].clone();
        let parties = |op: &Value| {
            let t = Op::parse(op, FEE).unwrap().typed;
            let p: Vec<String> = t.pqz_parties.iter().map(|w| format!("{w:#x}")).collect();
            (p, t.pqz_auditor)
        };
        let of = |n: &str| args[n].as_str().unwrap().to_string();
        let all = vec![of("payee"), of("taxAccount"), of("feePayee")];
        assert_eq!(parties(&op), (all.clone(), true));
        op["args"]["args"]["feePayee"] = json!(format!("{:#x}", B256::ZERO));
        assert_eq!(parties(&op), (all[..2].to_vec(), true), "no fee leg");
        op["args"]["args"]["vNetAuditor"] = json!("0x");
        assert_eq!(parties(&op), (all[..2].to_vec(), false), "the auditor off");
    }

    /// ABS-0010, ABS-0012: a confidential transfer or taxed row of kind `kind` names its auditor (on PQZ the key version too) and
    /// `auditorCheck` as fields of their own: the old shape is refused by name and nothing is filled in; a flag above 2 is refused
    /// (ABS-0015). The rows are the table's own: every row with the flag, `n` of them.
    fn auditor_job_shape(kind: &'static str, n: usize) {
        let v = vectors();
        let named: Vec<&Row> = rows()
            .iter()
            .filter(|r| !r.entry.is_empty() && r.contracts.contains(&kind))
            .filter(|r| auditor_path(r).is_some())
            .collect();
        assert_eq!(named.len(), n, "{kind}");
        for row in named {
            let good = op_of(row.name, kind, &v).unwrap();
            Op::parse(&good, FEE).unwrap_or_else(|e| panic!("{}: {e:#}", row.name));
            // the payment's own fields, or members of `second` (SAU-0030)
            let at = auditor_path(row).unwrap();
            let of = format!("/args/{}", at.trim_end_matches('.'));
            let of = of.trim_end_matches('/');
            let mut fields = vec!["auditorUA", "auditorCheck"];
            if kind == "pqz" {
                fields.push("auditorKeyVersion");
            }
            if second_auditor(row) {
                fields.push("secondAuditorUA");
                if kind == "pqz" {
                    fields.push("secondAuditorKeyVersion");
                }
                if row.entry.contains("Transfer") {
                    fields.extend(["payId", "recordMode"]);
                }
            }
            for f in fields {
                let mut old = good.clone();
                let o = old.pointer_mut(of).unwrap().as_object_mut().unwrap();
                o.remove(f).unwrap();
                let e = Op::parse(&old, FEE).unwrap_err().to_string();
                let want = format!("BAD_PAYLOAD: args.{at}{f}: missing");
                assert_eq!(e, want, "{}", row.name);
            }
            for (flag, ok) in [(0, true), (1, true), (2, true), (3, false), (255, false)] {
                let mut j = good.clone();
                j.pointer_mut(of).unwrap()["auditorCheck"] = json!(flag);
                let r = Op::parse(&j, FEE).map(|_| ()).map_err(|e| e.to_string());
                let want = match ok {
                    true => Ok(()),
                    false => Err(format!("BAD_PAYLOAD: args.{at}auditorCheck: 0, 1 or 2")),
                };
                assert_eq!(r, want, "{}: {flag}", row.name);
            }
        }
    }

    #[test]
    fn auditor_job_shape_pqz() {
        auditor_job_shape("pqz", 7); // SAU-0072: 5 -> 7, the two payments with a second auditor
    }

    #[test]
    fn auditor_job_shape_zether() {
        auditor_job_shape("zether", 6); // SAU-0072: 4 -> 6, the two payments with a second auditor
    }

    /// SAU-0072: every row with a second auditor takes named fields alone: an unknown field (`recordMode` on the taxed entries among
    /// them, which have none), a hex string for a struct, and the field that names C taken out are each refused by name; the job as it
    /// is parses.
    #[test]
    fn a_job_with_a_second_auditor_names_its_fields() {
        let v = vectors();
        let token = Address::repeat_byte(0x70);
        let mut seen = 0;
        for row in rows().iter().filter(|r| second_auditor(r)) {
            seen += 1;
            let [kind] = row.contracts else {
                panic!("one family a row")
            };
            let good = match row.enveloped {
                true => op_of(row.name, kind, &v).unwrap(),
                false => pool_op(kind, row.entry, token),
            };
            Op::parse(&good, FEE).unwrap_or_else(|e| panic!("{kind} {}: {e:#}", row.entry));
            let refused = |at: &str, f: &dyn Fn(&mut Value)| {
                let mut j = good.clone();
                f(j.pointer_mut(at).unwrap());
                Op::parse(&j, FEE).unwrap_err().to_string()
            };
            // the struct that holds C's words: `second`, a pool row's `a`; the taxed step B takes C from its step A
            let has = |n: &str| row.fields.iter().any(|f| f.1 == n);
            let inner = ["second", "a", "b"].into_iter().find(|n| has(n));
            let inner = inner.map_or("args".into(), |n| format!("args.{n}"));
            let ptr = format!("/{}", inner.replace('.', "/"));
            for at in ["args", &inner] {
                let p = format!("/{}", at.replace('.', "/"));
                let e = refused(&p, &|o| o["thirdAuditorUA"] = json!("1"));
                let want = format!("BAD_PAYLOAD: {at}.thirdAuditorUA: unknown field");
                assert!(e.starts_with(&want), "{kind} {}: {e}", row.entry);
            }
            let moded = nested_or_fields(row, &inner).contains(&"recordMode".to_string());
            assert_eq!(moded, row.entry == "mtxConfidentialTransferSecondAuditor");
            if !moded {
                let e = refused(&ptr, &|o| o["recordMode"] = json!(0));
                let want = format!("BAD_PAYLOAD: {inner}.recordMode: unknown field");
                assert!(e.starts_with(&want), "{kind} {}: {e}", row.entry);
            }
            for (ty, n) in row.fields.iter().filter(|f| nested(&f.0).is_some()) {
                let e = refused("/args", &|o| o[n.as_str()] = json!("0x00"));
                assert!(
                    e.starts_with("HEX_ARGS_REFUSED"),
                    "{kind} {} {ty} {n}: {e}",
                    row.entry
                );
            }
            for c in ["secondAuditorUA", "secondAuditorKeyVersion"] {
                if nested_or_fields(row, &inner).contains(&c.to_string()) {
                    let e = refused(&ptr, &|o| drop(o.as_object_mut().unwrap().remove(c)));
                    assert_eq!(e, format!("BAD_PAYLOAD: {inner}.{c}: missing"), "{kind}");
                }
            }
        }
        assert_eq!(seen, 10, "the four payments and the six pool payouts");
    }

    /// The names of the fields of the struct at `at` (`args` or `args.<field>`).
    fn nested_or_fields(row: &Row, at: &str) -> Vec<String> {
        let f = match at.strip_prefix("args.") {
            Some(n) => nested(&field_type(&row.fields, n).unwrap())
                .unwrap()
                .clone(),
            None => row.fields.clone(),
        };
        f.into_iter()
            .map(|(_, n)| n)
            .chain(extras(row).iter().map(|x| x.0.to_string()))
            .collect()
    }

    /// A pool entry's op whose signed deadlines are in the future, as the SDK's.
    fn pool_op(kind: &str, entry: &str, token: Address) -> Value {
        let mut op = factory_kind_op(kind, entry, token);
        if let Some(v) = op.pointer_mut("/args/pqzVerdict/pqzVerdict/validUntil") {
            *v = json!("4000000000");
        }
        op
    }

    /// CTR-PQZ-0082 (job-api.md#pqz-proof-carry): `args.proof_hash` is taken by the entries that take a PQZ verdict and by no other;
    /// with it `args.proof` is optional, a call without it carries an empty one; a proof, or a pool entry's own verdict, of another
    /// hash is `PROOF_HASH_MISMATCH`. A job without the field is what it was, byte for byte.
    #[test]
    fn a_proof_may_be_named_by_its_hash() {
        let v = vectors();
        let token = Address::repeat_byte(0x70);
        let (mut debits, mut pool, mut others) = (0, 0, 0);
        for row in rows().iter().filter(|r| !r.entry.is_empty()) {
            let own = row.fields.iter().any(|f| f.1 == "pqzVerdict");
            let takes = own || verdict_slot(row).is_some();
            let Some(kind) = row
                .contracts
                .first()
                .filter(|k| ["pqz", "zether"].contains(k))
            else {
                continue;
            };
            let has = |n: &str| row.fields.iter().any(|f| f.1 == n);
            if !takes && !has("proof") {
                continue;
            }
            let good = match row.enveloped {
                true => op_of(row.name, kind, &v).unwrap(),
                false if row.typed => continue,
                false => pool_op(kind, row.entry, token),
            };
            let plain = Op::parse(&good, FEE).unwrap();
            assert_eq!(plain.typed.proof_hash, None, "{}", row.entry);
            let of = keccak256(hex(&good["args"]["proof"]));
            let with = |h: B256, proof: bool, verdict: B256| {
                let mut j = good.clone();
                let a = j["args"].as_object_mut().unwrap();
                a.insert("proof_hash".into(), json!(format!("{h:#x}")));
                if !proof {
                    a.remove("proof").unwrap();
                }
                if own {
                    a["pqzVerdict"]["pqzVerdict"]["proofHash"] = json!(format!("{verdict:#x}"));
                }
                Op::parse(&j, FEE).map_err(|e| e.to_string())
            };
            if !takes {
                let e = with(of, true, of).err().unwrap();
                assert!(
                    e.contains("args.proof_hash: unknown field"),
                    "{}: {e}",
                    row.entry
                );
                others += 1;
                continue;
            }
            let both = with(of, true, of).unwrap();
            assert_eq!(both.typed.proof_hash, Some(of), "{}", row.entry);
            if !own {
                assert_eq!(both.data, plain.data, "{}: the same call", row.entry);
            }
            let alone = with(of, false, of).unwrap();
            assert_eq!(alone.typed.proof_hash, Some(of), "{}", row.entry);
            let vals = call_values(row, &alone.data).unwrap();
            let sent = arg_of(row, &vals, "proof").unwrap().1;
            assert_eq!(sent, Val::Bytes(vec![]), "{}: an empty proof", row.entry);
            let other = B256::repeat_byte(0xee);
            let e = with(other, true, other).err().unwrap();
            assert!(
                e.starts_with("PROOF_HASH_MISMATCH: args.proof "),
                "{}: {e}",
                row.entry
            );
            if own {
                let e = with(of, false, other).err().unwrap();
                let want = "PROOF_HASH_MISMATCH: args.pqzVerdict ";
                assert!(e.starts_with(want), "{}: {e}", row.entry);
                // the verdict's time ends the job with its proof left out too
                let mut j = good.clone();
                let args = j["args"].as_object_mut().unwrap();
                args.insert("proof_hash".into(), json!(format!("{of:#x}")));
                args.remove("proof").unwrap();
                args["pqzVerdict"]["pqzVerdict"]["proofHash"] = json!(format!("{of:#x}"));
                args["pqzVerdict"]["pqzVerdict"]["validUntil"] = json!("3000000000");
                let until = Op::parse(&j, FEE).unwrap().valid_until;
                assert_eq!(until, 3_000_000_000, "{}", row.entry);
                pool += 1;
            } else {
                with(other, false, other).expect("no proof to compare: the token decides");
                debits += 1;
            }
        }
        assert_eq!(
            (debits, pool),
            (10, 12),
            "the debits and the pool's entries"
        );
        assert!(others > 5, "{others}");
    }

    /// pay-meta-tax T42 (spec §7.1, C2, Codex #1): `tax_job_signer_is_payer_distinct_payee`, `tax_job_outer_digest_is_job_id`: the
    /// `UAPayWithTax` row's signer is the payment's `from` (never the payee-fee fallback to `payment.to`), its job identity
    /// the outer struct (no inner lane hash); a payee fee keeps its payment's; the relay fee's router call carries the
    /// payer's `batch`, `nonce` (`relay_fee_job_batch_nonce`).
    #[test]
    fn tax_job_signer_is_payer_and_outer_digest_is_job_id() {
        let v = vectors();
        let key: Address = v["key"]["address"].as_str().unwrap().parse().unwrap();
        let m = &v["ops"]["UAPayWithTax"]["message"]["payment"];
        assert_ne!(m["from"], m["to"], "a distinct payee");
        for kind in ["token", "zether", "pqz"] {
            let p = Op::parse(&op_of("UAPayWithTax", kind, &v).unwrap(), FEE).unwrap();
            assert_eq!(
                p.typed.signer.as_ref().map(|x| x.0),
                Some(key),
                "{kind}: the payer signs"
            );
            assert_eq!(
                p.typed.lane_hash, None,
                "{kind}: the outer digest is the job's identity"
            );
            assert_eq!(
                format!("{:#x}", p.typed.struct_hash.unwrap()),
                v["ops"]["UAPayWithTax"]["structHash"].as_str().unwrap()
            );
            assert_eq!(
                p.typed.payee.map(|w| format!("{w:#x}")),
                m["to"].as_str().map(str::to_string)
            );
        }
        let rf = Op::parse(&op_of("UAPayeeFee", "token", &v).unwrap(), FEE).unwrap();
        assert!(
            rf.typed.lane_hash.is_some(),
            "a payee fee is matched by its payment's digest"
        );
        let d = &v["ops"]["UARelayFee"]["domains"]["token"];
        let c = IRelayFeeRouter::relayCall::abi_decode(&hex(&d["routerCalldata"])).unwrap();
        assert_eq!(
            (c.batch, c.nonce),
            (U256::from(7), U256::ZERO),
            "the payer's lane in the router call"
        );
    }

    /// A venue job is named JSON and encodes back to the same bytes.
    #[test]
    fn call_op_round_trips_a_plain_entry() {
        let k: Value = serde_json::from_str(
            &std::fs::read_to_string(format!(
                "{}/../smartcontracts/evm/test/vectors/dex_order_kat.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap(),
        )
        .unwrap();
        for key in [
            "settle_calldata",
            "exchange_calldata",
            "exchange_via_calldata",
            "hybrid_calldata",
            "hybrid_via_calldata",
            "exchange_batch_calldata",
        ] {
            let raw = hex(&k[key]);
            let op = call_op("dex", Address::repeat_byte(0xd0), &raw, "1800000300")
                .unwrap_or_else(|e| panic!("{key}: {e:#}"));
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{key}: {e:#}"));
            assert_eq!(p.data.to_vec(), raw, "{key}");
            assert_eq!(
                (p.to, p.valid_until, p.typed.struct_hash, p.lane),
                (Address::repeat_byte(0xd0), 1_800_000_300, None, None)
            );
        }
    }

    /// T93 (UA-7 P17, topics P45): the twelve `PqChat` rows are plain rows of kind `pqchat` alone, no envelope, no fee, no signature
    /// outside `args`; every job is named fields, its calldata decodes back to the same fields and rebuilds the same bytes; a vote's
    /// `int8` and a stored blob against the `sol!` encoder; a record, a list or `args` as hex is `HEX_ARGS_REFUSED`.
    #[test]
    fn pqchat_jobs_name_their_fields() {
        use alloy::sol_types::SolValue;
        let at = Address::repeat_byte(0xc3);
        let ours: Vec<&Row> = rows()
            .iter()
            .filter(|r| r.contracts.contains(&"pqchat"))
            .collect();
        assert_eq!(ours.len(), 19); // CTR-CHAT-0027: + the six tree writes
        for r in &ours {
            assert_eq!(
                (r.typed, r.enveloped, r.sig, r.contracts, r.sent),
                (false, false, None, &["pqchat"][..], r.selector),
                "{}",
                r.entry
            );
            let op = pqchat_op(r.entry, at);
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{}: {e:#}", r.entry));
            assert_eq!(
                (
                    p.to,
                    &p.data[..4],
                    p.typed.contract,
                    p.typed.struct_hash,
                    p.lane,
                    p.valid_until
                ),
                (at, &r.selector[..], "pqchat", None, None, 4_000_000_000),
                "{}",
                r.entry
            );
            let back = call_op("pqchat", at, &p.data, "4000000000")
                .unwrap_or_else(|e| panic!("{}: {e:#}", r.entry));
            assert_eq!(
                back["args"], op["args"],
                "{}: the calldata's named fields",
                r.entry
            );
            assert_eq!(Op::parse(&back, FEE).unwrap().data, p.data, "{}", r.entry);
        }
        alloy::sol! {
            struct PqTopicVote { bytes32 entryId; bytes32 voter; int8 value; uint64 seq; }
            struct Stored { uint8 v; bytes8 hint; bytes env; }
        }
        let h = |b: u8| format!("{:#x}", B256::repeat_byte(b));
        let sig = json!({"keyData": "0x01", "signature": "0x02", "members": []});
        let vote = |value: Value| {
            json!({"entry": "voteEntry", "contract": "pqchat", "token": format!("{at:#x}"), "validUntil": "4000000000",
            "args": {"v": {"entryId": h(0xe1), "voter": h(0xa1), "value": value, "seq": "7"}, "sig": sig}})
        };
        let auth = crate::abi::UASig {
            keyData: vec![1].into(),
            signature: vec![2].into(),
            members: vec![],
        };
        let want = |value: i8| {
            [&keccak256("voteEntry((bytes32,bytes32,int8,uint64),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))")[..4],
            &(PqTopicVote { entryId: B256::repeat_byte(0xe1), voter: B256::repeat_byte(0xa1), value, seq: 7 }, auth.clone()).abi_encode_params()[..]].concat()
        };
        for x in [-1i8, 1, -128, 127, 0] {
            assert_eq!(
                Op::parse(&vote(json!(x)), FEE).unwrap().data.to_vec(),
                want(x),
                "value {x}"
            );
        }
        for bad in [json!(128), json!(-129), json!("-1"), json!(1.5)] {
            let e = Op::parse(&vote(bad.clone()), FEE).unwrap_err().to_string();
            assert!(e.starts_with("BAD_PAYLOAD: args.v.value"), "{bad}: {e}");
        }
        let store = json!({"entry": "storeMessage", "contract": "pqchat", "token": format!("{at:#x}"), "validUntil": "4000000000",
            "args": {"v": 1, "hint": "0x0102030405060708", "env": "0xabcdef"}});
        let blob = Stored {
            v: 1,
            hint: alloy::primitives::FixedBytes::<8>([1, 2, 3, 4, 5, 6, 7, 8]),
            env: Bytes::from(vec![0xab, 0xcd, 0xef]),
        };
        assert_eq!(
            Op::parse(&store, FEE).unwrap().data.to_vec(),
            [
                &keccak256("storeMessage(uint8,bytes8,bytes)")[..4],
                &blob.abi_encode_params()[..]
            ]
            .concat()
        );
        // the old hex forms, one change from a control that parses each
        let refused = |entry: &str, f: &dyn Fn(&mut Value)| {
            let mut o = pqchat_op(entry, at);
            Op::parse(&o, FEE).unwrap_or_else(|e| panic!("{entry}: the control: {e:#}"));
            f(&mut o);
            Op::parse(&o, FEE).unwrap_err().to_string()
        };
        let blob = json!(format!("0x{}", "00".repeat(256)));
        for (entry, path) in [
            ("voteEntry", "args"),
            ("voteEntry", "v"),
            ("voteEntry", "sig"),
            ("createSession", "s"),
            ("createSession", "wraps"),
            ("rekey", "e"),
            ("addWraps", "wraps"),
            ("postMessage", "m"),
            ("postEntry", "e"),
            ("commit", "c"),
            ("treeRemove", "r"),
            ("addPath", "cts"),
        ] {
            let e = refused(entry, &|o| {
                if path == "args" {
                    o["args"] = blob.clone()
                } else {
                    o["args"][path] = blob.clone()
                }
            });
            assert!(e.starts_with("HEX_ARGS_REFUSED"), "{entry} {path}: {e}");
        }
        assert!(
            refused("postMessage", &|o| o["args"]["data"] = blob.clone())
                .starts_with("HEX_DATA_REFUSED")
        );
        assert!(
            refused("postMessage", &|o| o["call"] = blob.clone()).starts_with("HEX_DATA_REFUSED")
        );
        // no fee form, no envelope, the signature named in `args` only
        assert!(refused("postMessage", &|o| o["args"]["fee"] = json!("1"))
            .starts_with("BAD_PAYLOAD: args.fee: unknown field"));
        assert!(
            refused("postMessage", &|o| o["envelope"] = json!({})).contains("takes no envelope")
        );
        assert!(
            refused("postMessage", &|o| o["auth"] = o["args"]["sig"].clone())
                .contains("takes its signature in args")
        );
    }

    /// The `PqChat` records' type strings and typehashes against `smartcontracts/vectors/pqchat/` (written by clientkeys), and a
    /// literal pin of the two that name the home instance (owner 2026-11-10: `homeChatContract`), so a regenerated vector cannot
    /// move one unnoticed.
    #[test]
    fn pqchat_typehashes_are_the_vectors() {
        let th = |name: &str| {
            type_string(
                name,
                nested(name).unwrap_or_else(|| panic!("{name}: no node struct")),
            )
        };
        let mut n = 0;
        for f in [
            include_str!("../../smartcontracts/vectors/pqchat/records.json"),
            include_str!("../../smartcontracts/vectors/pqchat/topics.json"),
        ] {
            let v: Value = serde_json::from_str(f).unwrap();
            for (name, t) in v["typehashes"].as_object().unwrap() {
                let s = th(name);
                assert_eq!(
                    (s.as_str(), format!("{:#x}", keccak256(&s))),
                    (
                        t["type"].as_str().unwrap(),
                        t["hash"].as_str().unwrap().into()
                    ),
                    "{name}"
                );
                n += 1;
            }
        }
        assert_eq!(n, 14);
        assert_eq!(
            format!("{:#x}", keccak256(th("PqChatSession"))),
            // the path-less delta (C41, C43: `pathRefreshBound`, `confirmTag`): 0x7e832d4c…62d911 -> 0xb7d1fba0…298dfa;
            // ARCH-POS-0033 (`uint16 treeLeaves`): -> 0x1b94b054…3d5651
            "0x1b94b05479bea9f4f136288bde1b7da8db85ed5c03beebad36ea62c03a3d5651"
        );
        assert_eq!(
            format!("{:#x}", keccak256(th("PqTopic"))),
            "0x66954727fc72dc7660d7951b1a698a5f2fe331ec190195d0b0908f659510828e"
        ); // 3r: `admin`
    }

    /// The tree vectors' numbers as decimal strings (the node's form for a `uint64`).
    fn strings(v: &Value) -> Value {
        match v {
            Value::Number(n) => json!(n.to_string()),
            Value::Array(a) => Value::Array(a.iter().map(strings).collect()),
            Value::Object(o) => {
                Value::Object(o.iter().map(|(k, x)| (k.clone(), strings(x))).collect())
            }
            x => x.clone(),
        }
    }

    /// The six tree jobs built from `tree.json`'s rows: the signed commit with its list and a first ciphertext, each piece
    /// entry on the commit's epoch, the leave and the removal records; `sig` a placeholder (the contract checks it).
    fn tree_jobs() -> Vec<(&'static str, Value)> {
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/pqchat/tree.json"
        ))
        .unwrap();
        let d = &v["digests"];
        let rec = |s: &str| {
            strings(
                &d["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["struct"] == s)
                    .unwrap()["record"],
            )
        };
        let (list, ct, eid) = (rec("PathList"), rec("PathCt"), d["epochId"].clone());
        // ARCH-POS-0033: the addD list is one page; its hash is the `PathList` row's struct hash
        let page_hash = d["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["struct"] == "PathList")
            .unwrap()["structHash"]
            .clone();
        let key = v["keys"][0]["kemPk"].clone();
        let sig = json!({"keyData": "0x01", "signature": "0x02", "members": []});
        let job = |entry: &str, args: Value| {
            json!({"entry": entry, "contract": "pqchat", "token": format!("{:#x}", Address::repeat_byte(0xc3)),
                "validUntil": "4000000000", "args": args})
        };
        vec![
            (
                "commit",
                job(
                    "commit",
                    json!({"c": rec("PqChatCommit"), "ctTargets": list["ctTargets"], "ctHashes": list["ctHashes"],
                "nodeKeys": [key, key], "cts": [ct], "wraps": [], "sig": sig}),
                ),
            ),
            (
                "addPathList",
                job(
                    "addPathList",
                    json!({"epochId": eid, "page": "0", "pageHashes": [page_hash], "ctTargets": list["ctTargets"],
                        "ctHashes": list["ctHashes"]}),
                ),
            ),
            (
                "addPathKeys",
                job("addPathKeys", json!({"epochId": eid, "nodeKeys": [key]})),
            ),
            (
                "addPath",
                job(
                    "addPath",
                    json!({"epochId": eid, "firstCt": "2", "cts": [ct]}),
                ),
            ),
            (
                "treeLeave",
                job(
                    "treeLeave",
                    json!({"l": rec("PqChatTreeLeave"), "sig": sig}),
                ),
            ),
            (
                "treeRemove",
                job(
                    "treeRemove",
                    json!({"r": rec("PqChatTreeRemove"), "sig": sig}),
                ),
            ),
        ]
    }

    /// CTR-CHAT-0027 (plan 2026-11-23-pqchat-treekem T4): the tree rows against `smartcontracts/vectors/pqchat/tree.json`
    /// (clientkeys): each node struct's type string and typehash, each signed record's and piece's struct hash (the commit's
    /// `ctListHash` is the list's); a job of each of the six entries from the vector rows is the calldata of `IPqChat`'s entry
    /// (the `sol!` declaration below, its selector forge's), decoding back to the same named fields.
    #[test]
    fn pqchat_tree_rows_are_the_vectors() {
        use alloy::sol_types::SolCall;
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/pqchat/tree.json"
        ))
        .unwrap();
        let mut n = 0;
        for (name, t) in v["typehashes"].as_object().unwrap() {
            let Some(f) = nested(name) else {
                assert!(
                    matches!(name.as_str(), "TreeGenesis" | "TreeLeaf" | "TreeParent"),
                    "{name}: hashed, never sent"
                );
                continue;
            };
            let s = type_string(name, f);
            assert_eq!(
                (s.as_str(), format!("{:#x}", keccak256(&s))),
                (
                    t["type"].as_str().unwrap(),
                    t["hash"].as_str().unwrap().into()
                ),
                "{name}"
            );
            n += 1;
        }
        assert_eq!(n, 7);
        let d = &v["digests"];
        for r in d["records"].as_array().unwrap() {
            let s = r["struct"].as_str().unwrap();
            let val = parse(s, &strings(&r["record"]), s).unwrap();
            assert_eq!(
                format!("{:#x}", struct_hash_of(s, &val).unwrap()),
                r["structHash"].as_str().unwrap(),
                "{s}"
            );
            // ARCH-POS-0033: the row is one page (the addD list, under 128 entries); the commit's `ctListHash` is keccak of
            // its one page hash (was the row's struct hash itself)
            if s == "PathList" {
                let page: B256 = r["structHash"].as_str().unwrap().parse().unwrap();
                assert_eq!(
                    json!(format!("{:#x}", keccak256(page))),
                    d["records"][0]["record"]["ctListHash"],
                    "the commit's ctListHash"
                );
            }
        }
        alloy::sol! {
            struct TreeAdd { uint32 leaf; bytes32 ua; uint64 keyId; bytes32 via; bytes32 kemHash; }
            struct TreeRemove { uint32 leaf; bytes32 ua; uint64 keyId; }
            struct PqChatCommit { bytes32 sessionId; bytes32 author; uint64 nonce; uint64 epoch; bytes32 parentEpochId; bytes32 treeId;
                bytes32 parentTreeHash; uint32 leaf; uint64 keyId; uint32 leaves; bytes32[] admins; TreeRemove[] removes; TreeAdd[] adds;
                bytes32[] wrapHashes; bytes32[] nodeKeyHashes; uint32 ctCount; bytes32 ctListHash; bytes32 treeHash; bytes sealedInfo;
                bool pathless; bytes32 confirmTag; }
            struct PathCt { bytes mlkemCt; bytes32 x25519Eph; bytes sealedSecret; }
            struct Wrap { bytes32 member; uint64 keyId; bytes mlkemCt; bytes32 x25519Eph; bytes sealedKey; }
            struct PqChatTreeLeave { bytes32 sessionId; bytes32 treeId; bytes32 epochId; bytes32 member; uint64 nonce; }
            struct PqChatTreeRemove { bytes32 sessionId; bytes32 treeId; bytes32 epochId; uint64 nextEpoch; bytes32[] members; bytes32 admin;
                uint64 nonce; }
            struct InnerSig { uint16 index; bytes sig; }
            struct MemberSig { uint16 index; InnerSig[] members; bytes sig; }
            struct UASig { bytes keyData; bytes signature; MemberSig[] members; }
            function commit(PqChatCommit c, uint32[] ctTargets, bytes32[] ctHashes, bytes[] nodeKeys, PathCt[] cts, Wrap[] wraps,
                UASig sig) external;
            function addPathList(bytes32 epochId, uint32 page, bytes32[] pageHashes, uint32[] ctTargets, bytes32[] ctHashes)
                external;
            function addPathKeys(bytes32 epochId, bytes[] nodeKeys) external;
            function addPath(bytes32 epochId, uint32 firstCt, PathCt[] cts) external;
            function treeLeave(PqChatTreeLeave l, UASig sig) external;
            function treeRemove(PqChatTreeRemove r, UASig sig) external;
        }
        fn same<C: SolCall>(data: &[u8]) -> (String, bool) {
            let c = C::abi_decode(data).unwrap_or_else(|e| panic!("{}: {e}", C::SIGNATURE));
            (alloy::hex::encode(&data[..4]), c.abi_encode() == data)
        }
        let at = Address::repeat_byte(0xc3);
        for (entry, job) in tree_jobs() {
            let p = Op::parse(&job, FEE).unwrap_or_else(|e| panic!("{entry}: {e:#}"));
            let (sel, round) = match entry {
                "commit" => same::<commitCall>(&p.data),
                "addPathList" => same::<addPathListCall>(&p.data),
                "addPathKeys" => same::<addPathKeysCall>(&p.data),
                "addPath" => same::<addPathCall>(&p.data),
                "treeLeave" => same::<treeLeaveCall>(&p.data),
                _ => same::<treeRemoveCall>(&p.data),
            };
            let forge = match entry {
                // the path-less delta (C42, C43): 9575f9cb -> 1af1cd19 (`bool pathless`, `bytes32 confirmTag`)
                "commit" => "1af1cd19",
                // ARCH-POS-0033 (a page of the list): 0b9b356b -> af91bfb2
                "addPathList" => "af91bfb2",
                "addPathKeys" => "de142cf8",
                "addPath" => "44889230",
                "treeLeave" => "12a4e9ac",
                _ => "eb3f5236",
            };
            assert_eq!(
                (sel.as_str(), round),
                (forge, true),
                "{entry}: IPqChat's calldata"
            );
            let back = call_op("pqchat", at, &p.data, "4000000000").unwrap();
            assert_eq!(
                strings(&back["args"]),
                job["args"],
                "{entry}: the calldata's named fields"
            );
        }
        let c = commitCall::abi_decode(&Op::parse(&tree_jobs()[0].1, FEE).unwrap().data).unwrap();
        // fable-B-3 of the path-less review: the node's own copy (abi.rs, what `commitOf` decodes) is this struct
        for (entry, job) in tree_jobs().iter().filter(|x| x.0 == "commit") {
            use alloy::sol_types::SolValue;
            let c = commitCall::abi_decode(&Op::parse(job, FEE).unwrap().data)
                .unwrap()
                .c;
            let mine = <crate::abi::PqChatCommit as SolValue>::abi_decode(&c.abi_encode())
                .unwrap_or_else(|e| panic!("{entry}: abi.rs's PqChatCommit: {e}"));
            assert_eq!(
                mine.abi_encode(),
                c.abi_encode(),
                "abi.rs's PqChatCommit is IPqChat's"
            );
        }
        let rec = &d["records"][0]["record"];
        assert_eq!(
            (
                format!("{:#x}", c.c.ctListHash),
                c.ctTargets,
                alloy::hex::encode_prefixed(&c.c.sealedInfo)
            ),
            (
                rec["ctListHash"].as_str().unwrap().into(),
                vec![0, 4, 6],
                rec["sealedInfo"].as_str().unwrap().into()
            )
        );
    }

    /// A-5 of the Fable fix check (2026-11-26; the contracts' A-15, as C40): an empty `addWraps` / `addVaultWraps` is refused by
    /// name, as both contracts refuse it first (`PqChatShape`, `PqVaultShape`); the sample with its wraps parses.
    #[test]
    fn empty_wraps_refused() {
        let at = Address::repeat_byte(0xc3);
        for o in [
            testkit::pqchat_op("addWraps", at),
            testkit::pqvault_op("addVaultWraps", at),
        ] {
            let entry = o["entry"].clone();
            assert_ne!(
                o["args"]["wraps"],
                json!([]),
                "{entry}: the control has wraps"
            );
            Op::parse(&o, FEE).unwrap_or_else(|e| panic!("{entry}: the control: {e:#}"));
            let mut no = o.clone();
            no["args"]["wraps"] = json!([]);
            let e = Op::parse(&no, FEE).unwrap_err().to_string();
            assert!(
                e.starts_with("BAD_PAYLOAD: args.wraps: 1 or more"),
                "{entry}: {e}"
            );
        }
    }

    /// CTR-CHAT-0027 (spec §2 C10, C14, C21, C24, §13; plan T4, codex-20): each tree bound refused one over by name, beside its
    /// twin at the bound that parses; a list's cap is read before any element (`TREE_LISTS`); a depth bomb stops at the type's
    /// depth; a record or a list as hex is `HEX_ARGS_REFUSED`.
    #[test]
    fn pqchat_tree_bounds_are_the_contract() {
        let mut jobs: HashMap<&str, Value> = tree_jobs().into_iter().collect();
        // D-4: a tree session's record (tree.json's digest session, groupMode 1)
        let mut cs = jobs["treeLeave"].clone();
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/pqchat/tree.json"
        ))
        .unwrap();
        cs["entry"] = json!("createSession");
        cs["args"] = json!({"s": strings(&v["digests"]["session"]), "wraps": [], "sig": cs["args"]["sig"].clone()});
        jobs.insert("createSession", cs);
        let run = |entry: &str, f: &dyn Fn(&mut Value)| {
            let mut o = jobs[entry].clone();
            f(&mut o["args"]);
            Op::parse(&o, FEE).map(|_| ()).map_err(|e| e.to_string())
        };
        let pair = |entry: &str, ok: &dyn Fn(&mut Value), no: &dyn Fn(&mut Value), why: &str| {
            run(entry, ok).unwrap_or_else(|e| panic!("{entry} {why}: the twin at the bound: {e}"));
            let e = run(entry, no).expect_err(why);
            assert!(
                e.starts_with("BAD_PAYLOAD: args") && e.contains(why),
                "{entry} {why}: {e}"
            );
        };
        let h = |i: usize| json!(format!("{:#x}", B256::from(U256::from(i + 1))));
        let hs = |n: usize| Value::Array((0..n).map(h).collect());
        let b = |n: usize| json!(format!("0x{}", "ab".repeat(n)));
        let key = jobs["addPathKeys"]["args"]["nodeKeys"][0].clone();
        let ct = jobs["addPath"]["args"]["cts"][0].clone();
        let keys = |n: usize| Value::Array(vec![key.clone(); n]);
        let cts = |n: usize| Value::Array(vec![ct.clone(); n]);
        let rm = |n: usize| {
            Value::Array(
                (0..n)
                    .map(|i| json!({"leaf": i, "ua": h(i), "keyId": "1"}))
                    .collect(),
            )
        };
        let add = |n: usize| {
            Value::Array((0..n).map(|i| json!({"leaf": i, "ua": h(i), "keyId": "1", "via": h(0), "kemHash": h(i)})).collect())
        };
        let wrap = json!({"member": h(0), "keyId": "1", "mlkemCt": b(1568), "x25519Eph": h(1), "sealedKey": b(48)});
        // a commit at leaves 512 (depth 9): `n_ct` ciphertexts in the list, `n_keys` node keys
        let big = |a: &mut Value, leaves: usize, n_ct: usize, n_keys: usize| {
            a["c"]["leaves"] = json!(leaves);
            a["c"]["ctCount"] = json!(n_ct);
            a["c"]["nodeKeyHashes"] = hs(n_keys);
            a["nodeKeys"] = keys(n_keys);
            a["ctTargets"] = Value::Array((0..n_ct).map(|i| json!(i)).collect());
            a["ctHashes"] = hs(n_ct);
        };
        let no_adds = |a: &mut Value| {
            a["c"]["adds"] = json!([]);
            a["c"]["wrapHashes"] = json!([]);
        };
        // commit: the record (C10, C24)
        pair(
            "commit",
            &|a| a["c"]["admins"] = hs(32),
            &|a| a["c"]["admins"] = hs(33),
            "c.admins: more than 32",
        );
        pair(
            "commit",
            &|a| a["c"]["removes"] = rm(19),
            &|a| a["c"]["removes"] = rm(20),
            "c: removes plus adds above 20",
        );
        pair(
            "commit",
            &|a| {
                no_adds(a);
                a["c"]["removes"] = rm(20)
            },
            &|a| {
                no_adds(a);
                a["c"]["removes"] = rm(21)
            },
            "c.removes: more than 20",
        );
        pair(
            "commit",
            &|a| {
                a["c"]["adds"] = add(20);
                a["c"]["wrapHashes"] = hs(20)
            },
            &|a| {
                a["c"]["adds"] = add(21);
                a["c"]["wrapHashes"] = hs(21)
            },
            "c.adds: more than 20",
        );
        pair(
            "commit",
            &|a| a["c"]["wrapHashes"] = hs(1),
            &|a| a["c"]["wrapHashes"] = hs(2),
            "c.wrapHashes: one per add",
        );
        pair(
            "commit",
            &|a| big(a, 1024, 1023, 10),
            &|a| big(a, 1025, 1023, 10),
            "c.leaves: above 1024",
        );
        pair(
            "commit",
            &|a| big(a, 1024, 1023, 10),
            &|a| big(a, 1024, 1023, 11),
            "c.nodeKeyHashes: more than 10",
        );
        pair(
            "commit",
            &|a| big(a, 1024, 1023, 10),
            &|a| big(a, 1024, 1024, 10),
            "ctTargets: more than 1023",
        );
        let depth = "c: ctCount below leaves, at most depth(leaves) nodeKeyHashes";
        pair("commit", &|a| big(a, 4, 3, 2), &|a| big(a, 4, 3, 3), depth);
        pair("commit", &|a| big(a, 4, 3, 2), &|a| big(a, 4, 4, 2), depth);
        pair("commit", &|a| big(a, 4, 1, 1), &|a| big(a, 4, 0, 1), depth);
        pair(
            "commit",
            &|a| a["c"]["sealedInfo"] = b(4124),
            &|a| a["c"]["sealedInfo"] = b(4125),
            "c.sealedInfo: 1 to 4124",
        );
        pair(
            "commit",
            &|a| a["c"]["sealedInfo"] = b(1),
            &|a| a["c"]["sealedInfo"] = b(0),
            "c.sealedInfo: 1 to 4124",
        );
        // commit: the pieces it carries (C14, §8: each whole or absent, a first chunk)
        let list = "ctTargets: absent, or ctCount entries";
        pair(
            "commit",
            &|a| a["ctHashes"] = hs(3),
            &|a| a["ctHashes"] = hs(2),
            list,
        );
        pair(
            "commit",
            &|a| {
                a["ctTargets"] = json!([]);
                a["ctHashes"] = json!([]);
                a["cts"] = json!([])
            },
            &|a| {
                a["ctTargets"] = json!([0, 4]);
                a["ctHashes"] = hs(2);
                a["cts"] = json!([])
            },
            list,
        );
        let nk = "nodeKeys: absent, or one per nodeKeyHashes of 1601 bytes";
        pair(
            "commit",
            &|a| a["nodeKeys"] = json!([]),
            &|a| a["nodeKeys"] = keys(1),
            nk,
        );
        pair(
            "commit",
            &|a| a["nodeKeys"] = keys(2),
            &|a| a["nodeKeys"][1] = b(1600),
            nk,
        );
        let c = "cts: at most ctCount, only with the list";
        pair("commit", &|a| a["cts"] = cts(3), &|a| a["cts"] = cts(4), c);
        pair(
            "commit",
            &|a| {
                a["ctTargets"] = json!([]);
                a["ctHashes"] = json!([]);
                a["cts"] = json!([])
            },
            &|a| {
                a["ctTargets"] = json!([]);
                a["ctHashes"] = json!([]);
                a["cts"] = cts(1)
            },
            c,
        );
        pair(
            "commit",
            &|a| a["cts"][0]["mlkemCt"] = b(1568),
            &|a| a["cts"][0]["mlkemCt"] = b(1567),
            c,
        );
        pair(
            "commit",
            &|a| a["cts"][0]["sealedSecret"] = b(48),
            &|a| a["cts"][0]["sealedSecret"] = b(49),
            c,
        );
        pair(
            "commit",
            &|a| a["wraps"] = json!([wrap.clone()]),
            &|a| a["wraps"] = json!([wrap.clone(), wrap.clone()]),
            "wraps: at most one per add",
        );
        // the pieces' own entries
        let pl = |a: &mut Value, n: usize, m: usize| {
            a["ctTargets"] = Value::Array((0..n).map(|i| json!(i)).collect());
            a["ctHashes"] = hs(m);
        };
        // ARCH-POS-0033: one page of at most 128 entries, at most ceil(1023 / 128) = 8 page hashes, `page` one of them, a page
        // before the last full
        pair(
            "addPathList",
            &|a| pl(a, 128, 128),
            &|a| pl(a, 129, 129),
            "ctTargets: more than 128",
        );
        pair(
            "addPathList",
            &|a| pl(a, 128, 128),
            &|a| pl(a, 128, 129),
            "ctHashes: more than 128",
        );
        pair(
            "addPathList",
            &|a| pl(a, 1, 1),
            &|a| pl(a, 0, 0),
            "ctTargets: 1 to 128, one ctHashes each",
        );
        pair(
            "addPathList",
            &|a| pl(a, 2, 2),
            &|a| pl(a, 2, 1),
            "ctTargets: 1 to 128, one ctHashes each",
        );
        let pages = |a: &mut Value, page: usize, n: usize| {
            a["page"] = json!(page.to_string());
            a["pageHashes"] = hs(n);
        };
        pair(
            "addPathList",
            &|a| {
                pages(a, 7, 8);
                pl(a, 1, 1)
            },
            &|a| {
                pages(a, 8, 9);
                pl(a, 1, 1)
            },
            "pageHashes: more than 8",
        );
        let pos = "page: one of pageHashes, a page before the last of 128 entries";
        pair("addPathList", &|a| pages(a, 0, 1), &|a| pages(a, 1, 1), pos);
        pair(
            "addPathList",
            &|a| pages(a, 0, 1),
            &|a| a["pageHashes"] = json!([]),
            pos,
        );
        pair(
            "addPathList",
            &|a| {
                pages(a, 0, 2);
                pl(a, 128, 128)
            },
            &|a| {
                pages(a, 0, 2);
                pl(a, 127, 127)
            },
            pos,
        );
        pair(
            "addPathKeys",
            &|a| a["nodeKeys"] = keys(10),
            &|a| a["nodeKeys"] = keys(11),
            "nodeKeys: more than 10",
        );
        let pk = "nodeKeys: 1 or more, each of 1601 bytes";
        pair(
            "addPathKeys",
            &|a| a["nodeKeys"] = keys(1),
            &|a| a["nodeKeys"] = json!([]),
            pk,
        );
        pair(
            "addPathKeys",
            &|a| a["nodeKeys"] = keys(1),
            &|a| a["nodeKeys"][0] = b(1602),
            pk,
        );
        let ap = "cts: firstCt plus the count at most 1023";
        pair(
            "addPath",
            &|a| a["firstCt"] = json!(1022),
            &|a| a["firstCt"] = json!(1023),
            ap,
        );
        pair(
            "addPath",
            &|a| {
                a["firstCt"] = json!(0);
                a["cts"] = cts(1023)
            },
            &|a| {
                a["firstCt"] = json!(0);
                a["cts"] = cts(1024)
            },
            "cts: more than 1023",
        );
        pair(
            "addPath",
            &|a| a["cts"][0]["sealedSecret"] = b(48),
            &|a| a["cts"][0]["sealedSecret"] = b(47),
            ap,
        );
        // D-7 (C40): an empty addPath
        pair(
            "addPath",
            &|a| a["cts"] = cts(1),
            &|a| a["cts"] = json!([]),
            "cts: 1 or more",
        );
        // D-4 (C10, C24 at creation): a tree session's record; the same lists in mode 0 parse (no tree bound there)
        let members = |n: usize| {
            Value::Array(
                (0..n)
                    .map(|i| json!({"ua": h(i), "keyId": "1", "via": h(0)}))
                    .collect(),
            )
        };
        // ARCH-POS-0033: a session of 512 (the size per session, `treeLeaves`)
        let leaves = 512;
        let tree = |a: &mut Value| {
            a["s"]["groupMode"] = json!(1);
            a["s"]["treeLeaves"] = json!(512)
        };
        // mode 0 with the path-less fields at 0 (C41, C43), the sample's counter values refused there
        let flat = |a: &mut Value| {
            a["s"]["groupMode"] = json!(0);
            a["s"]["pathRefreshBound"] = json!("0");
            a["s"]["confirmTag"] = json!(format!("0x{}", "00".repeat(32)));
            a["s"]["treeLeaves"] = json!(0)
        };
        pair(
            "createSession",
            &|a| {
                tree(a);
                a["s"]["members"] = members(leaves);
                a["s"]["wrapHashes"] = hs(leaves)
            },
            &|a| {
                tree(a);
                a["s"]["members"] = members(leaves + 1);
                a["s"]["wrapHashes"] = hs(leaves + 1)
            },
            "s.members: above treeLeaves in a tree session",
        );
        pair(
            "createSession",
            &|a| {
                tree(a);
                a["s"]["admins"] = hs(32)
            },
            &|a| {
                tree(a);
                a["s"]["admins"] = hs(33)
            },
            "s.admins: above 32 in a tree session",
        );
        pair(
            "createSession",
            &|a| {
                tree(a);
                a["s"]["sealedInfo"] = b(4124)
            },
            &|a| {
                tree(a);
                a["s"]["sealedInfo"] = b(4125)
            },
            "s.sealedInfo: above 4124 bytes in a tree session",
        );
        let over_members = |a: &mut Value| {
            a["s"]["members"] = members(leaves + 1);
            a["s"]["wrapHashes"] = hs(leaves + 1)
        };
        let over_admins = |a: &mut Value| a["s"]["admins"] = hs(33);
        let over_info = |a: &mut Value| a["s"]["sealedInfo"] = b(4125);
        let over: [&dyn Fn(&mut Value); 3] = [&over_members, &over_admins, &over_info];
        for f in over {
            run("createSession", &|a| {
                flat(a);
                f(a)
            })
            .expect("mode 0: no tree bound");
        }
        // the path-less delta §3.1 (C41, C43): in mode 0 the bound and the tag 0; in mode 1 the bound at most 510
        let zero = json!(format!("0x{}", "00".repeat(32)));
        let flat0 = |a: &mut Value| {
            flat(a);
            a["s"]["pathRefreshBound"] = json!("0");
            a["s"]["confirmTag"] = zero.clone()
        };
        pair(
            "createSession",
            &flat0,
            &|a| {
                flat0(a);
                a["s"]["pathRefreshBound"] = json!("1")
            },
            "s: pathRefreshBound, confirmTag and treeLeaves 0 in mode 0",
        );
        pair(
            "createSession",
            &flat0,
            &|a| {
                flat0(a);
                a["s"]["confirmTag"] = h(4)
            },
            "s: pathRefreshBound, confirmTag and treeLeaves 0 in mode 0",
        );
        pair(
            "createSession",
            &|a| {
                tree(a);
                a["s"]["pathRefreshBound"] = json!("510")
            },
            &|a| {
                tree(a);
                a["s"]["pathRefreshBound"] = json!("511")
            },
            "s.pathRefreshBound: above treeLeaves - 2 in a tree session",
        );
        // ARCH-POS-0033 (owner 2026-11-30): the size 512 or 1,024 in the tree modes 1 and 2, 0 in mode 0; the bound at most the
        // size - 2; a mode-2 session as mode 1's
        let size = |n: u64| {
            move |a: &mut Value| {
                tree(a);
                a["s"]["treeLeaves"] = json!(n)
            }
        };
        pair(
            "createSession",
            &size(1024),
            &size(600),
            "s.treeLeaves: 512 or 1024 in a tree session",
        );
        pair(
            "createSession",
            &size(512),
            &size(0),
            "s.treeLeaves: 512 or 1024 in a tree session",
        );
        pair(
            "createSession",
            &flat0,
            &|a| {
                flat0(a);
                a["s"]["treeLeaves"] = json!(512)
            },
            "s: pathRefreshBound, confirmTag and treeLeaves 0 in mode 0",
        );
        pair(
            "createSession",
            &|a| {
                size(1024)(a);
                a["s"]["pathRefreshBound"] = json!("1022")
            },
            &|a| {
                size(1024)(a);
                a["s"]["pathRefreshBound"] = json!("1023")
            },
            "s.pathRefreshBound: above treeLeaves - 2 in a tree session",
        );
        pair(
            "createSession",
            &|a| {
                tree(a);
                a["s"]["groupMode"] = json!(2);
                a["s"]["admins"] = hs(32)
            },
            &|a| {
                tree(a);
                a["s"]["groupMode"] = json!(2);
                a["s"]["admins"] = hs(33)
            },
            "s.admins: above 32 in a tree session",
        );
        // the stateless part of the delta §5.1 items 2, 3 (C42, R19): a path-less commit of Adds only, no path, no Remove
        let pathless = |a: &mut Value| {
            a["c"]["pathless"] = json!(true);
            a["c"]["removes"] = json!([]);
            a["c"]["adds"] = add(1);
            a["c"]["wrapHashes"] = hs(1);
            a["c"]["nodeKeyHashes"] = json!([]);
            a["c"]["ctCount"] = json!("0");
            for k in ["ctTargets", "ctHashes", "nodeKeys", "cts", "wraps"] {
                a[k] = json!([]);
            }
        };
        pair(
            "commit",
            &pathless,
            &|a| {
                pathless(a);
                a["c"]["removes"] = rm(1)
            },
            "c.pathless: Adds only",
        );
        pair(
            "commit",
            &pathless,
            &|a| {
                pathless(a);
                a["c"]["adds"] = json!([]);
                a["c"]["wrapHashes"] = json!([])
            },
            "c.pathless: Adds only",
        );
        // a job on the old shape (no `pathRefreshBound`, no `pathless`): refused by the field's name (an operators' note)
        for (entry, rec, field) in [
            ("createSession", "s", "pathRefreshBound"),
            ("commit", "c", "pathless"),
        ] {
            let e = run(entry, &|a| {
                a[rec].as_object_mut().map(|o| o.remove(field));
            })
            .unwrap_err();
            assert!(e.contains(field), "{entry}: {e}");
        }
        // a node key or ciphertexts on a path-less record: refused by the path's shape (none exactly when no ciphertext)
        let shapes: [&dyn Fn(&mut Value); 2] = [
            &|a: &mut Value| a["c"]["nodeKeyHashes"] = hs(1),
            &|a: &mut Value| a["c"]["ctCount"] = json!("1"),
        ];
        for f in shapes {
            let e = run("commit", &|a| {
                pathless(a);
                f(a)
            })
            .unwrap_err();
            assert!(e.starts_with("BAD_PAYLOAD: args.c"), "{e}");
        }
        // a whole path on a path-less record (node keys and ciphertexts together, so the shape rule above passes it): refused
        // by the path-less rule alone; the control, the same record as a path commit, parses
        let with_path = |a: &mut Value| {
            pathless(a);
            big(a, 512, 1, 1)
        };
        pair(
            "commit",
            &|a| {
                with_path(a);
                a["c"]["pathless"] = json!(false)
            },
            &with_path,
            "c.pathless: Adds only",
        );
        // treeRemove (C21: at most 20 leafy UAs and 32 admins)
        pair(
            "treeRemove",
            &|a| a["r"]["members"] = hs(52),
            &|a| a["r"]["members"] = hs(53),
            "r.members: more than 52",
        );
        pair(
            "treeRemove",
            &|a| a["r"]["members"] = hs(1),
            &|a| a["r"]["members"] = json!([]),
            "r.members: 1 or more",
        );
        // a list's cap before its elements: 33 admins that are not even words
        let e = run("commit", &|a| {
            a["c"]["admins"] = Value::Array(vec![json!({}); 33])
        })
        .unwrap_err();
        assert_eq!(
            e, "BAD_PAYLOAD: args.c.admins: more than 32 (PqChat's tree bound)",
            "before any element is read"
        );
        // a depth bomb: the parse recurses over the type, never the JSON
        let mut deep = json!([]);
        for _ in 0..100_000 {
            deep = Value::Array(vec![deep]);
        }
        let mut c = strings(&jobs["commit"]["args"]["c"]);
        c["adds"] = deep;
        let e = parse("PqChatCommit", &c, "c").unwrap_err().to_string();
        assert_eq!(
            e, "BAD_PAYLOAD: c.adds[0]: not an object",
            "a hostile depth stops at the type's"
        );
        std::mem::forget(c); // serde_json's drop recurses over the 100,000 levels
                             // the old hex forms, beside the control
        let blob = json!(format!("0x{}", "00".repeat(256)));
        for (entry, path) in [
            ("commit", "c"),
            ("commit", "ctTargets"),
            ("commit", "nodeKeys"),
            ("commit", "cts"),
            ("addPathList", "ctHashes"),
            ("addPathList", "pageHashes"),
            ("addPathKeys", "nodeKeys"),
            ("addPath", "cts"),
            ("treeLeave", "l"),
            ("treeRemove", "r"),
        ] {
            run(entry, &|_| ()).unwrap();
            let e = run(entry, &|a| a[path] = blob.clone()).unwrap_err();
            assert!(e.starts_with("HEX_ARGS_REFUSED"), "{entry} {path}: {e}");
        }
    }
    /// PqVault plan V8 (CTR-PQV-0011): the eight `PqVault` rows are plain rows of kind `pqvault` alone, no envelope, no fee, no
    /// signature outside `args`; every job is named fields, its calldata decodes back to the same fields and rebuilds the same
    /// bytes; a record, a list or `args` as hex is `HEX_ARGS_REFUSED`, each beside the control that parses.
    #[test]
    fn pqvault_jobs_name_their_fields() {
        let at = Address::repeat_byte(0xc4);
        let ours: Vec<&Row> = rows()
            .iter()
            .filter(|r| r.contracts.contains(&"pqvault"))
            .collect();
        assert_eq!(ours.len(), 8);
        for r in &ours {
            assert_eq!(
                (r.typed, r.enveloped, r.sig, r.contracts, r.sent),
                (false, false, None, &["pqvault"][..], r.selector),
                "{}",
                r.entry
            );
            let op = pqvault_op(r.entry, at);
            let p = Op::parse(&op, FEE).unwrap_or_else(|e| panic!("{}: {e:#}", r.entry));
            assert_eq!(
                (
                    p.to,
                    &p.data[..4],
                    p.typed.contract,
                    p.typed.struct_hash,
                    p.lane,
                    p.valid_until
                ),
                (at, &r.selector[..], "pqvault", None, None, 4_000_000_000),
                "{}",
                r.entry
            );
            let back = call_op("pqvault", at, &p.data, "4000000000")
                .unwrap_or_else(|e| panic!("{}: {e:#}", r.entry));
            assert_eq!(
                back["args"], op["args"],
                "{}: the calldata's named fields",
                r.entry
            );
            assert_eq!(Op::parse(&back, FEE).unwrap().data, p.data, "{}", r.entry);
        }
        let refused = |entry: &str, path: &str| {
            let mut o = pqvault_op(entry, at);
            Op::parse(&o, FEE).unwrap_or_else(|e| panic!("{entry}: the control: {e:#}"));
            let blob = json!(format!("0x{}", "00".repeat(256)));
            if path == "args" {
                o["args"] = blob
            } else {
                o["args"][path] = blob
            }
            Op::parse(&o, FEE).unwrap_err().to_string()
        };
        for (entry, path) in [
            ("createVault", "args"),
            ("createVault", "v"),
            ("createVault", "wraps"),
            ("createVault", "sig"),
            ("rekeyVault", "e"),
            ("addVaultWraps", "wraps"),
            ("leaveVault", "l"),
            ("removeVaultMembers", "r"),
            ("createItem", "it"),
            ("editItem", "d"),
            ("createItems", "b"),
        ] {
            let e = refused(entry, path);
            assert!(e.starts_with("HEX_ARGS_REFUSED"), "{entry} {path}: {e}");
        }
    }

    /// The `PqVault` records' type strings and typehashes against `smartcontracts/vectors/pqvault/records.json` (written by
    /// clientkeys), and a literal pin of the vault record (`mode`, the home, the passphrase flag).
    #[test]
    fn pqvault_typehashes_are_the_vectors() {
        let th = |name: &str| {
            type_string(
                name,
                nested(name).unwrap_or_else(|| panic!("{name}: no node struct")),
            )
        };
        let v: Value = serde_json::from_str(include_str!(
            "../../smartcontracts/vectors/pqvault/records.json"
        ))
        .unwrap();
        let mut n = 0;
        for (name, t) in v["typehashes"].as_object().unwrap() {
            let s = th(name);
            assert_eq!(
                (s.as_str(), format!("{:#x}", keccak256(&s))),
                (
                    t["type"].as_str().unwrap(),
                    t["hash"].as_str().unwrap().into()
                ),
                "{name}"
            );
            n += 1;
        }
        assert_eq!(n, 9);
        assert_eq!(
            format!("{:#x}", keccak256(th("PqVaultCreate"))),
            "0xa81afc5c34e93b0250095251a73b625a97fb14fa58780806d5a1916a32ef53f9"
        );
    }
}
