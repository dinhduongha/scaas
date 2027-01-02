// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Prepare and review (spec §13.1, CLI-SDK-0008): the typed data and its check built by `scaas-ua` from a module's named fields,
//! kept in the SDK's table as an opaque [`Prepared`]; nothing is signed here.
#[cfg(any(feature = "pqz", feature = "zether"))]
use super::gas::Check;
use super::{dec, evm, hex, lane_nonce, KeyRef, Op};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_ua::wallet::entries::entry_rows;
use scaas_ua::wallet::{scaas_typed_data, Expect, TypedData};
use serde_json::{Map, Value};
use std::sync::{Arc, PoisonError};

/// Where a reviewed value comes from (spec §13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum Source {
    /// a field of the signed struct (or committed to by it, as a pay's `PayMeta`), decoded
    Signed,
    /// what the request named and the signed struct holds only in encrypted form (a confidential amount, recipient)
    Request,
    /// what the SDK chose or read: the contract, every token or market touched with its mark
    Derived,
}

/// One reviewed value: its name (a path for a nested field, `payment.value`), the value as signed, its display form.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ReviewField {
    pub name: String,
    pub value: String,
    pub display: String,
    pub source: Source,
}

/// The review field of an order's cancel: the hash of the order its signature closes.
pub const CANCELS_ORDER: &str = "cancels.order";
const OTHERS: &str = "an order of any other hash stays open";

/// Its name alone: the value may be a hidden amount, a reference or its salt, which no log line holds (CLI-SDK-0002).
impl std::fmt::Debug for ReviewField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReviewField({})", self.name)
    }
}

/// A module's check builder: the chain's time and the canonical message give the `scaas-ua` check of what the user confirmed.
pub(crate) type ExpectFn = Box<dyn Fn(u64, &Value) -> Result<Expect, SdkError> + Send + Sync>;

/// What a module's `prepare_<op>` hands to [`Op::prepare`]: one `(struct, domain kind)` row with its named fields.
pub(crate) struct Draft {
    pub chain: String,
    pub name: &'static str,
    pub kind: &'static str,
    pub contract: [u8; 20],
    /// the signed struct by field name; an envelope without `nonce` takes the lane's next nonce, read here
    pub message: Value,
    /// what the entry takes unsigned (`meta`, …)
    pub extra: Value,
    pub signer: KeyRef,
    /// the module's own check (a payment's); `None`: `Expect::Op` over the message, its fee the cap
    pub expect: Option<ExpectFn>,
    /// decoded and request fields the module adds to the review
    pub review: Vec<ReviewField>,
    /// tokens and markets the operation touches besides a token domain's own contract
    pub touched: Vec<[u8; 20]>,
    pub opaque: bool,
    /// the transfer on ids (`mtxExecuteTransfer`, `POST /v1/ua-metatx`; owner 2026-11-18, ruling 6) instead of the row's entry
    pub ids: bool,
    /// a relay fee's paid call: its job `op` and signed calldata (owner 2026-11-19, ruling F)
    pub relay_call: Option<(Value, Vec<u8>)>,
    /// a statement the same key signs first, passed as the entry's named slot: its struct name, the slot and its message
    /// (`ownerSig` of `UARollOverSigned`, `UASetRollOverMode`, owner 2026-11-19, C3; a PQZ debit's `pqzAuth`, plan T16)
    pub owner: Option<(&'static str, &'static str, Value)>,
    /// a `SmartKeyAccount` entry's `AccountSig.keyIndex`: the signing key's index in the account (owner 2026-11-19, S3)
    pub key_index: U256,
    /// the contract the entry is called on when it is not the domain's (`UAWrapOrder`: signed in the underlying's domain, sent
    /// to the wrapper's `mtxWrapOrder`, job-api's Orders row; plan T17)
    pub target: Option<[u8; 20]>,
}

/// The parts `submit` needs; never in a record a caller could rebuild.
pub(crate) struct Typed {
    pub name: &'static str,
    pub kind: &'static str,
    pub contract: [u8; 20],
    pub td: TypedData,
    pub expect: Expect,
    /// the canonical message (unbound `relayer` / `feeRecipient` 0)
    pub message: Value,
    pub extra: Value,
    /// the lane: the subject's id bytes, its batch and nonce (`None`: a struct without an envelope)
    pub lane: Option<(Vec<u8>, U256, U256)>,
    /// the transfer on ids
    pub ids: bool,
    /// a relay fee's paid call (job `op`, signed calldata)
    pub relay_call: Option<(Value, Vec<u8>)>,
    /// the statement signed before the entry, with its check and the slot its signature goes in
    pub owner: Option<(TypedData, Expect, &'static str)>,
    /// of a PQZ token that takes a proof by its hash: the job names it beside the proof ([`super::submit::name_proof`])
    pub hash_carry: bool,
    /// the proof of a taxed payment or of one with a second auditor: its holder's statement is signed by it alone, over the terms it
    /// was built with (PTX-0042)
    #[cfg(feature = "pqz")]
    pub tax: std::sync::OnceLock<crate::confidential::Statement>,
    /// the signing key's index in a `SmartKeyAccount`
    pub key_index: U256,
    /// the entry's contract when it is not the domain's
    pub target: Option<[u8; 20]>,
    /// an imported operation's signature in the entry's form and its signer's kind (`Op::import_signed`): `submit` signs
    /// nothing for it
    pub signed: Option<(Value, u16)>,
    /// an order row's closing fact: the contract, the event and the order hash (plan T17)
    pub fact: Option<([u8; 20], &'static str, [u8; 32])>,
    /// an `OFFCHAIN` PQZ debit's verdict request (`PqzVerdictRequest` as JSON), asked by `submit` after the write ahead
    /// (CTR-PQZ-0081, CLI-SDK-0010); `None` on every other operation
    pub verdict: Option<Value>,
    /// a decrypting operation's review-quote inputs, read before the decryption (core-l0 G-1); `None` on every other
    pub quote: Option<super::quote::QuoteInputs>,
    /// the gas rows a Zether pool entry may run (`confidential::pool_gas`), set by the operation that prepared it; without
    /// them its quote finds no row (`GasUnquoted`). Unset on every other operation
    pub gas_variants: std::sync::OnceLock<Vec<String>>,
    /// a pool entry's one gateway, chosen before the proof or the signature bound its relayer ([`super::pool_door`]); `None`
    /// on every other operation
    pub door: Option<super::pool_door::Door>,
    /// the user's own account a pool entry is built for in place of a gateway (ZAP-0059 "The own account"); `None`: any other operation,
    /// a public deposit too, whose path alone is the choice
    pub own: Option<Address>,
    /// the gateways that list a fee-0 pool entry, read before its note was opened (ARCH-POS-0013): its quote asks none
    pub listing: Option<Vec<u32>>,
    /// what a pool entry's row keeps beside it, set by the operation that prepared it; unset on every other
    pub pool: std::sync::OnceLock<super::row::PoolRow>,
    /// the operations its account's were compared with at the prepare (OPL-0005): `submit` refuses one committed since
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub seen: Vec<String>,
    /// the same of a PQZ pool's entry
    #[cfg(feature = "pqz")]
    pub pqz_pool: std::sync::OnceLock<super::row::pqz::PoolRow>,
    /// what a PQZ pool's deposit for another owner seals into the store at `submit`; unset on every other
    #[cfg(feature = "pqz")]
    pub pqz_keep: std::sync::OnceLock<crate::confidential::pqz_pool::public::Keep>,
    /// it decrypts or decrypted under a key the token's verifier can recover: the review has to say so ([`crate::confidential::pqz_key::told`])
    #[cfg(feature = "pqz")]
    pub exposed: std::sync::OnceLock<()>,
    /// what a payment is known again by ([`super::rebuild`])
    pub attempt: std::sync::OnceLock<super::rebuild::Opened>,
    /// of a taxed payment: what `submit` checks and writes in one step with its row
    pub paying: std::sync::OnceLock<super::state::Paying>,
    /// the checked call of `ua-rs` that signs a pool entry, made at `submit` (OPL §4 step 6): its name and body; unset where
    /// `signed` is the signature
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub signs: std::sync::OnceLock<(&'static str, zeroize::Zeroizing<Vec<u8>>)>,
    /// what a pool deposit to another owner seals into the store at `submit`; unset on every other
    #[cfg(feature = "zether-anon")]
    pub keep: std::sync::OnceLock<crate::confidential::pool_deposit::Keep>,
    /// of an `msig`'s deposit into a Zether pool: its building member's attestation, checked again before a slot signs
    #[cfg(feature = "zether-anon")]
    pub attestation:
        std::sync::OnceLock<crate::confidential::pool_custody::ZetherAnonCustodyAttestation>,
    /// the choice a pool withdraw seals into the store at `submit`; unset on every other
    #[cfg(feature = "zether-anon")]
    pub choice: std::sync::OnceLock<crate::confidential::pool_withdraw::Kept>,
}

impl Typed {
    /// The contract the entry is called on: the domain's, or the draft's `target`.
    pub(crate) fn entry_contract(&self) -> [u8; 20] {
        self.target.unwrap_or(self.contract)
    }
}

/// A prepared operation (spec §13.1): opaque, kept in the SDK's table; it holds no secret and nothing signed.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Prepared {
    id: String,
    chain: String,
    entry: String,
    review: std::sync::Mutex<Vec<ReviewField>>,
    opaque: bool,
    signer: KeyRef,
    expires_at: u64,
    pub(crate) t: Typed,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared").field("id", &self.id).finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Prepared {
    /// The typed digest (`scaas-ua`'s), the node's in-flight key too.
    pub fn id(&self) -> String {
        self.id.clone()
    }
    pub fn chain(&self) -> String {
        self.chain.clone()
    }
    /// The contract function: `mtxPay`, `mtxCancelNonce`, …
    pub fn entry(&self) -> String {
        self.entry.clone()
    }
    pub fn review(&self) -> Vec<ReviewField> {
        self.review
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// An undecoded call under `AllowOpaqueCall` (§13.2).
    pub fn opaque(&self) -> bool {
        self.opaque
    }
    pub fn signer(&self) -> KeyRef {
        self.signer.clone()
    }
    /// The operation's `validUntil` (`u64::MAX`: none).
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// The SCaaS reference table's coverage (owner 2026-11-19, part 3b): each `(entry, domain kinds)` here has a base row on both
/// lane states (`gas/reference/`, forge-measured); the SDK's coverage test holds the table to it. [`UNMEASURED`] lists
/// what the SDK prepares without a row yet (PLANNED); the two lists are every entry the SDK prepares, none twice.
#[cfg(test)] // the coverage test's
pub(crate) const QUOTABLE: &[(&str, &[&str])] = &[
    ("mtxExecuteTransfer", TOKEN_KINDS),
    ("mtxPay", TOKEN_KINDS),
    ("mtxPayWithPayeeFee", TOKEN_KINDS),
    ("mtxPayWithTax", TOKEN_KINDS),
    ("mtxRelayFee", TOKEN_KINDS),
    (
        "mtxCancelNonce",
        &["token", "zether", "pqz", "wallet", "gov_router", "account"],
    ),
    // CTR-GOV-0033's Change: the router's keyed cancel (`gov_router_mtxCancelNonceFor_*` of sdk_gas/GovernanceRouter.json)
    ("mtxCancelNonceFor", &["gov_router"]),
    ("mtxBurn", TOKEN_KINDS),
    ("mtxWrap", TOKEN_KINDS),
    ("mtxWrapLeg", TOKEN_KINDS),
    ("mtxAddReserve", TOKEN_KINDS),
    ("mtxWrapToUA", TOKEN_KINDS),
    ("mtxUnwrap", TOKEN_KINDS),
    ("mtxUnwrapLeg", TOKEN_KINDS),
    ("mtxUnwrapToUA", TOKEN_KINDS),
    ("mtxSetMandate", &["wallet"]),
    ("mtxSetPayee", &["wallet"]),
    ("mtxRevokeMandate", &["wallet"]),
    ("mtxExecute", &["wallet", "account"]),
    ("mtxPayUnderMandate", &["wallet"]),
    ("mtxDelegateRevoke", &["wallet"]),
    ("mtxCancelOrder", TOKEN_KINDS),
    ("mtxInvalidateNonces", &["token", "zether", "pqz", "dex"]),
    ("mtxWrapOrder", TOKEN_KINDS),
    ("mtxCancelOrders", &["dex"]),
    ("mtxAddKey", &["account"]),
    ("mtxRemoveKey", &["account"]),
    ("mtxRotateKey", &["account"]),
    ("mtxSetGuardian", &["account"]),
    ("mtxCancelRecovery", &["account"]),
    ("mtxShield", &["zether", "pqz"]),
    ("mtxWrapShield", &["zether", "pqz"]),
    ("mtxConfidentialTransferSingle", &["zether", "pqz"]),
    ("mtxUnshield", &["zether", "pqz"]),
    ("mtxUnshieldUnwrap", &["zether", "pqz"]),
    ("mtxRollOver", &["zether", "pqz"]),
    ("mtxRollOverSigned", &["zether"]),
    // I1 part 2 (owner 2026-11-19): measured at several counts, a per-item part
    ("mtxConfidentialTransfer", &["zether", "pqz"]),
    ("mtxConfidentialTransferCompact", &["zether", "pqz"]),
    ("mtxRollOverBatch", &["zether"]),
    ("mtxSetRollOverMode", &["zether"]),
    ("mtxPrepareAcc", &["pqz"]),
    // I2 (owner 2026-11-19): with the stand-ins of the PQZ precompile and the holder's ML-DSA-65 (`stand_in`)
    ("mtxConfidentialTransferSingleCompact", &["pqz"]),
    ("mtxAcceptAdmin", &["gov_router"]),
    ("mtxApproveDexRelease", &["gov_router"]),
    ("mtxApproveRelease", &["gov_router"]),
    ("mtxApproveTokenRelease", &["gov_router"]),
    ("mtxCancelGrant", &["gov_router"]),
    ("mtxCancelRate", &["gov_router"]),
    ("mtxCreateDex", &["gov_router"]),
    ("mtxCreateInstance", &["gov_router"]),
    ("mtxCreateToken", &["gov_router"]),
    ("mtxDeprecateDex", &["gov_router"]),
    ("mtxDeprecateRelease", &["gov_router"]),
    ("mtxDeprecateToken", &["gov_router"]),
    ("mtxDisableFeature", &["gov_router"]),
    ("mtxDisableWrap", &["gov_router"]),
    ("mtxEnableFeature", &["gov_router"]),
    ("mtxExecuteRate", &["gov_router"]),
    ("mtxForceTransfer", &["gov_router"]),
    ("mtxFreeze", &["gov_router"]),
    ("mtxGrantRole", &["gov_router"]),
    ("mtxMint", &["gov_router"]),
    ("mtxMintToUA", &["gov_router"]),
    ("mtxOperatorTransfer", &["gov_router"]),
    ("mtxPause", &["gov_router"]),
    ("mtxPqzCancelVerifier", &["gov_router"]),
    // CTR-GOV-0034: the router-and-stub floor rows of both pools' exclusions
    ("mtxPqzPoolExclude", &["gov_router"]),
    ("mtxPqzRevokeVerifier", &["gov_router"]),
    ("mtxPqzSetVerifier", &["gov_router"]),
    ("mtxProposeRate", &["gov_router"]),
    ("mtxPublishClassEnv", &["gov_router"]),
    ("mtxPublishDexEnv", &["gov_router"]),
    ("mtxPublishTokenEnv", &["gov_router"]),
    ("mtxRecordOrder", &["gov_router"]),
    ("mtxRenounceAdmin", &["gov_router"]),
    ("mtxRenounceRole", &["gov_router"]),
    ("mtxRevokeApproval", &["gov_router"]),
    ("mtxRevokeOrder", &["gov_router"]),
    ("mtxRevokeRole", &["gov_router"]),
    ("mtxSetAllowed", &["gov_router"]),
    ("mtxSetAuditorKey", &["gov_router"]),
    // I3 (owner 2026-11-19): measured without the consent's verify, the SDK adding it by the auditor's kind
    ("mtxSetAuditorUA", &["gov_router"]),
    ("mtxSetChainEntries", &["gov_router"]),
    ("mtxSetClassKindEnabled", &["gov_router"]),
    ("mtxSetCompliance", &["gov_router"]),
    ("mtxSetDenied", &["gov_router"]),
    ("mtxSetExchangeTarget", &["gov_router"]),
    ("mtxSetFeeSplit", &["gov_router"]),
    ("mtxSetGrant", &["gov_router"]),
    ("mtxSetKycProvider", &["gov_router"]),
    ("mtxSetListedOnly", &["gov_router"]),
    ("mtxSetMarket", &["gov_router"]),
    ("mtxSetMaxSupply", &["gov_router"]),
    ("mtxSetMaxWrapSupply", &["gov_router"]),
    ("mtxSetProofStore", &["gov_router"]),
    ("mtxSetTaxRate", &["gov_router"]),
    ("mtxSetTaxRecipient", &["gov_router"]),
    ("mtxSetTokenKindEnabled", &["gov_router"]),
    ("mtxSetVerifierFee", &["gov_router"]),
    ("mtxSetWrapLimits", &["gov_router"]),
    ("mtxSetWrapMember", &["gov_router"]),
    ("mtxTransferAdmin", &["gov_router"]),
    ("mtxUnfreeze", &["gov_router"]),
    ("mtxUnpause", &["gov_router"]),
    ("mtxZetherPoolExclude", &["gov_router"]),
    // pqz-tax (PTX-0005 to PTX-0008): measured on kind 12
    ("mtxRetireConfTaxClass", &["gov_router"]),
    ("mtxSetConfFeeFloors", &["gov_router"]),
    ("mtxSetConfMinAmt", &["gov_router"]),
    ("mtxSetConfTaxAccount", &["gov_router"]),
    ("mtxSetConfTaxClass", &["gov_router"]),
    ("mtxSetTaxAccountOf", &["gov_router"]),
    // CTR-GOV-0038: the router's role-holder level, no SDK entry point yet (`surface::PLANNED`)
    ("mtxSetRoleHolderLevel", &["gov_router"]),
    // the auditor list (ABS-0003 to ABS-0006), measured on a Zether token, no SDK entry point yet (`surface::PLANNED`)
    ("mtxDisableAuditor", &["gov_router"]),
    ("mtxEnableAuditor", &["gov_router"]),
    ("mtxEnrolAuditorKey", &["gov_router"]),
    ("mtxSetGroupAuditor", &["gov_router"]),
    ("mtxSetUaAuditor", &["gov_router"]),
    ("mtxSetUaAuditorGroup", &["gov_router"]),
];
#[cfg(test)] // the coverage test's
const TOKEN_KINDS: &[&str] = &["token", "zether", "pqz"];
/// What the SDK prepares without a reference row yet (PLANNED: their fixtures), each on the domain kinds listed.
#[cfg(test)] // the coverage test's
pub(crate) const UNMEASURED: &[(&str, &[&str])] = &[
    // P1 (owner 2026-11-19): PQZ's signed rollover (entries = min(n, ROLL_MAX) + len(skip)): an opening token and the holder's
    // ML-DSA authorization not built yet
    ("mtxRollOverSigned", &["pqz"]),
    // ABS-0006: a PQZ list's enrolment, no SDK entry point yet (`surface::PLANNED`), its row with it
    ("mtxEnrolAuditorUA", &["gov_router"]),
    // SAU-0070: measured with the entries' own task; until then a payment with a second auditor is `GasUnquoted`
    ("mtxConfidentialPayWithTaxSecondAuditor", &["pqz", "zether"]),
    ("mtxConfidentialTransferSecondAuditor", &["pqz", "zether"]),
    ("mtxPoolPayWithTaxSecondAuditor", &["pqz", "zether"]),
    ("mtxPoolWithdrawHiddenSecondAuditor", &["pqz", "zether"]),
    ("mtxPoolWithdrawStepASecondAuditor", &["pqz"]),
    ("mtxPoolWithdrawStepBSecondAuditor", &["pqz"]),
];

/// The entries whose reference rows are keyed by variant (PQP-0118, ZAP-0078: "The row's key"), each a fresh lane's alone: a
/// pool's, whose nonce is no envelope lane (`confidential::pqz_pool::gas` and `confidential::pool_gas` pick the variant), and
/// the taxed payment from a Zether balance or from the pool (`confidential::zether_tax_fit`).
#[cfg(test)] // the coverage test's
pub(crate) const BY_VARIANT: &[(&str, &[&str])] = &[
    ("mtxConfidentialPayWithTax", &["zether"]),
    ("mtxPoolDepositPublic", &["pqz", "zether"]),
    ("mtxPoolDepositComplete", &["pqz"]),
    ("mtxPoolDepositHidden", &["pqz", "zether"]),
    ("mtxPoolLink", &["pqz"]),
    ("mtxPoolPayWithTax", &["zether"]),
    ("mtxPoolPostAspRoot", &["pqz"]),
    ("mtxPoolRagequit", &["pqz", "zether"]),
    ("mtxPoolSetAspRoot", &["zether"]),
    ("mtxPoolWithdraw", &["pqz", "zether"]),
    ("mtxPoolWithdrawHidden", &["pqz", "zether"]),
    ("mtxPoolWithdrawStepA", &["pqz"]),
    ("mtxPoolWithdrawStepB", &["pqz"]),
];

/// The PQZ taxed payments, from the balance and from the pool (PTX-0030, PPX-0040): a row a form and a row a part, whose sum
/// [`crate::tax::fit::execution`] makes; each a fresh lane's alone.
#[cfg(test)] // the coverage test's
pub(crate) const BY_FORM: &[(&str, &[&str])] = &[
    ("mtxConfidentialPayWithTax", &["pqz"]),
    ("mtxPoolPayWithTax", &["pqz"]),
];

/// PWR-0015 (public-wraps spec §11 item 22): the entries that deposit an underlying into a wrap, each refused
/// `UnderlyingFeeOnTop` on the client's record before anything is read or built. Test-only, beside [`NOT_DEPOSIT`]: every
/// entry of [`QUOTABLE`] and [`UNMEASURED`] is in exactly one of the two, so a new entry fails until it is classified.
#[cfg(test)]
pub(crate) const DEPOSIT: &[&str] = &[
    "mtxWrap",
    "mtxWrapLeg",
    "mtxWrapToUA",
    "mtxWrapShield",
    "mtxWrapOrder",
    "mtxAddReserve",
];
/// Every other entry the SDK prepares: no underlying moves into a wrap (an unwrap's request takes no record).
#[cfg(test)]
pub(crate) const NOT_DEPOSIT: &[&str] = &[
    "mtxAcceptAdmin",
    "mtxAddKey",
    "mtxApproveDexRelease",
    "mtxApproveRelease",
    "mtxApproveTokenRelease",
    "mtxBurn",
    "mtxCancelGrant",
    "mtxCancelNonce",
    "mtxCancelNonceFor",
    "mtxCancelOrder",
    "mtxCancelOrders",
    "mtxCancelRate",
    "mtxCancelRecovery",
    "mtxConfidentialPayWithTax",
    "mtxConfidentialPayWithTaxSecondAuditor",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxConfidentialTransferSecondAuditor",
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxCreateDex",
    "mtxCreateInstance",
    "mtxCreateToken",
    "mtxDelegateRevoke",
    "mtxDeprecateDex",
    "mtxDeprecateRelease",
    "mtxDeprecateToken",
    "mtxDisableAuditor",
    "mtxDisableFeature",
    "mtxDisableWrap",
    "mtxEnableAuditor",
    "mtxEnableFeature",
    "mtxEnrolAuditorKey",
    "mtxEnrolAuditorUA",
    "mtxExecute",
    "mtxExecuteRate",
    "mtxExecuteTransfer",
    "mtxForceTransfer",
    "mtxFreeze",
    "mtxGrantRole",
    "mtxInvalidateNonces",
    "mtxMint",
    "mtxMintToUA",
    "mtxOperatorTransfer",
    "mtxPause",
    "mtxPay",
    "mtxPayUnderMandate",
    "mtxPayWithPayeeFee",
    "mtxPayWithTax",
    "mtxPoolDepositHidden",
    "mtxConfidentialPayWithTax",
    "mtxPoolDepositComplete",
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
    "mtxPqzCancelVerifier",
    "mtxPqzPoolExclude",
    "mtxPqzRevokeVerifier",
    "mtxPqzSetVerifier",
    "mtxPrepareAcc",
    "mtxProposeRate",
    "mtxPublishClassEnv",
    "mtxPublishDexEnv",
    "mtxPublishTokenEnv",
    "mtxRecordOrder",
    "mtxRelayFee",
    "mtxRemoveKey",
    "mtxRenounceAdmin",
    "mtxRenounceRole",
    "mtxRetireConfTaxClass",
    "mtxRevokeApproval",
    "mtxRevokeMandate",
    "mtxRevokeOrder",
    "mtxRevokeRole",
    "mtxRollOver",
    "mtxRollOverBatch",
    "mtxRollOverSigned",
    "mtxRotateKey",
    "mtxSetAllowed",
    "mtxSetAuditorKey",
    "mtxSetAuditorUA",
    "mtxSetChainEntries",
    "mtxSetClassKindEnabled",
    "mtxSetCompliance",
    "mtxSetConfFeeFloors",
    "mtxSetConfMinAmt",
    "mtxSetConfTaxAccount",
    "mtxSetConfTaxClass",
    "mtxSetDenied",
    "mtxSetExchangeTarget",
    "mtxSetFeeSplit",
    "mtxSetGrant",
    "mtxSetGroupAuditor",
    "mtxSetGuardian",
    "mtxSetKycProvider",
    "mtxSetListedOnly",
    "mtxSetMandate",
    "mtxSetMarket",
    "mtxSetMaxSupply",
    "mtxSetMaxWrapSupply",
    "mtxSetPayee",
    "mtxSetProofStore",
    "mtxSetRoleHolderLevel",
    "mtxSetRollOverMode",
    "mtxSetTaxAccountOf",
    "mtxSetTaxRate",
    "mtxSetTaxRecipient",
    "mtxSetTokenKindEnabled",
    "mtxSetUaAuditor",
    "mtxSetUaAuditorGroup",
    "mtxSetVerifierFee",
    "mtxSetWrapLimits",
    "mtxSetWrapMember",
    "mtxShield",
    "mtxTransferAdmin",
    "mtxUnfreeze",
    "mtxUnpause",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
    "mtxUnwrap",
    "mtxUnwrapLeg",
    "mtxUnwrapToUA",
    "mtxZetherPoolExclude",
];

/// PWR-0015: [`DEPOSIT`] and [`NOT_DEPOSIT`] classify every entry of the gas-coverage lists, none in both or neither.
#[cfg(test)]
pub(crate) fn deposit_classification(lists: &[&[(&str, &[&str])]]) -> Result<(), String> {
    for l in lists {
        for (e, _) in l.iter() {
            match (DEPOSIT.contains(e), NOT_DEPOSIT.contains(e)) {
                (true, false) | (false, true) => {}
                (true, true) => return Err(format!("{e}: deposit and not deposit")),
                (false, false) => return Err(format!("{e}: not classified as deposit or not")),
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "zether-anon", feature = "pqz"))]
fn unsigned_row(name: &str) -> Option<scaas_ua::wallet::entries::UnsignedRow> {
    let mut rows = scaas_ua::wallet::entries::unsigned_rows().into_iter();
    rows.find(|r| r.name == name)
}

/// Every signed entry, the payments with a second auditor among them.
pub(crate) fn signed_rows() -> impl Iterator<Item = scaas_ua::wallet::entries::EntryRow> {
    entry_rows().into_iter()
}

/// The entry of a struct that is an argument of its call, never an envelope: one no key signs (the Zether pool's withdraws,
/// ZAP-0084: their proof is the authority), every direct entry of the PQZ pool (PQP-0124).
pub(crate) fn unsigned_entry_of(name: &str) -> Option<&'static str> {
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    return unsigned_row(name).map(|r| r.entry);
    #[cfg(not(any(feature = "zether-anon", feature = "pqz")))]
    {
        let _ = name;
        None
    }
}

/// The entry of the struct `name` on a contract of domain kind `kind`.
fn entry_named(name: &str, kind: &str) -> Option<&'static str> {
    unsigned_entry_of(name).or_else(|| {
        let mut rows = signed_rows();
        rows.find(|r| r.name == name && r.kinds.contains(&kind))
            .map(|r| r.entry)
    })
}

/// Whether the entry of the struct `name` takes a signature among its arguments.
#[cfg(feature = "pqz")]
fn carries_signature(name: &str) -> bool {
    unsigned_row(name).is_some_and(|r| r.fields.contains("UASig "))
}

const CANCELLED_UA: &str = "UAOrderCancelled(bytes32,bytes32)";
const CANCELLED: &str = "OrderCancelled(bytes32,address)";
const FILLED_UA: &str = "UATradeFilled(bytes32,bytes32,uint256,uint256,uint256)";

/// The EIP-712 domain's name of a domain kind (`typed_ops.json`'s `domains`).
pub(crate) fn domain_name(kind: &str) -> Result<&'static str, SdkError> {
    Ok(match kind {
        "token" => "SCaaS MetaToken",
        "zether" => "SCaaS ZetherToken",
        "pqz" => "SCaaS PqzToken",
        "wallet" => "SCaaS MandateWallet",
        "account" => "SCaaS SmartKeyAccount",
        "dex" => "SCaaS Dex",
        "gov_router" => "SCaaS GovernanceRouter",
        _ => return Err(SdkError::Argument),
    })
}

/// The envelope's object: the message itself, or its `payment` (`UAPayeeFee`, `UAPayWithTax`).
pub(crate) fn envelope(m: &Value) -> Option<&Map<String, Value>> {
    let has = |o: &Map<String, Value>| {
        o.contains_key("from") && o.contains_key("batch") && o.contains_key("validUntil")
    };
    match m.as_object() {
        Some(o) if has(o) => Some(o),
        Some(o) => o
            .get("payment")
            .and_then(Value::as_object)
            .filter(|p| has(p)),
        None => None,
    }
}

fn envelope_mut(m: &mut Value) -> Option<&mut Map<String, Value>> {
    if m.get("payment").is_some() && m.get("batch").is_none() {
        m.get_mut("payment").and_then(Value::as_object_mut)
    } else {
        m.as_object_mut()
    }
}

/// Every leaf of the signed message, by path.
pub(crate) fn flatten(prefix: &str, v: &Value, out: &mut Vec<ReviewField>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&p, x, out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                flatten(&format!("{prefix}[{i}]"), x, out);
            }
        }
        Value::String(s) => {
            // PFS-0021, PFS-0024: a reference that may be left out is signed as 0, never shown as a hash
            let none = matches!(prefix, "documentHash" | "reason") && *s == super::hex(&[0; 32]);
            let shown = if none { "none given" } else { s };
            out.push(field(prefix, s, shown, Source::Signed));
        }
        other => {
            let s = other.to_string();
            out.push(field(prefix, &s, &s, Source::Signed));
        }
    }
}

/// The review's line of an operation whose network fee no quote can say yet, and its words.
pub(crate) const UNPRICED: &str = "warning.networkFee";
const UNPRICED_IS: &str = "sent from your own account, the network fee is known only once the proof is made: the chain's fee parameters could not be read. You are asked again with the amount before anything is sent";

pub(crate) fn field(name: &str, value: &str, display: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: display.into(),
        source,
    }
}

fn address_of(m: &Map<String, Value>, k: &str) -> Option<[u8; 20]> {
    m.get(k)
        .and_then(Value::as_str)
        .and_then(|s| super::addr20(s).ok())
        .filter(|a| *a != [0; 20])
}

impl Prepared {
    /// A line the import adds after its simulation (spec §27.5 (c): the effect shown before anything is signed).
    pub(crate) fn add_review(&self, f: ReviewField) {
        self.review
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(f);
    }

    /// The field `name` shown as `value` instead: what the holder confirmed was another operation.
    #[cfg(all(test, feature = "zether-anon", feature = "admin"))]
    #[allow(clippy::unwrap_used)]
    pub(crate) fn show(&self, name: &str, value: &str) {
        let mut review = self.review.lock().unwrap();
        let f = review.iter_mut().find(|f| f.name == name);
        f.unwrap().value = value.into();
    }
}

/// What `prepare` reads from the chain (CLI-SDK-0010's order; core-l0 T5a): the lane's next nonce where the message names none,
/// and the chain's time. A decrypting operation takes it before the facade's prove call ([`Op::reads`]) and builds offline after
/// it ([`Op::build`]); every other operation does both in [`Op::prepare_signed`].
pub(crate) struct Reads {
    /// the ids of the operations [`Self::held_by`]'s were found among
    #[cfg(any(feature = "pqz", feature = "zether"))]
    seen: Vec<String>,
    nonce: Option<U256>,
    now: u64,
    quote: Option<super::quote::QuoteInputs>,
    door: Option<super::pool_door::Door>,
    own: Option<Address>,
    listing: Option<Vec<u32>>,
    /// the operations past their commitment point that keep this one back (OPL-0005): the confidential ones on its lane and
    /// nonce, and those of its account ([`Self::held_by`])
    pub(super) committed: Vec<super::state::Row>,
    /// the signer and the batch the nonce is of, for a struct that is no envelope (`build` reads an envelope's own)
    lane: Option<([u8; 32], U256)>,
    /// the token's verdict requests carry the sealed opening ([`Self::sealed`])
    #[cfg(any(feature = "pqz", feature = "zether"))]
    sealed: bool,
    /// [`Self::hash_carry`]
    hash_carry: bool,
}

/// The operations that keep one back, and the ids of all it was compared with ([`crate::confidential::hold`]).
pub(crate) type Kept = (Vec<super::state::Row>, Vec<String>);

impl Reads {
    /// Of a struct signed on the UA nonce that is no envelope (a PQZ pool's public deposit, its ASP root).
    #[cfg(feature = "pqz")]
    pub(crate) fn on(mut self, ua: [u8; 32], batch: U256) -> Self {
        self.lane = Some((ua, batch));
        self
    }

    /// Of a token with the sealed opening, whose verifier no reaction of the holder teaches a key (CTR-PQZ-0037). Where no caller says so
    /// the review tells the weaker claim.
    #[cfg(feature = "pqz")]
    pub(crate) fn sealed(mut self, opening: bool) -> Self {
        self.sealed |= opening;
        self
    }

    /// Of a token that takes a proof by its hash (CTR-PQZ-0082): the operation's job names it.
    #[cfg(feature = "pqz")]
    pub(crate) fn hash_carry(mut self, hash: bool) -> Self {
        self.hash_carry = hash;
        self
    }

    /// With the gateways a fee-0 pool entry goes to ([`super::pool_door::fee0_gateways`]); empty: none lists it.
    #[cfg_attr(not(any(feature = "zether-anon", feature = "pqz")), allow(dead_code))]
    pub(crate) fn with_listing(mut self, gateways: Vec<u32>) -> Self {
        self.listing = Some(gateways);
        self
    }

    /// With the gateway a relayer-bound pool entry is built for ([`super::pool_door::relayers`]).
    #[cfg(all(test, feature = "zether-anon"))]
    pub(crate) fn with_door(mut self, door: super::pool_door::Door) -> Self {
        self.door = Some(door);
        self
    }

    /// With the path a relayer-bound pool entry is built for ([`super::pool_door::Way`]).
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub(crate) fn by(mut self, way: super::pool_door::Way) -> Self {
        match way {
            super::pool_door::Way::Gateway(d) => self.door = Some(d),
            super::pool_door::Way::Own(a) => self.own = Some(a),
        }
        self
    }

    /// The chain's limits as [`Self::with_quote`] read them.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn limits(
        &self,
        sdk: &Sdk,
        chain_profile: &crate::ChainProfile,
    ) -> Result<super::quote::Limits, SdkError> {
        let q = self.quote.as_ref().ok_or(SdkError::Internal)?;
        Ok(q.limits(sdk, chain_profile))
    }

    /// The lane's next nonce read (`None`: no lane was asked).
    pub(crate) fn nonce(&self) -> Option<U256> {
        self.nonce
    }

    /// With the operations of its account that keep it back ([`crate::confidential::hold`]), read before the account's words.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn held_by(mut self, (rows, seen): Kept) -> Self {
        self.seen = seen;
        for r in rows {
            if !self.committed.iter().any(|c| c.op == r.op) {
                self.committed.push(r);
            }
        }
        self
    }

    /// The live operations that keep this one back.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn held(&self) -> &[super::state::Row] {
        &self.committed
    }

    /// None of them does: each is a refused attempt of the same payment
    /// ([`super::rebuild::Earlier::opens`]), or the operation is only reviewed.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn opened(mut self) -> Self {
        self.committed.clear();
        self
    }

    /// `TxExceedsChainLimit` unless a taxed payment of form `f` fits the limits read ([`crate::tax::fit`]); its quote is then over
    /// the same rows. No row of its form: nothing is refused here, whatever its verdict's check costs, and the quote has no figure.
    #[cfg(feature = "pqz")]
    pub(crate) fn tax_fits(
        &mut self,
        sdk: &Sdk,
        chain_profile: &crate::ChainProfile,
        f: &crate::tax::fit::TaxForm,
    ) -> Result<(), SdkError> {
        let l = self.limits(sdk, chain_profile)?;
        let (rows, opt_in) = (&chain_profile.gas, &chain_profile.gas_opt_in);
        let entry = f.entry();
        let sum = crate::tax::fit::execution(rows, opt_in, &sdk.gas_tables, entry, f)?;
        if sum.is_none() && f.second {
            return Err(SdkError::GasUnquoted);
        }
        if sum.is_none() {
            return self.quoted_over(None);
        }
        let t = crate::tax::fit::Tables {
            entry,
            calldata: crate::tax::fit::TaxForm::calldata,
            rows,
            opt_in,
            registry: chain_profile.registry.as_deref(),
            tables: &sdk.gas_tables,
            precompiled: &l.precompiled,
            verdict: match self.quote.as_ref().ok_or(SdkError::Internal)?.check {
                Check::None => (0, 0),
                Check::Unquoted => return Err(SdkError::GasUnquoted),
                Check::Of { gas, bytes } => (gas, bytes),
            },
        };
        if f.second {
            // SAU-0070: a hidden fee that does not fit is refused beside the public one that does
            let public = crate::tax::fit::TaxForm {
                hidden_fee: false,
                public_fee: true,
                ..*f
            };
            let public = || match f.hidden_fee {
                true => t.cost(&public),
                false => Ok(None),
            };
            crate::confidential::second_fits(t.cost(f)?, public, &l)?;
        } else {
            crate::tax::fit::fits(&t, f, l.regular, l.block)?;
        }
        self.quoted_over(sum)
    }

    /// The `(regular, regular + state)` gas of the transfer with a second auditor `(entry's struct, form)` by `signer`, over its form's row
    /// and what its account's state adds, `parts`, at `calldata` bytes before its signatures; its quote is then over the same rows.
    /// `None`: the chain has no measured row of the form (SAU-0070).
    #[cfg(feature = "pqz")]
    pub(crate) fn second_cost(
        &mut self,
        sdk: &Sdk,
        chain: &str,
        (name, form): (&str, &str),
        (signer, shape): (&KeyRef, &Value),
        parts: &[(&str, u64)],
        calldata: usize,
    ) -> Result<Option<(u64, u64)>, SdkError> {
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let kind = self.quote.as_ref().ok_or(SdkError::Internal)?.signer;
        let entry = entry_named(name, "pqz").ok_or(SdkError::Argument)?;
        let fee = scaas_ua::wallet::fee_due(name, shape).is_ok_and(|f| f != "0");
        let rows = (
            &chain_profile.gas,
            &chain_profile.gas_opt_in[..],
            &sdk.gas_tables[..],
        );
        let key = (entry, "pqz", kind, true);
        let Some(sum) = super::gas::debit_sum(rows, key, Some(form), (shape, fee), parts)? else {
            return Ok(None);
        };
        self.quoted_over(Some(sum))?;
        let len = super::gas::Calldata::Unsigned(calldata);
        let f = self.shaped_at(sdk, chain, (name, "pqz"), signer, shape, &[], len)?;
        Ok(f.map(|f| (f.regular, f.whole)))
    }

    /// The quote of the debit `name` of `kind` over its own row and what its account's state adds, `parts` ([`super::gas::debit_sum`]);
    /// `shape` and `variant` as [`Self::fits`] takes them. `compact`: the token's every transfer is compact, so the inline entry stores what
    /// the compact one does and is priced by that entry's row. The variants to quote it by: none, or [`super::gas::UNMEASURED`] where the table has
    /// its row and not one of a part it has: like a debit without a row it is built, and only the app's figure prices it.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn debits(
        &mut self,
        sdk: &Sdk,
        chain: &str,
        (name, kind, compact): (&str, &str, bool),
        variant: Option<&str>,
        shape: &Value,
        parts: &[(&str, u64)],
    ) -> Result<Vec<String>, SdkError> {
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let signer = self.quote.as_ref().ok_or(SdkError::Internal)?.signer;
        let entry = entry_named(name, kind).ok_or(SdkError::Argument)?;
        // a pool entry's rows are each a fresh lane's
        let fresh = variant.is_some() || self.nonce.is_some_and(|n| n.is_zero());
        // an `OFFCHAIN` token's row is its path's own: the one of a token that checks the proof never prices it
        let offchain = self.quote.as_ref().is_some_and(|q| q.check != Check::None);
        let variant = variant
            .or(offchain.then_some(super::gas::offchain(true, self.sealed)))
            .or(super::gas::audited((entry, kind), shape).then_some(super::gas::AUDITED));
        let inline = entry.starts_with("mtxConfidentialTransfer") && !entry.ends_with("Compact");
        let row = match compact && inline {
            true => format!("{entry}Compact"),
            false => entry.to_owned(),
        };
        let fee = scaas_ua::wallet::fee_due(name, shape).is_ok_and(|f| f != "0");
        let rows = (
            &chain_profile.gas,
            &chain_profile.gas_opt_in[..],
            &sdk.gas_tables[..],
        );
        let key = (row.as_str(), kind, signer, fresh);
        match super::gas::debit_sum(rows, key, variant, (shape, fee), parts) {
            Err(SdkError::GasUnquoted) => Ok(vec![super::gas::UNMEASURED.to_owned()]),
            // the quote's own lookup is of the path alone: a row this one is not to be priced by
            Ok(None) if row != entry || self.sealed => Ok(vec![super::gas::UNMEASURED.to_owned()]),
            sum => self.quoted_over(sum?).map(|()| vec![]),
        }
    }

    /// The quote over `sum` in place of one base row ([`super::gas::OpGas::sum`]).
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn quoted_over(&mut self, sum: Option<super::gas::Sum>) -> Result<(), SdkError> {
        self.quote.as_mut().ok_or(SdkError::Internal)?.sum = sum;
        Ok(())
    }

    /// The quote with what the check of the operation's verdict adds ([`Check`]).
    #[cfg(feature = "pqz")]
    pub(crate) fn checked(mut self, check: Check) -> Result<Self, SdkError> {
        self.quote.as_mut().ok_or(SdkError::Internal)?.check = check;
        Ok(self)
    }

    /// [`Self::checked`] of a debit of an `OFFCHAIN` token, whose verifier is read here: before anything is decrypted.
    #[cfg(feature = "pqz")]
    pub(crate) async fn with_check(
        self,
        sdk: &Sdk,
        chain: &str,
        token: &[u8; 20],
    ) -> Result<Self, SdkError> {
        let limit = self.quote.as_ref().ok_or(SdkError::Internal)?.block();
        let of = crate::confidential::pqz_pool::availability::check(sdk, chain, token, limit);
        let check = of.await?;
        self.checked(check)
    }

    #[cfg(any(feature = "pqz", feature = "zether"))]
    /// With a decrypting operation's review-quote inputs ([`super::quote::quote_inputs`]), read before its decryption (core-l0
    /// G-1, ARCH-POS-0013): its quote then makes no request.
    pub(crate) async fn with_quote(
        mut self,
        sdk: &Sdk,
        chain: &str,
        signer: &KeyRef,
        to: [u8; 20],
    ) -> Result<Self, SdkError> {
        // a decrypting operation proves anew, so it is never the committed one again: refused before it decrypts
        if !self.committed.is_empty() {
            return Err(SdkError::LaneCommitted);
        }
        // `Signed`: an entry no key signs, its gas row a native sender's
        let none = Some(super::gas::NATIVE_EVM);
        let kind = super::quote::key_kind(sdk, signer, none).await?;
        #[cfg(feature = "account")]
        let slots = match signer {
            KeyRef::Msig { ua, slots } => {
                crate::account::msig::slot_kinds(sdk, chain, ua, slots).await?
            }
            _ => vec![],
        };
        #[cfg(not(feature = "account"))]
        let slots = vec![];
        let to = Address::from(to);
        self.quote = Some(super::quote::quote_inputs(sdk, chain, kind, slots, to).await?);
        Ok(self)
    }

    /// Holds the operation `name` to the chain's two caps before anything is decrypted or proved (CLI-SDK-0042): the quote's
    /// own figure over the limits [`Self::with_quote`] read, with no request. `shape` is what its message shows in public
    /// before the proof: the envelope's `mode` and `fee`, a public `amount`, one element of `args.legs` a leg; `variants` a
    /// pool entry's. The bytes not built yet count as none, so the figure is never above the quote's. No row for the shape:
    /// nothing is refused, and the answer is whether there was one. `GasAboveTxCap`.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn fits(
        &self,
        sdk: &Sdk,
        chain: &str,
        (name, kind): (&str, &str),
        signer: &KeyRef,
        shape: &Value,
        variants: &[String],
    ) -> Result<bool, SdkError> {
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let l = self.limits(sdk, &chain_profile)?;
        let Some(f) = self.shaped(sdk, chain, (name, kind), signer, shape, variants)? else {
            return Ok(false);
        };
        let c = &chain_profile;
        super::quote::above_caps(&sdk.limits, c, f.regular, f.whole, f.gas, l.block).map(|_| true)
    }

    /// [`Self::fits`] of a Zether transfer to several inline: one above a cap whose compact entry is not is
    /// `TxExceedsChainLimit`, which names that entry. The form stays the caller's: the two keep their proof's word differently.
    #[cfg(feature = "zether")]
    pub(crate) fn fits_or_compact(
        &self,
        sdk: &Sdk,
        chain: &str,
        signer: &KeyRef,
        shape: &Value,
    ) -> Result<(), SdkError> {
        const INLINE: (&str, &str) = ("UAZetherTransfer", "zether");
        const COMPACT: (&str, &str) = ("UAZetherTransferCompact", "zether");
        let over = match self.fits(sdk, chain, INLINE, signer, shape, &[]) {
            Err(SdkError::GasAboveTxCap) => SdkError::GasAboveTxCap,
            other => return other.map(drop),
        };
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let l = self.limits(sdk, &chain_profile)?;
        let of = |name| self.shaped(sdk, chain, name, signer, shape, &[]);
        let (Some(f), Some(_)) = (of(INLINE)?, of(COMPACT)?) else {
            return Err(over);
        };
        if self.fits(sdk, chain, COMPACT, signer, shape, &[]).is_err() {
            return Err(over);
        }
        Err(SdkError::TxExceedsChainLimit(Box::new(
            crate::tax::fit::TaxFit {
                regular_gas: f.regular,
                total_gas: f.whole,
                regular_cap: l.regular,
                block_gas_limit: l.block,
                fits: vec![crate::tax::fit::TaxFitOffer::Compact],
            },
        )))
    }

    /// The figure of the shape [`Self::fits`] holds to the caps. `None`: no row of it.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    fn shaped(
        &self,
        sdk: &Sdk,
        chain: &str,
        (name, kind): (&str, &str),
        signer: &KeyRef,
        shape: &Value,
        variants: &[String],
    ) -> Result<Option<super::gas::Figure>, SdkError> {
        let none = super::gas::Calldata::Unsigned(0);
        self.shaped_at(sdk, chain, (name, kind), signer, shape, variants, none)
    }

    /// [`Self::shaped`] with calldata of `len`.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    #[allow(clippy::too_many_arguments)]
    fn shaped_at(
        &self,
        sdk: &Sdk,
        chain: &str,
        (name, kind): (&str, &str),
        signer: &KeyRef,
        shape: &Value,
        variants: &[String],
        len: super::gas::Calldata,
    ) -> Result<Option<super::gas::Figure>, SdkError> {
        let (chain_profile, _, _) = evm(sdk, chain)?;
        let q = self.quote.as_ref().ok_or(SdkError::Internal)?;
        let l = q.limits(sdk, &chain_profile);
        let entry = entry_named(name, kind).ok_or(SdkError::Argument)?;
        // a pool entry's rows are each a fresh lane's, as the quote reads them
        let fresh = !variants.is_empty() || self.nonce.is_some_and(|n| n.is_zero());
        // a fee the envelope's check will refuse adds nothing here
        let fee = scaas_ua::wallet::fee_due(name, shape).unwrap_or_else(|_| "0".into());
        let f = super::quote::figure(
            sdk,
            &chain_profile,
            (entry, kind, q.signer, fresh),
            &Value::Null,
            shape,
            &fee,
            None,
            len,
            super::bls_multi::members(signer),
            &q.slots,
            &[],
            &l.precompiled,
            variants,
            q.sum.as_ref(),
            q.check,
        );
        match f {
            // a count past the row's largest measured one is no row of this shape either: the quote names it
            Err(SdkError::GasCountUnknown) => Ok(None),
            f => f,
        }
    }
}

/// The lane a nonce is read on: the contract, the subject's id bytes, the batch and a governance target.
pub(crate) type Lane<'a> = ([u8; 20], &'a [u8], U256, Option<[u8; 20]>);

impl Op {
    /// [`Op::prepare_signed`] of an operation this SDK signs, the receiver it credits checked first
    /// ([`crate::line::credit_accepted`]).
    pub(crate) async fn prepare(sdk: &Arc<Sdk>, d: Draft) -> Result<Arc<Prepared>, SdkError> {
        crate::line::credit_accepted(sdk, &d.chain, (d.name, d.kind, d.contract), &d.message)
            .await?;
        Op::prepare_signed(sdk, d, None).await
    }

    /// Builds and keeps a [`Prepared`] (spec §13.1): the lane's nonce and the chain's time read ([`Op::reads`]), then the typed
    /// data and its check built by `scaas-ua` offline ([`Op::build`]). `WalletLocked`: the signer's seed is locked;
    /// `Argument`: a field the struct refuses.
    pub(crate) async fn prepare_signed(
        sdk: &Arc<Sdk>,
        d: Draft,
        signed: Option<(Value, u16)>,
    ) -> Result<Arc<Prepared>, SdkError> {
        #[cfg(any(feature = "pqz", feature = "zether"))]
        let held = match entry_named(d.name, d.kind) {
            Some(e) => {
                let at = (&d.contract, d.kind);
                crate::confidential::hold::of(sdk, &d.chain, at, e, &d.message)
                    .await?
                    .live()
            }
            None => Kept::default(),
        };
        #[cfg(not(any(feature = "pqz", feature = "zether")))]
        let held = Kept::default();
        Op::prepare_held(sdk, d, signed, held).await
    }

    /// [`Op::prepare_signed`] of an operation whose holding ones, `held`, were read before what it is made over.
    pub(crate) async fn prepare_held(
        sdk: &Arc<Sdk>,
        d: Draft,
        signed: Option<(Value, u16)>,
        held: Kept,
    ) -> Result<Arc<Prepared>, SdkError> {
        // an order (`UAWrapOrder`) has `from`, `batch` and `validUntil` but its nonce is an order lane's (`minNonce`, signed
        // as given), not an envelope lane's: no lane is read or checked for it
        let lane = match envelope(&d.message).filter(|_| d.name != "UAWrapOrder") {
            Some(e) if e.get("nonce").is_none() => Some((
                super::unhex(
                    e.get("from")
                        .and_then(Value::as_str)
                        .ok_or(SdkError::Argument)?,
                )?,
                dec(e.get("batch").ok_or(SdkError::Argument)?)?,
            )),
            _ => None,
        };
        let target = super::gov_target(&d.message);
        let lane = lane
            .as_ref()
            .map(|(from, batch)| (d.contract, from.as_slice(), *batch, target));
        let r = Op::reads(sdk, &d.chain, d.kind, &d.signer, lane).await?;
        #[cfg(any(feature = "pqz", feature = "zether"))]
        let r = r.held_by(held);
        #[cfg(not(any(feature = "pqz", feature = "zether")))]
        drop(held);
        Op::build(sdk, d, signed, r, None)
    }

    /// The read half of `prepare` (CLI-SDK-0010's order): the chain profile's refusals of the kind and the signer, a locked seed,
    /// then the lane's next nonce (when `lane` names one) and the chain's time. Nothing of it depends on a decryption.
    pub(crate) async fn reads(
        sdk: &Arc<Sdk>,
        chain: &str,
        kind: &str,
        signer: &KeyRef,
        lane: Option<Lane<'_>>,
    ) -> Result<Reads, SdkError> {
        let (chain_profile, _, pool) = evm(sdk, chain)?;
        // a kind the chain profile disables (owner 2026-11-22): a PQZ operation, a UA signer of that kind
        if kind == "pqz" {
            super::kind_enabled(&chain_profile, "pqz")?;
        }
        if let KeyRef::Ua { kind, .. } = signer {
            super::ua_kind_enabled(&chain_profile, *kind)?;
        }
        // a locked seed refuses before any read (an `msig`'s slot keys are opened when it signs)
        if !matches!(signer, KeyRef::Msig { .. } | KeyRef::Signed { .. }) {
            drop(super::key_opened(sdk, signer).await?);
        }
        let nonce = match lane {
            Some((contract, from, batch, target)) => {
                Some(lane_nonce(&pool, Address::from(contract), kind, from, batch, target).await?)
            }
            None => None,
        };
        let committed = match (lane, nonce) {
            (Some(l), Some(n)) => super::submit::committed(sdk, chain, l, n).await?,
            _ => vec![],
        };
        let (_, now) = super::head(&pool).await?;
        Ok(Reads {
            #[cfg(any(feature = "pqz", feature = "zether"))]
            seen: vec![],
            nonce,
            now,
            quote: None,
            door: None,
            own: None,
            listing: None,
            committed,
            lane: None,
            #[cfg(any(feature = "pqz", feature = "zether"))]
            sealed: false,
            hash_carry: false,
        })
    }

    /// The offline half of `prepare` (spec §13.1): the typed data and its check built by `scaas-ua` from the draft and the read
    /// half's values `r`, every field listed for review; no request. `verdict`: an `OFFCHAIN` PQZ debit's verdict request,
    /// asked by `submit` (CTR-PQZ-0081). `Argument`: a field the struct refuses.
    pub(crate) fn build(
        sdk: &Arc<Sdk>,
        d: Draft,
        signed: Option<(Value, u16)>,
        r: Reads,
        verdict: Option<Value>,
    ) -> Result<Arc<Prepared>, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, &d.chain)?;
        let uid: [u8; 32] = super::unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        let mut message = d.message;
        let mut lane = None;
        if let Some(e) = envelope(&message).filter(|_| d.name != "UAWrapOrder") {
            let from = super::unhex(
                e.get("from")
                    .and_then(Value::as_str)
                    .ok_or(SdkError::Argument)?,
            )?;
            let batch = dec(e.get("batch").ok_or(SdkError::Argument)?)?;
            let nonce = match e.get("nonce") {
                Some(n) => dec(n)?,
                None => r.nonce().ok_or(SdkError::Internal)?,
            };
            if let Some(e) = envelope_mut(&mut message) {
                e.insert("nonce".into(), Value::String(nonce.to_string()));
            }
            lane = Some((from, batch, nonce));
        } else if let (Some((from, batch)), Some(nonce)) = (&r.lane, r.nonce()) {
            lane = Some((from.to_vec(), *batch, nonce));
        }
        let now = r.now;
        let (quote, door, own, listing) = (r.quote, r.door, r.own, r.listing);
        // the struct's primary type: the row's name, but for `UAPqzRollOver`, signed as the PQZ domain's `UARollOver` (scaas-ua
        // `scaas_typed_data`: the domain named picks the row)
        let primary = match d.name {
            "UAPqzRollOver" => "UARollOver",
            // PQP-0030: the depositor signs the operation with its proof's hash
            "PqzPoolRagequit" => "PqzPoolRagequitAuth",
            n => n,
        };
        let td = match unsigned_entry_of(d.name) {
            // PQP-0169: the digest of a signed direct entry's struct is its job's id
            #[cfg(feature = "pqz")]
            Some(_) if d.kind == "pqz" => scaas_ua::wallet::pqz_pool_typed_data(
                primary,
                &d.contract,
                chain_id,
                &uid,
                &message,
            )?,
            #[cfg(feature = "zether-anon")]
            Some(_) => scaas_ua::wallet::pool_statement_typed_data(
                primary,
                &d.contract,
                chain_id,
                &uid,
                &message,
            )?,
            _ => scaas_typed_data(
                primary,
                Some(domain_name(d.kind)?),
                &d.contract,
                chain_id,
                &uid,
                &message,
            )?,
        };
        let canonical = td
            .to_value()
            .get("message")
            .cloned()
            .ok_or(SdkError::Internal)?;
        // OPL-0005: an operation in flight keeps this one back; only its own retry (the same message, T13b ruling 7) and a
        // cancel (S3 §5) are built
        let retry = |c: &super::state::Row| {
            c.name == d.name
                && super::submit::retried(&c.message) == super::submit::retried(&canonical)
        };
        if !r.committed.is_empty()
            && !r.committed.iter().any(retry)
            && !d.name.contains("CancelNonce")
        {
            return Err(SdkError::LaneCommitted);
        }
        let id = match () {
            // PQP-0129: nobody signs it, its job's id is of the call; a signed direct entry's is its typed digest (PQP-0169)
            #[cfg(feature = "pqz")]
            () if d.kind == "pqz"
                && unsigned_entry_of(d.name).is_some()
                && !carries_signature(d.name) =>
            {
                hex(&scaas_ua::wallet::entries::unsigned_id(
                    d.name,
                    &d.contract,
                    &uid,
                    &d.extra,
                )?)
            }
            () => hex(&td.digest()?),
        };
        let env = envelope(&canonical).cloned().unwrap_or_default();
        let mode = env.get("mode").map(dec).transpose()?.unwrap_or_default();
        // the fee the relayer takes, as the check computes it: a PERCENT envelope's `fee` is a rate in millionths of the amount
        // (closing review P2-4); the check's cap and the review's line are this amount
        let due = if env.is_empty() {
            "0".to_string()
        } else {
            scaas_ua::wallet::fee_due(d.name, &canonical)?
        };
        let expect = match &d.expect {
            Some(f) => f(now, &canonical)?,
            None => Expect::Op {
                op: d.name.into(),
                contract: d.contract,
                chain_id,
                chain_uid: uid,
                message: canonical.clone(),
                max_fee: due.clone(),
                fee_recipient: (mode.bit(1))
                    .then(|| address_of(&env, "feeRecipient"))
                    .flatten(),
                relayer: (mode.bit(0)).then(|| address_of(&env, "relayer")).flatten(),
                now,
                max_window: sdk.window(&d.chain),
            },
        };
        let mut review = Vec::new();
        flatten("", &canonical, &mut review);
        review.extend(d.review);
        let mut extra = d.extra;
        let owner = match d.owner {
            Some((name, slot, m)) => {
                let otd = scaas_typed_data(
                    name,
                    Some(domain_name(d.kind)?),
                    &d.contract,
                    chain_id,
                    &uid,
                    &m,
                )?;
                let om = otd
                    .to_value()
                    .get("message")
                    .cloned()
                    .ok_or(SdkError::Internal)?;
                flatten(slot.trim_end_matches("Sig"), &om, &mut review);
                let ex = Expect::Op {
                    op: name.into(),
                    contract: d.contract,
                    chain_id,
                    chain_uid: uid,
                    message: om,
                    max_fee: "0".into(),
                    fee_recipient: None,
                    relayer: None,
                    now,
                    max_window: sdk.window(&d.chain),
                };
                // the quote's unsigned form carries an empty signature in the slot; `submit` puts the signed one
                extra.as_object_mut().ok_or(SdkError::Internal)?.insert(
                    slot.into(),
                    serde_json::json!({"keyData": "0x", "signature": "0x", "members": []}),
                );
                Some((otd, ex, slot))
            }
            None => None,
        };
        if !env.is_empty() {
            review.push(field("fee.due", &due, &due, Source::Derived));
        }
        review.push(field(
            "contract",
            &hex(&d.contract),
            &hex(&d.contract),
            Source::Derived,
        ));
        if let Some(t) = d.target {
            review.push(field("target", &hex(&t), &hex(&t), Source::Derived));
        }
        let mut touched = d.touched;
        if matches!(d.kind, "token" | "zether" | "pqz") {
            touched.insert(0, d.contract);
        }
        for t in &touched {
            let a = hex(t);
            let listed = chain_profile
                .tokens
                .iter()
                .find(|l| l.address.eq_ignore_ascii_case(&a));
            let display = listed.map_or("unlisted".to_string(), |l| format!("listed {}", l.symbol));
            review.push(field("token", &a, &display, Source::Derived));
        }
        // docs/clients/scaas-sdk.md#linea-local-quote, point 6: no figure can be shown before the call is made
        if quote.as_ref().is_some_and(|q| q.unpriced(&chain_profile)) {
            review.push(field(UNPRICED, UNPRICED_IS, UNPRICED_IS, Source::Derived));
        }
        let entry = match d.ids {
            true if d.name == "UAMetaTransfer" => "mtxExecuteTransfer".to_string(),
            true => return Err(SdkError::Argument),
            false => entry_named(d.name, d.kind)
                .ok_or(SdkError::Argument)?
                .to_string(),
        };
        // PQP-0114: what the verifier learns, on every operation that comes with its request and on no other
        #[cfg(feature = "pqz")]
        if let Some(v) = &verdict {
            use crate::confidential::pqz_pool::learns;
            let l = learns::line(&entry, &canonical, v, r.sealed)?;
            review.push(field(learns::FIELD, &l, &l, Source::Derived));
            let paths = sdk
                .lean(&d.chain)
                .map_or((false, false), |l| l.paths.kinds());
            let at = learns::address(paths.0, paths.1);
            let row = learns::row(&entry, &canonical, v, r.sealed, at)?;
            review.push(field(learns::ROW, &row, &row, Source::Derived));
        }
        // an order row ends on its order's event, not an executed event (the token's and the DEX's trade events, R18)
        let order_hash = |ty: &str, m: &Value| -> Result<[u8; 32], SdkError> {
            Ok(scaas_typed_data(
                ty,
                Some(domain_name(d.kind)?),
                &d.contract,
                chain_id,
                &uid,
                m,
            )?
            .digest()?)
        };
        let inner = canonical.get("order").cloned().unwrap_or_default();
        let fact = match d.name {
            "CancelUAOrder" => Some((
                d.contract,
                CANCELLED_UA,
                order_hash("UATradeOrder", &inner)?,
            )),
            "CancelUAWrapOrder" => {
                Some((d.contract, CANCELLED_UA, order_hash("UAWrapOrder", &inner)?))
            }
            "CancelDexOrder" => Some((d.contract, CANCELLED, order_hash("DexOrder", &inner)?)),
            "UAWrapOrder" => Some((d.contract, FILLED_UA, td.digest()?)),
            _ => None,
        };
        // the contract closes the order of this hash and refuses no unknown one: terms that are not the placed order's (a venue's
        // word) close another and leave it open, which only the hash shows
        if let Some((_, _, h)) = fact.as_ref().filter(|_| d.name.starts_with("Cancel")) {
            let h = hex(h);
            review.push(field(CANCELS_ORDER, &h, &h, Source::Derived));
            review.push(field("cancels.others", OTHERS, OTHERS, Source::Derived));
        }
        let expires_at = env
            .get("validUntil")
            .map(dec)
            .transpose()?
            .map_or(u64::MAX, |v| u64::try_from(v).unwrap_or(u64::MAX));
        // the signing window (T13b ruling 1; the wave-2 fix round's EXTRA (k): one clock, the chain's): not already past on the
        // chain's latest block time `now` (read above; a chain behind the device still signs, as its signing policy checks it),
        // not further than the window from the earlier of that time and the SDK's clock, so an endpoint whose clock runs ahead
        // cannot stretch a signature's life (it can only refuse)
        if env.contains_key("validUntil") {
            let start = now.min(sdk.now());
            if expires_at <= now || expires_at > start.saturating_add(sdk.window(&d.chain)) {
                return Err(SdkError::ValidUntilRefused);
            }
        }
        let p = Arc::new(Prepared {
            id: id.clone(),
            chain: d.chain,
            entry,
            review: std::sync::Mutex::new(review),
            opaque: d.opaque,
            signer: d.signer,
            expires_at,
            t: Typed {
                name: d.name,
                kind: d.kind,
                contract: d.contract,
                td,
                expect,
                message: canonical,
                extra,
                lane,
                ids: d.ids,
                relay_call: d.relay_call,
                owner,
                #[cfg(feature = "pqz")]
                tax: std::sync::OnceLock::new(),
                key_index: d.key_index,
                target: d.target,
                signed,
                fact,
                verdict,
                quote,
                hash_carry: r.hash_carry,
                gas_variants: std::sync::OnceLock::new(),
                #[cfg(any(feature = "zether-anon", feature = "pqz"))]
                signs: std::sync::OnceLock::new(),
                #[cfg(feature = "zether-anon")]
                keep: std::sync::OnceLock::new(),
                #[cfg(feature = "zether-anon")]
                attestation: std::sync::OnceLock::new(),
                #[cfg(feature = "zether-anon")]
                choice: std::sync::OnceLock::new(),
                door,
                own,
                listing,
                pool: std::sync::OnceLock::new(),
                #[cfg(any(feature = "pqz", feature = "zether"))]
                seen: r.seen,
                #[cfg(feature = "pqz")]
                pqz_pool: std::sync::OnceLock::new(),
                #[cfg(feature = "pqz")]
                pqz_keep: std::sync::OnceLock::new(),
                #[cfg(feature = "pqz")]
                exposed: std::sync::OnceLock::new(),
                attempt: std::sync::OnceLock::new(),
                paying: std::sync::OnceLock::new(),
            },
        });
        let mut table = sdk.prepared.lock().unwrap_or_else(PoisonError::into_inner);
        // the table holds what can still be submitted: one past its `validUntil` on the chain's clock is `PreparedStale` anyway
        // (closing review P3: the table no longer grows without bound)
        table.retain(|_, q| q.expires_at > now);
        table.insert(id, p.clone());
        Ok(p)
    }

    /// `p` if it is the one this SDK keeps under its id (`PreparedUnknown` otherwise).
    pub(crate) fn known(sdk: &Sdk, p: &Arc<Prepared>) -> Result<(), SdkError> {
        let t = sdk.prepared.lock().unwrap_or_else(PoisonError::into_inner);
        match t.get(&p.id) {
            Some(q) if Arc::ptr_eq(q, p) => Ok(()),
            _ => Err(SdkError::PreparedUnknown),
        }
    }
}

#[cfg(test)]
mod deposit_tests {
    use super::*;

    #[test]
    fn every_entry_is_classified_deposit_or_not() {
        assert_eq!(
            deposit_classification(&[QUOTABLE, UNMEASURED, BY_VARIANT, BY_FORM]),
            Ok(())
        );
        // positive controls: an unclassified row and a row in both fail
        let fresh: &[(&str, &[&str])] = &[("mtxNewEntry", &["token"])];
        assert!(deposit_classification(&[QUOTABLE, fresh]).is_err());
        let wrap: &[&str] = &["token"];
        assert!(NOT_DEPOSIT.iter().all(|e| !DEPOSIT.contains(e)));
        assert!(deposit_classification(&[&[("mtxWrap", wrap)]]).is_ok());
    }
}
