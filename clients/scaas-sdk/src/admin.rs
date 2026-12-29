// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `admin` (spec §11; plan T18): one entry point per `GovernanceRouter` row of the typed table, `admin_<struct in snake case>`,
//! the request's fields the struct's named fields (the subject `from` the signer's id, `chainUid` the chain profile's, the envelope
//! [`Envelope`]), prepared on the chain profile's router (`ChainProfileMismatch` unless its `eip712Domain()` is the chain profile's router
//! domain) and sent by `Op::quote` / `Op::submit` (spec §13; not door-A entries: self-relay, NODE-GW-0003). A field whose type is a
//! struct or a list of structs (`GrantTerms`, `Env`, `WrapLegLimits[]`, `ChainEntries`, a creation's `TokenConfig` /
//! `DexConfig`, the consent `UASig`) is its named-field JSON text, the node's form, parsed strictly by `scaas-ua`'s typed
//! builders (every field named, no other); a creation's `initHash` is the keccak of the config or initializer call `scaas-ua`
//! encodes. Also: the router's `UACancelNonce` and its keyed `UACancelNonceFor` (CTR-GOV-0033: a lane in the map the router checks
//! for an op on `target`, read as `mtxNonceFor`), the CREATE3 preview ([`Admin::create3_address`]), the rescue vault
//! ([`Admin::sign_rescue_vault`]) and an auditor's consents ([`Admin::sign_zether_auditor_consent`], [`Admin::sign_zether_auditor_list_consent`],
//! [`Admin::sign_pqz_auditor_consent`]). Off by default. UNAUDITED.
use crate::op::{addr20, evm, hex, key_opened, KeyRef, Op, Prepared, ReviewField, Source};
use crate::wallet::ops::{draft, from_of, id32, ids, kind_of, put_envelope, Envelope};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;
use scaas_ua::wallet::entries::{entry, entry_rows};
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub mod delay;
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub mod exclusion;
pub mod pool;
/// PQZ anonymity L4 Task 29: the ASP root
#[cfg(feature = "pqz")]
pub mod pqz_anon;
pub mod records;
/// Zether anonymity L4 Task 26: the exclusion and the ASP root
#[cfg(feature = "zether-anon")]
pub mod zether_anon;

/// The admin module.
#[derive(Clone)]
pub struct Admin {
    sdk: Arc<Sdk>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Sdk {
    /// The admin module (spec §11).
    pub fn admin(self: &Arc<Self>) -> Arc<Admin> {
        Arc::new(Admin { sdk: self.clone() })
    }
}

/// A router row's request beside its fields.
struct Row {
    name: &'static str,
    signer: KeyRef,
    chain: String,
    batch: String,
    chain_uid: Option<String>,
}

/// The longest nested JSON text a field takes, and its deepest nesting (an untrusted decode is bounded by both).
const NESTED_MAX: usize = 64 * 1024;
const NESTED_DEPTH: usize = 8;

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// A nested struct's named-field JSON text: at most 64 KiB and eight levels (`Argument`).
fn nested(s: &str) -> Result<Value, SdkError> {
    if s.len() > NESTED_MAX {
        return Err(SdkError::Argument);
    }
    let v: Value = serde_json::from_str(s).map_err(|_| SdkError::Argument)?;
    if depth(&v) > NESTED_DEPTH || !(v.is_object() || v.is_array()) {
        return Err(SdkError::Argument);
    }
    Ok(v)
}

/// A uint of at most 32 bits as its JSON number (`Argument`).
fn small(s: &str) -> Result<Value, SdkError> {
    s.parse::<u32>()
        .map(Value::from)
        .map_err(|_| SdkError::Argument)
}

/// The field types of the request structs: `s` a scalar as its text (hex, or decimal for a uint), `n` a uint of at most 32
/// bits, `b` a bool, `v` a list of scalars, `j` / `xj` a struct as named-field JSON text, `x` an unsigned scalar, `po` the
/// create-token request's pool ([`pool`]: `"default"`, `"custom"`, `"off"`; `None` is `"default"`), `o` a 32-byte word that may be
/// left out: `None` is signed as 0, "none given" (PFS-0021).
macro_rules! ty {
    (s) => { String };
    (n) => { String };
    (b) => { bool };
    (v) => { Vec<String> };
    (j) => { String };
    (x) => { String };
    (xj) => { String };
    (po) => { Option<String> };
    (o) => { Option<String> };
}

/// A field into the signed message (`fields`) or the entry's unsigned arguments (`extra`).
macro_rules! put {
    (s, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), json!($v));
    };
    (n, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), small(&$v)?);
    };
    (b, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), json!($v));
    };
    (v, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), json!($v));
    };
    (j, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), nested(&$v)?);
    };
    (x, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $x.insert($k.into(), json!($v));
    };
    (xj, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $x.insert($k.into(), nested(&$v)?);
    };
    (po, $k:expr, $v:expr, $f:ident, $x:ident) => {
        if let Some(p) = $v {
            $x.insert($k.into(), json!(p));
        }
    };
    (o, $k:expr, $v:expr, $f:ident, $x:ident) => {
        $f.insert($k.into(), json!($v.unwrap_or_else(|| hex(&[0; 32]))));
    };
}

/// A field from a vector row's message (`m`) or unsigned arguments (`x`), the tests' table-driven form.
#[cfg(test)]
macro_rules! take {
    (s, $k:expr, $m:ident, $x:ident) => {
        text(&$m[$k])
    };
    (n, $k:expr, $m:ident, $x:ident) => {
        text(&$m[$k])
    };
    (b, $k:expr, $m:ident, $x:ident) => {
        $m[$k].as_bool().unwrap_or_default()
    };
    (v, $k:expr, $m:ident, $x:ident) => {
        $m[$k]
            .as_array()
            .map(|a| a.iter().map(text).collect())
            .unwrap_or_default()
    };
    (j, $k:expr, $m:ident, $x:ident) => {
        $m[$k].to_string()
    };
    (x, $k:expr, $m:ident, $x:ident) => {
        text(&$x[$k])
    };
    (xj, $k:expr, $m:ident, $x:ident) => {
        $x[$k].to_string()
    };
    (po, $k:expr, $m:ident, $x:ident) => {
        $x.get($k).map(text)
    };
    (o, $k:expr, $m:ident, $x:ident) => {
        Some(text(&$m[$k]))
    };
}

#[cfg(test)]
fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}

macro_rules! router_ops {
    ($( $req:ident, $f:ident, $name:literal { $( $field:ident : $k:ident => $json:literal ),* } )*) => {
        $(
            // UniFFI's derive reads a literal doc only, never `concat!`
            /// A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
            #[doc = $name]
            #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
            #[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
            #[serde(deny_unknown_fields)]
            pub struct $req {
                pub signer: KeyRef,
                pub chain: String,
                /// the lane, decimal
                pub batch: String,
                $( pub $field: ty!($k), )*
                /// the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
                pub chain_uid: Option<String>,
                pub envelope: Envelope,
            }
        )*
        impl Admin {
            $(
                #[doc = concat!("Prepares `", $name, "` (spec §11): `ChainProfileMismatch`, `Argument`, `WalletLocked`.")]
                pub async fn $f(&self, req: $req) -> Result<Arc<Prepared>, SdkError> {
                    #[allow(unused_mut)]
                    let (mut fields, mut extra) = (Map::new(), Map::new());
                    $( put!($k, $json, req.$field, fields, extra); )*
                    let r = Row { name: $name, signer: req.signer, chain: req.chain, batch: req.batch, chain_uid: req.chain_uid };
                    Box::pin(self.router(r, fields, extra, req.envelope)).await
                }
            )*
            /// The tests' table-driven form: a row's struct from its named fields.
            #[cfg(test)]
            #[allow(clippy::too_many_arguments)]
            pub(crate) async fn prepare_row(&self, name: &str, signer: KeyRef, chain: String, batch: String, m: &Value,
                x: &Value, envelope: Envelope) -> Result<Arc<Prepared>, SdkError> {
                match name {
                    $( $name => Box::pin(self.$f($req { signer, chain, batch, $( $field: take!($k, $json, m, x), )*
                        chain_uid: m.get("chainUid").map(text), envelope })).await, )*
                    _ => Err(SdkError::Argument),
                }
            }
        }
    };
}

router_ops! {
UaGrantRole, admin_ua_grant_role, "UAGrantRole" { target: s => "target", bit: n => "bit", account: s => "account" }
    UaRevokeRole, admin_ua_revoke_role, "UARevokeRole" { target: s => "target", bit: n => "bit", account: s => "account" }
    UaSetGrant, admin_ua_set_grant, "UASetGrant" { target: s => "target", bit: n => "bit", holder: s => "holder", terms: j => "terms" }
    UaCancelGrant, admin_ua_cancel_grant, "UACancelGrant" { target: s => "target", bit: n => "bit", account: s => "account" }
    UaDisableFeature, admin_ua_disable_feature, "UADisableFeature" { target: s => "target", bit: n => "bit" }
    UaTransferAdmin, admin_ua_transfer_admin, "UATransferAdmin" { target: s => "target", new_admin: s => "newAdmin" }
    UaAcceptAdmin, admin_ua_accept_admin, "UAAcceptAdmin" { target: s => "target" }
    UaRenounceAdmin, admin_ua_renounce_admin, "UARenounceAdmin" { target: s => "target" }
    UaRenounceRole, admin_ua_renounce_role, "UARenounceRole" { target: s => "target", bit: n => "bit" }
    UaMint, admin_ua_mint, "UAMint" { target: s => "target", to: s => "to", amount: s => "amount" }
    UaMintToUA, admin_ua_mint_to_ua, "UAMintToUA" { target: s => "target", to: s => "to", amount: s => "amount" }
    UaDisableWrap, admin_ua_disable_wrap, "UADisableWrap" { target: s => "target", leg: s => "leg", reason: s => "reason" }
    UaProposeRate, admin_ua_propose_rate, "UAProposeRate" { target: s => "target", leg: s => "leg", num: s => "num", den: s => "den" }
    UaCancelRate, admin_ua_cancel_rate, "UACancelRate" { target: s => "target" }
    UaExecuteRate, admin_ua_execute_rate, "UAExecuteRate" { target: s => "target" }
    UaSetMarket, admin_ua_set_market, "UASetMarket" { target: s => "target", base: s => "base", quote: s => "quote", listed: b => "listed" }
    UaSetExchangeTarget, admin_ua_set_exchange_target, "UASetExchangeTarget" { target: s => "target", exchange_target: s => "exchangeTarget", listed: b => "listed" }
    UaSetListedOnly, admin_ua_set_listed_only, "UASetListedOnly" { target: s => "target", on: b => "on" }
    UaSetFeeSplit, admin_ua_set_fee_split, "UASetFeeSplit" { target: s => "target", relayer_share_ppm: n => "relayerSharePpm", treasury: s => "treasury" }
    UaFreeze, admin_ua_freeze, "UAFreeze" { target: s => "target", account: s => "account", ref_id: s => "ref", record_id: s => "recordId" }
    UaUnfreeze, admin_ua_unfreeze, "UAUnfreeze" { target: s => "target", account: s => "account", ref_id: s => "ref" }
    UaForceTransfer, admin_ua_force_transfer, "UAForceTransfer" { target: s => "target", record_id: s => "recordId", amount: s => "amount" }
    UaPause, admin_ua_pause, "UAPause" { target: s => "target", ref_id: s => "ref", until: s => "until" }
    UaUnpause, admin_ua_unpause, "UAUnpause" { target: s => "target", ref_id: s => "ref" }
    UaRecordOrder, admin_ua_record_order, "UARecordOrder" { target: s => "target", order_id: s => "orderId", document_hash: o => "documentHash", subject: s => "subject", beneficiary: s => "beneficiary", max_amount: s => "maxAmount", freeze_until: s => "freezeUntil" }
    UaRevokeOrder, admin_ua_revoke_order, "UARevokeOrder" { target: s => "target", record_id: s => "recordId", reason_ref: s => "reasonRef" }
    UaOperatorTransfer, admin_ua_operator_transfer, "UAOperatorTransfer" { target: s => "target", account: s => "account", to: s => "to", amount: s => "amount", ref_id: s => "ref" }
    UaSetTaxRate, admin_ua_set_tax_rate, "UASetTaxRate" { target: s => "target", rate_ppm: n => "ratePpm" }
    UaSetTaxRecipient, admin_ua_set_tax_recipient, "UASetTaxRecipient" { target: s => "target", tax_recipient: s => "taxRecipient" }
    UaSetConfTaxClass, admin_ua_set_conf_tax_class, "UASetConfTaxClass" { target: s => "target", tax_class: n => "taxClass", tax_mode: n => "taxMode", rate_min_ppm: n => "rateMinPpm", rate_max_ppm: n => "rateMaxPpm", capped: b => "capped", floor: s => "floor" }
    UaRetireConfTaxClass, admin_ua_retire_conf_tax_class, "UARetireConfTaxClass" { target: s => "target", tax_class: n => "taxClass" }
    UaSetConfMinAmt, admin_ua_set_conf_min_amt, "UASetConfMinAmt" { target: s => "target", min_amt: s => "minAmt" }
    UaSetConfFeeFloors, admin_ua_set_conf_fee_floors, "UASetConfFeeFloors" { target: s => "target", fee_rate_ppm: n => "feeRatePpm", fee_floor: s => "feeFloor" }
    UaSetConfTaxAccount, admin_ua_set_conf_tax_account, "UASetConfTaxAccount" { target: s => "target", account: s => "account" }
    UaSetTaxAccountOf, admin_ua_set_tax_account_of, "UASetTaxAccountOf" { target: s => "target", seller: s => "seller", account: s => "account" }
    UaPqzSetVerifier, admin_ua_pqz_set_verifier, "UAPqzSetVerifier" { target: s => "target", next: s => "next" }
    UaPqzCancelVerifier, admin_ua_pqz_cancel_verifier, "UAPqzCancelVerifier" { target: s => "target" }
    UaPqzRevokeVerifier, admin_ua_pqz_revoke_verifier, "UAPqzRevokeVerifier" { target: s => "target" }
    UaSetProofStore, admin_ua_set_proof_store, "UASetProofStore" { target: s => "target", next: n => "next" }
    UaSetAuditorKey, admin_ua_set_auditor_key, "UASetAuditorKey" { target: s => "target", new_key: s => "newKey", epoch: n => "epoch", pop: x => "pop" }
    UaSetAuditorUA, admin_ua_set_auditor_ua, "UASetAuditorUA" { target: s => "target", new_auditor: s => "newAuditor", epoch: n => "epoch", consent: xj => "consent" }
    UaEnrolAuditorKey, admin_ua_enrol_auditor_key, "UAEnrolAuditorKey" { target: s => "target", key: s => "key", pop: x => "pop" }
    UaEnableAuditor, admin_ua_enable_auditor, "UAEnableAuditor" { target: s => "target", auditor_ua: s => "auditorUA" }
    UaDisableAuditor, admin_ua_disable_auditor, "UADisableAuditor" { target: s => "target", auditor_ua: s => "auditorUA" }
    UaSetUaAuditor, admin_ua_set_ua_auditor, "UASetUaAuditor" { target: s => "target", ua: s => "ua", auditor_ua: s => "auditorUA" }
    UaSetUaAuditorGroup, admin_ua_set_ua_auditor_group, "UASetUaAuditorGroup" { target: s => "target", ua: s => "ua", group: n => "group" }
    UaSetGroupAuditor, admin_ua_set_group_auditor, "UASetGroupAuditor" { target: s => "target", group: n => "group", auditor_ua: s => "auditorUA" }
    UaSetVerifierFee, admin_ua_set_verifier_fee, "UASetVerifierFee" { target: s => "target", next: s => "next" }
    UaSetWrapLimits, admin_ua_set_wrap_limits, "UASetWrapLimits" { target: s => "target", legs: j => "legs", net_unwrap: b => "netUnwrap", wrap_list: b => "wrapList", unwrap_list: b => "unwrapList" }
    UaSetWrapMember, admin_ua_set_wrap_member, "UASetWrapMember" { target: s => "target", account: s => "account", can_wrap: b => "canWrap", can_unwrap: b => "canUnwrap" }
    UaSetMaxSupply, admin_ua_set_max_supply, "UASetMaxSupply" { target: s => "target", max_supply: s => "maxSupply" }
    UaSetMaxWrapSupply, admin_ua_set_max_wrap_supply, "UASetMaxWrapSupply" { target: s => "target", max_wrap_supply: s => "maxWrapSupply" }
    UaSetAllowed, admin_ua_set_allowed, "UASetAllowed" { target: s => "target", accounts: v => "accounts", on: b => "on" }
    UaSetDenied, admin_ua_set_denied, "UASetDenied" { target: s => "target", accounts: v => "accounts", on: b => "on" }
    UaEnableFeature, admin_ua_enable_feature, "UAEnableFeature" { target: s => "target", bit: n => "bit" }
    UaPublishTokenEnv, admin_ua_publish_token_env, "UAPublishTokenEnv" { target: s => "target", kind: n => "kind", env_version: n => "envVersion", env: j => "env" }
    UaPublishDexEnv, admin_ua_publish_dex_env, "UAPublishDexEnv" { target: s => "target", env_version: n => "envVersion", env: j => "env" }
    UaPublishClassEnv, admin_ua_publish_class_env, "UAPublishClassEnv" { target: s => "target", contract_class: n => "contractClass", kind: n => "kind", env_version: n => "envVersion", env: j => "env" }
    UaDeprecateToken, admin_ua_deprecate_token, "UADeprecateToken" { target: s => "target", kind: n => "kind", version: s => "version", reason: s => "reason" }
    UaDeprecateDex, admin_ua_deprecate_dex, "UADeprecateDex" { target: s => "target", version: s => "version", reason: s => "reason" }
    UaDeprecateRelease, admin_ua_deprecate_release, "UADeprecateRelease" { target: s => "target", contract_class: n => "contractClass", kind: n => "kind", version: s => "version", reason: s => "reason" }
    UaSetTokenKindEnabled, admin_ua_set_token_kind_enabled, "UASetTokenKindEnabled" { target: s => "target", kind: n => "kind", on: b => "on" }
    UaSetClassKindEnabled, admin_ua_set_class_kind_enabled, "UASetClassKindEnabled" { target: s => "target", contract_class: n => "contractClass", kind: n => "kind", on: b => "on" }
    UaSetKycProvider, admin_ua_set_kyc_provider, "UASetKycProvider" { target: s => "target", provider: s => "provider", enabled: b => "enabled" }
    UaSetCompliance, admin_ua_set_compliance, "UASetCompliance" { target: s => "target", accounts: v => "accounts", flags: v => "flags", until: v => "until" }
    UaCreateToken, admin_ua_create_token, "UACreateToken" { target: s => "target", kind: n => "kind", version: s => "version", salt: s => "salt", config: xj => "config", pool: po => "pool" }
    UaCreateDex, admin_ua_create_dex, "UACreateDex" { target: s => "target", version: s => "version", salt: s => "salt", config: xj => "config" }
    UaCreateInstance, admin_ua_create_instance, "UACreateInstance" { target: s => "target", contract_class: n => "contractClass", kind: n => "kind", version: s => "version", salt: s => "salt", init_call: x => "init_call" }
    UaSetChainEntries, admin_ua_set_chain_entries, "UASetChainEntries" { target: s => "target", entries: j => "entries" }
    UaApproveTokenRelease, admin_ua_approve_token_release, "UAApproveTokenRelease" { target: s => "target", kind: n => "kind", version: s => "version", env_version: n => "envVersion", initcode_hash: s => "initcodeHash", impl_args_hash: s => "implArgsHash", factory: s => "factory", admin_generation: n => "adminGeneration", until: s => "until" }
    UaApproveDexRelease, admin_ua_approve_dex_release, "UAApproveDexRelease" { target: s => "target", version: s => "version", env_version: n => "envVersion", initcode_hash: s => "initcodeHash", impl_args_hash: s => "implArgsHash", factory: s => "factory", admin_generation: n => "adminGeneration", until: s => "until" }
    UaApproveRelease, admin_ua_approve_release, "UAApproveRelease" { target: s => "target", contract_class: n => "contractClass", kind: n => "kind", version: s => "version", env_version: n => "envVersion", init_selector: s => "initSelector", interface_id: s => "interfaceId", initcode_hash: s => "initcodeHash", impl_args_hash: s => "implArgsHash", factory: s => "factory", admin_generation: n => "adminGeneration", until: s => "until" }
    UaRevokeApproval, admin_ua_revoke_approval, "UARevokeApproval" { target: s => "target", key: s => "key" }
    UaCancelNonce, admin_ua_cancel_nonce, "UACancelNonce" { lane: s => "lane" }
    UaCancelNonceFor, admin_ua_cancel_nonce_for, "UACancelNonceFor" { target: s => "target", lane: s => "lane" }
}

/// A rescue vault's admin operation (CTR-GOV-0025): `seq` the vault's shared order, from 1.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum RescueOp {
    /// `setRescuer(seq, newRescuer)`, `new_rescuer` an address (not 0)
    SetRescuer { seq: u64, new_rescuer: String },
    /// `rotateAdmin(seq, newAdmin)`, `new_admin` a native UA (not 0)
    RotateAdmin { seq: u64, new_admin: String },
}

/// The rescue vault's signature request: the vault's admin key (a native EVM key) and the operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RescueVault {
    pub signer: KeyRef,
    pub vault: String,
    pub op: RescueOp,
}

/// A signed rescue-vault operation: its typed digest and the admin's 65-byte signature, both `0x` hex.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct SignedRescue {
    pub digest: String,
    pub signature: String,
}

/// A creation's CREATE3 addresses (`scaas-ua` `create3_address`): the salt `s`, the proxy, the instance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct Create3Preview {
    pub s: String,
    pub proxy: String,
    pub instance: String,
}

/// The new auditor's consent to a set-auditor (spec 2026-11-18 set-auditor §5.2): `AuditorConsent(token, auditor, epoch,
/// chainUid)` in the confidential token's domain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AuditorConsent {
    /// PQZ: the auditor's UA key; Zether: the auditor's Zether UA (`kind` 0x0141)
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub epoch: u32,
}

/// An auditor's consent to enter a Zether token's auditor list (ABS-0006): `AuditorListConsent(token, auditor,
/// keyVersion, chainUid)` in the token's domain, no epoch; `keyVersion` is 0, since on Zether the auditor's UA is its key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AuditorListConsent {
    /// the auditor's Zether UA (`kind` 0x0141)
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
}

/// The named warning of a `minAmt` that leaves an outsider one possible amount of a payment (PTX-0005), in the review the holder
/// signs from.
pub const MIN_AMT_LEAVES_ONE_AMOUNT: &str = "MIN_AMT_LEAVES_ONE_AMOUNT";
/// What a wallet shows with it.
pub const MIN_AMT_LEAVES_ONE_AMOUNT_TEXT: &str =
    "with the token's ceiling and a tax class in force, this least amount leaves at most one \
possible price: anyone can tell what every such payment is worth";

/// Whether the `minAmt` of the message `m` leaves one amount on its target, by the target's ceiling and classes at the latest
/// block. A read that fails is its error, never "no warning".
async fn one_amount(sdk: &Sdk, chain: &str, m: &Map<String, Value>) -> Result<bool, SdkError> {
    use crate::tax::terms;
    use scaas_ua::tax::TaxClass;
    let text = |k: &str| m.get(k).and_then(Value::as_str).ok_or(SdkError::Argument);
    let target = Address::from(addr20(&text("target")?.to_ascii_lowercase())?);
    let min: u64 = text("minAmt")?.parse().map_err(|_| SdkError::Argument)?;
    let (_, _, pool) = evm(sdk, chain)?;
    let p = &pool;
    let (classes, max) =
        crate::line::read_one(p, BlockChoice::Latest, Purpose::Plain, |at| async move {
            let classes = terms::classes(p, &at, target).await?;
            let classes: Vec<_> = classes.iter().map(TaxClass::from).collect();
            let max = crate::line::view_at(p, &at, target, terms::maxShieldedCall {}).await?;
            Ok((classes, max))
        })
        .await?;
    Ok(terms::collapses(&classes, min, max.saturating_to()))
}

impl Admin {
    /// A router row: `from` the signer's id, `fields`, `chainUid` the chain profile's where the struct has one, the envelope; a
    /// creation's `initHash` the keccak of what `scaas-ua` encodes of its config or initializer call.
    #[allow(clippy::too_many_arguments)]
    async fn router(
        &self,
        r: Row,
        fields: Map<String, Value>,
        mut extra: Map<String, Value>,
        env: Envelope,
    ) -> Result<Arc<Prepared>, SdkError> {
        // public-wraps spec §3: the pool's `mode` written and `AUDITOR_BLIND_TO_POOL` decided from the request alone,
        // before any read
        let blind = if r.name == "UACreateToken" {
            let p = extra.remove("pool");
            let kind = fields
                .get("kind")
                .and_then(Value::as_u64)
                .ok_or(SdkError::Argument)?;
            let config = extra.get_mut("config").ok_or(SdkError::Argument)?;
            pool::apply(kind, p.as_ref().and_then(Value::as_str), config)?
        } else {
            false
        };
        let Row {
            name,
            signer,
            chain,
            batch,
            chain_uid,
        } = r;
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (chain_profile, _, _) = evm(&sdk, &chain)?;
                let router = addr20(
                    &chain_profile
                        .router
                        .clone()
                        .ok_or(SdkError::Argument)?
                        .to_ascii_lowercase(),
                )?;
                let kind = kind_of(&sdk, &chain, name, router).await?;
                if kind != "gov_router" {
                    return Err(SdkError::Argument);
                }
                let row = entry_rows()
                    .into_iter()
                    .find(|r| r.name == name && r.kinds.contains(&kind))
                    .ok_or(SdkError::Argument)?;
                let mut m = Map::new();
                m.insert("from".into(), json!(from_of(&sdk, &signer, name).await?));
                m.extend(fields);
                match (row.fields.contains("bytes32 chainUid"), chain_uid) {
                    (true, w) => {
                        let w = w.unwrap_or(chain_profile.chain_uid);
                        m.insert("chainUid".into(), json!(hex(&id32(&w)?)));
                    }
                    (false, None) => {}
                    (false, Some(_)) => return Err(SdkError::Argument),
                }
                put_envelope(&mut m, &batch, &env);
                // PTX-0005: what the value leaves an outsider to guess, from the token's own terms, before anything is prepared
                let one_amount = match name {
                    "UASetConfMinAmt" => one_amount(&sdk, &chain, &m).await?,
                    _ => false,
                };
                let extra = Value::Object(extra);
                if row.plan.contains("init!") || row.plan.contains("initcall!") {
                    // the entry built once unsigned at nonce 0 names the initHash of the config it encodes
                    let mut probe = m.clone();
                    probe.insert("nonce".into(), json!("0"));
                    let unsigned = json!({"keyData": "0x", "signature": "0x", "members": []});
                    let b = entry(
                        name,
                        kind,
                        &router,
                        &Value::Object(probe),
                        &extra,
                        &unsigned,
                    )?;
                    let h = b
                        .message
                        .get("initHash")
                        .cloned()
                        .ok_or(SdkError::Internal)?;
                    m.insert("initHash".into(), h);
                }
                let mut d = draft(chain, name, kind, router, m, signer);
                d.extra = extra;
                let p = Op::prepare(&sdk, d).await?;
                if blind {
                    p.add_review(ReviewField {
                        name: "warning".into(),
                        value: pool::AUDITOR_BLIND_TO_POOL.into(),
                        display: pool::AUDITOR_BLIND_TO_POOL_TEXT.into(),
                        source: Source::Derived,
                    });
                }
                if one_amount {
                    p.add_review(ReviewField {
                        name: "warning".into(),
                        value: MIN_AMT_LEAVES_ONE_AMOUNT.into(),
                        display: MIN_AMT_LEAVES_ONE_AMOUNT_TEXT.into(),
                        source: Source::Derived,
                    });
                }
                Ok(p)
            })
            .await
    }

    /// The CREATE3 addresses of a creation by `factory` (the router's creations: `UACreateToken`, `UACreateDex`,
    /// `UACreateInstance`): pure, `scaas-ua` `create3_address`.
    pub fn create3_address(
        &self,
        factory: String,
        creator_id: String,
        contract_class: u16,
        kind: u16,
        salt: String,
    ) -> Result<Create3Preview, SdkError> {
        let c = scaas_ua::factory::create3_address(
            &addr20(&factory.to_ascii_lowercase())?,
            &id32(&creator_id)?,
            contract_class,
            kind,
            &id32(&salt)?,
        );
        Ok(Create3Preview {
            s: hex(&c.s),
            proxy: hex(&c.proxy),
            instance: hex(&c.instance),
        })
    }

    /// Signs a rescue-vault operation (CTR-GOV-0025): the typed data `scaas-ua` builds from the named fields
    /// (`rescue_vault_typed_data`, the vault's chain-neutral domain), signed by the admin's native EVM key; the review is the
    /// operation itself. `Argument`: `seq` 0, a zero rescuer, a new admin that is not a native UA, a key that is not an EVM key.
    pub async fn sign_rescue_vault(&self, req: RescueVault) -> Result<SignedRescue, SdkError> {
        use scaas_ua::wallet::{
            rescue_vault_typed_data, sign_typed_by, AllowAnyTypedData, Expect, RescueVaultOp,
        };
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let vault = addr20(&req.vault.to_ascii_lowercase())?;
                let op = match &req.op {
                    RescueOp::SetRescuer { seq, new_rescuer } => RescueVaultOp::SetRescuer {
                        seq: *seq,
                        new_rescuer: addr20(&new_rescuer.to_ascii_lowercase())?,
                    },
                    RescueOp::RotateAdmin { seq, new_admin } => RescueVaultOp::RotateAdmin {
                        seq: *seq,
                        new_admin: id32(new_admin)?,
                    },
                };
                let td = rescue_vault_typed_data(&vault, op)?;
                let crate::op::Key::Native(_, k) = key_opened(&sdk, &req.signer).await? else {
                    return Err(SdkError::Argument);
                };
                // the typed data is built here from the named fields: what is signed is the operation asked
                let sig = sign_typed_by(&k, &td, Expect::Any(AllowAnyTypedData))?;
                Ok(SignedRescue {
                    digest: hex(&td.digest()?),
                    signature: hex(&sig),
                })
            })
            .await
    }

    /// The new auditor's consent on a PQZ token (`AuditorConsent`, for `UASetAuditorUA`): the auditor UA's `UASig` under
    /// `auditor-consent`, JSON (the `consent` argument). `PqzAuditorNative` for a native (address) auditor, before any read;
    /// `Argument` for another domain kind.
    pub async fn sign_pqz_auditor_consent(&self, req: AuditorConsent) -> Result<String, SdkError> {
        self.consent(req, "pqz", false).await
    }

    /// The new auditor's consent on a Zether token (`AuditorConsent`, for `UASetAuditorKey`): the Zether key's proof of
    /// possession over the token's consent, `0x` hex (the `pop` argument), by `scaas-ua`'s Zether facade (`auditorPop`).
    /// `Argument` for another domain kind.
    pub async fn sign_zether_auditor_consent(
        &self,
        req: AuditorConsent,
    ) -> Result<String, SdkError> {
        self.consent(req, "zether", false).await
    }

    /// The auditor's consent to a Zether token's auditor list (`AuditorListConsent`, for `UAEnrolAuditorKey`): the Zether key's
    /// proof of possession over it, `0x` hex (the `pop` argument), by `scaas-ua`'s Zether facade (`auditorListPop`); neither
    /// it nor [`Admin::sign_zether_auditor_consent`]'s verifies as the other. `Argument` for another domain kind.
    pub async fn sign_zether_auditor_list_consent(
        &self,
        req: AuditorListConsent,
    ) -> Result<String, SdkError> {
        let req = AuditorConsent {
            signer: req.signer,
            chain: req.chain,
            token: req.token,
            epoch: 0,
        };
        self.consent(req, "zether", true).await
    }

    /// `list`: a Zether token's list consent, which has no epoch.
    async fn consent(
        &self,
        req: AuditorConsent,
        want: &'static str,
        list: bool,
    ) -> Result<String, SdkError> {
        // a group auditor has no consent path (M16; PLANNED)
        if matches!(req.signer, KeyRef::BlsMulti { .. }) {
            return Err(SdkError::Argument);
        }
        // a native (address) auditor of a PQZ token: refused up front (controller call, owner auto-run 2026-11-19); a native id
        // holds no PQZ key (CTR-UA-0032), so the token refuses it at `_keyOf` before the consent is read
        if want == "pqz" && matches!(req.signer, KeyRef::Native { .. } | KeyRef::Imported { .. }) {
            return Err(SdkError::PqzAuditorNative);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let token = addr20(&req.token.to_ascii_lowercase())?;
                // a confidential token's domain (the consent has no entry row of its own: `UAShield`'s kinds are the same two)
                let kind = kind_of(&sdk, &req.chain, "UAShield", token).await?;
                if kind != want {
                    return Err(SdkError::Argument);
                }
                let (chain_id, uid) = ids(&sdk, &req.chain)?;
                let from = from_of(&sdk, &req.signer, "UASetAuditorUA").await?;
                #[cfg(not(feature = "pqz"))]
                let _ = from;
                #[cfg(not(feature = "zether"))]
                let _ = list;
                #[cfg(not(any(feature = "pqz", feature = "zether")))]
                let _ = (chain_id, uid);
                match kind {
                    #[cfg(feature = "pqz")]
                    "pqz" => {
                        let m = json!({"token": hex(&token), "auditor": from, "epoch": req.epoch, "chainUid": hex(&uid)});
                        let td = scaas_ua::wallet::scaas_typed_data(
                            "AuditorConsent",
                            Some(crate::op::domain_name(kind)?),
                            &token,
                            chain_id,
                            &uid,
                            &m,
                        )?;
                        let canonical = td.to_value().get("message").cloned().ok_or(SdkError::Internal)?;
                        let ex = scaas_ua::wallet::Expect::Op {
                            op: "AuditorConsent".into(),
                            contract: token,
                            chain_id,
                            chain_uid: uid,
                            message: canonical,
                            max_fee: "0".into(),
                            fee_recipient: None,
                            relayer: None,
                            now: 0,
                            max_window: 0,
                        };
                        // an `msig` auditor: its `UASig{"", "", members}` by the slots named (`account::msig`)
                        #[cfg(feature = "account")]
                        if let KeyRef::Msig { ua, slots } = &req.signer {
                            let check = crate::account::msig::Check::Entry(&td, &ex);
                            let s = crate::account::msig::sign_typed(&sdk, &req.chain, ua, slots, &check)
                                .await?;
                            return Ok(scaas_ua::json::uasig_json(&s));
                        }
                        let k = key_opened(&sdk, &req.signer).await?;
                        let s = crate::op::submit::sign_one(&sdk, &k, &td, &ex).await?;
                        Ok(json!({"keyData": hex(&s.key_data), "signature": hex(&s.signature), "members": []})
                            .to_string())
                    }
                    #[cfg(feature = "zether")]
                    "zether" => {
                        let KeyRef::Ua { seed, kind: 0x0141, account, index: 0 } = &req.signer else {
                            return Err(SdkError::Argument);
                        };
                        let (_s, key) = crate::confidential::handle(&sdk, seed, *account)?;
                        let mut q = json!({"curve": "bls12381", "chainId": chain_id.to_string(), "chainUid": hex(&uid),
                            "token": hex(&token)});
                        let cmd = if list {
                            "auditorListPop"
                        } else {
                            crate::confidential::set(&mut q, "epoch", json!(req.epoch))?;
                            "auditorPop"
                        };
                        let out = key.call(cmd, q.to_string().as_bytes())?;
                        let v: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
                        let pop = v.get("pop").and_then(Value::as_str).ok_or(SdkError::Internal)?;
                        crate::op::unhex(pop)?;
                        Ok(pop.to_string())
                    }
                    _ => Err(SdkError::FeatureMissing),
                }
            })
            .await
    }
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
