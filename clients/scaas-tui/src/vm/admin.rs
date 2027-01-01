// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The admin forms (plan T10, feature `admin`; spec §5.8, Q-T4; CLI-TUI-0002): one form per `GovernanceRouter` entry of the
//! SDK's `admin` module (`admin_<struct>`), the router's creations with their CREATE3 address preview. The SDK lists no
//! entry's fields (no `entries()` / `describe(entry)` on `dev`), so the TUI holds Q-T4's fallback (a): this table, a copy of
//! the SDK's `router_ops!` list (struct, entry point, row, the CLI's name, each field and its type class), held equal to the
//! SDK's source and to `scaas-ua`'s `gov_router` rows both ways by `tests/admin.rs`. A form is one text field per named
//! field, then the lane, the chain word and the envelope; its request is the SDK's struct, built from the named fields by
//! the struct's own `Deserialize` (every field named, no other), and goes through the same review, gate and activity row as
//! any operation. Type classes (the SDK's): `s` a scalar as text, `n` a uint of at most 32 bits, `b` yes / no, `v` a list
//! (comma-separated), `j` / `xj` a struct as its named-field JSON text, `x` an unsigned argument. UNAUDITED.

use super::seeds::Form;
use super::send::{self, envelope, needed, optional, Ctx, Req, CANCELLED, LANE};
use scaas_sdk::op::SubmitPath;
use serde_json::{json, Map, Value};

/// One entry: the SDK's struct, entry point and row, the CLI's name, its fields (the struct's names) and their classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub strukt: &'static str,
    pub call: &'static str,
    pub name: &'static str,
    pub cli: &'static str,
    pub fields: &'static [(&'static str, &'static str)],
}

/// The chain word field (`chain_uid`; empty: the chain profile's).
pub const CHAIN_UID: &str = "chain uid";
/// A `b` field's words and a `v` field's separator.
pub const YES_NO: &str = "a yes / no field takes yes or no";
/// The creations, whose review shows the CREATE3 preview.
pub const CREATIONS: [&str; 3] = ["UACreateToken", "UACreateDex", "UACreateInstance"];

macro_rules! entries {
    ($( $req:ident, $f:ident, $name:literal, $cli:literal { $( $field:ident : $k:ident ),* } )*) => {
        /// Every entry, in the SDK's order.
        pub const ENTRIES: &[Entry] = &[
            $( Entry {
                strukt: stringify!($req),
                call: stringify!($f),
                name: $name,
                cli: $cli,
                fields: &[ $( (stringify!($field), stringify!($k)) ),* ],
            }, )*
        ];

        /// The SDK's struct of entry `i` from its named-field JSON (the struct's `Deserialize`): whether it reads.
        pub fn reads(i: usize, v: &Value) -> bool {
            use scaas_sdk::admin as a;
            let mut n = 0usize;
            $(
                if n == i {
                    return serde_json::from_value::<a::$req>(v.clone()).is_ok();
                }
                n += 1;
            )*
            let _ = n;
            false
        }

        /// The SDK's prepare of entry `i` with `v` (the Runner's).
        pub async fn prepare(
            admin: &scaas_sdk::admin::Admin,
            i: usize,
            v: Value,
        ) -> Result<std::sync::Arc<scaas_sdk::op::Prepared>, scaas_sdk::SdkError> {
            use scaas_sdk::admin as a;
            let mut n = 0usize;
            $(
                if n == i {
                    let r: a::$req = serde_json::from_value(v).map_err(|_| scaas_sdk::SdkError::Argument)?;
                    return admin.$f(r).await;
                }
                n += 1;
            )*
            let _ = n;
            Err(scaas_sdk::SdkError::Argument)
        }
    };
}

entries! {
    UaGrantRole, admin_ua_grant_role, "UAGrantRole", "admin ua-grant-role" { target: s, bit: n, account: s }
    UaRevokeRole, admin_ua_revoke_role, "UARevokeRole", "admin ua-revoke-role" { target: s, bit: n, account: s }
    UaSetGrant, admin_ua_set_grant, "UASetGrant", "admin ua-set-grant" { target: s, bit: n, holder: s, terms: j }
    UaCancelGrant, admin_ua_cancel_grant, "UACancelGrant", "admin ua-cancel-grant" { target: s, bit: n, account: s }
    UaDisableFeature, admin_ua_disable_feature, "UADisableFeature", "admin ua-disable-feature" { target: s, bit: n }
    UaTransferAdmin, admin_ua_transfer_admin, "UATransferAdmin", "admin ua-transfer-admin" { target: s, new_admin: s }
    UaAcceptAdmin, admin_ua_accept_admin, "UAAcceptAdmin", "admin ua-accept-admin" { target: s }
    UaRenounceAdmin, admin_ua_renounce_admin, "UARenounceAdmin", "admin ua-renounce-admin" { target: s }
    UaRenounceRole, admin_ua_renounce_role, "UARenounceRole", "admin ua-renounce-role" { target: s, bit: n }
    UaMint, admin_ua_mint, "UAMint", "admin ua-mint" { target: s, to: s, amount: s }
    UaMintToUA, admin_ua_mint_to_ua, "UAMintToUA", "admin ua-mint-to-ua" { target: s, to: s, amount: s }
    UaDisableWrap, admin_ua_disable_wrap, "UADisableWrap", "admin ua-disable-wrap" { target: s, leg: s, reason: s }
    UaProposeRate, admin_ua_propose_rate, "UAProposeRate", "admin ua-propose-rate" { target: s, leg: s, num: s, den: s }
    UaCancelRate, admin_ua_cancel_rate, "UACancelRate", "admin ua-cancel-rate" { target: s }
    UaExecuteRate, admin_ua_execute_rate, "UAExecuteRate", "admin ua-execute-rate" { target: s }
    UaSetMarket, admin_ua_set_market, "UASetMarket", "admin ua-set-market" { target: s, base: s, quote: s, listed: b }
    UaSetExchangeTarget, admin_ua_set_exchange_target, "UASetExchangeTarget", "admin ua-set-exchange-target" { target: s, exchange_target: s, listed: b }
    UaSetListedOnly, admin_ua_set_listed_only, "UASetListedOnly", "admin ua-set-listed-only" { target: s, on: b }
    UaSetFeeSplit, admin_ua_set_fee_split, "UASetFeeSplit", "admin ua-set-fee-split" { target: s, relayer_share_ppm: n, treasury: s }
    UaFreeze, admin_ua_freeze, "UAFreeze", "admin ua-freeze" { target: s, account: s, ref_id: s, record_id: s }
    UaUnfreeze, admin_ua_unfreeze, "UAUnfreeze", "admin ua-unfreeze" { target: s, account: s, ref_id: s }
    UaForceTransfer, admin_ua_force_transfer, "UAForceTransfer", "admin ua-force-transfer" { target: s, record_id: s, amount: s }
    UaPause, admin_ua_pause, "UAPause", "admin ua-pause" { target: s, ref_id: s, until: s }
    UaUnpause, admin_ua_unpause, "UAUnpause", "admin ua-unpause" { target: s, ref_id: s }
    UaRecordOrder, admin_ua_record_order, "UARecordOrder", "admin ua-record-order" { target: s, order_id: s, document_hash: o, subject: s, beneficiary: s, max_amount: s, freeze_until: s }
    UaRevokeOrder, admin_ua_revoke_order, "UARevokeOrder", "admin ua-revoke-order" { target: s, record_id: s, reason_ref: s }
    UaOperatorTransfer, admin_ua_operator_transfer, "UAOperatorTransfer", "admin ua-operator-transfer" { target: s, account: s, to: s, amount: s, ref_id: s }
    UaSetTaxRate, admin_ua_set_tax_rate, "UASetTaxRate", "admin ua-set-tax-rate" { target: s, rate_ppm: n }
    UaSetTaxRecipient, admin_ua_set_tax_recipient, "UASetTaxRecipient", "admin ua-set-tax-recipient" { target: s, tax_recipient: s }
    UaSetConfTaxClass, admin_ua_set_conf_tax_class, "UASetConfTaxClass", "admin ua-set-conf-tax-class" { target: s, tax_class: n, tax_mode: n, rate_min_ppm: n, rate_max_ppm: n, capped: b, floor: s }
    UaRetireConfTaxClass, admin_ua_retire_conf_tax_class, "UARetireConfTaxClass", "admin ua-retire-conf-tax-class" { target: s, tax_class: n }
    UaSetConfMinAmt, admin_ua_set_conf_min_amt, "UASetConfMinAmt", "admin ua-set-conf-min-amt" { target: s, min_amt: s }
    UaSetConfFeeFloors, admin_ua_set_conf_fee_floors, "UASetConfFeeFloors", "admin ua-set-conf-fee-floors" { target: s, fee_rate_ppm: n, fee_floor: s }
    UaSetConfTaxAccount, admin_ua_set_conf_tax_account, "UASetConfTaxAccount", "admin ua-set-conf-tax-account" { target: s, account: s }
    UaSetTaxAccountOf, admin_ua_set_tax_account_of, "UASetTaxAccountOf", "admin ua-set-tax-account-of" { target: s, seller: s, account: s }
    UaPqzSetVerifier, admin_ua_pqz_set_verifier, "UAPqzSetVerifier", "admin ua-pqz-set-verifier" { target: s, next: s }
    UaPqzCancelVerifier, admin_ua_pqz_cancel_verifier, "UAPqzCancelVerifier", "admin ua-pqz-cancel-verifier" { target: s }
    UaPqzRevokeVerifier, admin_ua_pqz_revoke_verifier, "UAPqzRevokeVerifier", "admin ua-pqz-revoke-verifier" { target: s }
    UaSetProofStore, admin_ua_set_proof_store, "UASetProofStore", "admin ua-set-proof-store" { target: s, next: n }
    UaSetAuditorKey, admin_ua_set_auditor_key, "UASetAuditorKey", "admin ua-set-auditor-key" { target: s, new_key: s, epoch: n, pop: x }
    UaSetAuditorUA, admin_ua_set_auditor_ua, "UASetAuditorUA", "admin ua-set-auditor-ua" { target: s, new_auditor: s, epoch: n, consent: xj }
    UaEnrolAuditorKey, admin_ua_enrol_auditor_key, "UAEnrolAuditorKey", "admin ua-enrol-auditor-key" { target: s, key: s, pop: x }
    UaEnableAuditor, admin_ua_enable_auditor, "UAEnableAuditor", "admin ua-enable-auditor" { target: s, auditor_ua: s }
    UaDisableAuditor, admin_ua_disable_auditor, "UADisableAuditor", "admin ua-disable-auditor" { target: s, auditor_ua: s }
    UaSetUaAuditor, admin_ua_set_ua_auditor, "UASetUaAuditor", "admin ua-set-ua-auditor" { target: s, ua: s, auditor_ua: s }
    UaSetUaAuditorGroup, admin_ua_set_ua_auditor_group, "UASetUaAuditorGroup", "admin ua-set-ua-auditor-group" { target: s, ua: s, group: n }
    UaSetGroupAuditor, admin_ua_set_group_auditor, "UASetGroupAuditor", "admin ua-set-group-auditor" { target: s, group: n, auditor_ua: s }
    UaSetVerifierFee, admin_ua_set_verifier_fee, "UASetVerifierFee", "admin ua-set-verifier-fee" { target: s, next: s }
    UaSetWrapLimits, admin_ua_set_wrap_limits, "UASetWrapLimits", "admin ua-set-wrap-limits" { target: s, legs: j, net_unwrap: b, wrap_list: b, unwrap_list: b }
    UaSetWrapMember, admin_ua_set_wrap_member, "UASetWrapMember", "admin ua-set-wrap-member" { target: s, account: s, can_wrap: b, can_unwrap: b }
    UaSetMaxSupply, admin_ua_set_max_supply, "UASetMaxSupply", "admin ua-set-max-supply" { target: s, max_supply: s }
    UaSetMaxWrapSupply, admin_ua_set_max_wrap_supply, "UASetMaxWrapSupply", "admin ua-set-max-wrap-supply" { target: s, max_wrap_supply: s }
    UaSetAllowed, admin_ua_set_allowed, "UASetAllowed", "admin ua-set-allowed" { target: s, accounts: v, on: b }
    UaSetDenied, admin_ua_set_denied, "UASetDenied", "admin ua-set-denied" { target: s, accounts: v, on: b }
    UaEnableFeature, admin_ua_enable_feature, "UAEnableFeature", "admin ua-enable-feature" { target: s, bit: n }
    UaPublishTokenEnv, admin_ua_publish_token_env, "UAPublishTokenEnv", "admin ua-publish-token-env" { target: s, kind: n, env_version: n, env: j }
    UaPublishDexEnv, admin_ua_publish_dex_env, "UAPublishDexEnv", "admin ua-publish-dex-env" { target: s, env_version: n, env: j }
    UaPublishClassEnv, admin_ua_publish_class_env, "UAPublishClassEnv", "admin ua-publish-class-env" { target: s, contract_class: n, kind: n, env_version: n, env: j }
    UaDeprecateToken, admin_ua_deprecate_token, "UADeprecateToken", "admin ua-deprecate-token" { target: s, kind: n, version: s, reason: s }
    UaDeprecateDex, admin_ua_deprecate_dex, "UADeprecateDex", "admin ua-deprecate-dex" { target: s, version: s, reason: s }
    UaDeprecateRelease, admin_ua_deprecate_release, "UADeprecateRelease", "admin ua-deprecate-release" { target: s, contract_class: n, kind: n, version: s, reason: s }
    UaSetTokenKindEnabled, admin_ua_set_token_kind_enabled, "UASetTokenKindEnabled", "admin ua-set-token-kind-enabled" { target: s, kind: n, on: b }
    UaSetClassKindEnabled, admin_ua_set_class_kind_enabled, "UASetClassKindEnabled", "admin ua-set-class-kind-enabled" { target: s, contract_class: n, kind: n, on: b }
    UaSetKycProvider, admin_ua_set_kyc_provider, "UASetKycProvider", "admin ua-set-kyc-provider" { target: s, provider: s, enabled: b }
    UaSetCompliance, admin_ua_set_compliance, "UASetCompliance", "admin ua-set-compliance" { target: s, accounts: v, flags: v, until: v }
    UaCreateToken, admin_ua_create_token, "UACreateToken", "admin ua-create-token" { target: s, kind: n, version: s, salt: s, config: xj, pool: po }
    UaCreateDex, admin_ua_create_dex, "UACreateDex", "admin ua-create-dex" { target: s, version: s, salt: s, config: xj }
    UaCreateInstance, admin_ua_create_instance, "UACreateInstance", "admin ua-create-instance" { target: s, contract_class: n, kind: n, version: s, salt: s, init_call: x }
    UaSetChainEntries, admin_ua_set_chain_entries, "UASetChainEntries", "admin ua-set-chain-entries" { target: s, entries: j }
    UaApproveTokenRelease, admin_ua_approve_token_release, "UAApproveTokenRelease", "admin ua-approve-token-release" { target: s, kind: n, version: s, env_version: n, initcode_hash: s, impl_args_hash: s, factory: s, admin_generation: n, until: s }
    UaApproveDexRelease, admin_ua_approve_dex_release, "UAApproveDexRelease", "admin ua-approve-dex-release" { target: s, version: s, env_version: n, initcode_hash: s, impl_args_hash: s, factory: s, admin_generation: n, until: s }
    UaApproveRelease, admin_ua_approve_release, "UAApproveRelease", "admin ua-approve-release" { target: s, contract_class: n, kind: n, version: s, env_version: n, init_selector: s, interface_id: s, initcode_hash: s, impl_args_hash: s, factory: s, admin_generation: n, until: s }
    UaRevokeApproval, admin_ua_revoke_approval, "UARevokeApproval", "admin ua-revoke-approval" { target: s, key: s }
    UaCancelNonce, admin_ua_cancel_nonce, "UACancelNonce", "admin ua-cancel-nonce" { lane: s }
    UaCancelNonceFor, admin_ua_cancel_nonce_for, "UACancelNonceFor", "admin ua-cancel-nonce-for" { target: s, lane: s }
}

/// The form's label of a struct field (a `lane` field is the lane it cancels: `lane` is the envelope's).
pub fn label(field: &'static str) -> &'static str {
    if field == "lane" {
        CANCELLED
    } else {
        field
    }
}

/// The form's fields of entry `i`: its own, the lane, the chain word, the envelope and the path.
pub fn fields(i: usize) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES
        .get(i)
        .map(|e| e.fields.iter().map(|(f, _)| label(f)).collect())
        .unwrap_or_default();
    v.extend([
        LANE,
        CHAIN_UID,
        send::VALID,
        send::MODE,
        send::FEE,
        send::RELAYER,
        send::RECIPIENT,
        send::PATH,
        send::PAYER,
    ]);
    v
}

/// The request of entry `i`'s form, as typed: the SDK's struct as named-field JSON (checked by its `Deserialize`).
pub fn request(i: usize, f: &Form, ctx: &Ctx) -> Result<(Req, SubmitPath), &'static str> {
    let e = ENTRIES.get(i).ok_or(send::EMPTY)?;
    let mut m = Map::new();
    m.insert("signer".into(), json!(ctx.signer));
    m.insert("chain".into(), json!(ctx.chain));
    m.insert("batch".into(), json!(needed(f, LANE)?));
    for (name, class) in e.fields {
        // an optional field of the SDK's: empty is not given, never a value of this TUI's
        if matches!(*class, "o" | "po") {
            m.insert((*name).into(), json!(optional(f, label(name))));
            continue;
        }
        let t = needed(f, label(name))?;
        let v = match *class {
            "b" => match t.as_str() {
                "yes" => json!(true),
                "no" => json!(false),
                _ => return Err(YES_NO),
            },
            "v" => json!(t
                .split(',')
                .map(|x| x.trim().to_string())
                .collect::<Vec<_>>()),
            _ => json!(t),
        };
        m.insert((*name).into(), v);
    }
    m.insert("chain_uid".into(), json!(optional(f, CHAIN_UID)));
    m.insert("envelope".into(), json!(envelope(f)?));
    let v = Value::Object(m);
    if !reads(i, &v) {
        return Err(send::EMPTY);
    }
    Ok((Req::Admin { entry: i, value: v }, send::path(f, ctx)?))
}

/// The entry rows the admin forms prepare (review_complete_both_ways holds them to the SDK's entry list).
pub fn offered_names() -> Vec<&'static str> {
    ENTRIES.iter().map(|e| e.name).collect()
}

/// The CREATE3 preview's inputs of a creation's prepared fields: the factory (its `target`), the creator (the signed `from`:
/// through the router the signing UA), the class and kind (a token: class 1 and its `kind`; a DEX: class 2, kind 0; an
/// instance: its `contractClass` and `kind`), the salt. `None`: not a creation, or a field missing.
pub fn create3_inputs(
    name: &str,
    fields: &[scaas_sdk::op::ReviewField],
) -> Option<(String, String, u16, u16, String)> {
    let get = |n: &str| fields.iter().find(|f| f.name == n).map(|f| f.value.clone());
    let num = |n: &str| get(n)?.parse::<u16>().ok();
    let (class, kind) = match name {
        "UACreateToken" => (1, num("kind")?),
        "UACreateDex" => (2, 0),
        "UACreateInstance" => (num("contractClass")?, num("kind")?),
        _ => return None,
    };
    Some((get("target")?, get("from")?, class, kind, get("salt")?))
}
