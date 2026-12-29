// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An auditor's read of one Zether balance entry (ABS-0016, ZTX-0032): an ordinary transfer, single or to several recipients, or
//! a taxed payment, opened with the auditor's own key and returned to it alone. Nothing of it is kept.
//!
//! The caller names a place, `fromUA` and `sendCounter`, and says nothing of what is there. Every word is read at one final
//! block, as storage words and code, and chosen by public words; a tax record's words are asked for at every entry. The entry's
//! own record says which auditor's it is. The key is used after the last request, whatever then opens or does not
//! (ARCH-POS-0013). The pool's auditor has a scan of its own (`pool_audit`). UNAUDITED.
use super::read::{ns, ZETHER_KINDS};
use super::words::{class_kind, code_within, rec_slot, word, CLASS_TOKEN, CODE_MAX, PURPOSE, W};
use super::zether_tax::w32;
use super::zether_tax_sent::{entry_at, tax_record_at, EntryWords, Words2};
use super::{handle, json_bytes, set};
use crate::line::{malformed, At};
use crate::op::{addr20, evm, final_block, hex};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::wallet::Error;
use serde_json::json;
use zether_prover::schnorr::entry_ref;
use zether_prover::state::device_bits;

/// One balance entry for its auditor to read, by its place alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAuditReadRequest {
    /// the seed and its Zether account whose key is the auditor's
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    /// the account that made the entry, and its send counter then
    pub from_ua: String,
    pub send_counter: u64,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAuditEntry {
    /// a transfer in the single format
    Single,
    /// a transfer in the format of several recipients, decoys among them
    Multi,
    /// a payment with tax
    Taxed,
}

/// The line of the token's auditors an entry was made to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAuditLine {
    /// the token's shared auditor of this epoch
    Shared { epoch: u64 },
    /// an entry of the token's auditor list
    Listed,
}

/// Who a leg pays.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAuditPaid {
    /// the account of the key the leg is stored under
    Account { ua: String },
    /// the token's pool, by a hidden deposit: its key is no account's
    Pool,
}

/// One leg of an entry.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAuditLeg {
    pub to: ZetherAuditPaid,
    /// decimal, in shielded units, a decoy's 0 too; `None`: its copy did not open within the caller's bound
    pub amount: Option<String>,
}

/// The tax record's public parts. The legs are the net, the tax and, with a fee payee, the hidden fee, in this order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAuditTax {
    pub tax_class: u8,
    pub payee: String,
    pub tax_account: String,
    /// `None`: no hidden fee
    pub fee_payee: Option<String>,
    pub pay_id: String,
}

/// One balance entry as its recorded auditor reads it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAuditRead {
    pub entry_ref: String,
    pub from_ua: String,
    pub send_counter: u64,
    pub entry: ZetherAuditEntry,
    /// the auditor the entry records, which is this key's account, and the line it stood on
    pub auditor: String,
    pub line: ZetherAuditLine,
    pub legs: Vec<ZetherAuditLeg>,
    /// of a taxed payment alone
    pub tax: Option<ZetherAuditTax>,
    /// the final block all of it was read at
    pub block: u64,
    pub block_hash: String,
}

// CLI-SDK-0002: a log line never holds a hidden amount
crate::text::name_only!(ZetherAuditLeg);

/// The entry's words, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    modes: W,
    record: [Words2; 3],
    entry: EntryWords,
    number: u64,
    hash: W,
}

/// The words of the entry `key` at the read's block, the same requests whatever the entry is.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    key: &W,
) -> Result<Raw, ReadError> {
    let at = &at;
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let modes = word(pool, at, token, &slot("disclosureMode")?).await?;
    Ok(Raw {
        rec: word(pool, at, factory, &rec_slot(&token.into_array())).await?,
        code: code_within(pool, at, token, CODE_MAX).await?,
        psid: word(pool, at, token, &slot("psid")?).await?,
        modes,
        record: tax_record_at(pool, at, token, key).await?,
        entry: entry_at(pool, at, token, key, &modes).await?,
        number: at.number,
        hash: at.hash.0,
    })
}

/// The answer of the facade's `auditorRead`: a field it does not name here is a fault, never passed over.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Answer {
    entry_ref: String,
    #[serde(rename = "fromUA")]
    from_ua: String,
    send_counter: u64,
    single: bool,
    auditor: Auditor,
    legs: Vec<Leg>,
    tax: Option<Tax>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Auditor {
    ua: String,
    epoch: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Leg {
    #[serde(rename = "toUA")]
    to_ua: Option<String>,
    amount: Option<String>,
    #[serde(default)]
    above_bound: bool,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Tax {
    tax_class: u8,
    #[serde(rename = "payer")]
    _payer: String,
    payee: String,
    tax_account: String,
    fee_payee: Option<String>,
    pay_id: String,
}

fn shown(answer: &str, block: u64, hash: &W) -> Result<ZetherAuditRead, SdkError> {
    let a: Answer = serde_json::from_str(answer).map_err(|_| SdkError::Internal)?;
    let legs = a.legs.into_iter().map(|l| match l.amount.is_some() {
        // one or the other
        opened if opened == l.above_bound => Err(SdkError::Internal),
        _ => Ok(ZetherAuditLeg {
            to: l
                .to_ua
                .map_or(ZetherAuditPaid::Pool, |ua| ZetherAuditPaid::Account { ua }),
            amount: l.amount,
        }),
    });
    Ok(ZetherAuditRead {
        entry_ref: a.entry_ref,
        from_ua: a.from_ua,
        send_counter: a.send_counter,
        entry: match (&a.tax, a.single) {
            (Some(_), _) => ZetherAuditEntry::Taxed,
            (None, true) => ZetherAuditEntry::Single,
            (None, false) => ZetherAuditEntry::Multi,
        },
        auditor: a.auditor.ua,
        line: match a.auditor.epoch {
            Some(epoch) => ZetherAuditLine::Shared { epoch },
            None => ZetherAuditLine::Listed,
        },
        legs: legs.collect::<Result<_, _>>()?,
        tax: a.tax.map(|t| ZetherAuditTax {
            tax_class: t.tax_class,
            payee: t.payee,
            tax_account: t.tax_account,
            fee_payee: t.fee_payee,
            pay_id: t.pay_id,
        }),
        block,
        block_hash: hex(hash),
    })
}

/// The key's one use: the entry's copies opened, and nothing made for a third party (ARCH-POS-0013).
pub(super) fn opened(key: &ZetherKey, words: &[u8]) -> Result<String, Error> {
    key.call("auditorRead", words)
}

/// `open`: the key's read of the entry's words.
pub(super) async fn audit(
    sdk: &Sdk,
    r: &ZetherAuditReadRequest,
    mut open: impl FnMut(&ZetherKey, &[u8]) -> Result<String, Error> + Send + 'static,
) -> Result<ZetherAuditRead, SdkError> {
    let mut words = json!({});
    for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
        if let Some(b) = b {
            set(&mut words, k, json!(b))?;
        }
    }
    device_bits(&words).map_err(|_| SdkError::Argument)?;
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let (uid, from) = (w32(&chain_profile.chain_uid)?, w32(&r.from_ua)?);
    let of = entry_ref(chain_id, &uid, &token, &from, r.send_counter);
    let (p, at, of) = (&pool, (factory, Address::from(token)), &of);
    let raw = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |b: At| {
            fetch(p, b, at, of)
        })
        .await?
        .value;
    // --- nothing is asked of a node past this line ---
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    for (k, v) in [
        ("family", json!("evm")),
        ("chainId", json!(chain_id)),
        ("chainUid", json!(hex(&uid))),
        ("token", json!(hex(&token))),
        ("block", json!(raw.number)),
        ("psid", json!(hex(&raw.psid))),
        ("ua", json!(hex(&key.ua()))),
        ("fromUA", json!(hex(&from))),
        ("sendCounter", json!(r.send_counter)),
        ("modes", json!(hex(&raw.modes))),
    ] {
        set(&mut words, k, v)?;
    }
    raw.entry.set(&mut words, &raw.record)?;
    let words = json_bytes(&words)?;
    sdk.heavy(move || {
        let _seed = seed;
        let answer = zeroize::Zeroizing::new(open(&key, &words)?);
        shown(&answer, raw.number, &raw.hash)
    })
    .await
}

impl super::Confidential {
    /// The entry that `from_ua` made at its send counter `send_counter`, as the auditor it records reads it, at the chain
    /// profile's final block: what it is, who it pays, each leg's amount, or that its copy did not open within the
    /// caller's bound, and a taxed payment's class, parties and `payId`. The public fee is not among them: only the
    /// entry's event holds it, and this call reads no log. It makes no opening for a third party.
    /// `Argument`: no such entry at that block, one without an auditor's copy, one recorded to another auditor or another
    /// epoch than this key's, words that do not hold together, a table size there is none of; `TokenUncatalogued`: no
    /// Zether token of the chain profile's factory; `ChainProfileMismatch`: the token's code names another chain; the pool's
    /// codes. Nothing is decrypted before a refusal.
    pub async fn zether_audit_read(
        &self,
        r: ZetherAuditReadRequest,
    ) -> Result<ZetherAuditRead, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { audit(&sdk, &r, opened).await })
            .await
    }
}
