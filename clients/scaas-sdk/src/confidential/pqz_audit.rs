// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An auditor's read of one PQZ balance entry (ABS-0017): an ordinary transfer, single or to several recipients, or a taxed payment,
//! opened with the auditor's own key and returned to it alone. Nothing of it is kept.
//!
//! The caller names a place, `fromUA` and `sendCounter`, and says nothing of what is there. Every word is read at one final block,
//! as storage words and code (but `holderOf`, an address: `words::held_at`), and chosen by public words. The entry's own record says
//! which auditor's it is and under which version of its key; the token's own words say which class that key is of. It is used after
//! the last request, whatever then opens or does not (ARCH-POS-0013). An entry recorded to an auditor of the token's list is
//! refused: its reader is not built. The pool's auditor has a scan of its own. UNAUDITED.
use super::pqz::{auditor_list, field, holder_ua, key_maps, low_addr, ns, PQZ_KINDS};
use super::pqz_opening::Registered;
use super::pqz_tax::w32;
use super::pqz_tax_sent::{of_set, Place};
use super::words::{
    be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX, PURPOSE,
    W,
};
use crate::line::At;
use crate::op::{addr20, evm, final_block, hex, KeyRef};
use crate::tax::invoice::InvoiceReference;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pqz::{
    entry_parts, AcceptTokenKeyExposure, FeeBlob, MainBlob, PqzKey, PqzTokenKey, TaxAuditAt,
    TaxedBlob,
};
use scaas_ua::facade::pqz_path::entry_ref;
use scaas_ua::pqz3k::{LegKeys, PqzKeyHandle, Refused, Scope, VersionedKeys};
use scaas_ua::wallet::Error;
use serde_json::json;
use std::sync::Arc;

/// What the answer says of a key the caller accepted the exposure of.
pub(super) const EXPOSURE: &str = "This token's verifier can recover the auditor's key of this token, and whoever holds that key reads every \
amount the auditor reads in this token.";

/// One balance entry for its auditor to read, by its place alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAuditReadRequest {
    /// the auditor's UA key (`KeyRef::Ua`)
    pub auditor: KeyRef,
    pub chain: String,
    pub token: String,
    /// the account that made the entry, and its send counter then
    pub from_ua: String,
    pub send_counter: u64,
    /// the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
    /// token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
    /// nothing on another token
    pub accept_token_key_exposure: bool,
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAuditEntry {
    /// a transfer to one recipient
    Single,
    /// a transfer in the format of several recipients, decoys among them
    Multi,
    /// a payment with tax
    Taxed,
}

/// Who a leg pays.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAuditPaid {
    Account {
        ua: String,
    },
    /// the token's pool, by a hidden deposit
    Pool,
}

/// One leg of an entry.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAuditLeg {
    pub to: PqzAuditPaid,
    /// decimal, in shielded units, a decoy's 0 too; `None`: unreadable, its copy opens to no amount
    pub amount: Option<String>,
    /// of a payment with tax on a token with the opening: whether the leg's recipient can read it. `Some(false)`: the payer gave the
    /// auditor a good copy and the recipient none. `None`: another entry or token, or the auditor's own opening does not open
    pub recipient_reads: Option<bool>,
}

/// The public parts of a payment with tax, and its reference. The legs are the net, the tax and, with a fee payee, the hidden fee,
/// in this order.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAuditTax {
    pub tax_class: u8,
    pub payee: String,
    pub tax_account: String,
    /// `None`: no hidden fee
    pub fee_payee: Option<String>,
    pub pay_id: String,
    /// `None`: the payment gave none on chain, or the token has no opening, on which no auditor reads one
    pub reference: Option<InvoiceReference>,
}

/// One balance entry as its recorded auditor reads it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAuditRead {
    pub entry_ref: String,
    pub from_ua: String,
    pub send_counter: u64,
    pub entry: PqzAuditEntry,
    /// the auditor the entry records, which is this key's UA, the epoch it was the token's in and the version of its key
    pub auditor: String,
    pub auditor_epoch: u64,
    pub key_version: u64,
    pub legs: Vec<PqzAuditLeg>,
    /// of a payment with tax alone
    pub tax: Option<PqzAuditTax>,
    /// what the key this read used is exposed to, where the caller had to accept it
    pub key_exposure: Option<String>,
    /// the final block all of it was read at
    pub block: u64,
    pub block_hash: String,
}

// CLI-SDK-0002: a log line never holds a hidden amount, a reference or a key version
crate::text::name_only!(PqzAuditLeg, PqzAuditTax, PqzAuditRead);

impl Registered {
    fn leg(&self, version: u64) -> VersionedKeys<'_> {
        VersionedKeys {
            version,
            keys: LegKeys {
                pk: self.pk(),
                kem_pk: &self.open_kem,
            },
        }
    }
}

/// The entry's words, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    slot0: W,
    /// `entryPtr[entryRef]`, the code there, `entryAuditorMeta[entryRef]`
    ptr: W,
    blob: Vec<u8>,
    meta: W,
    /// the taxed payment's record, whether its auditor is a listed one, and its fee blob's record and code
    tax: Option<(TaxedBlob, bool)>,
    fee: Option<(TaxedBlob, Vec<u8>)>,
    /// where the auditor of the entry's epoch stands, and who it is
    slot: W,
    auditor: W,
    /// the auditor's key at the version the blob names
    key: Registered,
    /// on a token with the opening, the legs' recipients' in leg order
    to: Vec<Registered>,
    number: u64,
    hash: W,
}

/// An entry's public parts, as its blobs hold them.
pub(super) struct Parts {
    entry: PqzAuditEntry,
    /// in leg order, each with the version of its key
    pub(super) legs: Vec<(W, u64)>,
    pub(super) version: u64,
    pub(super) tax: Option<PqzAuditTax>,
}

impl Parts {
    /// The legs with their amounts, one for each.
    pub(super) fn shown(&self, read: &[LegRead]) -> Vec<PqzAuditLeg> {
        let leg = |((to, _), (n, recipient_reads)): (&(W, u64), &LegRead)| PqzAuditLeg {
            to: match *to == scaas_ua::pqz_pool_sink() {
                true => PqzAuditPaid::Pool,
                false => PqzAuditPaid::Account { ua: hex(to) },
            },
            amount: n.map(|n| n.to_string()),
            recipient_reads: *recipient_reads,
        };
        self.legs.iter().zip(read).map(leg).collect()
    }
}

impl Raw {
    fn opening(&self) -> bool {
        field(&self.slot0, "pqzOpening") == 1
    }

    /// The epoch the entry was recorded in, where its auditor is the token's shared one (ABS-0008: `epoch(32) ‖ auditorCheck(8) ‖
    /// shared(8)`, `shared` set exactly on a token with a list).
    fn epoch(&self) -> Option<u64> {
        if let Some((r, listed)) = &self.tax {
            return (!listed).then(|| r.auditor_epoch.into());
        }
        let shared = u8::from(auditor_list(&self.slot0));
        let (high, low) = self.meta.split_at(26);
        let [s, check, e @ ..] = low else {
            return None;
        };
        let ours = high.iter().all(|b| *b == 0) && *s == shared && *check <= 2;
        ours.then(|| e.iter().fold(0, |a, b| (a << 8) | u64::from(*b)))
    }

    /// `None`: no entry with auditor copies.
    fn parts(&self) -> Option<Parts> {
        let Some((r, _)) = &self.tax else {
            let p = entry_parts(&self.blob, self.opening()).ok()?;
            return Some(Parts {
                entry: match p.multi {
                    true => PqzAuditEntry::Multi,
                    false => PqzAuditEntry::Single,
                },
                version: p.auditor?,
                legs: p.legs,
                tax: None,
            });
        };
        let fee = self.fee.as_ref();
        fee.is_none_or(|(fr, _)| fr.other == low_addr(&self.ptr, 0))
            .then(|| taxed_parts((r, &self.blob), fee.map(|(r, c)| (r, &c[..]))))?
    }
}

/// The parts of a payment with tax whose main blob and, beside a hidden fee that is not in it, fee blob are these.
pub(super) fn taxed_parts(
    (r, code): (&TaxedBlob, &[u8]),
    fee: Option<(&TaxedBlob, &[u8])>,
) -> Option<Parts> {
    let b = MainBlob::parse(code, r).ok()?;
    let kv = &b.tail.kv;
    let fee = match (fee, r.fee_leg && !r.fee_shared) {
        (Some((r, code)), true) => {
            let f = FeeBlob::parse(code, r).ok()?;
            Some((f.fee_payee, *f.kv.first()?))
        }
        (None, false) => match &b.fee {
            Some(f) => Some((f.fee_payee, *kv.get(2)?)),
            None => None,
        },
        _ => return None,
    };
    let mut legs = vec![(b.payee, *kv.first()?), (b.tax_account, *kv.get(1)?)];
    legs.extend(fee);
    Some(Parts {
        entry: PqzAuditEntry::Taxed,
        legs,
        version: kv.last().copied().filter(|_| r.auditor_on)?,
        tax: Some(PqzAuditTax {
            tax_class: r.tax_class,
            payee: hex(&b.payee),
            tax_account: hex(&b.tax_account),
            fee_payee: fee.map(|(ua, _)| hex(&ua)),
            pay_id: hex(&b.pay_id),
            reference: None,
        }),
    })
}

/// An auditor's key of the token's class.
pub(super) enum TaxKey<'a> {
    Registry(&'a PqzKey),
    Token(&'a PqzTokenKey, &'a AcceptTokenKeyExposure),
    Opening(&'a PqzKeyHandle),
}

/// A payment with tax as its auditor reads it: public words, all of one block.
pub(super) struct TaxedRead<'a> {
    pub chain_uid: &'a W,
    pub token: &'a [u8; 20],
    /// the token's raw slots 0 and 2
    pub slots: [W; 2],
    /// the auditor, the version of its key the blobs name and the key registered for it there
    pub ua: W,
    pub version: u64,
    pub registered: &'a [u8],
    /// the main blob, then the fee blob
    pub blobs: [Option<(&'a TaxedBlob, &'a [u8])>; 2],
    /// on a token with the opening, the keys of the legs in their order
    pub to: &'a [VersionedKeys<'a>],
}

/// What the auditor reads of a leg: its amount, `None` where its copy opens to none, and [`PqzAuditLeg::recipient_reads`].
pub(super) type LegRead = (Option<u64>, Option<bool>);

impl TaxedRead<'_> {
    /// The legs in their order, and the reference.
    pub(super) fn open(
        &self,
        key: TaxKey<'_>,
    ) -> Result<(Vec<LegRead>, Option<InvoiceReference>), Refused> {
        let (mut all, mut reference) = (vec![], None);
        let amounts = |l: Vec<Option<u64>>| l.into_iter().map(|n| (n, None)).collect();
        for (i, (record, code)) in self.blobs.into_iter().flatten().enumerate() {
            let at = TaxAuditAt {
                slot0: self.slots[0],
                slot2: self.slots[1],
                ua: self.ua,
                version: self.version,
                registered: self.registered,
                code,
                record,
            };
            all.extend(match key {
                TaxKey::Registry(k) => amounts(k.audit_tax(&at).map_err(Refused::Wallet)?),
                TaxKey::Token(k, accepted) => {
                    let read = k.audit_tax(self.chain_uid, self.token, &at, Some(accepted));
                    amounts(read.map_err(Refused::Wallet)?)
                }
                TaxKey::Opening(k) => {
                    // the payee's and the tax account's of the main blob, the fee payee's of the other
                    let (pay, fee) = self.to.split_at(2.min(self.to.len()));
                    let of = if i == 0 { pay } else { fee };
                    match k.audit_tax(self.token, code, record, of)? {
                        // one check for the group: unreadable as a whole
                        None => vec![(None, None); of.len()],
                        Some(a) => {
                            reference = reference.or(a.reference.map(|r| InvoiceReference {
                                salt: hex(&r.salt),
                                pay_no: hex(&r.pay_no),
                            }));
                            a.legs.into_iter().map(|(n, r)| (n, Some(r))).collect()
                        }
                    }
                }
            });
        }
        Ok((all, reference))
    }
}

impl Place<'_> {
    /// `ua`'s key of `version` in the token's key class.
    pub(super) async fn registered(&self, ua: &W, version: u64) -> Result<Registered, ReadError> {
        let (pool, at) = (self.pool, self.at);
        let (keys, _) = key_maps(&self.slot0, &self.token, ua);
        let (_, home) = held_at(pool, at, self.registry, ua).await?;
        let record = word(pool, at, home, &map_slot(&be(version), &keys)).await?;
        let code = self.behind(&record).await?;
        let open_kem = match field(&self.slot0, "pqzOpening") {
            1 => self.open_kem(home, ua, version).await?,
            _ => vec![],
        };
        Ok(Registered {
            record,
            code,
            open_kem,
        })
    }

    /// The code at the pointer in `w`; empty: none.
    async fn behind(&self, w: &W) -> Result<Vec<u8>, ReadError> {
        match low_addr(w, 0) {
            a if a == [0; 20] => Ok(vec![]),
            a => self.code(a).await,
        }
    }
}

/// The words of the entry `key` at the read's block: which are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    key: &W,
) -> Result<Raw, ReadError> {
    let at = &at;
    let mut raw = Raw {
        rec: word(pool, at, factory, &rec_slot(&token.into_array())).await?,
        code: code_within(pool, at, token, CODE_MAX).await?,
        psid: word(pool, at, token, &ns("psid")).await?,
        slot0: word(pool, at, token, &ns("disclosureMode")).await?,
        ptr: [0; 32],
        blob: vec![],
        meta: [0; 32],
        tax: None,
        fee: None,
        slot: [0; 32],
        auditor: [0; 32],
        key: Registered::default(),
        to: vec![],
        number: at.number,
        hash: at.hash.0,
    };
    // no clone of the factory's: refused by the caller, no word of the entry asked
    let Some((_, env)) = scaas_ua::factory::clone_env(&raw.code) else {
        return Ok(raw);
    };
    let t = Place {
        pool,
        at,
        token,
        slot0: raw.slot0,
        registry: Address::from(env.registry),
    };
    raw.ptr = t.word(&map_slot(key, &ns("entryPtr[V]"))).await?;
    let main = low_addr(&raw.ptr, 0);
    if main == [0; 20] {
        return Ok(raw);
    }
    raw.meta = t
        .word(&map_slot(key, &ns("entryAuditorMeta[V].epoch")))
        .await?;
    raw.blob = t.code(main).await?;
    raw.tax = t.record_line(main).await?;
    if let Some((r, _)) = raw.tax.as_ref().filter(|(r, _)| r.fee_leg) {
        if let Some((fee, _)) = t.record_line(r.other).await? {
            raw.fee = Some((fee, t.code(r.other).await?));
        }
    }
    let (Some(epoch), Some(p)) = (raw.epoch(), raw.parts()) else {
        return Ok(raw);
    };
    raw.slot = match epoch == field(&raw.slot0, "auditorEpoch") {
        true => ns("auditorUA"),
        false => map_slot(&be(epoch), &ns("auditorUAs[E]")),
    };
    raw.auditor = t.word(&raw.slot).await?;
    raw.key = t.registered(&raw.auditor, p.version).await?;
    if raw.opening() {
        for (ua, version) in p.legs {
            raw.to.push(match ua == scaas_ua::pqz_pool_sink() {
                true => Registered::default(),
                false => t.registered(&ua, version).await?,
            });
        }
    }
    Ok(raw)
}

/// Which key of the auditor's reads a token's entries: by the token's creation words (CTR-PQZ-0037).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Class {
    Registry,
    /// its own key without the opening
    TokenKey,
    Opening {
        own: bool,
    },
}

impl Class {
    pub(super) fn opening(self) -> bool {
        matches!(self, Class::Opening { .. })
    }
}

pub(super) fn class_of(slot0: &W) -> Result<Class, SdkError> {
    let on = |k: &str| field(slot0, k);
    match (on("pqzVerifyMode"), on("pqzOwnKey"), on("pqzOpening")) {
        (0, 0, 0) => Ok(Class::Registry),
        (1, 1, 0) => Ok(Class::TokenKey),
        (1, own @ (0 | 1), 1) => Ok(Class::Opening { own: own == 1 }),
        _ => Err(SdkError::TokenUncatalogued),
    }
}

/// The auditor and the entry it reads.
struct Reader {
    seed: Arc<OpenSeed>,
    kind: u16,
    account: u32,
    index: u32,
    ua: W,
    chain_id: u64,
    chain_uid: W,
    token: [u8; 20],
    from_ua: W,
    send_counter: u64,
    entry_ref: W,
}

enum Key {
    Registry(Box<PqzKey>),
    /// its exposure accepted by the caller
    Token(Box<PqzTokenKey>, AcceptTokenKeyExposure),
    Opening(Box<PqzKeyHandle>),
}

impl Key {
    fn pk(&self) -> Vec<u8> {
        match self {
            Key::Registry(k) => k.pk(),
            Key::Token(k, _) => k.pk(),
            Key::Opening(k) => k.pk(),
        }
    }
}

/// What a scoped handle's refusal is here: its own words are checked before, so a fault of this process, which says nothing of a copy.
pub(crate) fn fault(e: Refused) -> Error {
    match e {
        Refused::Wallet(e) => e,
        Refused::KeyRevoked => Error::WalletLocked,
        _ => Error::InternalFault,
    }
}

impl Reader {
    /// The auditor's key of `version` in the token's class. `accepted`: the caller's own word for a [`Class::TokenKey`].
    fn key(&self, class: Class, version: u64, accepted: bool) -> Result<Key, SdkError> {
        let (w, account, index) = (&self.seed.wallet, self.account, self.index);
        Ok(match class {
            Class::Registry => Key::Registry(Box::new(w.pqz_key_version(account, index, version)?)),
            Class::TokenKey if !accepted => return Err(SdkError::TokenKeyExposureNotAccepted),
            Class::TokenKey => Key::Token(
                Box::new(w.pqz_token_key_without_opening(
                    account,
                    index,
                    &self.chain_uid,
                    &self.token,
                    version,
                )?),
                AcceptTokenKeyExposure {
                    chain_uid: self.chain_uid,
                    token: self.token,
                },
            ),
            Class::Opening { own } => Key::Opening(Box::new(w.pqz_scoped_key(&Scope {
                account,
                index,
                ua: self.ua,
                kind: self.kind,
                chain_uid: self.chain_uid,
                token: own.then_some(self.token),
                version,
            })?)),
        })
    }

    /// What the key reads of the entry's legs in their order, and a taxed payment's reference.
    fn open(
        &self,
        key: &Key,
        raw: &Raw,
        p: &Parts,
    ) -> Result<(Vec<LegRead>, Option<InvoiceReference>), Error> {
        let Some((r, _)) = &raw.tax else {
            let all: Vec<Option<u64>> = match key {
                Key::Opening(k) => {
                    let to = raw.to.first().zip(p.legs.first());
                    let to = to.filter(|(k, _)| !k.code.is_empty());
                    let to = to.map(|(k, (_, version))| k.leg(*version));
                    vec![k
                        .read_audited_credit(&self.token, &raw.blob, to.as_ref())
                        .map_err(fault)?]
                }
                _ => (0..p.legs.len())
                    .map(|leg| self.leg(key, raw, p.version, leg))
                    .collect::<Result<_, _>>()?,
            };
            return Ok((all.into_iter().map(|n| (n, None)).collect(), None));
        };
        let to = raw.to.iter().zip(&p.legs);
        let to: Vec<VersionedKeys> = to.map(|(k, (_, version))| k.leg(*version)).collect();
        let fee = raw.fee.as_ref().map(|(r, c)| (r, &c[..]));
        TaxedRead {
            chain_uid: &self.chain_uid,
            token: &self.token,
            slots: [raw.slot0, raw.psid],
            ua: self.ua,
            version: p.version,
            registered: raw.key.pk(),
            blobs: [Some((r, &raw.blob[..])), fee],
            to: &to,
        }
        .open(match key {
            Key::Registry(k) => TaxKey::Registry(k),
            Key::Token(k, accepted) => TaxKey::Token(k, accepted),
            Key::Opening(k) => TaxKey::Opening(k),
        })
        .map_err(fault)
    }

    /// Leg `leg` of an op 1 or op 7 entry on a token without the opening: the facade's own checks of the raw words, then its copy.
    fn leg(&self, key: &Key, raw: &Raw, version: u64, leg: usize) -> Result<Option<u64>, Error> {
        let code =
            |ptr: &W, code: &[u8]| json!({"address": hex(&low_addr(ptr, 0)), "code": hex(code)});
        let (ua, slot0) = (hex(&self.ua), &raw.slot0);
        let words = json!({
            "chainId": self.chain_id, "chainUid": hex(&self.chain_uid), "token": hex(&self.token), "block": raw.number,
            "psid": hex(&raw.psid), "pqzVerifyMode": field(slot0, "pqzVerifyMode"),
            "blobs": [code(&raw.key.record, &raw.key.code), code(&raw.ptr, &raw.blob)],
            "keyRecord": hex(&raw.key.record), "keyVersion": version, "ua": ua, "leg": leg,
            "entryRef": hex(&self.entry_ref), "fromUA": hex(&self.from_ua), "sendCounter": self.send_counter,
            "entryPtr": hex(&raw.ptr), "auditorMode": hex(slot0), "entryAuditorEpoch": hex(&raw.meta),
            "auditorUASlot": hex(&raw.slot), "auditorUA": hex(&raw.auditor)})
        .to_string();
        match key {
            Key::Registry(k) => k.audit_leg(words.as_bytes()),
            Key::Token(k, accepted) => {
                k.audit_leg(slot0, &raw.psid, words.as_bytes(), Some(accepted))
            }
            // read whole, above
            Key::Opening(_) => Err(Error::Argument),
        }
    }
}

/// The entry's class, epoch and parts, where the public words say it is `ua`'s to read. No key is used.
fn admitted(raw: &Raw, uid: &W, ua: &W) -> Result<(Class, u64, Parts), SdkError> {
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != *uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    if !of_set(&raw.psid) {
        return Err(Error::PqzSetMismatch.into());
    }
    let class = class_of(&raw.slot0)?;
    let on = |k: &str| field(&raw.slot0, k);
    let (Some(epoch), Some(p), 1 | 2) = (raw.epoch(), raw.parts(), on("auditorMode")) else {
        return Err(SdkError::Argument);
    };
    if raw.auditor != *ua || epoch > on("auditorEpoch") {
        return Err(SdkError::Argument);
    }
    Ok((class, epoch, p))
}

async fn audit(sdk: &Arc<Sdk>, r: &PqzAuditReadRequest) -> Result<PqzAuditRead, SdkError> {
    let (ua, seed, account, index) = holder_ua(sdk, &r.auditor)?;
    let KeyRef::Ua { kind, .. } = r.auditor else {
        return Err(SdkError::Argument);
    };
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let (uid, from) = (w32(&chain_profile.chain_uid)?, w32(&r.from_ua)?);
    let of = Address::from(token);
    let reader = Reader {
        seed,
        kind,
        account,
        index,
        ua,
        chain_id,
        chain_uid: uid,
        token,
        from_ua: from,
        send_counter: r.send_counter,
        entry_ref: entry_ref(chain_id, &uid, &of.into_array(), &from, r.send_counter),
    };
    let (p, at, key) = (&pool, (factory, of), &reader.entry_ref);
    let read = |b: At| fetch(p, b, at, key);
    let raw = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, read)
        .await?
        .value;
    // --- nothing is asked of a node past this line ---
    let (class, epoch, parts) = admitted(&raw, &uid, &ua)?;
    let accepted = r.accept_token_key_exposure;
    #[cfg(feature = "test-hooks")]
    let hooks = sdk.clone();
    sdk.heavy(move || {
        let key = reader.key(class, parts.version, accepted)?;
        #[cfg(feature = "test-hooks")]
        hooks.hook("pqz_audit.key");
        if raw.key.pk() != key.pk() {
            return Err(SdkError::LegKeyMismatch);
        }
        #[cfg(feature = "test-hooks")]
        hooks.hook("pqz_audit.open");
        let (read, reference) = reader.open(&key, &raw, &parts)?;
        if read.len() != parts.legs.len() {
            return Err(SdkError::Internal);
        }
        Ok(PqzAuditRead {
            entry_ref: hex(&reader.entry_ref),
            from_ua: hex(&reader.from_ua),
            send_counter: reader.send_counter,
            entry: parts.entry,
            auditor: hex(&raw.auditor),
            auditor_epoch: epoch,
            key_version: parts.version,
            legs: parts.shown(&read),
            tax: parts.tax.map(|t| PqzAuditTax { reference, ..t }),
            key_exposure: (class == Class::TokenKey).then(|| EXPOSURE.into()),
            block: raw.number,
            block_hash: hex(&raw.hash),
        })
    })
    .await
}

impl super::Confidential {
    /// The entry that `from_ua` made at its send counter `send_counter`, as the auditor it records reads it, at the chain profile's
    /// final block: what it is, who it pays, each leg's amount, or that its copy is unreadable, and a taxed payment's class,
    /// parties, `payId` and, on a token with the opening, its reference. It makes no opening for a third party.
    /// `Argument`: no such entry at that block, one without an auditor's copy, one recorded to another auditor or to an auditor of
    /// the token's list, words that do not hold together, a signer that is no UA's PQZ key; `LegKeyMismatch`: the key registered for
    /// the auditor at the entry's version is not this seed's; `TokenKeyExposureNotAccepted`: a token with its own key and no opening,
    /// asked without `accept_token_key_exposure`; `TokenUncatalogued`: no PQZ token of the chain profile's factory;
    /// `ChainProfileMismatch`: the token's code names another chain; `PqzSetMismatch`; the pool's codes. Nothing is decrypted before
    /// a refusal.
    pub async fn pqz_audit_read(&self, r: PqzAuditReadRequest) -> Result<PqzAuditRead, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { audit(&sdk, &r).await }).await
    }
}
