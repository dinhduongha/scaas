// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What an account paid with tax from its Zether balance (ZTX-0033): its own `sendCounter` walked in state, at most 64 counters
//! a call, each taxed payment opened with the sender's key alone. A holder restored from its seed lists its payments with it;
//! nothing of it is kept, and it names no operation.
//!
//! Every word is read at one final block, as storage words and code (but `holderOf`, an address: `words::held_at`),
//! and chosen by public words; the key is used after the last request, whatever then opens or does not (ARCH-POS-0013). UNAUDITED.
use super::read::{field, ns};
use super::words::{
    add, bytes_at, class_kind, code_within, map_slot, payment_kem_at, pointed, rec_slot, word,
    Words, CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use super::zether_tax::w32;
use super::{handle, set, ZETHER_KIND};
use crate::line::{each, malformed, At};
use crate::op::{addr20, evm, final_block, hex};
use crate::tax::invoice::{InvoiceReference, TaxSentReference};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use zether_prover::aud2_state::{second, Form, Second};
use zether_prover::schnorr::entry_ref;
use zether_prover::state::{device_bits, SentReference, TaxedSent};
use zether_prover::tax_build::ENVELOPE_LEN;

/// The most counters one call reads.
const SENT_MAX: usize = 64;
/// The payment KEM family of the Zether routes.
const FAMILY: u8 = 1;
/// A payment's record: its salt, then five points a leg, the receiver's key first.
const SALT: usize = 16;
const POINT: usize = 128;

/// The taxed payments of one Zether account to list, by its own send counter.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxSentRequest {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    /// the first counter to read: 0 after a restore, then the last answer's `next`
    pub from: u64,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
}

/// One taxed payment the account made, as its record and its key say. Amounts are decimal, in shielded units.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxSentPayment {
    pub send_counter: u64,
    pub entry_ref: String,
    pub tax_class: u8,
    pub payee: String,
    pub tax_account: String,
    /// `None`: no hidden fee
    pub fee_payee: Option<String>,
    pub pay_id: String,
    pub net: String,
    pub tax: String,
    pub hidden_fee: String,
    /// what the envelopes to the payee and to the tax account hold
    pub payee_reference: TaxSentReference,
    pub tax_reference: TaxSentReference,
    /// the UA of the payment's second auditor, which reads the net; `None`: none
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// The taxed payments between `from` and `next`, a payment from the pool not among them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxSent {
    pub payments: Vec<ZetherTaxSentPayment>,
    /// counters whose words do not hold together, or whose amounts are above the bound: named, never a value
    pub refused: Vec<u64>,
    /// what the next call takes as `from`
    pub next: u64,
    /// the account's last counter is read
    pub complete: bool,
    /// the final block all of it was read at
    pub block: u64,
    pub block_hash: String,
}

// CLI-SDK-0002: a log line never holds the hidden amounts or a reference
crate::text::name_only!(ZetherTaxSentPayment);

pub(super) type Words2 = (W, W);

/// The words of one counter whose tax record is there.
#[derive(Clone, Debug, PartialEq)]
struct Sent {
    counter: u64,
    record: [Words2; 3],
    envelopes: Option<Vec<u8>>,
    entry: EntryWords,
    /// the KEM keys the payee's and the tax account's envelope name
    kem: [Option<Vec<u8>>; 2],
}

#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    modes: W,
    /// the account's counter, and the one the walk stopped before
    last: u64,
    next: u64,
    sent: Vec<Sent>,
    /// entries whose second-auditor words are none a payment writes
    unread: Vec<u64>,
    number: u64,
    hash: W,
}

/// The words of an entry's own record, unchecked.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct EntryWords {
    entry: Words,
    ptr: W,
    blob: Option<Vec<u8>>,
    memo: Words,
    second: SecondWords,
    /// a taxed payment's record where it has a second auditor
    apart: Apart,
    /// the entry's auditor: its epoch, check and shared bit, its UA, and the key they name
    auditor: (W, W, Words),
}

impl EntryWords {
    /// The entry's fields of a words request, with its tax record's words.
    pub(super) fn set(&self, v: &mut Value, record: &[Words2; 3]) -> Result<(), SdkError> {
        let (meta, named, auditor_key) = &self.auditor;
        for (k, x) in [
            ("taxWords", slots(record)),
            ("entryWords", slots(&self.entry)),
            ("entryPtr", json!(hex(&self.ptr))),
            ("entryAuditorMeta", json!(hex(meta))),
            ("entryAuditorUA", json!(hex(named))),
            ("auditorKeyWords", slots(auditor_key)),
        ] {
            set(v, k, x)?;
        }
        set_second(v, &self.second)?;
        if let Apart::Tax(_) = &self.apart {
            self.apart.set(v)?;
        }
        // an inline entry has neither
        if let Some(c) = &self.blob {
            set(v, "blob", code_of(&self.ptr, c))?;
            set(v, "memoWords", slots(&self.memo))?;
        }
        Ok(())
    }
}

/// The two second-auditor words of an entry, or of a payout by its nullifier.
pub(super) type SecondWords = [W; 2];
const SECOND: [(&str, &str); 2] = [
    ("entrySecondAuditor", "entrySecondAuditor[V]"),
    ("entrySecondAuditorMeta", "entrySecondAuditorMeta[V]"),
];

/// What a payment with a second auditor keeps in a mapping of its own beside its entry (SAU-0034, SAU-0038).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Apart {
    /// no second auditor, or a payout of the pool
    None,
    /// the tax record of a taxed payment, whose own record has its payer alone
    Tax([Words2; 2]),
    /// the word of a transfer's reference
    PayId(Words2),
}

impl Apart {
    pub(super) fn set(&self, v: &mut Value) -> Result<(), SdkError> {
        match self {
            Apart::None => Ok(()),
            Apart::Tax(w) => set(v, "secondTaxWords", slots(w)),
            Apart::PayId(w) => set(v, "payIdWords", slots(&[*w])),
        }
    }

    /// The word of the class, the flags and the envelopes' pointer, of the same fields in both records: `record` without a tax
    /// record apart.
    pub(super) fn terms<'a>(&'a self, record: &'a W) -> &'a W {
        match self {
            Apart::Tax([(_, w), _]) => w,
            _ => record,
        }
    }
}

/// The mappings of a payment's pointer, record and memo.
pub(super) fn layout_of(second: Option<&Second>) -> [&'static str; 3] {
    match second {
        None => ["entryPtrs[V]", "entries[V]", "memos[V]"],
        Some(_) => [
            "secondAuditorPtrs[V]",
            "secondAuditorRecords[V]",
            "secondAuditorMemos[V]",
        ],
    }
}

/// [`Apart`] of the entry `key` from a balance.
pub(super) async fn apart_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    key: &W,
    second: Option<&Second>,
) -> Result<Apart, ReadError> {
    let read = |l: &'static str, i: u64| async move {
        let s = ns(l).map_err(|_| malformed(at, "the token's layout"))?;
        let s = add(&map_slot(key, &s), i);
        Ok::<_, ReadError>((s, word(pool, at, token, &s).await?))
    };
    let record = "secondAuditorTaxRecords[V].envelopes";
    Ok(match second.map(|s| s.form) {
        Some(Form::Taxed) => Apart::Tax([read(record, 0).await?, read(record, 1).await?]),
        Some(Form::Transfer) => Apart::PayId(read("entrySecondAuditorPayId[V]", 0).await?),
        _ => Apart::None,
    })
}

/// The two words of an entry, parsed; `None`: none, or words no payment writes, which `ua-rs` refuses.
pub(super) fn parsed(words: &SecondWords) -> Option<Second> {
    let mut v = json!({});
    set_second(&mut v, words).ok()?;
    second(&v).ok().flatten()
}

/// SAU-0038: the words every reader of the entry `key` takes first, 0 at one without a second auditor: they name the mappings the rest
/// of it is in ([`layout_of`], [`apart_at`]).
pub(super) async fn second_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    key: &W,
) -> Result<SecondWords, ReadError> {
    let mut words = [[0; 32]; 2];
    for (w, (_, l)) in words.iter_mut().zip(SECOND) {
        let s = ns(l).map_err(|_| malformed(at, "the token's layout"))?;
        *w = word(pool, at, token, &map_slot(key, &s)).await?;
    }
    Ok(words)
}

pub(super) fn set_second(v: &mut Value, words: &SecondWords) -> Result<(), SdkError> {
    for (w, (k, _)) in words.iter().zip(SECOND) {
        set(v, k, json!(hex(w)))?;
    }
    Ok(())
}

/// The three words of the record of the entry `key` (PFS-0002): zeros at none and at a deposit into the pool.
pub(super) async fn tax_record_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    key: &W,
) -> Result<[Words2; 3], ReadError> {
    let first = ns("entryRecords[V].envelopes").map_err(|_| malformed(at, "the token's layout"))?;
    let first = map_slot(key, &first);
    let mut record = [([0; 32], [0; 32]); 3];
    for (i, x) in (0..).zip(&mut record) {
        let s = add(&first, i);
        *x = (s, word(pool, at, token, &s).await?);
    }
    Ok(record)
}

/// The words of the entry `key` of a token of these `modes`, its auditor's key by what the entry records.
pub(super) async fn entry_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    key: &W,
    modes: &W,
) -> Result<EntryWords, ReadError> {
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let of = |l: &str| slot(l).map(|s| map_slot(key, &s));
    let second = second_at(pool, at, token, key).await?;
    let named = parsed(&second);
    let [ptrs, records, memos] = layout_of(named.as_ref());
    let entry = bytes_at(pool, at, token, of(records)?).await?;
    let ptr = word(pool, at, token, &of(ptrs)?).await?;
    let blob = pointed(pool, at, &ptr).await?;
    let memo = bytes_at(pool, at, token, of(memos)?).await?;
    let apart = apart_at(pool, at, token, key, named.as_ref()).await?;
    // the epoch is the low four bytes of the word that holds `auditorCheck` and `shared` too
    let meta = word(pool, at, token, &of("entryAuditorEpoch[V]")?).await?;
    let named = word(pool, at, token, &of("entryAuditorUA[V]")?).await?;
    let auditor_key = if named != [0; 32] {
        add(&map_slot(&named, &slot("listedAuditors[V].key")?), 1)
    } else if meta[28..] == modes[6..10] {
        slot("auditorKey")?
    } else {
        let mut epoch = [0; 32];
        epoch[28..].copy_from_slice(&meta[28..]);
        map_slot(&epoch, &slot("auditorKeys[E]")?)
    };
    let auditor = (meta, named, bytes_at(pool, at, token, auditor_key).await?);
    Ok(EntryWords {
        entry,
        ptr,
        blob,
        memo,
        second,
        apart,
        auditor,
    })
}

pub(super) fn low20(w: &W) -> [u8; 20] {
    let mut a = [0; 20];
    a.copy_from_slice(&w[12..]);
    a
}

/// The recipient and the KEM version of the payee's and the tax account's envelope, from the payment's public words; `None`:
/// no such envelope, or words that name none.
fn sealed(record: &W, envelopes: &[u8], blob: &[u8], second: bool) -> [Option<(W, u64)>; 2] {
    let flags = field(record, "entryRecords[V].flags").unwrap_or_default();
    let mut stored = envelopes
        .get(1..)
        .unwrap_or_default()
        .as_chunks::<{ ENVELOPE_LEN + 8 }>()
        .0
        .iter();
    [(4, 0), (8, 1)].map(|(on, leg)| {
        if flags & on == 0 {
            return None;
        }
        let version = u64::from_be_bytes(*stored.next()?.last_chunk::<8>()?);
        // a layout byte, and the payee's leg a point longer (SAU-0034)
        let more = if second { 1 + leg * POINT } else { 0 };
        let y = 1 + SALT + leg * 5 * POINT + more;
        let ua = scaas_ua::derive_ua(ZETHER_KIND, blob.get(y..y + POINT)?, false).ok()?;
        Some((ua, version))
    })
}

impl Sent {
    fn sealed(&self) -> [Option<(W, u64)>; 2] {
        let bytes = |b: &Option<Vec<u8>>| b.clone().unwrap_or_default();
        sealed(
            &self.terms(),
            &bytes(&self.envelopes),
            &bytes(&self.entry.blob),
            matches!(self.entry.apart, Apart::Tax(_)),
        )
    }

    /// The word of the class, the flags and the envelopes' pointer.
    fn terms(&self) -> W {
        *self.entry.apart.terms(&self.record[0].1)
    }
}

/// The account's counters from `from` at the read's block: which words are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    (chain_id, uid, ua): (u64, &W, &W),
    from: u64,
) -> Result<Raw, ReadError> {
    let at = &at;
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &slot("psid")?).await?;
    let modes = word(pool, at, token, &slot("disclosureMode")?).await?;
    let counters = add(&map_slot(ua, &slot("acct[U].accSeq")?), 4);
    let counters = word(pool, at, token, &counters).await?;
    let last = field(&counters, "acct[U].sendCounter").map_err(|_| malformed(at, "layout"))?;
    let registry = scaas_ua::factory::clone_env(&code).map(|(_, e)| Address::from(e.registry));
    let mut raw = Raw {
        rec,
        code,
        psid,
        modes,
        last,
        next: from,
        sent: vec![],
        unread: vec![],
        number: at.number,
        hash: at.hash.0,
    };
    // not a clone of the factory's: refused by the caller
    let Some(registry) = registry else {
        return Ok(raw);
    };
    // the counters by groups, then the keys their envelopes name, each once: what is asked does not depend on who answers first
    let counters = (from..last).take(SENT_MAX);
    raw.next = counters.clone().last().map_or(from, |c| c + 1);
    let read = each(counters, |counter| async move {
        let key = entry_ref(chain_id, uid, &token.into_array(), ua, counter);
        let record = tax_record_at(pool, at, token, &key).await?;
        if field(&record[0].1, "entryRecords[V].taxClass").map_err(|_| malformed(at, "layout"))?
            == 0
        {
            // a payment's class is in a record of its own where it has a second auditor
            let words = second_at(pool, at, token, &key).await?;
            match parsed(&words).map(|s| s.form) {
                Some(Form::Taxed) => {}
                // another payment than a taxed one, or none
                Some(Form::Transfer) => return Ok(None),
                None if words == [[0; 32]; 2] => return Ok(None),
                _ => return Ok(Some(Err(counter))),
            }
        }
        let entry = entry_at(pool, at, token, &key, &modes).await?;
        let mut s = Sent {
            counter,
            record,
            envelopes: None,
            entry,
            kem: [None, None],
        };
        s.envelopes = pointed(pool, at, &s.terms()).await?;
        Ok(Some(Ok(s)))
    });
    for s in read.await?.into_iter().flatten() {
        match s {
            Ok(s) => raw.sent.push(s),
            Err(counter) => raw.unread.push(counter),
        }
    }
    let named: Vec<_> = raw.sent.iter().map(Sent::sealed).collect();
    let distinct: BTreeSet<_> = named.iter().flatten().flatten().copied().collect();
    let read = each(distinct, |(ua, version)| async move {
        let key = payment_kem_at(pool, at, registry, &ua, FAMILY, version).await?;
        Ok(((ua, version), key))
    });
    let kem: BTreeMap<_, _> = read.await?.into_iter().collect();
    for (s, to) in raw.sent.iter_mut().zip(named) {
        s.kem = to.map(|to| to.and_then(|to| kem.get(&to).cloned().flatten()));
    }
    Ok(raw)
}

pub(super) fn slots(w: &[Words2]) -> Value {
    w.iter()
        .map(|(s, w)| json!({"slot": hex(s), "word": hex(w)}))
        .collect()
}

/// The code `c` behind the pointer in `w`.
pub(super) fn code_of(w: &W, c: &[u8]) -> Value {
    json!({"address": hex(&low20(w)), "code": hex(c)})
}

fn reference(r: &SentReference) -> TaxSentReference {
    match r {
        SentReference::NoEnvelope => TaxSentReference::NoEnvelope,
        SentReference::Unavailable => TaxSentReference::Unavailable,
        SentReference::Opened(p) => TaxSentReference::Opened {
            reference: InvoiceReference {
                salt: hex(&p.salt),
                pay_no: hex(&p.pay_no),
            },
        },
    }
}

/// What `open` reads of each counter's words, and the counters whose own words refuse. One that does not hold together hides no
/// other; an error no word can cause ends the call, with nothing told.
fn opened(
    words: &[(u64, Vec<u8>)],
    mut open: impl FnMut(&[u8]) -> Result<TaxedSent, Error>,
) -> Result<(Vec<ZetherTaxSentPayment>, Vec<u64>), SdkError> {
    let (mut out, mut refused) = (vec![], vec![]);
    for (counter, w) in words {
        let s = match open(w) {
            Ok(s) => s,
            Err(Error::Argument) => {
                refused.push(*counter);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let [payee_reference, tax_reference] = &s.references;
        out.push(ZetherTaxSentPayment {
            send_counter: *counter,
            entry_ref: hex(&s.entry_ref),
            tax_class: s.entry.tax_class,
            payee: hex(&s.payee),
            tax_account: hex(&s.tax_account),
            fee_payee: s.fee_payee.map(|p| hex(&p)),
            pay_id: hex(&s.entry.pay_id),
            net: s.net.to_string(),
            tax: s.tax.to_string(),
            hidden_fee: s.hidden_fee.to_string(),
            payee_reference: reference(payee_reference),
            tax_reference: reference(tax_reference),
            second_auditor: s.second.map(|c| hex(&c.ua)),
        });
    }
    Ok((out, refused))
}

/// `open`: the key's read of one payment's words.
pub(super) async fn sent(
    sdk: &Sdk,
    r: &ZetherTaxSentRequest,
    mut open: impl FnMut(&ZetherKey, &[u8]) -> Result<TaxedSent, Error> + Send + 'static,
) -> Result<ZetherTaxSent, SdkError> {
    let mut bits = json!({});
    for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
        if let Some(b) = b {
            set(&mut bits, k, json!(b))?;
        }
    }
    // the caller's own setting refuses the call, never a payment
    device_bits(&bits).map_err(|_| SdkError::Argument)?;
    let (_seed, key) = handle(sdk, &r.seed, r.account)?;
    let ua = key.ua();
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let uid = w32(&chain_profile.chain_uid)?;
    let (p, at, who) = (
        &pool,
        (factory, Address::from(token)),
        (chain_id, &uid, &ua),
    );
    let read = |b: At| fetch(p, b, at, who, r.from);
    let raw = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, read)
        .await?
        .value;
    // --- nothing is asked of a node past this line ---
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !super::zether_tax_read::TAX_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    if r.from > raw.last {
        return Err(SdkError::Argument);
    }
    let mut words = vec![];
    for s in &raw.sent {
        let mut v = json!({"family": "evm", "chainId": chain_id, "chainUid": hex(&uid), "token": hex(&token),
            "block": raw.number, "psid": hex(&raw.psid), "ua": hex(&ua), "fromUA": hex(&ua), "sendCounter": s.counter,
            "modes": hex(&raw.modes)});
        s.entry.set(&mut v, &s.record)?;
        for k in ["tableBits", "boundBits"] {
            if let Some(b) = bits.get(k) {
                set(&mut v, k, b.clone())?;
            }
        }
        if let Some(c) = &s.envelopes {
            set(&mut v, "envelopeBlob", code_of(&s.terms(), c))?;
        }
        for (k, pk) in ["kemPkPayee", "kemPkTax"].iter().zip(&s.kem) {
            if let Some(pk) = pk {
                set(&mut v, k, json!(hex(pk)))?;
            }
        }
        let v = serde_json::to_vec(&v).map_err(|_| SdkError::Internal)?;
        words.push((s.counter, v));
    }
    sdk.heavy(move || {
        let (payments, mut refused) = opened(&words, |w| open(&key, w))?;
        refused.extend(raw.unread);
        refused.sort_unstable();
        Ok(ZetherTaxSent {
            payments,
            refused,
            next: raw.next,
            complete: raw.next == raw.last,
            block: raw.number,
            block_hash: hex(&raw.hash),
        })
    })
    .await
}

impl super::Confidential {
    /// The taxed payments the account made from its balance, from its send counter `from` on, at most 64 counters a call,
    /// other payments passed over: the parties, the amounts, the class, `payId` and the reference of each envelope. For a holder
    /// restored from its seed; a payment made from the pool is not here. Start the call after `next` on a clock of your own,
    /// not when this one returns: that moment tells a node how long the amounts took to find. `TokenUncatalogued`: no token with
    /// tax classes; `Argument`: `from` past the account's counter, or a table size there is none of; the pool's codes.
    pub async fn zether_tax_sent(
        &self,
        r: ZetherTaxSentRequest,
    ) -> Result<ZetherTaxSent, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { sent(&sdk, &r, ZetherKey::recover_taxed_payment).await })
            .await
    }
}
