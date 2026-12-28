// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a holder paid with tax from its PQZ balance (PTX-0045): its own `sendCounter` walked in state, at most 64 counters a
//! call, each taxed debit opened with the key that made it. A holder restored from its seed lists its payments with it; nothing
//! of it is kept, and it names no operation.
//!
//! Every word is read at one final block, as storage words and code (but `holderOf`, an address: `words::held_at`),
//! and chosen by public words; a key is used after the last request, whatever then opens or does not (ARCH-POS-0013). The token's own words say which of the holder's keys that is: the
//! registry's, or the scoped handle of a token with the sealed opening; never a blob. A token with its own key and no opening is
//! refused before a word of the holder is asked: its key exists only once the holder accepts what the token's verifier can learn
//! of it, and no call of this SDK takes that acceptance yet. UNAUDITED.
use super::pqz::{field, holder_ua, key_maps, low_addr, ns, set_ids, PQZ_KINDS};
use super::pqz_tax::w32;
use super::words::{
    add, be, bytes_at, class_kind, code_within, held_at, map_slot, pad, payment_kem_at, rec_slot,
    word, Words, CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use crate::line::{each, At};
use crate::op::{addr20, evm, final_block, hex, KeyRef};
use crate::tax::invoice::{InvoiceReference, TaxSentReference};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pqz::{
    FeeBlob, MainBlob, PqzKey, ReferenceKeys, SentAt, SentTax, TaxedBlob, PQZL_SPLIT_ID,
};
use scaas_ua::facade::pqz_path;
use scaas_ua::pqz3k::{Origin, PqzKeyHandle, Refused, Scope};
use scaas_ua::wallet::Error;
use std::collections::btree_map::{BTreeMap, Entry};
use std::collections::BTreeSet;

/// The most counters one call reads.
const SENT_MAX: usize = 64;
/// The payment KEM family of the PQZ routes.
const FAMILY: u8 = 2;
/// `PqzCore`'s `taxedBlobs[address]` (its word, then the listed auditor's UA) in the token's namespace.
const TAXED_BLOBS: u64 = 27;

/// The taxed payments of one PQZ holder to list, by its own send counter.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxSentRequest {
    /// the holder's UA key
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    /// the first counter to read: 0 after a restore, then the last answer's `next`
    pub from: u64,
}

/// What a payment's memo says it moved: decimal, in shielded units.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxSentAmounts {
    pub net: String,
    pub tax: String,
    pub hidden_fee: String,
}

/// One taxed payment the holder made, as its record and its key say. The holder's key vouches for `send_counter` and
/// `balance_left` alone. The parties, `tax_class`, `pay_id` and `amounts` are as good as the nodes that answered: the memo has no
/// tag of its own, so a node that lies can show others. Where they decide something, read by the agreement of nodes (the chain
/// profile's majority option).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxSentPayment {
    pub send_counter: u64,
    pub entry_ref: String,
    pub tax_class: u8,
    pub payee: String,
    pub tax_account: String,
    /// `None`: no hidden fee
    pub fee_payee: Option<String>,
    pub pay_id: String,
    /// the balance the payment left, decimal, in shielded units
    pub balance_left: String,
    /// `None`: the token keeps no memo, or this one does not name the payment's parties
    pub amounts: Option<PqzTaxSentAmounts>,
    pub reference: TaxSentReference,
}

/// The taxed payments between `from` and `next`, a payment from the pool not among them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxSent {
    pub payments: Vec<PqzTaxSentPayment>,
    /// counters whose words do not hold together, or that this holder's key did not make: named, never a value
    pub refused: Vec<u64>,
    /// what the next call takes as `from`
    pub next: u64,
    /// the holder's last counter is read
    pub complete: bool,
    /// the final block all of it was read at
    pub block: u64,
    pub block_hash: String,
}

// CLI-SDK-0002: a log line never holds the hidden amounts or a reference
crate::text::name_only!(PqzTaxSentAmounts, PqzTaxSentPayment);

/// The words of one counter whose entry is a taxed payment's.
#[derive(Clone, Debug, PartialEq)]
struct Sent {
    counter: u64,
    entry_ref: W,
    ptr: [u8; 20],
    record: TaxedBlob,
    code: Vec<u8>,
    /// the fee blob's record and code, where the main one says there is one
    fee: Option<(TaxedBlob, Vec<u8>)>,
    memo: Vec<u8>,
    /// the version of the key that made it; `None`: a debit record that is none
    version: Option<u64>,
    /// of the payee and of the tax account, what the reference is sealed to: the PQZ key of the sealed form, or the envelope's KEM
    /// key; empty where none is read
    keys: [Vec<u8>; 2],
}

#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    slot0: W,
    /// the holder's counter, and the one the walk stopped before
    last: u64,
    next: u64,
    sent: Vec<Sent>,
    number: u64,
    hash: W,
}

/// `taxedBlobs`' word as the token's view names its fields.
fn record_of(w: &W, auditor_ua: W) -> TaxedBlob {
    let [sealed_ref, envelope1, envelope0, fee_leg, auditor_on, opening, part, tax_class, e0, e1, e2, e3, ..] =
        *w;
    TaxedBlob {
        part: part & 3,
        pool: part & 4 != 0,
        fee_shared: part & 8 != 0,
        opening: opening != 0,
        auditor_on: auditor_on != 0,
        fee_leg: fee_leg != 0,
        envelope0: envelope0 != 0,
        envelope1: envelope1 != 0,
        sealed_ref: sealed_ref != 0,
        tax_class,
        auditor_epoch: u32::from_be_bytes([e0, e1, e2, e3]),
        auditor_ua,
        other: low_addr(w, 0),
    }
}

/// The bytes a `bytes` value's words hold.
fn stored(w: &Words) -> Vec<u8> {
    let Some(((_, head), data)) = w.split_first() else {
        return vec![];
    };
    if head[31] & 1 == 0 {
        let short = head.get(..usize::from(head[31] / 2));
        return short.unwrap_or_default().to_vec();
    }
    let len = u16::from_be_bytes([head[30], head[31]]) / 2;
    let mut b: Vec<u8> = data.iter().flat_map(|(_, w)| *w).collect();
    b.truncate(len.into());
    b
}

/// One reader's place: the pool, the block, the token with its slot 0 and the registry its clone names.
pub(super) struct Place<'a> {
    pub pool: &'a EvmPool,
    pub at: &'a At,
    pub token: Address,
    pub slot0: W,
    pub registry: Address,
}

impl Place<'_> {
    pub(super) async fn word(&self, slot: &W) -> Result<W, ReadError> {
        word(self.pool, self.at, self.token, slot).await
    }

    pub(super) async fn code(&self, a: [u8; 20]) -> Result<Vec<u8>, ReadError> {
        code_within(self.pool, self.at, Address::from(a), CODE_MAX).await
    }

    /// The record of the blob at `a`; `None`: no taxed payment's.
    async fn record(&self, a: [u8; 20]) -> Result<Option<TaxedBlob>, ReadError> {
        Ok(self.record_line(a).await?.map(|(r, _)| r))
    }

    /// [`Self::record`], and whether its auditor is one of the token's list.
    pub(super) async fn record_line(
        &self,
        a: [u8; 20],
    ) -> Result<Option<(TaxedBlob, bool)>, ReadError> {
        let base = map_slot(&pad(&a), &add(&super::pqz::root(), TAXED_BLOBS));
        let w = self.word(&base).await?;
        if w == [0; 32] {
            return Ok(None);
        }
        let mut r = record_of(&w, [0; 32]);
        let mut listed = false;
        if r.auditor_on {
            // a listed auditor by its UA, the shared one by its epoch: the landing's, never the token's current one
            r.auditor_ua = self.word(&add(&base, 1)).await?;
            listed = r.auditor_ua != [0; 32];
            if !listed {
                let epoch = u64::from(r.auditor_epoch);
                let slot = match epoch == field(&self.slot0, "auditorEpoch") {
                    true => ns("auditorUA"),
                    false => map_slot(&be(epoch), &ns("auditorUAs[E]")),
                };
                r.auditor_ua = self.word(&slot).await?;
            }
        }
        Ok(Some((r, listed)))
    }

    /// `ua`'s PQZ key of `version` in the token's key class; empty: none there.
    async fn pqz_key(&self, ua: &W, version: u64) -> Result<Vec<u8>, ReadError> {
        let (keys, _) = key_maps(&self.slot0, &self.token, ua);
        let (_, home) = held_at(self.pool, self.at, self.registry, ua).await?;
        let r = word(self.pool, self.at, home, &map_slot(&be(version), &keys)).await?;
        let ptr = low_addr(&r, 0);
        if ptr == [0; 20] {
            return Ok(vec![]);
        }
        Ok(self.code(ptr).await?.get(1..).unwrap_or_default().to_vec())
    }

    /// A key a reference was sealed to; empty: none there.
    async fn key(&self, (group, ua, version): KeyAt) -> Result<Vec<u8>, ReadError> {
        if group {
            return self.pqz_key(&ua, version).await;
        }
        let (pool, at, reg) = (self.pool, self.at, self.registry);
        let k = payment_kem_at(pool, at, reg, &ua, FAMILY, version).await?;
        Ok(k.unwrap_or_default())
    }
}

/// Where a key is: a PQZ key (else a payment KEM one), whose, its version.
type KeyAt = (bool, W, u64);

impl Sent {
    /// The keys of the payee and of the tax account the blob's reference was sealed to, at the versions it names: public words
    /// alone.
    fn sealed_to(&self) -> [Option<KeyAt>; 2] {
        // refused when it is opened
        let Ok(b) = MainBlob::parse(&self.code, &self.record) else {
            return [None, None];
        };
        let group = b.sealed_ref.is_some();
        let [payee, tax] = match group {
            true => [b.tail.kv.first().copied(), b.tail.kv.get(1).copied()],
            false => b.envelopes.map(|e| e.map(|e| e.kem_version)),
        };
        [
            payee.map(|v| (group, b.payee, v)),
            tax.map(|v| (group, b.tax_account, v)),
        ]
    }
}

/// The holder's counters from `from` at the read's block: which words are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    (chain_id, uid, ua): (u64, &W, &W),
    from: u64,
) -> Result<Raw, ReadError> {
    let at = &at;
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &ns("psid")).await?;
    let slot0 = word(pool, at, token, &ns("disclosureMode")).await?;
    let registry = scaas_ua::factory::clone_env(&code).map(|(_, e)| Address::from(e.registry));
    let mut raw = Raw {
        rec,
        code,
        psid,
        slot0,
        last: from,
        next: from,
        sent: vec![],
        number: at.number,
        hash: at.hash.0,
    };
    // not a clone of the factory's, of another set, or of a key class this call does not read: refused by the caller, no word of
    // the holder asked
    let Some(registry) = registry.filter(|_| of_set(&psid) && class_of(&slot0).is_ok()) else {
        return Ok(raw);
    };
    let counter = word(pool, at, token, &map_slot(ua, &ns("sendCounter[U]"))).await?;
    raw.last = field(&counter, "sendCounter[U]");
    let t = Place {
        pool,
        at,
        token,
        slot0,
        registry,
    };
    let t = &t;
    // the counters by groups, then the keys their references name, each once: what is asked does not depend on who answers first
    let counters = (from..raw.last).take(SENT_MAX);
    raw.next = counters.clone().last().map_or(from, |c| c + 1);
    let read = each(counters, |counter| async move {
        let entry_ref = pqz_path::entry_ref(chain_id, uid, &token.into_array(), ua, counter);
        let ptr = low_addr(&t.word(&map_slot(&entry_ref, &ns("entryPtr[V]"))).await?, 0);
        // another debit than a taxed payment, with an entry or without
        if ptr == [0; 20] {
            return Ok(None);
        }
        let Some(record) = t.record(ptr).await? else {
            return Ok(None);
        };
        let code = t.code(ptr).await?;
        let fee = match record.fee_leg {
            true => match t.record(record.other).await? {
                Some(r) => Some((r, t.code(record.other).await?)),
                None => None,
            },
            false => None,
        };
        let memo = map_slot(&entry_ref, &ns("memos[V]"));
        let memo = stored(&bytes_at(pool, at, token, memo).await?);
        // the version of the key is the debit record's, no blob's
        let debit = map_slot(&be(counter), &map_slot(ua, &ns("debitRec[U][7].w0")));
        let (w0, w1) = (t.word(&debit).await?, t.word(&add(&debit, 1)).await?);
        let version = pqz_path::record(&w0, &w1, counter)
            .ok()
            .map(|r| r.key_version);
        Ok(Some(Sent {
            counter,
            entry_ref,
            ptr,
            record,
            code,
            fee,
            memo,
            version,
            keys: [vec![], vec![]],
        }))
    });
    raw.sent = read.await?.into_iter().flatten().collect();
    let named: Vec<_> = raw.sent.iter().map(Sent::sealed_to).collect();
    let distinct: BTreeSet<_> = named.iter().flatten().flatten().copied().collect();
    let read = each(distinct, |of| async move { Ok((of, t.key(of).await?)) });
    let keys: BTreeMap<_, _> = read.await?.into_iter().collect();
    for (s, of) in raw.sent.iter_mut().zip(named) {
        s.keys = of.map(|of| of.and_then(|of| keys.get(&of).cloned()).unwrap_or_default());
    }
    Ok(raw)
}

pub(super) fn of_set(psid: &W) -> bool {
    let (pqzl, pqzh) = set_ids();
    *psid == pqzl || Some(*psid) == pqzh || *psid == PQZL_SPLIT_ID
}

/// Which key of the holder reads its own debits of a token: by the token's creation words (CTR-PQZ-0037).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Class {
    Registry,
    /// with the sealed opening: in the token's own scope, or in the shared one
    Opening {
        own: bool,
    },
}

/// `PqzOpeningUnsupported`: the token's own key without the opening, as the payment refuses it.
fn class_of(slot0: &W) -> Result<Class, SdkError> {
    let on = |k: &str| field(slot0, k);
    match (on("pqzVerifyMode"), on("pqzOwnKey"), on("pqzOpening")) {
        (0, 0, 0) => Ok(Class::Registry),
        (1, 1, 0) => Err(SdkError::PqzOpeningUnsupported),
        (1, own, 1) => Ok(Class::Opening { own: own == 1 }),
        _ => Err(SdkError::TokenUncatalogued),
    }
}

/// The holder's place in its seed, on one token.
struct Holder {
    seed: std::sync::Arc<OpenSeed>,
    kind: u16,
    account: u32,
    index: u32,
    ua: W,
    chain_uid: W,
    token: [u8; 20],
    class: Class,
}

enum Key {
    Registry(Box<PqzKey>),
    Opening(Box<PqzKeyHandle>),
}

impl Holder {
    /// The holder's key of `version` in the token's class.
    fn key(&self, version: u64) -> Result<Key, Error> {
        let (w, account, index) = (&self.seed.wallet, self.account, self.index);
        Ok(match self.class {
            Class::Registry => Key::Registry(Box::new(w.pqz_key_version(account, index, version)?)),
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

    /// The payment of `s` under `key`. `Argument`: its own words refuse, nothing decrypted.
    fn open(&self, key: &Key, s: &Sent) -> Result<PqzTaxSentPayment, Error> {
        let b = MainBlob::parse(&s.code, &s.record).map_err(|_| Error::Argument)?;
        let fee_payee = match (&s.fee, s.record.fee_leg) {
            (Some((r, code)), true) if r.other == s.ptr => {
                let f = FeeBlob::parse(code, r).map_err(|_| Error::Argument)?;
                // the main blob's is held to this debit where it is opened
                let own = Origin::Balance {
                    from_ua: self.ua,
                    send_counter: s.counter,
                };
                (f.origin == own)
                    .then_some(Some(f.fee_payee))
                    .ok_or(Error::Argument)?
            }
            (None, false) => None,
            _ => return Err(Error::Argument),
        };
        let [payee_key, tax_key] = &s.keys;
        let sealed: Vec<ReferenceKeys> = match (b.sealed_ref, b.envelopes) {
            (Some(_), _) => vec![ReferenceKeys::Group {
                pk_payee: payee_key,
                pk_tax: tax_key,
            }],
            // each envelope holds the one reference: the second opens where the first one's key is another now
            (None, e) => [(0u8, payee_key), (1, tax_key)]
                .into_iter()
                .zip(e)
                .filter(|(_, e)| e.is_some())
                .map(|((role, kem_pk), _)| ReferenceKeys::Envelope { role, kem_pk })
                .collect(),
        };
        let mut at = SentAt {
            chain_uid: self.chain_uid,
            token: self.token,
            from_ua: self.ua,
            send_counter: s.counter,
            code: &s.code,
            record: &s.record,
            fee_payee,
            // stored behind its salt, which the blob holds too
            sealed_memo: s.memo.get(16..).filter(|m| !m.is_empty()),
            reference: ReferenceKeys::None,
        };
        let mut tries = sealed.iter();
        at.reference = tries.next().copied().unwrap_or(ReferenceKeys::None);
        let mut got = key.read(&at)?;
        for other in tries {
            if got.reference.is_none() {
                at.reference = *other;
                got = key.read(&at)?;
            }
        }
        let amounts = got.amounts.as_deref().and_then(|a| {
            let (net, tax, fee) = (a.first()?, a.get(1)?, a.get(2).unwrap_or(&0));
            Some(PqzTaxSentAmounts {
                net: net.to_string(),
                tax: tax.to_string(),
                hidden_fee: fee.to_string(),
            })
        });
        let reference = match &got.reference {
            Some(r) => TaxSentReference::Opened {
                reference: InvoiceReference {
                    salt: hex(&r.salt),
                    pay_no: hex(&r.pay_no),
                },
            },
            None if sealed.is_empty() => TaxSentReference::NoEnvelope,
            None => TaxSentReference::Unavailable,
        };
        Ok(PqzTaxSentPayment {
            send_counter: s.counter,
            entry_ref: hex(&s.entry_ref),
            tax_class: s.record.tax_class,
            payee: hex(&b.payee),
            tax_account: hex(&b.tax_account),
            fee_payee: fee_payee.map(|p| hex(&p)),
            pay_id: hex(&b.pay_id),
            balance_left: got.balance.to_string(),
            amounts,
            reference,
        })
    }
}

impl Key {
    fn read(&self, at: &SentAt) -> Result<SentTax, Error> {
        match self {
            Key::Registry(k) => k.read_sent_tax(at),
            Key::Opening(k) => k.read_sent_tax(at).map_err(|e| match e {
                // a record that is not of a token with the opening: this counter's words, no other's
                Refused::NotThisHandle => Error::Argument,
                Refused::Wallet(e) => e,
                Refused::KeyRevoked => Error::WalletLocked,
                _ => Error::InternalFault,
            }),
        }
    }
}

/// What `open` reads of each counter's words, and the counters whose own words refuse. One that does not hold together hides no
/// other; an error no word can cause ends the call, with nothing told.
fn opened<T>(
    words: &[(u64, T)],
    mut open: impl FnMut(&T) -> Result<PqzTaxSentPayment, Error>,
) -> Result<(Vec<PqzTaxSentPayment>, Vec<u64>), SdkError> {
    let (mut out, mut refused) = (vec![], vec![]);
    for (counter, w) in words {
        match open(w) {
            Ok(p) => out.push(p),
            Err(Error::Argument) => refused.push(*counter),
            Err(e) => return Err(e.into()),
        }
    }
    Ok((out, refused))
}

async fn sent(sdk: &Sdk, r: &PqzTaxSentRequest) -> Result<PqzTaxSent, SdkError> {
    let (ua, seed, account, index) = holder_ua(sdk, &r.signer)?;
    let KeyRef::Ua { kind, .. } = r.signer else {
        return Err(SdkError::Argument);
    };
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
    let (class, kind_of) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind_of) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    if !of_set(&raw.psid) {
        return Err(Error::PqzSetMismatch.into());
    }
    let class = class_of(&raw.slot0)?;
    if r.from > raw.last {
        return Err(SdkError::Argument);
    }
    let holder = Holder {
        seed,
        kind,
        account,
        index,
        ua,
        chain_uid: uid,
        token,
        class,
    };
    let words: Vec<(u64, Sent)> = raw.sent.into_iter().map(|s| (s.counter, s)).collect();
    sdk.heavy(move || {
        let mut keys: BTreeMap<u64, Key> = BTreeMap::new();
        let (payments, refused) = opened(&words, |s| {
            let v = s.version.ok_or(Error::Argument)?;
            let key = match keys.entry(v) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert(holder.key(v)?),
            };
            holder.open(key, s)
        })?;
        Ok(PqzTaxSent {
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
    /// The taxed payments the holder made from its balance, from its send counter `from` on, at most 64 counters a call, other
    /// debits passed over: the parties, the class, `payId`, the balance each left, the amounts where the token keeps its memo and
    /// the reference it carries. For a holder restored from its seed; a payment made from the pool is not here. Start the call
    /// after `next` on a clock of your own, not when this one returns: that moment tells a node how long the keys took.
    /// `TokenUncatalogued`, `ChainProfileMismatch`, `PqzSetMismatch`; `PqzOpeningUnsupported`: a token with its own key and no
    /// opening, whose key only the holder's own acceptance makes; `Argument`: `from` past the holder's counter, or a signer
    /// that is no PQZ holder's UA key; the pool's codes.
    pub async fn pqz_tax_sent(&self, r: PqzTaxSentRequest) -> Result<PqzTaxSent, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { sent(&sdk, &r).await }).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// PTX-0045 (`tax_sent_fault_ends_the_call`): a fault no word caused ends the call, with nothing told; a counter whose words
    /// refuse is named and the walk goes on.
    #[test]
    fn tax_sent_fault_ends_the_call() {
        let none = String::new;
        let paid = |n: u64| PqzTaxSentPayment {
            send_counter: n,
            entry_ref: none(),
            tax_class: 1,
            payee: none(),
            tax_account: none(),
            fee_payee: None,
            pay_id: none(),
            balance_left: none(),
            amounts: None,
            reference: TaxSentReference::NoEnvelope,
        };
        let words = [2, 3, 5, 7].map(|n| (n, n));
        let told = |third: Error| {
            let e = move |n: &u64| match n {
                5 => Err(third),
                n => Ok(paid(*n)),
            };
            opened(&words, e)
                .map(|(p, r)| (p.iter().map(|p| p.send_counter).collect::<Vec<_>>(), r))
        };
        for fault in [Error::InternalFault, Error::WalletLocked] {
            assert_eq!(
                told(fault).unwrap_err().code(),
                SdkError::from(fault).code()
            );
        }
        assert_eq!(told(Error::Argument).unwrap(), (vec![2, 3, 7], vec![5]));
    }

    /// The slot and the bytes of a taxed blob's record are the token's (`test/v2/layout/namespaces.json`, whose root and slots
    /// the contracts' own suite holds).
    #[test]
    fn taxed_blob_record_is_the_contracts() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/evm/test/v2/layout/namespaces.json"
        );
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        // and the slot a recipient's payment KEM key is read at is the registry's
        let store = &v["uaStore"];
        let kem = store["labels"].as_array().unwrap();
        let of = |n: &serde_json::Value| n == "payKem[U][1][7].length";
        let i = kem.iter().position(of).unwrap();
        assert_eq!(
            store["slots"][i],
            crate::confidential::words::PAYMENT_KEM_SLOT,
            "the payment KEM slot"
        );
        assert_eq!(store["root"], format!("0x{}", "0".repeat(64)));
        let ns = &v["pqz"];
        let labels = ns["labels"].as_array().unwrap();
        let at = |k: &str| {
            let name = format!("taxedBlobs[A].{k}");
            let i = labels.iter().position(|n| *n == name.as_str()).unwrap();
            let n = |f: &str| ns[f][i].as_u64().unwrap();
            assert_eq!(n("slots"), TAXED_BLOBS, "{k}");
            (n("inner"), n("bytes") as usize)
        };
        let one = |k: &str| {
            let (inner, byte) = at(k);
            assert_eq!(inner, 0);
            let mut w = [0u8; 32];
            w[31 - byte] = 1;
            record_of(&w, [0; 32])
        };
        assert_eq!(at("auditorUA"), (1, 0));
        assert_eq!(one("other").other[19], 1);
        assert_eq!(one("auditorEpoch").auditor_epoch, 1);
        assert_eq!(one("taxClass").tax_class, 1);
        assert_eq!(one("part").part, 1);
        assert!(one("opening").opening);
        assert!(one("auditorOn").auditor_on);
        assert!(one("feeLeg").fee_leg);
        assert!(one("envelope0").envelope0);
        assert!(one("envelope1").envelope1);
        assert!(one("sealedRef").sealed_ref);
    }
}
