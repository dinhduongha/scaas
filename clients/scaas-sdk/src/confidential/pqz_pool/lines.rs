// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A note's line (PQZ anonymity L4 Task 11; PQP-0091 "Note recovery", PQP-0117 with its Change of 2026-12-22): the words
//! `ua-rs` takes, picked from the whole pages a read holds, and a line followed through the spend log to its live note. Every
//! match and every word comes from those pages: nothing here asks a node.
//!
//! - **Where a line starts.** An own deposit, by its record's public depositor; a received note, by its kept entry.
//! - **Where it ends.** At a ragequit, or at a note whose nullifier no spend record has: a change of zero ends nothing.
//! - **Kept lines.** None: each call follows them again over the kept pages, from their roots.
//!
//! PQZ ≠ Zether. UNAUDITED.
// ponytail: every line is followed from its root by each scan and by `pqz_anon_notes` (one `ua-rs` call a spend); keep heads
// when a wallet's spends in one pool pass ~10^4
use super::door::{set, Handle, Tier};
use super::kept::{Kept, Received};
use super::pages::{
    blob_versions, el, paid_to, seconded, Deposit, Facts, Held, KeyAt, SecondSpend, SecondWordsOf,
    Spend, HIDDEN, KIND_SECOND_MERGED, LANDED, SECOND_TAXED_STEP_B, SUNK, TAXED_STEP_B,
};
use super::scan::PqzAnonTaxPaid;
use super::tax::page_reads;
use crate::confidential::pqz_key::HolderKey;
use crate::confidential::words::{pad, W};
use crate::op::KeyRef;
use crate::text::hex;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_ua::facade::pqz::{MainBlob, SecondAt, StoredEnvelope, TaxedBlob};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, PqzPoolHandles, PqzPoolIdentity as Id, PqzPoolTaxAt, PqzPoolTaxKey,
    PqzPoolTaxSecondAt, PqzPoolToken, POOL_SCAN_MAX,
};
use scaas_ua::wallet::Error;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A deposit delivery's leaf index while the deposit is in the sink; a change's deposit number.
const NO_LEAF: u32 = u32::MAX;
pub(crate) const NO_DEPOSIT: u64 = u64::MAX;

/// Who reads: a handle, its tier, the wallet key whose PQZ key opens an own hidden deposit's step 1 (the spend tier's).
pub(crate) struct Who<'a> {
    pub sdk: &'a Sdk,
    pub h: &'a Handle,
    pub tier: Tier,
    pub ua: W,
    pub signer: Option<&'a KeyRef>,
    pub chain_id: u64,
}

/// The words of one read, cut to what its last whole scan saw.
pub(crate) struct Words<'a> {
    pub who: &'a Who<'a>,
    pub kept: &'a Kept<'a>,
    pub h: &'a Held,
    pub f: &'a Facts,
    pub token: Value,
    /// each key's last entry of the spend log: its state
    spends: BTreeMap<B256, &'a Spend>,
    /// each deposit's delivery record
    delivered: BTreeMap<u64, usize>,
}

/// A word of the token's own JSON.
fn place<const N: usize>(v: Option<&Value>) -> Result<[u8; N], SdkError> {
    let b = v.and_then(Value::as_str).map(crate::text::unhex);
    let b = b.ok_or(SdkError::Internal)??;
    b.try_into().map_err(|_| SdkError::Internal)
}

/// A note `ua-rs` accepted from a delivery or a kept entry.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Found {
    pub identity: Value,
    pub position: Option<u32>,
    pub v: String,
    pub beta: bool,
    pub k: u32,
    pub kem_version: String,
    pub deposit_no: String,
    pub nullifier: Option<String>,
}

/// A sealed entry as `ua-rs` returns it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Sealed {
    pub identity: Value,
    pub mark: u8,
    pub entry: String,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Spent {
    pub nullifier: String,
    pub kind: u8,
    pub w: Option<String>,
    pub w_verified: bool,
    /// what a taxed payout of this wallet paid, read back from its blobs
    #[serde(skip)]
    pub tax: Option<PqzAnonTaxPaid>,
}

/// A note of a line.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Note {
    pub position: Option<u32>,
    /// none: unknown to this handle
    pub v: Option<String>,
    /// another owner's
    pub passed: bool,
    pub spent: Option<Spent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Live,
    Pending,
    Waiting,
    Ragequit,
    Outgoing,
    Dropped,
}

/// A landed payout with a second auditor and the bytes its scan kept.
pub(crate) struct Second {
    pub spend: SecondSpend,
    words: SecondWordsOf,
    code: Vec<u8>,
    other: Option<Vec<u8>>,
    record: Option<TaxedBlob>,
}

impl Second {
    /// The class of a taxed one.
    pub(crate) fn tax_class(&self) -> Option<u8> {
        self.record.as_ref().map(|r| r.tax_class)
    }
    pub(crate) fn at(&self) -> SecondAt<'_> {
        let other = self.other.as_deref();
        self.words
            .entry(&self.spend, &self.code, other, &self.record)
    }
}

/// The nullifier `nf` as `ua-rs` takes an element.
fn element(nf: &str) -> Result<[u64; 8], SdkError> {
    let words = crate::text::unhex(nf)?;
    let words = words.as_chunks::<8>().0.iter();
    let words: Vec<u64> = words.map(|w| u64::from_be_bytes(*w)).collect();
    words.try_into().map_err(|_| SdkError::Internal)
}

/// A line over a read.
#[derive(Clone)]
pub(crate) struct Line {
    pub deposit_no: u64,
    /// a received note's root, by its delivery's identity; none: an own deposit's
    pub received: Option<(Id, Found)>,
    pub notes: Vec<Note>,
    pub end: End,
    /// the last note's: secret-derived, never shown, logged or sent
    pub nullifier: Option<String>,
    /// the live note's kept entry
    pub entry: Option<String>,
}

crate::text::name_only!(Found, Sealed, Spent, Note, Line);

impl Line {
    /// The own deposit `no` whose record or step-1 credit does not read.
    pub(crate) fn waiting(no: u64) -> Line {
        let root = Note {
            position: None,
            v: None,
            passed: false,
            spent: None,
        };
        Line {
            deposit_no: no,
            received: None,
            notes: vec![root],
            end: End::Waiting,
            nullifier: None,
            entry: None,
        }
    }

    /// The kept received note `id`, whose words do not check in this read: `at` what the last whole scan knew of it.
    pub(crate) fn kept(id: Id, at: &Received) -> Line {
        let Received(_, no, version, k) = *at;
        let f = Found {
            identity: Value::Null,
            position: None,
            v: String::new(),
            beta: false,
            k,
            kem_version: version.to_string(),
            deposit_no: no.to_string(),
            nullifier: None,
        };
        Line {
            received: Some((id, f)),
            ..Line::waiting(no)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    notes: Vec<Note>,
    end: Value,
    nullifier: Option<String>,
    entry: Option<Sealed>,
}

#[derive(Deserialize)]
struct Answer {
    lines: Vec<Row>,
    carries: Vec<Value>,
}

pub(crate) fn parsed<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, SdkError> {
    serde_json::from_value(v).map_err(|_| SdkError::Internal)
}

pub(crate) fn number(s: &str) -> Result<u64, SdkError> {
    s.parse().map_err(|_| SdkError::Internal)
}

/// `{deposit}` or `{leaf}`.
pub(crate) fn id_of(v: &Value) -> Result<Id, SdkError> {
    let leaf = v
        .get("leaf")
        .and_then(Value::as_u64)
        .and_then(|l| u32::try_from(l).ok());
    match v.get("deposit").and_then(Value::as_str) {
        Some(n) => Ok(Id::Deposit(number(n)?)),
        None => leaf.map(Id::Leaf).ok_or(SdkError::Internal),
    }
}

impl Row {
    fn end(&self) -> Result<End, SdkError> {
        Ok(match self.end.as_str() {
            Some("live") => End::Live,
            Some("pending") => End::Pending,
            Some("ragequit") => End::Ragequit,
            Some("outgoing") => End::Outgoing,
            Some("dropped") => End::Dropped,
            None if self.end.get("waiting").is_some() => End::Waiting,
            _ => return Err(SdkError::Internal),
        })
    }

    /// The position whose delivery record the line waits for.
    fn waits_for_deliveries(&self) -> Option<u32> {
        let w = self
            .end
            .get("waiting")
            .filter(|w| w.get("on") == Some(&json!("deliveries")))?;
        u32::try_from(w.get("position")?.as_u64()?).ok()
    }
}

/// Whether `e` says that the words handed do not hold together: one record's fault, which is its own line's state and stops no other. No
/// request follows from it, in this scan or a later one: a key or a match chose the record (PQP-0117's Change of 2026-12-27).
pub(crate) fn does_not_read(e: &SdkError) -> bool {
    matches!(e, SdkError::Argument | SdkError::Ua(Error::Argument))
}

impl<'a> Words<'a> {
    pub(crate) fn new(
        who: &'a Who<'a>,
        (kept, h, f): (&'a Kept<'a>, &'a Held, &'a Facts),
        token: Value,
    ) -> Words<'a> {
        let seen = h.spends.iter().take(f.spends as usize);
        let deliveries = h.deliveries.iter().take(f.deliveries as usize).enumerate();
        Words {
            who,
            kept,
            h,
            f,
            token,
            spends: seen.map(|s| (s.key, s)).collect(),
            delivered: deliveries
                .filter(|(_, d)| d.depositNo != NO_DEPOSIT)
                .map(|(i, d)| (d.depositNo, i))
                .collect(),
        }
    }

    /// The fields every reading call takes, no word in them.
    pub(crate) fn base(&self) -> Value {
        json!({"token": self.token, "creator": self.f.creator, "opening": self.f.opening, "readsAgreed": true,
            "nextIndex": self.f.leaves.to_string(), "depositCount": self.f.deposits.to_string(),
            "deliveryCount": self.f.deliveries.to_string(), "firstDelivery": "0", "deliveries": []})
    }

    /// The deposit record `no` as of the scan: one completed since is in the sink still, one excluded since is not.
    pub(crate) fn deposit(&self, no: u64) -> Option<Deposit> {
        let mut d = self.h.deposits.get(usize::try_from(no).ok()?)?.clone();
        if no >= self.f.deposits {
            return None;
        }
        if self.h.since.contains(&no) {
            d.excluded = false;
        }
        if d.status == LANDED && u64::from(d.leafIndex) >= self.f.leaves {
            (d.status, d.leafIndex) = (SUNK, 0);
        }
        Some(d)
    }

    pub(super) fn landed(&self, no: u64) -> Option<u32> {
        self.deposit(no)
            .filter(|d| d.status == LANDED)
            .map(|d| d.leafIndex)
    }

    pub(crate) fn leaf_row(&self, i: u32) -> Option<Value> {
        let l = self
            .h
            .leaves
            .get(i as usize)
            .filter(|_| u64::from(i) < self.f.leaves)?;
        Some(json!({"index": i, "leaf": hex(l.as_slice())}))
    }

    pub(crate) fn deposit_row(&self, no: u64) -> Option<Value> {
        let d = self.deposit(no)?;
        Some(
            json!({"depositNo": no.to_string(), "commitment": hex(el(&d.commitment).as_slice()),
            "leafIndex": d.leafIndex, "source": d.source, "status": d.status}),
        )
    }

    pub(crate) fn delivery_row(&self, i: usize) -> Option<Value> {
        let r = self.h.deliveries.get(i)?;
        let d = &r.delivery;
        Some(
            json!({"leafIndex": r.leafIndex, "depositNo": r.depositNo.to_string(), "kemScheme": d.kemScheme,
            "kemCt": hex(&d.kemCt), "sealedNote": hex(&d.sealedNote), "creatorMemo": hex(&d.creatorMemo)}),
        )
    }

    /// Whether `no` is a hidden deposit of a token with openings: a note of it is held to its step-1 credit.
    pub(crate) fn has_sink(&self, no: u64) -> bool {
        self.f.opening && self.deposit(no).is_some_and(|d| d.source == HIDDEN)
    }

    /// The step-1 credit of the hidden deposit `no` with its blob and, where that carries an auditor's copy, the auditor's key.
    async fn sink_row(&self, no: u64) -> Result<Option<Value>, SdkError> {
        let sinks = &self.h.sinks;
        let Some(s) = sinks
            .binary_search_by_key(&no, |s| s.no)
            .ok()
            .and_then(|i| sinks.get(i))
        else {
            return Ok(None);
        };
        let code = self.kept.code(self.h, &s.blob()).await?;
        let mut row =
            json!({"depositNo": no.to_string(), "word": hex(&s.word), "code": hex(&code)});
        let version = blob_versions(&code).and_then(|v| v.get(1).copied());
        if let Some(version) = version.filter(|_| s.auditor != [0; 32]) {
            if let Some(k) = self.kept.key(self.h, &s.auditor, version).await? {
                set(&mut row, "auditor", self.reader(&s.auditor, version, &k)?)?;
            }
        }
        Ok(Some(row))
    }

    /// A reader's key with its registry record, at the token's scope.
    fn reader(&self, ua: &W, version: u64, k: &KeyAt) -> Result<Value, SdkError> {
        let scope = self.f.space.number();
        let bytes = crate::text::unhex(&k.key)?;
        let open = k.open_kem.as_deref().filter(|k| *k != "0x");
        let hash = match open {
            Some(o) => scaas_ua::keccak256(&crate::text::unhex(o)?),
            None => [0; 32],
        };
        let mut v = json!({"ua": hex(ua), "pqzKey": k.key, "record": {"scope": scope, "version": version.to_string(),
            "pqzKeyHash": hex(&pqz_key_hash(&bytes)?), "openKemHash": hex(&hash)}});
        if let Some(o) = open {
            set(&mut v, "openKem", o.into())?;
        }
        Ok(v)
    }

    /// The step-1 credits of `nos` that a check asks for.
    pub(crate) async fn sink_rows(
        &self,
        nos: impl IntoIterator<Item = u64>,
    ) -> Result<Vec<Value>, SdkError> {
        let mut rows = vec![];
        for no in nos.into_iter().collect::<BTreeSet<_>>() {
            if self.has_sink(no) {
                rows.extend(self.sink_row(no).await?);
            }
        }
        Ok(rows)
    }

    /// An own hidden deposit's step 1 as the depositor's PQZ key reads it, and that key; none: the amount stays unknown.
    async fn credit(&self, d: &Deposit, no: u64) -> Result<Option<(Value, HolderKey)>, SdkError> {
        let f = self.f;
        if d.source != HIDDEN || self.who.tier != Tier::Spend {
            return Ok(None);
        }
        let Some(signer) = self.who.signer else {
            return Ok(None);
        };
        let sinks = &self.h.sinks;
        let s = sinks
            .binary_search_by_key(&no, |s| s.no)
            .ok()
            .and_then(|i| sinks.get(i));
        let Some((s, k)) = s.zip(self.kept.key(self.h, &self.who.ua, d.keyVersion).await?) else {
            return Ok(None);
        };
        let mut record = pad(&k.ptr.into_array());
        record[11] = u8::from(k.proven);
        let blob = self.kept.code(self.h, &s.blob()).await?;
        let key = [&[0u8][..], &crate::text::unhex(&k.key)?].concat();
        let (chain, token) = (self.token.get("chainUid"), self.token.get("token"));
        let v = json!({"chainUid": chain, "token": token, "block": 0, "psid": hex(&f.system),
            "blobs": [{"address": hex(k.ptr.as_slice()), "code": hex(&key)},
                {"address": hex(s.blob().as_slice()), "code": hex(&blob)}],
            "keyRecord": hex(&record), "pqzVerifyMode": u8::from(f.space.scope.is_some()),
            "pqzOwnKey": u8::from(f.space.number() == 3), "pqzOpening": u8::from(f.space.opening), "chainId": self.who.chain_id,
            "entryRef": hex(d.entryRef.as_slice()), "fromUA": hex(&self.who.ua), "sendCounter": d.sendCounter,
            "entryPtr": hex(&pad(&s.blob().into_array()))});
        let (uid, of) = (place::<32>(chain)?, place::<20>(token)?);
        let (_, key) =
            HolderKey::open(self.who.sdk, (signer, d.keyVersion), &f.space, (&uid, &of))?;
        Ok(Some((v, key)))
    }

    /// The own hidden deposit `no` as `scaas-ua` rebuilds its step 2 from it, with the depositor's PQZ key. `Internal`: a
    /// deposit of another kind or of another holder, or one whose words the chain does not have.
    pub(crate) async fn step_one(&self, no: u64) -> Result<(Value, HolderKey), SdkError> {
        let d = self.deposit(no).ok_or(SdkError::Internal)?;
        let of = self.credit(&d, no).await?;
        let (credit, key) = of.ok_or(SdkError::Internal)?;
        let mut v = json!({"creator": self.f.creator, "depositor": hex(&self.who.ua),
            "commitment": hex(el(&d.commitment).as_slice()), "credit": credit});
        if let Some(memo) = self.memo(no) {
            set(&mut v, "creatorMemo", memo)?;
        }
        Ok((v, key))
    }

    /// The creator memo of the deposit `no`'s delivery, if it has one.
    fn memo(&self, no: u64) -> Option<Value> {
        let r = self.h.deliveries.get(*self.delivered.get(&no)?)?;
        Some(hex(&r.delivery.creatorMemo).into())
    }

    fn call(&self, body: &Value, keys: &PqzPoolHandles<'_>) -> Result<(Row, Vec<Value>), SdkError> {
        let mut a: Answer = parsed(self.who.h.call("poolRecover", body, keys)?)?;
        let row = a.lines.pop().filter(|_| a.lines.is_empty());
        // an entry the scan just matched rebuilds over the same words
        Ok((row.ok_or(SdkError::Internal)?, a.carries))
    }

    /// The own deposit `no`, a line's root.
    pub(crate) async fn own(&self, no: u64) -> Result<Line, SdkError> {
        let d = self.deposit(no).ok_or(SdkError::Internal)?;
        let mut own = json!({"depositNo": no.to_string(), "salt": hex(d.salt.as_slice()), "denomination": d.denomination});
        if let Some(memo) = self.memo(no) {
            set(&mut own, "creatorMemo", memo)?;
        }
        let ask = |own: &Value| {
            let mut b = self.base();
            let leaf = self.landed(no).and_then(|i| self.leaf_row(i));
            for (k, v) in [
                ("leafPage", json!({"first": 0, "leaves": []})),
                ("leaves", leaf.into_iter().collect()),
                ("deposits", self.deposit_row(no).into_iter().collect()),
                ("sinkCredits", json!([])),
                ("own", json!([own])),
                ("spends", json!([])),
                ("carries", json!([])),
                ("entries", json!([])),
            ] {
                set(&mut b, k, v)?;
            }
            Ok::<Value, SdkError>(b)
        };
        let mut row = None;
        if let Some((credit, key)) = self.credit(&d, no).await? {
            let mut with = own.clone();
            set(&mut with, "credit", credit)?;
            let keys = PqzPoolHandles {
                pqz: Some(key.key()),
                ..Default::default()
            };
            row = match self.call(&ask(&with)?, &keys) {
                // what the key decides is this answer's alone: no later request tells it (ARCH-POS-0013). A root that is this wallet's
                // without the credit is not dropped for it: the credit does not read
                Ok((r, _)) if r.end()? == End::Dropped => {
                    let (bare, _) = self.call(&ask(&own)?, &PqzPoolHandles::default())?;
                    if bare.end()? != End::Dropped {
                        return Ok(Line::waiting(no));
                    }
                    Some((r, vec![]))
                }
                Ok(r) => Some(r),
                // the registered key of that version is another seed's or scope's: its amount is not this wallet's to read
                Err(SdkError::Ua(Error::Argument | Error::PqzKeyMismatch)) => None,
                Err(e) => return Err(e),
            };
        }
        let (row, _) = match row {
            Some(r) => r,
            None => self.call(&ask(&own)?, &PqzPoolHandles::default())?,
        };
        self.follow(Line {
            deposit_no: no,
            received: None,
            end: row.end()?,
            notes: row.notes,
            nullifier: row.nullifier,
            entry: row.entry.map(|e| e.entry),
        })
        .await
    }

    /// The received note `f`, a line's root with its kept `entry`; on an incoming handle its delivery alone.
    pub(crate) async fn received(&self, id: Id, f: &Found, entry: &str) -> Result<Line, SdkError> {
        let root = Note {
            position: f.position,
            v: Some(f.v.clone()),
            passed: false,
            spent: None,
        };
        let line = Line {
            deposit_no: number(&f.deposit_no)?,
            received: Some((id, f.clone())),
            notes: vec![root],
            end: if f.position.is_some() {
                End::Live
            } else {
                End::Pending
            },
            nullifier: f.nullifier.clone(),
            entry: Some(entry.to_owned()),
        };
        self.follow(line).await
    }

    /// The last state of the spend a nullifier makes.
    pub(crate) fn spend(&self, nullifier: &str) -> Result<Option<&'a Spend>, SdkError> {
        let key = scaas_ua::keccak256(&crate::text::unhex(nullifier)?);
        Ok(self.spends.get(&B256::from(key)).copied())
    }

    async fn follow(&self, mut l: Line) -> Result<Line, SdkError> {
        while l.end == End::Live {
            let (Some(nf), Some(entry)) = (l.nullifier.clone(), l.entry.clone()) else {
                break;
            };
            let Some(s) = self.spend(&nf)? else { break };
            let at = l
                .notes
                .last()
                .and_then(|n| n.position)
                .ok_or(SdkError::Internal)?;
            let row = match self.step(&l, &entry, at, s).await {
                Ok(row) if row.end()? != End::Dropped => row,
                Err(e) if !does_not_read(&e) => return Err(e),
                // it is spent, and by what does not read: waited for, no balance, and no other line's to stop
                _ => {
                    l.end = End::Waiting;
                    break;
                }
            };
            // the first note of the answer is the line's last one, spent
            l.notes.pop();
            l.end = row.end()?;
            l.notes.extend(row.notes);
            let spent = l.notes.iter_mut().rev().find_map(|n| n.spent.as_mut());
            if let Some(spent) = spent.filter(|s| s.nullifier == nf) {
                spent.tax = self.tax_paid(&nf, s).await?;
            }
            if l.end == End::Live && row.nullifier.as_ref() == Some(&nf) {
                return Err(SdkError::Internal);
            }
            (l.nullifier, l.entry) = (row.nullifier, row.entry.map(|e| e.entry));
        }
        Ok(l)
    }

    /// `l` past the spend `s` of its last note, at leaf `at`.
    async fn step(&self, l: &Line, entry: &str, at: u32, s: &Spend) -> Result<Row, SdkError> {
        let n = &s.nullifier;
        let mut leaves = BTreeSet::from([at]);
        // a ragequit has no change
        if n.kind != 2 {
            leaves.insert(n.changeIndex);
        }
        // a taxed payout's blob is not op 1's (PPX-0043): its `w` is its step A's, which its landing leaves in state
        let taxed = s.spendEvent == TAXED_STEP_B;
        let kind = if taxed { 3 } else { n.kind };
        let hidden = kind == KIND_SECOND_MERGED || kind == 1 && !n.outBlob.is_zero();
        let mut spend = json!({"nullifierKey": hex(s.key.as_slice()), "kind": kind, "changeIndex": n.changeIndex,
            "w": n.w, "fee": n.fee, "feeB": s.stepA.feeB, "feeL": s.link.feeL, "salt": hex(n.salt.as_slice()),
            "vMemo": n.vMemo, "cw": hex(el(&s.stepA.cw).as_slice()), "wMemo": hex(s.stepA.wMemo.as_slice()),
            "hidden": hidden});
        let bare = spend.clone();
        let paid = match hidden {
            true => self.paid(s).await?,
            false => None,
        };
        if let Some(p) = &paid {
            set(&mut spend, "paid", p.clone())?;
        }
        let mut b = self.base();
        for (k, v) in [
            ("leafPage", json!({"first": 0, "leaves": []})),
            (
                "leaves",
                leaves
                    .into_iter()
                    .filter_map(|i| self.leaf_row(i))
                    .collect(),
            ),
            (
                "deposits",
                self.deposit_row(l.deposit_no).into_iter().collect(),
            ),
            ("sinkCredits", self.sink_rows([l.deposit_no]).await?.into()),
            ("own", json!([])),
            ("spends", json!([spend])),
            ("carries", json!([])),
            ("entries", json!([entry])),
        ] {
            set(&mut b, k, v)?;
        }
        let none = PqzPoolHandles::default();
        let mut first = self.call(&b, &none);
        if paid.is_some() && matches!(&first, Ok((row, _)) if row.end()? == End::Dropped) {
            first = Err(SdkError::Argument);
        }
        // a payout that the wallet's own seed does not encrypt again is a node's false word, never taken nor a reason to drop the
        // line: asked again without it, the line waits for the payout's words, whatever it knows of its value
        let (mut row, mut carries) = match first {
            Err(e) if paid.is_some() && does_not_read(&e) => {
                set(&mut b, "spends", json!([bare]))?;
                self.call(&b, &none)?
            }
            r => r?,
        };
        let Some(position) = row.waits_for_deliveries() else {
            return Ok(row);
        };
        // whose change it is, by the delivery log around its leaf: the records from the last leaf below it to the first above
        let log = self
            .h
            .deliveries
            .iter()
            .take(self.f.deliveries as usize)
            .enumerate();
        let with_leaf = log.filter(|(_, d)| d.leafIndex != NO_LEAF || d.depositNo == NO_DEPOSIT);
        let (mut from, mut to) = (0, self.f.deliveries as usize);
        for (i, d) in with_leaf {
            if d.leafIndex < position {
                from = i;
            } else if d.leafIndex > position {
                to = i + 1;
                break;
            }
        }
        while from < to && row.waits_for_deliveries().is_some() {
            let end = to.min(from + POOL_SCAN_MAX);
            let page: Vec<Value> = (from..end).filter_map(|i| self.delivery_row(i)).collect();
            set(&mut b, "deliveries", page.into())?;
            set(&mut b, "firstDelivery", from.to_string().into())?;
            set(&mut b, "carries", carries.into())?;
            (row, carries) = self.call(&b, &none)?;
            from = end;
        }
        Ok(row)
    }

    /// The parties and the amounts of the taxed payout of this wallet's own spend `s` of `nf` (PPX-0013): its stored bytes encrypt again
    /// under this wallet's seed. None: another payout, a handle without the payer's branch, or blobs of another payer's making, which
    /// a node put there; the spend's `w` is its step A's whatever they say.
    async fn tax_paid(&self, nf: &str, s: &Spend) -> Result<Option<PqzAnonTaxPaid>, SdkError> {
        if !matches!(self.who.h, Handle::Spend(_) | Handle::Full(_)) {
            return Ok(None);
        }
        if s.spendEvent == SECOND_TAXED_STEP_B {
            return self.tax_paid_second(nf, s).await;
        }
        if s.spendEvent != TAXED_STEP_B {
            return Ok(None);
        }
        let (h, main) = (self.h, s.nullifier.outBlob);
        let record = h.taxed(&main).ok_or(SdkError::Internal)?;
        let code = self.kept.code(h, &main).await?;
        let other = Address::from(record.other);
        let fee = match other.is_zero() {
            true => None,
            false => {
                let r = h.taxed(&other).ok_or(SdkError::Internal)?;
                Some((r, self.kept.code(h, &other).await?))
            }
        };
        let fee = fee.as_ref().map(|(r, c)| (&c[..], r));
        // the scan took no blob that is not its record's
        let named = page_reads((&code, &record), fee).map_err(|_| SdkError::Internal)?;
        let mut keys = vec![];
        for (ua, version) in named.keys {
            // a key no source gave yet: the next scan asks for it again
            let Some(k) = self.kept.key(h, &ua, version).await? else {
                return Ok(None);
            };
            keys.push((ua, version, crate::text::unhex(&k.key)?));
        }
        let keys: Vec<PqzPoolTaxKey> = keys
            .iter()
            .map(|(ua, version, pk)| PqzPoolTaxKey {
                ua: *ua,
                version: *version,
                pk,
            })
            .collect();
        let b = MainBlob::parse(&code, &record).map_err(|_| SdkError::Internal)?;
        let [payee, account] = b.envelopes;
        let kem = |ua: W, e: Option<StoredEnvelope<'_>>| {
            let k = h.kems.get(&(ua, e?.kem_version))?;
            Some(&k[..])
        };
        let at = PqzPoolTaxAt {
            nullifier: element(nf)?,
            main: (&code, &record),
            fee,
            keys: &keys,
            kem_keys: [kem(b.payee, payee), kem(b.tax_account, account)],
        };
        let token = PqzPoolToken::read(&self.token)?;
        let read = match self.who.h {
            Handle::Spend(k) => k.read_tax_payment(&token, &at),
            Handle::Full(k) => k.read_tax_payment(&token, &at),
            Handle::Incoming(_) => return Ok(None),
        };
        let paid = match read {
            Err(Error::Argument) => None,
            r => r?,
        };
        let carries = record.envelope0 || record.envelope1 || record.sealed_ref;
        Ok(paid.map(|p| PqzAnonTaxPaid::of(p, carries)))
    }

    /// [`Self::tax_paid`] of a taxed payout with a second auditor.
    async fn tax_paid_second(
        &self,
        nf: &str,
        s: &Spend,
    ) -> Result<Option<PqzAnonTaxPaid>, SdkError> {
        let l = self.second(s).await?;
        let at = l.at();
        // the scan took no blob that is not its words'
        let stored = at.stored().map_err(|_| SdkError::Internal)?;
        let second = l.spend.secondAuditorUA.0;
        let (mut keys, mut open) = (vec![], None);
        for (ua, version) in stored.keys().collect::<BTreeSet<_>>() {
            // a key no source gave yet: the next scan asks for it again
            let Some(k) = self.kept.key(self.h, &ua, version).await? else {
                return Ok(None);
            };
            if ua == second {
                open = k.open_kem.as_deref().map(crate::text::unhex).transpose()?;
            }
            keys.push((ua, version, crate::text::unhex(&k.key)?));
        }
        let keys: Vec<PqzPoolTaxKey> = keys
            .iter()
            .map(|(ua, version, pk)| PqzPoolTaxKey {
                ua: *ua,
                version: *version,
                pk,
            })
            .collect();
        let r = l.record.as_ref().ok_or(SdkError::Internal)?;
        let mut kems = stored.kems.iter();
        let mut kem = |there: bool| {
            let k = kems.next().filter(|_| there)?;
            self.h.kems.get(k).map(|k| &k[..])
        };
        let at = PqzPoolTaxSecondAt {
            nullifier: element(nf)?,
            at,
            keys: &keys,
            second_open_kem: open.as_deref(),
            kem_keys: match (r.envelope0, r.envelope1) {
                (false, two) => [None, kem(two)],
                (true, two) => [kem(true), kem(two)],
            },
        };
        let token = PqzPoolToken::read(&self.token)?;
        let read = match self.who.h {
            Handle::Spend(k) => k.read_tax_payment_second_auditor(&token, &at),
            Handle::Full(k) => k.read_tax_payment_second_auditor(&token, &at),
            Handle::Incoming(_) => return Ok(None),
        };
        let paid = match read {
            Err(Error::Argument) => None,
            r => r?,
        };
        let carries = r.envelope0 || r.envelope1 || r.sealed_ref;
        Ok(paid.map(|(p, _)| PqzAnonTaxPaid::of(p, carries)))
    }

    /// The landed payout `s` with a second auditor as the scan kept it.
    pub(crate) async fn second(&self, s: &Spend) -> Result<Second, SdkError> {
        let (h, n) = (self.h, &s.nullifier);
        let spend = h.second.get(&s.key).filter(|x| !x.entryRef.is_zero());
        let spend = spend.ok_or(SdkError::Internal)?.clone();
        let record = h.taxed(&n.outBlob);
        let other = record.map(|r| Address::from(r.other));
        let other = match other.filter(|a| !a.is_zero()) {
            Some(a) => Some(self.kept.code(h, &a).await?),
            None => None,
        };
        let token = PqzPoolToken::read(&self.token)?;
        Ok(Second {
            words: SecondWordsOf {
                chain: (self.who.chain_id, token.chain_uid, token.token),
                modes: (self.f.mode, self.f.system),
                auditor: self.f.auditors.get(n.auditorEpoch as usize).copied(),
            },
            code: self.kept.code(h, &n.outBlob).await?,
            spend,
            other,
            record,
        })
    }

    /// [`Self::paid`] of a merged payout with a second auditor.
    async fn paid_second(&self, s: &Spend) -> Result<Option<Value>, SdkError> {
        let l = self.second(s).await?;
        let at = l.at();
        let stored = at.stored().map_err(|_| SdkError::Internal)?;
        let names = [
            ["recipient", "keyVersion", "pqzKey", "openKem"],
            [
                "auditor",
                "auditorKeyVersion",
                "auditorKey",
                "auditorOpenKem",
            ],
            [
                "secondAuditor",
                "secondAuditorKeyVersion",
                "secondAuditorKey",
                "secondAuditorOpenKem",
            ],
        ];
        let readers = [
            stored.legs.first().copied(),
            stored.auditor,
            Some(stored.second),
        ];
        let mut keys = json!({});
        for (of, r) in names.into_iter().zip(readers) {
            let Some((ua, version)) = r else { continue };
            if !self.name_key(&mut keys, of, &ua, version).await? {
                return Ok(None);
            }
        }
        Ok(Some(
            json!({"keys": keys, "u": hex(stored.u), "vRecipient": hex(stored.v)}),
        ))
    }

    /// Writes `ua` and its key at `version` into `keys` under the names `of`; `false`: none is held.
    async fn name_key(
        &self,
        keys: &mut Value,
        [who, at, key, open]: [&str; 4],
        ua: &W,
        version: u64,
    ) -> Result<bool, SdkError> {
        let k = self.kept.key(self.h, ua, version).await?;
        let Some(k) = k.filter(|k| k.key != "0x") else {
            return Ok(false);
        };
        set(keys, who, hex(ua).into())?;
        set(keys, at, hex(&version.to_be_bytes()).into())?;
        set(keys, key, k.key.into())?;
        if let Some(o) = k.open_kem.filter(|o| o != "0x") {
            set(keys, open, o.into())?;
        }
        Ok(true)
    }

    /// A merged hidden payout's words with the keys at its recorded versions; none where one is not held.
    async fn paid(&self, s: &Spend) -> Result<Option<Value>, SdkError> {
        if seconded(s) {
            return self.paid_second(s).await;
        }
        let n = &s.nullifier;
        let code = self.kept.code(self.h, &n.outBlob).await?;
        let versions = blob_versions(&code).unwrap_or_default();
        let auditor = self
            .f
            .auditors
            .get(n.auditorEpoch as usize)
            .filter(|a| **a != [0; 32]);
        let to = paid_to(s, &code);
        let uas = [to.as_ref(), auditor];
        let names = [
            ["recipient", "keyVersion", "pqzKey", "openKem"],
            [
                "auditor",
                "auditorKeyVersion",
                "auditorKey",
                "auditorOpenKem",
            ],
        ];
        let mut keys = json!({});
        for ((version, ua), of) in versions.iter().zip(uas).zip(names) {
            let Some(ua) = ua else { return Ok(None) };
            if !self.name_key(&mut keys, of, ua, *version).await? {
                return Ok(None);
            }
        }
        // `STOP ‖ salt ‖ P(u) ‖ P(v_t)`
        let part = |from: usize, len: usize| code.get(from..from + len).map(hex);
        let u = part(17, PKP).zip(part(17 + PKP, VP));
        Ok(u.map(|(u, v)| json!({"keys": keys, "u": u, "vRecipient": v})))
    }
}
