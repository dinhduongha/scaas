// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolRecover` (zether-pool L3 Task 22; ZAP-0053 "Recovery from the seed and state alone", ZAP-0074; the plan's
//! controller call 12).
//!
//! From the seed, the wallet's own UA and the words of whole ordered pages the caller read: the own deposits (public by
//! `poolNonce(ua)`, hidden by the UA's own transfers whose one receiver key is the token's `H_pool`), each found by its
//! label's `poolDeposits` record and its leaf rebuilt; the received notes (each delivery record opened with the own
//! payment KEM versions); each note's line followed only with its owner's nullifier material (`nk` under `LINEAGE`, the
//! line's `ρ` under `CREATOR`) through the spend records, until a ragequit or a note whose nullifier is not spent.
//! Outcomes that are results, not faults: `Outgoing` (a single-seed UA's deposit that does not rebuild with `a_0`, or
//! one the box or the creator memo attributes), `Unattributed` (a group UA's deposit this seed cannot attribute),
//! `Undetermined` (a hidden deposit whose rebuild could not run: `v` above the device's bound or unknown), and a line's
//! successor `NotFollowed` (a change another seed's `ρ′_free` took). It returns positions, values, labels, `passed`,
//! `k`, the matched nullifiers and recovered `w`; never `ρ`, `ρ′`, `nsec`, an owner or a pad.
//!
//! **How a line crosses two runs** (ZAP-0074's Change of 2026-12-22). Every line followed that ends live or waiting
//! returns the sealed entry of its live opening, spent or not (a received note's reopenable entry; a head, at the root
//! of an own deposit and of a followed `CREATOR` deposit too; a head of unknown value, an undetermined deposit's
//! included), and the live note's nullifier. A later run handed that entry follows the line with no input of its root:
//! the leaf words at the entry's position and at its spends' change indexes are named by index
//! ([`RecoverInput::words`]), beside the page or without one. Such a line is named by its label and the entry's position
//! ([`RecoveredLine::from`]); only a head of unknown value holds its root's position. The received hidden
//! credits (ZAP-0053 (3)): each kind-3 spend's credit record to the UA's key, read from its storage words by
//! zether-prover `state`'s `poolCredit` (prepared before any key, as the transfers), `w` by the Zether key, else the `w` of
//! the own line's spend that made it, else `unknown` (ARCH-POS-0013: no credit bytes from the caller).
//!
//! **A taxed payment** (kind 4, ZPX-0012) is followed on the note side as a kind-3 spend. Its record's words (`state`'s
//! `poolTaxed`) give a receiver its own leg alone, `unknown` without the Zether key and never the spend's `w`, which is the
//! sum of the legs; and the payer the parties, the split and its envelopes' references ([`PoolTaxPaid`]). A line without its
//! [`PoolTaxPaid`] has a taxed payment whose details are not recovered.
//!
//! **A payment with a second auditor** (kinds 5 and 6, SAU-0033, SAU-0039) is followed as its twin of kind 3 or 4, its credit's record in
//! the mappings of its own. A kind-5 spend tells the payer its second auditor by the words beside the spend record
//! ([`PoolSpendRecord::second`]), a kind-6 one by its [`PoolTaxPaid`]. UNAUDITED.
use super::delivery::{memo_open, Note};
use super::kept::{
    Entry, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN, POOL_MARK_OUTGOING, POOL_MARK_REOPENABLE,
};
use super::scan::{pages_ok, run_bounds, sealed, word_at, DeliveryRecord, PoolPages, Reader};
use super::{canonical, h2, memo_key, rho_change_of, rho_of, Word, ZetherPoolSpend};
use crate::facade::zether::ZetherKey;
use crate::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
use crate::facade::zether_pool::wire::{KEM_CT, SEALED_NOTE};
use crate::facade::zether_second::SecondAuditorOf;
use crate::facade::zether_tax::{PayRef, Receiver, SentReference};
use crate::wallet::{from_hex, to_hex, Error, PaymentKemKey, Result};
use ::zether_pool::poseidon::tag;
use ::zether_pool::sigma::Domain;
use ::zether_pool::tax_bytes::recover_tax_spend_bytes;
use ::zether_pool::tax_ctx::{KemAt, LeafPage, SpendEntry, TaxedEntry};
use ark_ff::{BigInteger, PrimeField};
use rand_core::OsRng;
use serde_json::{json, Value};
use zeroize::Zeroizing;
use zether_prover::aud2_state::{second, Form};
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::pool::{h_pool_bytes, label, DepositSource};
use zether_prover::state;
use zether_prover::tax_build::{
    open_envelope, Envelope, EnvelopeContext, Role, FAMILY_ZETHER_POOL,
};

/// A `poolDeposits` record as read (ZAP-0010): `ref` is a hidden deposit's `entryRef`, a public one's `denomination (u64)
/// ‖ salt (16)`; `source` 1 hidden, 2 public.
#[derive(Clone, Copy, Debug)]
pub struct PoolDepositRecord {
    pub label: Word,
    pub depositor: Word,
    pub reference: Word,
    pub leaf_index: u64,
    pub source: u8,
}

/// A spend record (ZAP-0008): the nullifier, its record word `nullifiers[nf]` (`kind (8) ‖ changeIndex (32) ‖ w (64) ‖
/// fee (64)` from the low byte) and `withdrawMemos[nf]`.
#[derive(Clone, Copy, Debug)]
pub struct PoolSpendRecord {
    pub nf: Word,
    pub record: Word,
    pub w_memo: Word,
    /// Of a kind-5 record, and of no other: the words `entrySecondAuditor[nf]`, `entrySecondAuditorMeta[nf]` and
    /// `entrySecondAuditorPayId[nf]`; without them the spend is followed all the same and its second auditor not told (a caller
    /// that kept the record's three words alone). A kind-6 payment's are in its credit's request.
    pub second: Option<[Word; 3]>,
}

impl PoolSpendRecord {
    /// The second auditor its words name; `Argument` for words that are not a hidden payout's, or beside a record of another kind.
    fn auditor(&self) -> Result<Option<SecondAuditorOf>> {
        let kind = unpack(&self.record).0;
        let Some([ua, meta, pay_id]) = &self.second else {
            return Ok(None);
        };
        let two = json!({"entrySecondAuditor": to_hex(ua), "entrySecondAuditorMeta": to_hex(meta)});
        match second(&two) {
            Ok(Some(s)) if kind == 5 && s.form == Form::PoolWithdraw => Ok(Some(SecondAuditorOf {
                ua: s.ua,
                state_copy: s.state_copy,
                pay_id: *pay_id,
            })),
            _ => Err(Error::Argument),
        }
    }
}

thread_local! {
    static WORD_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many leaf words named by index this thread read (their count's refusal comes
/// before any).
#[cfg(feature = "vectors")]
pub fn vectors_pool_word_reads() -> usize {
    WORD_READS.with(|n| n.get())
}

/// What a recovery reads (ZAP-0056's reads): the token's ragequit mode, whether the UA is a group UA (an `msig` or a
/// group-key UA, the registry's kind), the pages, the deposit and spend records, `poolNonce(ua)`, the own transfers,
/// the own payment KEM versions and the kept entries handed.
///
/// `transfers`: the UA's own Zether transfers (its `sendCounter` history) as **storage words**, each zether-prover
/// `state`'s `recoverTransfer` request (the location, `fromUA` = this UA, `sendCounter`, `entryWords` / `entryPtr` /
/// `blob` / `memoWords`, `modes`, `entryAuditorMeta`, `entryAuditorUA`, `auditorKeyWords`, the device's `tableBits` / `boundBits`):
/// `R` and the memo are rebuilt from the slots of the named entry, never taken as bytes (ARCH-POS-0013). Only a
/// transfer whose one receiver key is the token's `H_pool` is a pool deposit. `zether_y`: the UA's public Zether key
/// `Y`, which parses those words when no Zether key is given (a full handle, or a spend handle without the key).
#[derive(Clone, Copy)]
pub struct RecoverInput<'a> {
    pub creator: bool,
    pub group: bool,
    pub pages: PoolPages<'a>,
    /// Leaf words named by their index, from the pages' read (ZAP-0074's Change of 2026-12-22 (2), (4)): those at the
    /// handed entries' positions and at the handed spend records' change indexes, at most one per entry and one per
    /// spend record, none the pages cover. They continue lines; a root starts only in the pages.
    pub words: &'a [(u64, Word)],
    /// The delivery input's other two parts (R6-1, R7-1): the ordinal of `pages.deliveries`' first record and the
    /// delivery count of the same read. Without either, no change position is settled by the records.
    pub delivery_first: Option<u64>,
    pub delivery_count: Option<u64>,
    pub deposits: &'a [PoolDepositRecord],
    pub spends: &'a [PoolSpendRecord],
    /// The window of public deposit nonces read (review A-2): `public_nonce_first` and `public_nonces` of them, at most
    /// [`POOL_RUN_RECORDS`](crate::facade::zether_pool::cmd::POOL_RUN_RECORDS), the bound of every other list; one label
    /// per nonce. A UA past that many public deposits reads them in windows.
    pub public_nonce_first: u64,
    pub public_nonces: u64,
    pub transfers: &'a [Value],
    /// The credits to the UA (ZAP-0053 (3)): each zether-prover `state`'s `poolCredit` request (the location, `nf` of a
    /// kind-3 record of `spends`, `creditWords` and, on commit-reveal, `blob`, the device's `tableBits` / `boundBits`),
    /// its `Y_rcpt` the UA's `Y`: `R_w` is rebuilt from the slots of `poolCredits[nf]`, never taken as bytes. For the `nf` of
    /// a kind-4 record the request is `poolTaxed`'s, of the UA's own payments and of those that pay it.
    pub credits: &'a [Value],
    pub zether_y: Option<&'a [u8]>,
    pub versions: &'a [u64],
    pub entries: &'a [String],
}

name_alone!(RecoverInput<'a>);

impl<'a> RecoverInput<'a> {
    /// The leaf word at `index`: the pages', else the one named by it.
    fn word(&self, index: u64) -> Option<&'a Word> {
        word_at(&self.pages, index)
            .or_else(|| self.words.iter().find(|(i, _)| *i == index).map(|(_, w)| w))
    }

    /// The words named by index and the spend records' change indexes held to the read (ZAP-0074's Change of 2026-12-22
    /// (3), (4)): the count first, before any word; then `Argument` for a word `≥ r`, an index named twice, one the
    /// pages cover, one at or above the leaf count, a spend record of no kind the contract writes, a change at or above
    /// the leaf count, and second-auditor words that are not the record's kind's.
    fn words_ok(&self) -> Result<()> {
        if self.words.len() > self.entries.len() + self.spends.len() {
            return Err(Error::Argument);
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, w) in self.words {
            WORD_READS.with(|n| n.set(n.get() + 1));
            canonical(w)?;
            if *i >= self.pages.next_index || word_at(&self.pages, *i).is_some() || !seen.insert(*i)
            {
                return Err(Error::Argument);
            }
        }
        let refused = |r: &PoolSpendRecord| {
            let (kind, ci, ..) = unpack(&r.record);
            !(1..=6).contains(&kind)
                || (kind != 2 && ci >= self.pages.next_index)
                || r.auditor().is_err()
        };
        if self.spends.iter().any(refused) {
            return Err(Error::Argument);
        }
        Ok(())
    }
}

/// A pool amount: known, `unknown` (the handle lacks it), `above bound` (a discrete log above the device's bound), or
/// `unverified` (a `wMemo` amount on a line of unknown value, or a part of a taxed payment's split: the payer's memo states it, and
/// only the sum of the parts is checked). `Debug` prints the variant, never the amount, so no answer
/// that holds one (a line, a spend, a credit, the run's output) prints it (review B0 item 1, row 16's class).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PoolAmount {
    Value(u64),
    Unknown,
    AboveBound,
    Unverified(u64),
}

impl core::fmt::Debug for PoolAmount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            PoolAmount::Value(_) => "Value(..)",
            PoolAmount::Unknown => "Unknown",
            PoolAmount::AboveBound => "AboveBound",
            PoolAmount::Unverified(_) => "Unverified(..)",
        })
    }
}

/// How a line's root was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineRoot {
    Own,
    Received {
        kem_version: u64,
    },
    Outgoing,
    Unattributed,
    Undetermined,
    /// A line continued from a head whose opening does not say how its root was found (its owner is none of this
    /// seed's addresses in the versions given): the caller's record of the line keeps it.
    Continued,
}

/// Where a line stops in the pages given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LineEnd {
    /// The live note at this position (unspent in the pages).
    Live(u64),
    Ragequit,
    /// Past a spend whose change took another seed's `ρ′_free`: the successor is not followed (no fault).
    NotFollowed,
    /// Not followed by this handle (an outgoing or unattributed deposit, an undetermined one): no traversal.
    Untraversed,
    /// Deferred (R6-1, R7-3): the spend at the line's head is not followed until a run is handed the evidence that
    /// settles its change at this position (the change's leaf word, the delivery records closed around it); the head is
    /// returned as it was. Neither `NotFollowed` nor a fault. A record whose words are refused after its nullifier
    /// matched ends its line here too, under no name of its own (ZAP-0078's Change of 2026-12-27).
    Waiting(u64),
}

name_alone!(LineEnd);

/// A change position as the delivery input settles it (R6-1, R7-1).
enum Settled<'a> {
    Present(&'a DeliveryRecord<'a>),
    Absent,
    Open,
}

/// The contract keeps at most one delivery record per leaf, in rising leaf order, none for an empty delivery: `at` has
/// no record exactly when none of the run names it and the run is closed on both sides of it, below by a record under
/// it or by starting at ordinal 0, above by a record over it or by ending at the count.
fn settle<'a>(input: &RecoverInput<'a>, at: u64) -> Settled<'a> {
    let (Some(first), Some(count)) = (input.delivery_first, input.delivery_count) else {
        return Settled::Open;
    };
    let d = input.pages.deliveries;
    if let Some(r) = d.iter().find(|r| r.leaf_index == at) {
        return Settled::Present(r);
    }
    let below = first == 0 || d.iter().any(|r| r.leaf_index < at);
    let above = first + d.len() as u64 == count || d.iter().any(|r| r.leaf_index > at);
    if below && above {
        Settled::Absent
    } else {
        Settled::Open
    }
}

/// Where a spend's change leads.
pub(super) enum Next {
    Go(At),
    NotFollowed,
    Wait,
}

/// A spend found on a line, by its record's public values (`w` recovered from `wMemo` on a hidden-amount withdraw).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveredSpend {
    pub nf: Word,
    pub kind: u8,
    pub change_index: u64,
    pub w: PoolAmount,
    pub fee: u64,
    /// The second auditor of a hidden payout (kind 5), none where its words were not handed: the kind says that there is one. A
    /// taxed payment's (kind 6) is told by its [`PoolTaxPaid`].
    pub second: Option<SecondAuditorOf>,
}

/// A line: its root's position and public outputs, the spends followed, where it stops, the live note's value and its
/// nullifier.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveredLine {
    /// The root's position; `None` on a line continued from a head that holds none (one of known value).
    pub root: Option<u64>,
    /// On a line continued from a head alone, with no root input: that entry's position.
    pub from: Option<u64>,
    /// `None` on a line continued from a head of unknown value, which holds its root's position instead.
    pub label: Option<Word>,
    /// The root's value; `Unknown` on a line continued from a head alone.
    pub v: PoolAmount,
    pub passed: bool,
    pub k: u32,
    pub outcome: LineRoot,
    pub spends: Vec<RecoveredSpend>,
    pub end: LineEnd,
    /// The value of the live note; of the last one reached where none is live.
    pub live_v: PoolAmount,
    /// The live note's nullifier, on a line followed that ends live or waiting and on an undetermined deposit.
    /// Secret-derived, of `poolScan`'s class: kept sealed, matched against the spend pages locally, never logged or sent.
    pub nullifier: Option<Word>,
}

/// A kept entry the run returns, named by public fields: its line's root (or, as the line, the position of the entry
/// the run continued it from), its own position and its mark.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptEntry {
    pub root: Option<u64>,
    pub from: Option<u64>,
    pub position: u64,
    pub mark: u8,
    pub entry: String,
}

/// A received hidden credit (ZAP-0053 (3)): the spend's nullifier and its amount.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReceivedCredit {
    pub nf: Word,
    pub w: PoolAmount,
    /// The payout's second auditor, `None` for one without.
    pub second: Option<SecondAuditorOf>,
}

/// A credit of a taxed payment from the pool (ZPX-0012): the reader's own leg, and of the others only their public parties.
#[derive(Clone, PartialEq, Eq)]
pub struct PoolTaxCredit {
    pub nf: Word,
    pub receiver: Receiver,
    /// That leg's: `N`, `T` or `F`.
    pub amount: PoolAmount,
    pub payee: Word,
    pub tax_account: Word,
    pub fee_payee: Option<Word>,
    pub tax_class: u8,
    pub pay_id: Word,
    /// The envelope sealed to this receiver with its payment KEM version: [`PaymentKemKey::open_pool_envelope`]'s.
    pub envelope: Option<(u64, Vec<u8>)>,
    /// The versions of the class's terms, of the least amounts and of the fee floors (0 without a fee leg) its landing was held to
    /// (PFS-0011).
    pub versions: [u16; 3],
    /// The payment's second auditor, `None` for one without.
    pub second: Option<SecondAuditorOf>,
    chain_uid: Word,
    token: [u8; 20],
}

/// The payer's own taxed payment, recovered.
#[derive(Clone, PartialEq, Eq)]
pub struct PoolTaxPaid {
    pub nf: Word,
    pub payee: Word,
    pub tax_account: Word,
    pub fee_payee: Option<Word>,
    pub tax_class: u8,
    pub pay_id: Word,
    /// `N`, `T`, `F` (0 without a fee leg) as the payer's memo states them, so `unverified` whatever the spend's `w` is: `unknown`
    /// when they do not sum to it.
    pub split: [PoolAmount; 3],
    /// By role. A view handle opens none.
    pub references: [SentReference; 2],
    /// The payment's second auditor, `None` for one without.
    pub second: Option<SecondAuditorOf>,
}

// A log line that holds a wallet's answer must not tell which records are its own: a line of two spends would name both
// nullifiers and link them, a kept entry its position, a credit the withdraw that paid it.
name_alone!(
    RecoveredSpend,
    RecoveredLine,
    KeptEntry,
    ReceivedCredit,
    PoolTaxCredit,
    PoolTaxPaid,
    RecoverOut
);

impl PoolTaxCredit {
    /// The reader's leg, of `amount`, of the pool's taxed payment `p` names; `None`: no leg of it is the reader's.
    pub(crate) fn of(p: &state::Prepared, amount: PoolAmount) -> Option<Self> {
        let t = p.pool_taxed()?;
        let (leg, [payee, tax_account, fee @ ..]) = (t.leg?, t.parties.as_slice()) else {
            return None;
        };
        Some(PoolTaxCredit {
            nf: t.nf,
            receiver: match leg {
                0 => Receiver::Payee,
                1 => Receiver::TaxAccount,
                _ => Receiver::FeePayee,
            },
            amount,
            payee: *payee,
            tax_account: *tax_account,
            fee_payee: fee.first().copied(),
            tax_class: t.tax_class,
            pay_id: t.pay_id,
            envelope: t.envelopes.get(leg).cloned().flatten(),
            versions: t.versions,
            second: SecondAuditorOf::of(p).ok()?,
            chain_uid: p.chain_uid(),
            token: p.token(),
        })
    }
}

impl PaymentKemKey {
    /// The reference in the envelope of `c`, under [`PaymentKemKey::open_zether_envelope`]'s rules.
    pub fn open_pool_envelope(&self, c: &PoolTaxCredit) -> Result<Option<PayRef>> {
        let at = (&c.chain_uid, &c.token);
        let parties = [&c.payee, &c.tax_account];
        self.open_tax_envelope(at, c.receiver, parties, &c.pay_id, c.envelope.as_ref())
    }

    /// The envelope sealed to `receiver` among `[payee, tax account]`; `Ok(None)` for every failure of the envelope itself, alike,
    /// and `Argument` for a key of another family, UA or version than the envelope's.
    pub(crate) fn open_tax_envelope(
        &self,
        (chain_uid, token): (&Word, &[u8; 20]),
        receiver: Receiver,
        [payee, tax_account]: [&Word; 2],
        pay_id: &Word,
        envelope: Option<&(u64, Vec<u8>)>,
    ) -> Result<Option<PayRef>> {
        let (role, recipient) = match receiver {
            Receiver::Payee => (Role::Payee, payee),
            Receiver::TaxAccount => (Role::TaxAccount, tax_account),
            Receiver::FeePayee => return Err(Error::Argument),
        };
        let Some((kem_version, bytes)) = envelope else {
            return Ok(None);
        };
        let (family, kem_version) = (FAMILY_ZETHER_POOL, *kem_version);
        if (self.family(), self.ua(), self.version()) != (family, *recipient, kem_version) {
            return Err(Error::Argument);
        }
        let c = EnvelopeContext {
            family,
            role,
            chain_uid,
            token,
            recipient,
            kem_version,
            pay_id,
        };
        self.with_seed(|seed| open_envelope(seed, &c, bytes))
    }
}

/// What a run returns: the lines, the box returned, the positions of the entries found stale and the credits received, those
/// of taxed payments apart, and the own taxed payments.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RecoverOut {
    pub lines: Vec<RecoveredLine>,
    pub kept: Vec<KeptEntry>,
    pub stale: Vec<u64>,
    pub credits: Vec<ReceivedCredit>,
    pub taxed: Vec<PoolTaxCredit>,
    pub paid: Vec<PoolTaxPaid>,
}

/// `kind`, `changeIndex`, `w`, `fee` of a spend record word.
fn unpack(r: &Word) -> (u8, u64, u64, u64) {
    let u = |a: usize, b: usize| {
        r.get(a..b)
            .unwrap_or_default()
            .iter()
            .fold(0u64, |x, y| x << 8 | u64::from(*y))
    };
    (r[31], u(27, 31), u(19, 27), u(11, 19))
}

/// `wMemo − hash2(WMEMO, nsec, changeLeaf)` in the scalar field, as a `u64` (`None`: not an amount).
fn w_of_memo(w_memo: &Word, nsec: &Word, change_leaf: &Word) -> Result<Option<u64>> {
    type F = ark_bls12_381::Fr;
    let mask = h2(tag::WMEMO, nsec, change_leaf)?;
    let d = F::from_be_bytes_mod_order(w_memo) - F::from_be_bytes_mod_order(&mask);
    let b = d.into_bigint().to_bytes_be();
    let (hi, lo) = b.split_at(b.len() - 8);
    Ok(hi
        .iter()
        .all(|x| *x == 0)
        .then(|| u64::from_be_bytes(lo.try_into().unwrap_or_default())))
}

/// A hidden deposit's `v` from the UA's own transfer, prepared from its words: the memo on commit-reveal (the prover's
/// pool branch), the full record otherwise (`C_out − s·H_pool = [v]G` within the device's bound, else `above bound`); a
/// record the key does not rebuild is `unknown` (not this key's). A credit's `w` the same way (`at` its answer's field).
fn hidden_value(k: &ZetherKey, p: &state::Prepared, at: &str) -> Result<PoolAmount> {
    let r = k.with_key(|pk| Ok(state::run(p, pk, &mut OsRng)))?;
    Ok(match r {
        Ok(v) => v
            .pointer(at)
            .and_then(|a| a.as_str())
            .and_then(|a| a.parse().ok())
            .map_or(PoolAmount::Unknown, PoolAmount::Value),
        Err(e) if e == zether_prover::ZError::DecryptBound.to_string() => PoolAmount::AboveBound,
        Err(e) => match zether_prover::device_fault(&e) {
            // nothing is known of the record: its value is not "unknown", it was not read
            Some(e) => return Err(crate::facade::zether::prover_error(e)),
            None => PoolAmount::Unknown,
        },
    })
}

/// A head handed in the box, rechecked: `live` (its word given and equal), `used` once a line went on from it.
pub(super) struct Head<'a> {
    e: &'a Entry,
    s: &'a String,
    live: bool,
    used: bool,
}

impl<'a> Head<'a> {
    fn known(&self) -> bool {
        self.e.mark != POOL_MARK_HEAD_UNKNOWN
    }

    /// The position of its line's root: only a head of unknown value holds it.
    fn root(&self) -> Option<u64> {
        (!self.known()).then_some(self.e.note.v)
    }

    /// The head of an undetermined deposit, or of any line of unknown value with no spend.
    fn at_root(&self) -> bool {
        self.root() == Some(self.e.position)
    }

    /// Returned as it was handed, for the line at `root` or continued `from` this entry.
    fn as_handed(&self, root: Option<u64>, from: Option<u64>) -> KeptEntry {
        KeptEntry {
            root,
            from,
            position: self.e.position,
            mark: self.e.mark,
            entry: self.s.clone(),
        }
    }
}

/// How a handed entry stands against the read (ZAP-0074's Change of 2026-12-22 (3)).
enum Checked {
    Live,
    /// Its word was not given: returned as it was, neither advanced nor stale.
    NotGiven,
    /// Its position holds another leaf.
    Stale,
    /// Its position lies at or above the leaf count.
    PastTheTree,
}

fn recheck(input: &RecoverInput<'_>, e: &Entry) -> Result<Checked> {
    if e.position >= input.pages.next_index {
        return Ok(Checked::PastTheTree);
    }
    let Some(w) = input.word(e.position) else {
        return Ok(Checked::NotGiven);
    };
    let same = if e.mark == POOL_MARK_HEAD_UNKNOWN {
        e.note.label == *w
    } else {
        e.note.leaf(&e.owner)? == *w
    };
    Ok(if same { Checked::Live } else { Checked::Stale })
}

/// The box's entry of a line that has not moved from where the run took it up.
pub(super) enum Rest<'a> {
    /// The head handed, returned as it was.
    Handed(&'a String, u8),
    /// The root entry handed is already returned.
    InBox,
    /// None yet: written with this mark, or as a head of unknown value where the value is not known.
    New(u8),
}

fn copy(n: &Note) -> Note {
    Note {
        v: n.v,
        label: n.label,
        rho: n.rho.clone(),
        passed: n.passed,
        k: n.k,
    }
}

/// A note at `at` with its owner, and whether that owner is one of this seed's addresses.
pub(super) struct At {
    note: Note,
    owner: Word,
    at: u64,
    ours: bool,
    /// `note.v` is the note's value (else `unknown` or `above bound`, `note.v` 0: no leaf is rebuilt from it).
    known: bool,
}

/// What a walk reads beside its input: `fvkSeed` and the taxed payments' records.
pub(super) struct Cx<'a> {
    fvk: &'a [u8],
    taxed: &'a [state::Prepared],
}

impl ZetherPoolSpend {
    /// `poolRecover` on the spend handle (module doc). `hidden`: the UA's Zether key that reads its hidden deposits'
    /// `v` (`None`: each such `v` `unknown`, its deposit `Undetermined` under `LINEAGE`).
    pub fn pool_recover(
        &self,
        input: &RecoverInput<'_>,
        hidden: Option<&ZetherKey>,
    ) -> Result<RecoverOut> {
        Recover::recover(self, input, hidden)
    }
}

impl Recover for ZetherPoolSpend {
    fn holder(&self) -> Word {
        self.ua
    }
    fn fvk_seed(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.with_seed(|ps| self.fvk(ps))
    }
    fn payer(&self) -> Result<Option<Zeroizing<Word>>> {
        self.with_seed(|ps| self.ask(ps)).map(Some)
    }
}

/// The recovery of a handle that holds `fvkSeed`: the spend handle and a full view handle (ZAP-0087). Generic so that
/// both run one computation; a full handle is never given the Zether key, so an own hidden deposit's `v` is `unknown`
/// there and its rebuild never runs.
pub(super) trait Recover: Reader {
    /// The wallet's own UA.
    fn holder(&self) -> Word;
    /// `fvkSeed`.
    fn fvk_seed(&self) -> Result<Zeroizing<Vec<u8>>>;
    /// `ask`, which the payer's envelopes are sealed under; `None` on a handle without it.
    fn payer(&self) -> Result<Option<Zeroizing<Word>>> {
        Ok(None)
    }

    /// `poolRecover` (module doc). `hidden`: the UA's Zether key that reads its hidden deposits'
    /// `v` (`None`: each such `v` `unknown`, its deposit `Undetermined` under `LINEAGE`). `Argument` (before any key):
    /// pages past their bound or the leaf count, a word `≥ r`, `scan`'s bounds (versions, delivery records, a record's
    /// code) and a run's deposit and spend records past theirs, the kept entries' bounds, a Zether key of another UA,
    /// transfer words that zether-prover's `state::prepare` refuses or of another UA, transfers with no `Y` to parse them.
    fn recover(&self, input: &RecoverInput<'_>, hidden: Option<&ZetherKey>) -> Result<RecoverOut> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.lease();
        pages_ok(&input.pages)?;
        // review A-7: `scan`'s bounds and a run's records, behind the door's counts
        run_bounds(input.versions, &input.pages)?;
        input.words_ok()?;
        if input.deposits.len() > RUN_MAX_PAGES * PAGE_MAX
            || input.spends.len() > RUN_MAX_PAGES * PAGE_MAX
            || input.transfers.len() > crate::facade::zether_pool::cmd::POOL_RUN_WORDS
            || input.credits.len() > crate::facade::zether_pool::cmd::POOL_RUN_WORDS
        {
            return Err(Error::Argument);
        }
        // review A-2 (ZAP-0076: counts before elements): the nonce window inside its bound, before any label
        if input.public_nonces > crate::facade::zether_pool::cmd::POOL_RUN_RECORDS as u64
            || input
                .public_nonce_first
                .checked_add(input.public_nonces)
                .is_none()
        {
            return Err(Error::Argument);
        }
        // the delivery input whole: the run inside the count, its records in rising leaf order
        if let (Some(f), Some(n)) = (input.delivery_first, input.delivery_count) {
            let d = input.pages.deliveries;
            if f.checked_add(d.len() as u64).is_none_or(|e| e > n)
                || d.iter()
                    .zip(d.iter().skip(1))
                    .any(|(x, y)| x.leaf_index >= y.leaf_index)
            {
                return Err(Error::Argument);
            }
        }
        if hidden.is_some_and(|k| k.ua() != self.holder()) {
            return Err(Error::Argument);
        }
        // a table size there is none of is the call's, never a record's `unknown`
        for w in input.transfers.iter().chain(input.credits) {
            state::device_bits(w).map_err(|_| Error::Argument)?;
        }
        // the transfers' words parsed, checked and rebuilt before any key (controller call 22g: `Y` is the key's, else
        // the caller's public `zether_y`; `prepare` binds the words' `ua` and `fromUA` to it)
        let prepared = match (
            input.transfers,
            hidden
                .map(ZetherKey::y)
                .or(input.zether_y.map(<[u8]>::to_vec)),
        ) {
            ([], _) => Vec::new(),
            (_, None) => return Err(Error::Argument),
            (ts, Some(y)) => {
                let y = decode_point::<Bls12381>(&y).map_err(|_| Error::Argument)?;
                ts.iter()
                    .map(|w| state::prepare("recoverTransfer", w, &y).map_err(|_| Error::Argument))
                    .collect::<Result<Vec<_>>>()?
            }
        };
        // the credits likewise, each of a kind-3 spend record given, and the taxed payments, each of a kind-4 one
        let (taxed, credits): (Vec<_>, Vec<_>) = match (
            input.credits,
            hidden
                .map(ZetherKey::y)
                .or(input.zether_y.map(<[u8]>::to_vec)),
        ) {
            ([], _) => Vec::new(),
            (_, None) => return Err(Error::Argument),
            (cs, Some(y)) => {
                let y = decode_point::<Bls12381>(&y).map_err(|_| Error::Argument)?;
                cs.iter()
                    .map(|w| {
                        let nf = w.get("nf").and_then(Value::as_str).and_then(from_hex);
                        let s = input
                            .spends
                            .iter()
                            .find(|s| Some(&s.nf[..]) == nf.as_deref());
                        let cmd = match s.map(|s| unpack(&s.record).0) {
                            Some(3 | 5) => "poolCredit",
                            Some(4 | 6) => "poolTaxed",
                            _ => return Err(Error::Argument),
                        };
                        let p = state::prepare(cmd, w, &y).map_err(|_| Error::Argument)?;
                        // the spend's kind and the record's two second-auditor words say the same (SAU-0033)
                        let kind = s.map_or(0, |s| unpack(&s.record).0);
                        if p.second().is_some() != (kind > 4) {
                            return Err(Error::Argument);
                        }
                        Ok(p)
                    })
                    .collect::<Result<Vec<_>>>()?
            }
        }
        .into_iter()
        .partition(|p| p.pool_taxed().is_some());
        let outgoing = self.open_entries(input.entries)?;
        let mut out = RecoverOut::default();
        // the box handed: an outgoing entry names no position and is returned as handed; every other entry is rechecked
        // against the word at its position (R3-2, R4-4, R5-3, ZAP-0074's Change of 2026-12-22 (3)): stale, it is
        // dropped and nothing derived from it (its line again from its root); its word not given, it is returned as it
        // was, not advanced. A root entry (reopenable, imported) not stale is returned as handed, never replaced
        let (mut heads, mut roots, mut named) = (Vec::new(), Vec::new(), Vec::new());
        for (e, s) in outgoing.iter().zip(input.entries) {
            let live = if e.mark == POOL_MARK_OUTGOING {
                false
            } else {
                match recheck(input, e)? {
                    Checked::Live => true,
                    Checked::NotGiven => false,
                    Checked::Stale | Checked::PastTheTree => {
                        out.stale.push(e.position);
                        continue;
                    }
                }
            };
            if e.mark != POOL_MARK_HEAD && e.mark != POOL_MARK_HEAD_UNKNOWN {
                out.kept.push(KeptEntry {
                    root: Some(e.position),
                    from: None,
                    position: e.position,
                    mark: e.mark,
                    entry: s.clone(),
                });
                if live && word_at(&input.pages, e.position).is_some() {
                    roots.push(e);
                } else if live {
                    named.push((e, s));
                }
                continue;
            }
            heads.push(Head {
                e,
                s,
                live,
                used: false,
            });
        }
        // a root entry whose word was named by index continues its line as a head does (ZAP-0074's Change of 2026-12-22
        // (2)), unless the box holds a later head of that line
        named.retain(|(e, _)| {
            let later = |h: &Head<'_>| {
                h.known() && h.e.note.label == e.note.label && h.e.position > e.position
            };
            !heads.iter().any(later)
        });
        let a0 = Reader::owner(self, 0, 0)?;
        let (c, t) = Reader::pool(self);
        let fvk = self.fvk_seed()?;
        crate::wallet::store::copied();
        let cx = Cx {
            fvk: &fvk,
            taxed: &taxed,
        };
        // (1) the own deposits: public by nonce, hidden by the own transfers to the sink
        let mut own: Vec<(DepositSource, u64, [u8; 16], PoolAmount)> = (input.public_nonce_first
            ..input.public_nonce_first + input.public_nonces)
            .filter_map(|n| {
                let lb = label(&c, &t, &self.holder(), DepositSource::Public, n);
                let r = input.deposits.iter().find(|d| d.label == lb)?;
                let v = u64::from_be_bytes(r.reference[..8].try_into().ok()?);
                let salt = r.reference[8..24].try_into().ok()?;
                Some((DepositSource::Public, n, salt, PoolAmount::Value(v)))
            })
            .collect();
        let sink = h_pool_bytes(&c, &t);
        for p in &prepared {
            let e = p.entry().ok_or(Error::Argument)?;
            if e.from != self.holder() {
                return Err(Error::Argument);
            }
            if e.record.get(16..16 + sink.len()) != Some(&sink[..]) {
                continue;
            }
            let salt: [u8; 16] = e
                .record
                .get(..16)
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Argument)?;
            let v = match hidden {
                Some(k) => hidden_value(k, p, "/legs/0/amount")?,
                None => PoolAmount::Unknown,
            };
            own.push((DepositSource::Hidden, e.send_counter, salt, v));
        }
        // (3) the received notes first: each delivery record opened with the own versions (a group UA's deposit on
        // this seed's request is received, not unattributed)
        // re-review RR1-3, FR1-4: `scan`'s open (each version's key built once, `KeyRevoked` returned)
        let mut keys = std::collections::HashMap::new();
        for d in input.pages.deliveries {
            if out.lines.iter().any(|l| l.root == Some(d.leaf_index)) {
                continue;
            }
            let (Some((ct, sn)), Some(word)) =
                (sealed(d.code), word_at(&input.pages, d.leaf_index))
            else {
                continue;
            };
            {
                let Some((version, note, owner)) =
                    Reader::open_first(self, &mut keys, input.versions, word, ct, sn)?
                else {
                    continue;
                };
                let v = PoolAmount::Value(note.v);
                let mut l = RecoveredLine {
                    root: Some(d.leaf_index),
                    from: None,
                    label: Some(note.label),
                    v,
                    passed: note.passed,
                    k: note.k,
                    outcome: LineRoot::Received {
                        kem_version: version,
                    },
                    spends: Vec::new(),
                    end: LineEnd::Untraversed,
                    live_v: v,
                    nullifier: None,
                };
                let start = At {
                    note,
                    owner,
                    at: d.leaf_index,
                    ours: true,
                    known: true,
                };
                let rest = if roots.iter().any(|e| e.position == d.leaf_index) {
                    Rest::InBox
                } else {
                    Rest::New(POOL_MARK_REOPENABLE)
                };
                self.follow(input, &cx, start, rest, &mut l, &mut out, &mut heads)?;
                out.lines.push(l);
            }
        }
        // the roots the box holds (a reopenable or imported opening), each where no line starts at its position
        for e in &roots {
            if out.lines.iter().any(|l| l.root == Some(e.position)) {
                continue;
            }
            let v = PoolAmount::Value(e.note.v);
            let mut l = RecoveredLine {
                root: Some(e.position),
                from: None,
                label: Some(e.note.label),
                v,
                passed: e.note.passed,
                k: e.note.k,
                // a version the caller's list leaves out refuses no run: it would tell that the box holds this entry
                outcome: match self.version_of(&e.owner, e.note.k, input.versions) {
                    Ok(kem_version) => LineRoot::Received { kem_version },
                    Err(Error::Argument) => LineRoot::Continued,
                    Err(e) => return Err(e),
                },
                spends: Vec::new(),
                end: LineEnd::Untraversed,
                live_v: v,
                nullifier: None,
            };
            let start = At {
                note: copy(&e.note),
                owner: e.owner,
                at: e.position,
                ours: true,
                known: true,
            };
            self.follow(input, &cx, start, Rest::InBox, &mut l, &mut out, &mut heads)?;
            out.lines.push(l);
        }
        for (src, nonce, salt, v) in own {
            let lb = label(&c, &t, &self.holder(), src, nonce);
            let Some(r) = input.deposits.iter().find(|d| d.label == lb) else {
                continue;
            };
            if out.lines.iter().any(|l| l.root == Some(r.leaf_index)) {
                continue;
            }
            let Some(word) = word_at(&input.pages, r.leaf_index) else {
                continue;
            };
            let rho = |owner: &Word| rho_of(&fvk, &c, &t, src as u8, nonce, &salt, owner);
            let line = |v: PoolAmount, passed: bool, outcome: LineRoot| RecoveredLine {
                root: Some(r.leaf_index),
                from: None,
                label: Some(lb),
                v,
                passed,
                k: 0,
                outcome,
                spends: Vec::new(),
                end: LineEnd::Untraversed,
                live_v: v,
                nullifier: None,
            };
            let head = Rest::New(POOL_MARK_HEAD);
            let PoolAmount::Value(value) = v else {
                // no rebuild ran: nothing is inferred from it (R3-3). Under CREATOR the creator memo names the owner (its
                // key is this seed's and takes the leaf word), the amount stays as found
                if let Some((a, passed)) = input
                    .creator
                    .then(|| self.creator_memo(&fvk, input, r.leaf_index, word))
                    .flatten()
                    .filter(|(a, _)| *a != a0)
                {
                    let mut l = line(v, passed, LineRoot::Outgoing);
                    let start = At {
                        note: Note {
                            v: 0,
                            label: lb,
                            rho: rho(&a)?,
                            passed,
                            k: 0,
                        },
                        owner: a,
                        at: r.leaf_index,
                        ours: false,
                        known: false,
                    };
                    self.follow(input, &cx, start, head, &mut l, &mut out, &mut heads)?;
                    out.lines.push(l);
                    continue;
                }
                // else own once its nullifier is spent (D-5), then followed as a line of unknown value (R4-4)
                let start = At {
                    note: Note {
                        v: 0,
                        label: lb,
                        rho: rho(&a0)?,
                        passed: false,
                        k: 0,
                    },
                    owner: a0,
                    at: r.leaf_index,
                    ours: true,
                    known: false,
                };
                let mut l = line(v, false, LineRoot::Undetermined);
                let headed = heads
                    .iter()
                    .any(|h| h.root() == Some(r.leaf_index) && !h.at_root());
                if headed || self.spent(input, &start)? {
                    l.outcome = LineRoot::Own;
                    self.follow(input, &cx, start, head, &mut l, &mut out, &mut heads)?;
                } else {
                    let handed = heads
                        .iter_mut()
                        .find(|h| h.at_root() && h.e.position == r.leaf_index);
                    let rest = match handed {
                        Some(h) => {
                            h.used = true;
                            Rest::Handed(h.s, h.e.mark)
                        }
                        None => head,
                    };
                    self.stop(&mut l, &mut out, rest, &start, input)?;
                }
                out.lines.push(l);
                continue;
            };
            let mine = Note {
                v: value,
                label: lb,
                rho: rho(&a0)?,
                passed: false,
                k: 0,
            };
            if mine.leaf(&a0)? == *word {
                let mut l = line(v, false, LineRoot::Own);
                let start = At {
                    note: mine,
                    owner: a0,
                    at: r.leaf_index,
                    ours: true,
                    known: true,
                };
                self.follow(input, &cx, start, head, &mut l, &mut out, &mut heads)?;
                out.lines.push(l);
                continue;
            }
            // a deposit for another owner: the creator memo (CREATOR) or the box attributes it
            if let Some((a, passed)) = input
                .creator
                .then(|| self.creator_memo(&fvk, input, r.leaf_index, word))
                .flatten()
            {
                let note = Note {
                    v: value,
                    label: lb,
                    rho: rho(&a)?,
                    passed,
                    k: 0,
                };
                if note.leaf(&a)? == *word {
                    let mut l = line(v, passed, LineRoot::Outgoing);
                    let start = At {
                        note,
                        owner: a,
                        at: r.leaf_index,
                        ours: false,
                        known: true,
                    };
                    self.follow(input, &cx, start, head, &mut l, &mut out, &mut heads)?;
                    out.lines.push(l);
                    continue;
                }
            }
            let boxed = outgoing.iter().any(|e| {
                e.mark == POOL_MARK_OUTGOING
                    && e.note.label == lb
                    && e.note.leaf(&e.owner).ok() == Some(*word)
            });
            let outcome = if boxed || !input.group {
                LineRoot::Outgoing
            } else {
                LineRoot::Unattributed
            };
            out.lines.push(line(v, false, outcome));
        }
        // the lines the run was handed a head of and no root: each followed from its entry alone. An undetermined
        // deposit's head whose root started a line above is superseded by what that line found
        let mut alone: Vec<Head<'_>> = Vec::new();
        for (e, s) in named {
            if !alone.iter().any(|h| h.e.position == e.position) {
                alone.push(Head {
                    e,
                    s,
                    live: true,
                    used: false,
                });
            }
        }
        for h in heads.iter_mut().chain(&mut alone) {
            if h.used || !h.live {
                continue;
            }
            if h.at_root() && out.lines.iter().any(|l| l.root == h.root()) {
                h.used = true;
                continue;
            }
            h.used = true;
            let start = self.resume(h, input)?;
            let undetermined = h.at_root() && start.ours && !self.spent(input, &start)?;
            let mut l = RecoveredLine {
                root: h.root(),
                from: Some(h.e.position),
                label: h.known().then_some(h.e.note.label),
                v: PoolAmount::Unknown,
                passed: start.note.passed,
                k: start.note.k,
                outcome: match self.version_of(&start.owner, start.note.k, input.versions) {
                    Ok(_) if undetermined => LineRoot::Undetermined,
                    // own by the note's index: a payment KEM version may be 0 too
                    Ok(_) if start.note.k == 0 => LineRoot::Own,
                    Ok(kem_version) => LineRoot::Received { kem_version },
                    Err(Error::Argument) => LineRoot::Continued,
                    Err(e) => return Err(e),
                },
                spends: Vec::new(),
                end: LineEnd::Untraversed,
                live_v: PoolAmount::Unknown,
                nullifier: None,
            };
            let rest = if matches!(h.e.mark, POOL_MARK_HEAD | POOL_MARK_HEAD_UNKNOWN) {
                Rest::Handed(h.s, h.e.mark)
            } else {
                Rest::InBox
            };
            if undetermined {
                self.stop(&mut l, &mut out, rest, &start, input)?;
            } else {
                self.walk(input, &cx, start, rest, &mut l, &mut out)?;
            }
            out.lines.push(l);
        }
        // the credits received: `w` by the Zether key, else the own line's spend that made it, else unknown
        for p in &credits {
            let nf = p.credit().ok_or(Error::Argument)?.nf;
            let w = match hidden {
                Some(k) => hidden_value(k, p, "/amount")?,
                None => out
                    .lines
                    .iter()
                    .flat_map(|l| &l.spends)
                    .find(|s| s.nf == nf)
                    .map_or(PoolAmount::Unknown, |s| s.w),
            };
            out.credits.push(ReceivedCredit {
                nf,
                w,
                second: SecondAuditorOf::of(p)?,
            });
        }
        // a taxed payment's leg by the Zether key alone: the spend's `w` is the sum of the legs, never one of them
        for p in &taxed {
            if p.pool_taxed().ok_or(Error::Argument)?.leg.is_none() {
                continue;
            }
            let amount = match hidden {
                Some(k) => hidden_value(k, p, "/amount")?,
                None => PoolAmount::Unknown,
            };
            out.taxed
                .push(PoolTaxCredit::of(p, amount).ok_or(Error::Argument)?);
        }
        // the heads no line reached this run: returned as handed
        for h in heads.iter().filter(|h| !h.used) {
            out.kept.push(h.as_handed(h.root(), None));
        }
        Ok(out)
    }

    /// The live opening the head `h` holds.
    fn resume(&self, h: &Head<'_>, input: &RecoverInput<'_>) -> Result<At> {
        let n = &h.e.note;
        let ours = match self.version_of(&h.e.owner, n.k, input.versions) {
            Ok(_) => true,
            Err(Error::Argument) => false,
            Err(e) => return Err(e),
        };
        Ok(At {
            note: Note {
                v: if h.known() { n.v } else { 0 },
                ..copy(n)
            },
            owner: h.e.owner,
            at: h.e.position,
            ours,
            known: h.known(),
        })
    }

    /// `n`'s nullifier is in the spend records handed.
    fn spent(&self, input: &RecoverInput<'_>, n: &At) -> Result<bool> {
        let nf = Reader::nullifier(self, &n.note, n.at, input.creator)?;
        Ok(input.spends.iter().any(|s| Some(s.nf) == nf))
    }

    /// The creator memo of the delivery record at `at`, opened under this seed's creator memo key of `leaf`.
    fn creator_memo(
        &self,
        fvk: &[u8],
        input: &RecoverInput<'_>,
        at: u64,
        leaf: &Word,
    ) -> Option<(Word, bool)> {
        let d = input.pages.deliveries.iter().find(|d| d.leaf_index == at)?;
        self.memo_of(fvk, d, leaf)
    }

    /// The owner and the flag of `d`'s creator memo, opened under this seed's creator memo key of `leaf` (`None`: no
    /// memo of this seed for that leaf word).
    fn memo_of(&self, fvk: &[u8], d: &DeliveryRecord<'_>, leaf: &Word) -> Option<(Word, bool)> {
        sealed(d.code)?;
        let memo = d.code.get(2 + KEM_CT + SEALED_NOTE..)?;
        let (c, t) = Reader::pool(self);
        let key = memo_key(fvk, &c, &t, leaf).ok()?;
        memo_open(&key, &c, &t, leaf, memo).ok()
    }

    /// Follows a line from `n` through the spend records (ZAP-0053 (2)): the nullifier under `nk` (`LINEAGE`) or the
    /// line's `ρ` (`CREATOR`); a zero change is a note like any other. A known value's change is rebuilt against the
    /// pages' word at its index; a line of unknown value (R4-4) goes on by its nullifiers without a rebuild, its `wMemo`
    /// amounts `unverified`; under `CREATOR` an unpassed own note's change is settled by the delivery input
    /// ([`Self::change`]). The live note's entry is kept, spent or not. A root started here goes on from the head handed
    /// for its line, if any ([`Self::walk`]); `rest`: its own entry in the box when the line does not move.
    #[allow(clippy::too_many_arguments)]
    fn follow(
        &self,
        input: &RecoverInput<'_>,
        cx: &Cx<'_>,
        n: At,
        rest: Rest<'_>,
        line: &mut RecoveredLine,
        out: &mut RecoverOut,
        heads: &mut [Head<'_>],
    ) -> Result<()> {
        // a head handed for this line (a known one by its label, one of unknown value by its root's position): the
        // run goes on from it, never replays the line's past. A root whose value is now known takes no head of unknown
        // value of its own position: it supersedes it
        if let Some(h) = heads.iter_mut().find(|h| {
            !h.used
                && if h.known() {
                    Some(h.e.note.label) == line.label && h.e.position >= n.at
                } else {
                    h.root() == line.root && !(n.known && h.at_root())
                }
        }) {
            h.used = true;
            if !h.live {
                line.end = LineEnd::Live(h.e.position);
                out.kept.push(h.as_handed(line.root, None));
                return Ok(());
            }
            let n = self.resume(h, input)?;
            return self.walk(input, cx, n, Rest::Handed(h.s, h.e.mark), line, out);
        }
        self.walk(input, cx, n, rest, line, out)
    }

    /// [`Self::follow`]'s walk from the live note `n`, whose entry in the box is `rest`.
    fn walk(
        &self,
        input: &RecoverInput<'_>,
        cx: &Cx<'_>,
        mut n: At,
        rest: Rest<'_>,
        line: &mut RecoveredLine,
        out: &mut RecoverOut,
    ) -> Result<()> {
        let creator = input.creator;
        let nk = Reader::nk(self)?.ok_or(Error::Argument)?;
        // review A-1: one turn per spend record at most (each turn consumes a record whose change lies above the spent
        // note); a run past that is a lie of the records
        for _ in 0..=input.spends.len() {
            if n.known {
                line.live_v = PoolAmount::Value(n.note.v);
            }
            let nf = Reader::nullifier(self, &n.note, n.at, creator)?.ok_or(Error::Argument)?;
            let Some(s) = input.spends.iter().find(|s| s.nf == nf) else {
                line.end = LineEnd::Live(n.at);
                return self.stop(line, out, rest, &n, input);
            };
            let (kind, ci, w, fee) = unpack(&s.record);
            if kind == 2 {
                line.spends.push(RecoveredSpend {
                    nf,
                    kind,
                    change_index: 0,
                    w: if n.known {
                        PoolAmount::Value(n.note.v)
                    } else {
                        line.v
                    },
                    fee,
                    second: None,
                });
                line.end = LineEnd::Ragequit;
                return Ok(());
            }
            // review A-1 (ZAP-0053 (2)): the contract appends the change after the spent leaf; a record naming a change
            // at or below the spent index is a node's lie, and on a line followed by its nullifiers alone it would loop.
            // From here a refusal is the line's own state, never the run's: a caller that kept nothing would ask again, and
            // the node would see that the spend is this wallet's (ZAP-0078's Change of 2026-12-27)
            if !matches!(kind, 1 | 3..=6) || ci <= n.at {
                line.end = LineEnd::Waiting(ci);
                return self.stop(line, out, rest, &n, input);
            }
            // the change's leaf word not given: deferred, the spend not followed (R7-3, R8-3)
            let Some(cl) = input.word(ci) else {
                line.end = LineEnd::Waiting(ci);
                return self.stop(line, out, rest, &n, input);
            };
            let nsec = Zeroizing::new(if creator { *n.note.rho } else { *nk });
            let w = if kind != 1 {
                w_of_memo(&s.w_memo, &nsec, cl)?
            } else {
                Some(w)
            };
            let v2 = w.and_then(|w| n.note.v.checked_sub(w)?.checked_sub(fee));
            let spend = RecoveredSpend {
                nf,
                kind,
                change_index: ci,
                w: match (w, n.known || kind == 1) {
                    (Some(w), true) => PoolAmount::Value(w),
                    (Some(w), false) => PoolAmount::Unverified(w),
                    (None, _) => PoolAmount::Unknown,
                },
                fee,
                second: s.auditor()?,
            };
            let v2 = match (n.known, v2) {
                (true, Some(v2)) => v2,
                (true, None) => {
                    line.spends.push(spend);
                    line.end = LineEnd::NotFollowed;
                    return Ok(());
                }
                (false, _) => 0,
            };
            let paid = match kind {
                4 | 6 => self.paid(cx, s, ci, cl, &nsec)?,
                _ => None,
            };
            match self.change(input, cx.fvk, &n, &nf, ci, cl, v2)? {
                Next::Go(x) => {
                    line.spends.push(spend);
                    out.paid.extend(paid);
                    n = x;
                }
                Next::NotFollowed => {
                    line.spends.push(spend);
                    out.paid.extend(paid);
                    line.end = LineEnd::NotFollowed;
                    return Ok(());
                }
                Next::Wait => {
                    line.end = LineEnd::Waiting(ci);
                    return self.stop(line, out, rest, &n, input);
                }
            }
        }
        line.end = LineEnd::Waiting(n.at);
        self.stop(line, out, rest, &n, input)
    }

    /// The taxed payment `s` of a note whose nullifier's secret is `nsec` and whose change `cl` is at `ci`; `None` when its record
    /// was not given.
    fn paid(
        &self,
        cx: &Cx<'_>,
        s: &PoolSpendRecord,
        ci: u64,
        cl: &Word,
        nsec: &Zeroizing<Word>,
    ) -> Result<Option<PoolTaxPaid>> {
        let at = cx.taxed.iter().find_map(|p| {
            let t = p.pool_taxed().filter(|t| t.nf == s.nf)?;
            Some((p, t))
        });
        let Some((p, t)) = at else {
            return Ok(None);
        };
        let [payee, tax_account, fee @ ..] = t.parties.as_slice() else {
            return Err(Error::Argument);
        };
        let recipients = [(Role::Payee, payee), (Role::TaxAccount, tax_account)];
        let ci = u32::try_from(ci).map_err(|_| Error::Argument)?;
        // without `ask` no envelope is re-opened, so no key of one is handed on
        let ask = self.payer()?;
        let (mut envelopes, mut kem) = (Vec::new(), Vec::new());
        for (((role, ua), e), pk) in recipients.iter().zip(&t.envelopes).zip(&t.kem_pks) {
            let Some((version, bytes)) = e else {
                continue;
            };
            envelopes.push(Envelope {
                role: *role,
                kem_version: *version,
                bytes: bytes.clone(),
            });
            if let (Some(pk), true) = (pk, ask.is_some()) {
                kem.push(KemAt {
                    recipient: **ua,
                    version: *version,
                    kem_pk: pk.clone(),
                });
            }
        }
        let entry = TaxedEntry {
            record: t.record.clone(),
            payee: *payee,
            tax_account: *tax_account,
            fee_payee: fee.first().copied().unwrap_or_default(),
            pay_id: t.pay_id,
            tax_class: t.tax_class,
            split_memo: t.split_memo,
            envelopes,
        };
        let x = recover_tax_spend_bytes(
            &Domain {
                chain_uid: p.chain_uid(),
                chain_id: p.chain_id(),
                token: p.token(),
            },
            &ask.unwrap_or_default(),
            nsec,
            &SpendEntry {
                nullifier: s.nf,
                change_index: ci,
                w_memo: s.w_memo,
            },
            &[LeafPage {
                from: ci,
                leaves: vec![*cl],
            }],
            &entry,
            &kem,
        );
        // a `wMemo` that is not this note's: the line says so, no detail is recovered
        let Ok(Some(x)) = x else {
            return Ok(None);
        };
        let split = x.split.map(|s| s.map(PoolAmount::Unverified));
        let reference = |role: Role| match x.references.iter().find(|r| r.0 == role) {
            None => SentReference::NoEnvelope,
            Some((_, None)) => SentReference::Unavailable,
            Some((_, Some(r))) => SentReference::Opened(r.clone()),
        };
        Ok(Some(PoolTaxPaid {
            nf: s.nf,
            payee: *payee,
            tax_account: *tax_account,
            fee_payee: fee.first().copied(),
            tax_class: t.tax_class,
            pay_id: t.pay_id,
            split: split.unwrap_or([PoolAmount::Unknown; 3]),
            references: [reference(Role::Payee), reference(Role::TaxAccount)],
            second: SecondAuditorOf::of(p)?,
        }))
    }

    /// A line stops at `n` (live, waiting or undetermined): its nullifier, and its live opening kept: as `rest` says when
    /// the run did not move it, else a new head (of unknown value when `v` is not known).
    fn stop(
        &self,
        line: &mut RecoveredLine,
        out: &mut RecoverOut,
        rest: Rest<'_>,
        n: &At,
        input: &RecoverInput<'_>,
    ) -> Result<()> {
        line.nullifier = Reader::nullifier(self, &n.note, n.at, input.creator)?;
        let (mark, entry) = match rest {
            Rest::InBox if line.spends.is_empty() => return Ok(()),
            Rest::Handed(s, mark) if line.spends.is_empty() => (mark, s.clone()),
            _ if !n.known => {
                let root = line.root.ok_or(Error::Argument)?;
                (POOL_MARK_HEAD_UNKNOWN, self.keep_unknown(root, n, input)?)
            }
            Rest::New(mark) if line.spends.is_empty() => {
                (mark, self.keep(mark, n.at, &n.note, &n.owner)?)
            }
            _ => (
                POOL_MARK_HEAD,
                self.keep(POOL_MARK_HEAD, n.at, &n.note, &n.owner)?,
            ),
        };
        out.kept.push(KeptEntry {
            root: line.root,
            from: line.from,
            position: n.at,
            mark,
            entry,
        });
        Ok(())
    }

    /// The change of `n`'s spend `nf` at `ci` (leaf word `cl`; `v2` its value when `n`'s is known): under `LINEAGE`
    /// `ρ′` over `nf`; under `CREATOR` chained for a passed note, not followed for another owner's unpassed note (its
    /// holder's `ρ′_free`, no delivery record read), else own change where its rebuilt leaf is the word (a known value),
    /// otherwise settled by the delivery input (R6-1, R7-1, R7-2): a record whose memo opens under this seed's key of
    /// `cl` gives the owner and the flag (a transfer); no record (canonical absence) is own change for a line of unknown
    /// value; an unsettled position waits; anything else is not followed.
    #[allow(clippy::too_many_arguments)]
    fn change(
        &self,
        input: &RecoverInput<'_>,
        fvk: &[u8],
        n: &At,
        nf: &Word,
        ci: u64,
        cl: &Word,
        v2: u64,
    ) -> Result<Next> {
        let (c, t) = Reader::pool(self);
        let note = |rho, passed| Note {
            v: v2,
            label: n.note.label,
            rho,
            passed,
            k: n.note.k,
        };
        let go = |note: Note, owner: Word, ours: bool| {
            Next::Go(At {
                note,
                owner,
                at: ci,
                ours,
                known: n.known,
            })
        };
        // a known value's change must be the leaf word's; one of unknown value goes on by its nullifiers alone
        let fits =
            |x: &Note, owner: &Word| -> Result<bool> { Ok(!n.known || x.leaf(owner)? == *cl) };
        let own = match (input.creator, n.note.passed) {
            (false, _) => note(rho_change_of(fvk, &c, &t, nf, None)?, n.note.passed),
            (true, true) => note(Zeroizing::new(h2(tag::RHO, &n.note.rho, &[0; 32])?), true),
            (true, false) if n.ours => note(rho_change_of(fvk, &c, &t, nf, Some(&n.owner))?, false),
            (true, false) => return Ok(Next::NotFollowed),
        };
        if !input.creator || n.note.passed {
            return Ok(if fits(&own, &n.owner)? {
                go(own, n.owner, n.ours)
            } else {
                Next::NotFollowed
            });
        }
        if n.known && own.leaf(&n.owner)? == *cl {
            return Ok(go(own, n.owner, n.ours));
        }
        Ok(match settle(input, ci) {
            Settled::Open => Next::Wait,
            Settled::Absent if !n.known => go(own, n.owner, n.ours),
            Settled::Absent => Next::NotFollowed,
            Settled::Present(d) => match self.memo_of(fvk, d, cl) {
                Some((a, passed)) => {
                    let x = note(rho_change_of(fvk, &c, &t, nf, Some(&a))?, passed);
                    if fits(&x, &a)? {
                        go(x, a, false)
                    } else {
                        Next::NotFollowed
                    }
                }
                None => Next::NotFollowed,
            },
        })
    }

    /// The payment KEM version whose address at `k` is `owner` (`k` 0: version 0, the seed's `a_0`); `Argument` when
    /// none of `versions` gives it.
    fn version_of(&self, owner: &Word, k: u32, versions: &[u64]) -> Result<u64> {
        if k == 0 {
            return (Reader::owner(self, 0, 0)? == *owner)
                .then_some(0)
                .ok_or(Error::Argument);
        }
        for &v in versions {
            if Reader::owner(self, v, k)? == *owner {
                return Ok(v);
            }
        }
        Err(Error::Argument)
    }

    /// A head of unknown value (R4-4, R5-2): no value; `v` holds the line's root position, `label` the leaf word read at
    /// the head's position, `ρ` the line's `ρ′` under `CREATOR` (zero under `LINEAGE`: `nk` and the position give the
    /// next nullifier), `passed` and the owner the change after next takes.
    fn keep_unknown(&self, root: u64, n: &At, input: &RecoverInput<'_>) -> Result<String> {
        let word = *input.word(n.at).ok_or(Error::Argument)?;
        let held = Note {
            v: root,
            label: word,
            rho: if input.creator {
                n.note.rho.clone()
            } else {
                Zeroizing::new([0; 32])
            },
            passed: n.note.passed,
            k: n.note.k,
        };
        self.keep(POOL_MARK_HEAD_UNKNOWN, n.at, &held, &n.owner)
    }
}
