// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolRecover` (pqz-pool L3 Task 17; PQP-0112, PQP-0091; controller calls 11, 14, 15): this UA's lines followed over the raw
//! words of one read, from its own deposits and from the kept entries handed (a scan's, an import's, an earlier run's heads).
//!
//! ```text
//! line       one per label's deposit number: the matched entry furthest along it, else (none handed, or all unmatched) its root;
//!            an entry whose word was not given is not advanced, and not named unmatched; another owner's, whose address is that
//!            of a matched entry of this handle's on the line (a pass to one's own request), is this handle's
//! root       ρ of the record's salt; the owner a_0, or the delivery's creator memo's; C_11(p, β) or p the record's
//!            commitment; v the denomination, or the step-1 credit's by re-encryption (spend handle), else unknown; the leaf
//! outgoing   another owner's deposit under LINEAGE (its nk is not here) or with β = 0: named, not followed, no entry
//! spend      nf at the note's leaf, looked up by keccak256(abi.encode(nf)); a ragequit ends the line
//! w          the record's; a merged hidden payout's by re-encryption, unverified where v is not known, and waited for where its
//!            words are not given; a step A's from wMemo, held to cw on the spend handle, on a full handle by the change leaf,
//!            else unverified
//! change     v′ = v − w − fee − feeB − feeL, or vMemo − pad where v or w is not known (CREATOR); its leaf rebuilt = the word:
//!              kept      owner a, β′ 0, ρ′ the own-change line's
//!              β = 1     owner as it was, β′ 1, ρ′ = H_8(ρ; π)
//!              passed    CREATOR, where the kept leaf differs: a′ of the creator memo of the delivery record at the change's
//!                        position, β′ 1, ρ′ = H_8(ρ; π + salt)
//!            unknown v under LINEAGE: ρ′ alone, no leaf rebuilt
//! end        live (with its nullifier), pending, waiting for a word this read did not give, ragequit, dropped (no leaf matches)
//! ```
//!
//! **Settling a change's position by the delivery log** ([`settle`]; PQP-0009's order): a withdraw's record names it (present), or
//! none does and the run is closed on both sides (absent). A record that carries its leaf closes a side, a hidden deposit's
//! (leaf word 2^32 − 1) none; ordinal 0 closes below, the delivery count above. A run closed below only is answered with a
//! [`PqzPoolCarry`], which the next fragment goes on from. Not settled is waiting, never a mismatch.
//!
//! **What a line returns**: a sealed entry of its live note, whatever its length, from which a later call goes on with no input of
//! its root (PQP-0112's Change of 2026-12-22). A note of unknown value has a head that holds no value, in two forms. Of a deposit in
//! the sink, and of any root under `CREATOR`: keyed by the deposit, it holds the note's flag and owner, and is held to the deposit
//! record's commitment. Of a landed note under `LINEAGE`: keyed by its leaf, it holds that leaf's word. Past its root a `CREATOR` line
//! has a value again (`vMemo`), so no change there has such a head (controller call 14). No proving call takes either.
//!
//! **An inconsistent read is `Argument` for the call**, before any key: a followed spend's `changeIndex` at or above the leaf
//! count, a public deposit's delivery at a change's position. No answer holds `ρ`, `ρ′`, an owner or a pad. On a token
//! with openings a received line's entry is held to its deposit as a scan's; an own hidden deposit's `credit` is refused there by
//! name (`PqzOpeningUnsupported`: its re-encryption waits for the opening token's debits), its line followed
//! without it. PQZ ≠ Zether. UNAUDITED.
use super::delivery::POOL_NO_DEPOSIT;
use super::derive::{
    nullifier, precommitment, q_of, rho_next, salt_words, step1_commitment, value_memo, Branch,
    Elem, Line, MemoId,
};
use super::kept::{entry_form, Entry, POOL_ENTRY_HEAD, POOL_ENTRY_HEAD_UNKNOWN, POOL_ENTRY_LEN};
use super::prove::PqzPoolPayoutKeys;
use super::read::{
    by_position, deposits_ok, identity, records_ok, Match, PqzPoolDeliveryWords,
    PqzPoolDepositWords, PqzPoolIdentity, PqzPoolKept, Words, PENDING, POOL_SCAN_MAX,
};
use super::request::{agreed, PqzPoolToken};
use super::sink::{sinks, PqzPoolSinkWords};
use super::slot::{Leased, Slot};
use super::tree::{sink_key, Trees};
use super::withdraw::{spent_id, Hash, PqzPoolStepARecord};
use super::{PqzPoolFull, PqzPoolSpend};
use crate::facade::pqz::{PqzKey, SinkCredit};
use crate::wallet::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The most step-1 credits (own ones and `sinks`) and hidden payouts one run takes together, and the most credits of a scan: the
/// inputs that hold a ciphertext. Beside [`POOL_SCAN_MAX`] of every other list the largest command fits `CMD_MAX`.
pub const POOL_RECOVER_BLOBS_MAX: usize = 16;

/// An own deposit, a line's root: its deposit record's fields beside the words in `deposits`.
#[derive(Clone, Copy)]
pub struct PqzPoolOwnDeposit<'a> {
    pub deposit_no: u64,
    pub salt: [u8; 16],
    /// A public deposit's.
    pub denomination: u64,
    /// A hidden deposit's amount, on the spend handle only: the depositor's PQZ key and step 1's entry
    /// ([`super::PqzPoolCompleteArgs`]' `key`, `credit`). `None`: the amount is not known.
    pub credit: Option<(&'a PqzKey, &'a Value)>,
    /// The `creatorMemo` of the deposit's delivery record; `None`: no delivery, a self-deposit.
    pub creator_memo: Option<&'a [u8]>,
}

/// A merged hidden payout as stored, with the keys at its recorded versions.
#[derive(Clone, Copy)]
pub struct PqzPoolPaidWords<'a> {
    pub keys: &'a PqzPoolPayoutKeys,
    pub u: &'a [u8],
    pub v_recipient: &'a [u8],
}

/// A spend's records as read: the nullifier record under its key, the step A's and the link's beside it (0 where none).
#[derive(Clone, Copy)]
pub struct PqzPoolSpendWords<'a> {
    /// `keccak256(abi.encode(nf))`, the spend log's.
    pub key: [u8; 32],
    /// 1 withdraw, 2 ragequit, 3 step A; with the payer's second auditor 4 step A, 5 the merged hidden payout (SAU-0036)
    pub kind: u8,
    pub change_index: u32,
    pub w: u64,
    pub fee: u64,
    pub fee_b: u64,
    pub fee_l: u64,
    pub salt: [u8; 16],
    /// The two words of `vMemo` (`CREATOR`).
    pub v_memo: [u64; 2],
    /// A step A's.
    pub cw: Elem,
    pub w_memo: [u8; 8],
    /// A withdraw's `outBlob` is set: `w` is hidden. Always of kind 5.
    pub hidden: bool,
    /// That payout's words; without them the line of this UA's own note waits.
    pub paid: Option<PqzPoolPaidWords<'a>>,
}

/// How far a delivery log was read for a change's position, all below it closed (public, of one length).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolCarry {
    pub position: u32,
    /// `poolDeliveryCount()` of the read it belongs to.
    pub delivery_count: u64,
    /// The ordinal the next fragment starts at.
    pub next: u64,
}

name_alone!(PqzPoolCarry);

/// What a recovery reads, all of one read (module doc).
#[derive(Clone, Copy)]
pub struct PqzPoolRecoverRead<'a> {
    pub token: &'a PqzPoolToken,
    /// `ragequitMode` is `CREATOR`.
    pub creator: bool,
    /// The token carries openings (`pqzOpening`).
    pub opening: bool,
    /// The caller's statement that these reads met the decryption-read rule (ARCH-POS-0015); without it `Argument`.
    pub reads_agreed: bool,
    /// `poolNextIndex` and `poolDepositCount()`: without either, `Argument`.
    pub next_index: Option<u64>,
    pub deposit_count: Option<u64>,
    /// A run of the tree's leaves from its first index.
    pub leaf_page: (u32, &'a [Elem]),
    /// Leaf words named by index, at most one per own deposit, entry and spend handed.
    pub leaves: &'a [(u32, Elem)],
    pub deposits: &'a [(u64, PqzPoolDepositWords)],
    /// As a scan's ([`super::PqzPoolPages`]).
    pub sinks: &'a [(u64, PqzPoolSinkWords<'a>)],
    pub own: &'a [PqzPoolOwnDeposit<'a>],
    pub spends: &'a [PqzPoolSpendWords<'a>],
    /// Whole ordered pages of the delivery log, the ordinal of the first record and `poolDeliveryCount()`: without either of
    /// the two the records settle nothing.
    pub deliveries: &'a [PqzPoolDeliveryWords],
    pub first_delivery: Option<u64>,
    pub delivery_count: Option<u64>,
    /// The carries an earlier fragment returned.
    pub carries: &'a [PqzPoolCarry],
    pub entries: &'a [&'a str],
}

/// A followed spend of a note.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolSpentNote {
    pub nullifier: Elem,
    pub kind: u8,
    /// `None`: another owner's hidden amount, a ragequit's, or a spend that dropped its line.
    pub w: Option<u64>,
    /// `false`: an amount on a note of unknown value, whose change leaf checks nothing: a merged hidden payout's, or a step A's on
    /// a full handle.
    pub w_verified: bool,
}

/// A note of a line (never `ρ`, never an owner).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolLineNote {
    /// Its leaf index; `None` while its deposit is in the sink.
    pub position: Option<u32>,
    /// `None`: unknown to this handle, never to be shown or counted as an amount.
    pub v: Option<u64>,
    pub beta: bool,
    /// Another owner's: not this UA's balance.
    pub passed: bool,
    pub k: u32,
    pub kem_version: u64,
    pub spent: Option<PqzPoolSpentNote>,
}

/// The word a waiting line needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolWaits {
    Leaf,
    /// The line's deposit record (its entry is keyed by the deposit, or a token with openings) or, of a hidden deposit, its step-1
    /// credit (a token with openings). `position` is then the entry's own: 2^32 − 1, no leaf, where it was kept in the sink. The
    /// words come from pages already held, never by a read this number chooses (PQP-0112, A-2).
    Deposit,
    Deliveries,
    Payout,
}

/// Where a line stops in this read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PqzPoolLineEnd {
    /// Its last note is not spent in the records given.
    Live,
    /// Its deposit is in the sink.
    Pending,
    /// Nothing derived past its last note: the word at `position` was not given or not settled. Not dropped, not live.
    Waiting {
        position: u32,
        on: PqzPoolWaits,
    },
    Ragequit,
    /// Another owner's deposit, not followed.
    Outgoing,
    /// The records are not this line's: its commitment, leaf, amount or change does not rebuild.
    Dropped,
}

name_alone!(PqzPoolLineEnd);

/// A line over this read.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolRecoveredLine {
    /// Its label's deposit number.
    pub deposit_no: u64,
    /// The entry it goes on from; `None`: its root.
    pub from: Option<PqzPoolIdentity>,
    pub notes: Vec<PqzPoolLineNote>,
    pub end: PqzPoolLineEnd,
    /// The last note's of a live or waiting line: secret-derived, kept sealed, never logged or sent.
    pub nullifier: Option<Elem>,
    pub entry: Option<PqzPoolKept>,
}

// `PqzPoolRecovered` too: its unmatched entries and carries name this wallet's deposits and positions.
name_alone!(
    PqzPoolSpentNote,
    PqzPoolLineNote,
    PqzPoolRecoveredLine,
    PqzPoolRecovered
);

/// A run's answer: a line per deposit number, the entries that no longer rebuild, the carries of the positions still waiting.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PqzPoolRecovered {
    pub lines: Vec<PqzPoolRecoveredLine>,
    pub unmatched: Vec<PqzPoolIdentity>,
    pub carries: Vec<PqzPoolCarry>,
}

/// A run's inputs after the public checks.
struct Checked<'a> {
    w: Words,
    spends: BTreeMap<[u8; 32], &'a PqzPoolSpendWords<'a>>,
    carries: BTreeMap<u32, PqzPoolCarry>,
    /// of `own`, in its order
    credits: Vec<Option<SinkCredit>>,
}

impl PqzPoolSpendWords<'_> {
    /// A kind this build knows (another's page is refused, never read as less), a merged payout's words named with the second auditor
    /// exactly where its record is one's.
    fn formed(&self) -> bool {
        let second = self.kind == 5;
        let paid = self
            .paid
            .is_none_or(|p| p.keys.second().is_some() == second);
        (1..=5).contains(&self.kind) && (self.hidden || !second) && paid
    }
}

/// Whether `r` carries its leaf: a withdraw's change, or a public deposit's below the tree's last leaf.
fn has_leaf(r: &PqzPoolDeliveryWords) -> bool {
    r.deposit_no == POOL_NO_DEPOSIT || r.leaf_index != PENDING
}

/// The step-1 credit handed for the own deposit `o` with record `d`: this wallet's, on the spend handle, of this deposit.
fn credit(
    t: &PqzPoolToken,
    slot: &Slot,
    o: &PqzPoolOwnDeposit<'_>,
    d: &PqzPoolDepositWords,
) -> Result<Option<SinkCredit>> {
    let Some((key, words)) = o.credit else {
        return Ok(None);
    };
    slot.one_wallet(Some(key.store_id()))?;
    if slot.held != Branch::Pool || d.source != 1 {
        return Err(Error::Argument);
    }
    let s = key.sink_credit(words)?;
    if (s.chain_uid, s.token, s.from_ua, s.salt) != (t.chain_uid, t.token, slot.ua, o.salt) {
        return Err(Error::Argument);
    }
    Ok(Some(s))
}

/// Every public check, no key used (module doc).
fn checked<'a>(p: &PqzPoolRecoverRead<'a>, slot: &Slot) -> Result<Checked<'a>> {
    let n = POOL_SCAN_MAX;
    if p.entries.len() > n || p.entries.iter().any(|s| s.len() != POOL_ENTRY_LEN) {
        return Err(Error::Argument);
    }
    let blobs = p.own.iter().filter(|o| o.credit.is_some()).count()
        + p.spends.iter().filter(|s| s.paid.is_some()).count()
        + p.sinks.len();
    let named = p.own.len() + p.entries.len() + p.spends.len();
    if p.own.len() > n
        || p.spends.len() > n
        || p.deliveries.len() > n
        || p.carries.len() > n
        || p.leaf_page.1.len() > n
        || p.leaves.len() > named
        || p.deposits.len() > 2 * n
        || blobs > POOL_RECOVER_BLOBS_MAX
    {
        return Err(Error::Argument);
    }
    agreed(p.reads_agreed)?;
    let (Some(next_index), Some(deposit_count)) = (p.next_index, p.deposit_count) else {
        return Err(Error::Argument);
    };
    // the page and the words named by index: one word a position, each below the leaf count
    let page = (u64::from(p.leaf_page.0)..).zip(p.leaf_page.1);
    let page = page.map(|(i, e)| Ok((u32::try_from(i).map_err(|_| Error::Argument)?, *e)));
    let mut leaves = page.collect::<Result<Vec<_>>>()?;
    leaves.extend(p.leaves);
    let (leaves, deposits) = (by_position(&leaves)?, by_position(p.deposits)?);
    deposits_ok(&deposits, deposit_count)?;
    let q = q_of(p.token.set);
    let words = leaves
        .values()
        .chain(deposits.values().map(|d| &d.commitment))
        .chain(p.spends.iter().map(|s| &s.cw))
        .flatten()
        .chain(p.spends.iter().flat_map(|s| &s.v_memo));
    if words.into_iter().any(|x| *x >= q) || leaves.keys().any(|i| u64::from(*i) >= next_index) {
        return Err(Error::Argument);
    }
    records_ok(p.deliveries)?;
    if let (Some(f), Some(c)) = (p.first_delivery, p.delivery_count) {
        if f.checked_add(p.deliveries.len() as u64)
            .is_none_or(|e| e > c)
        {
            return Err(Error::Argument);
        }
    }
    for s in p.spends {
        let fees = s
            .fee
            .checked_add(s.fee_b)
            .and_then(|x| x.checked_add(s.fee_l));
        if !s.formed() || fees.is_none() {
            return Err(Error::Argument);
        }
        // one transaction writes the record and inserts its change, and one index takes one insert (controller call 15 (c))
        let inserts = s.kind != 2;
        let public_there = p.deliveries.iter().any(|r| {
            r.deposit_no != POOL_NO_DEPOSIT && has_leaf(r) && r.leaf_index == s.change_index
        });
        if inserts && (u64::from(s.change_index) >= next_index || public_there) {
            return Err(Error::Argument);
        }
    }
    for s in p.entries {
        entry_form(s)?;
    }
    let mut credits = vec![];
    for o in p.own {
        let d = deposits.get(&o.deposit_no).ok_or(Error::Argument)?;
        if o.deposit_no >= deposit_count
            || u32::try_from(o.deposit_no).is_err()
            || d.leaf().is_some_and(|i| u64::from(i) >= next_index)
        {
            return Err(Error::Argument);
        }
        credits.push(credit(p.token, slot, o, d)?);
    }
    let own: Vec<_> = p.own.iter().map(|o| (o.deposit_no, ())).collect();
    by_position(&own)?;
    let spends: Vec<_> = p.spends.iter().map(|s| (s.key, s)).collect();
    let carries: Vec<_> = p.carries.iter().map(|c| (c.position, *c)).collect();
    let (spends, carries) = (by_position(&spends)?, by_position(&carries)?);
    let t = p.token;
    Ok(Checked {
        w: Words {
            opening: p.opening,
            sinks: sinks(p.opening, p.sinks)?,
            trees: Trees::new(t.set, t.matrix, &t.chain_uid, &t.token),
            next_index,
            deposit_count,
            leaves,
            deposits,
        },
        spends,
        carries,
        credits,
    })
}

/// A change's position by the delivery log.
enum Settled<'a> {
    Present(&'a PqzPoolDeliveryWords),
    Absent,
    /// with the carry to go on from, if any
    Open(Option<PqzPoolCarry>),
}

/// Module doc, "Settling". `carry`: the one handed for this position.
fn settle<'a>(
    p: &PqzPoolRecoverRead<'a>,
    position: u32,
    carry: Option<&PqzPoolCarry>,
) -> Settled<'a> {
    let (Some(first), Some(count)) = (p.first_delivery, p.delivery_count) else {
        return Settled::Open(carry.copied());
    };
    let named =
        |r: &&PqzPoolDeliveryWords| r.deposit_no == POOL_NO_DEPOSIT && r.leaf_index == position;
    if let Some(r) = p.deliveries.iter().find(named) {
        return Settled::Present(r);
    }
    let goes_on = carry.is_some_and(|c| c.delivery_count == count && c.next == first);
    let leaves = || p.deliveries.iter().filter(|r| has_leaf(r));
    let below = first == 0 || goes_on || leaves().any(|r| r.leaf_index < position);
    let end = first + p.deliveries.len() as u64;
    if below && (end == count || leaves().any(|r| r.leaf_index > position)) {
        return Settled::Absent;
    }
    Settled::Open(match carry {
        // a fragment that is not its next leaves it as it was
        Some(c) if !goes_on => Some(*c),
        _ => below.then_some(PqzPoolCarry {
            position,
            delivery_count: count,
            next: end,
        }),
    })
}

/// A note of a line (secret): its opening, whether `e.v` is its value, and its leaf index (`None`: its deposit is in the sink).
struct At {
    e: Entry,
    known: bool,
    at: Option<u32>,
}

impl At {
    fn shown(&self) -> PqzPoolLineNote {
        PqzPoolLineNote {
            position: self.at,
            v: self.known.then_some(self.e.v),
            beta: self.e.beta,
            passed: self.e.other,
            k: self.e.k,
            kem_version: self.e.version,
            spent: None,
        }
    }
}

/// What the entries of one line give.
#[derive(Default)]
struct Entries<'a> {
    /// the matched one furthest along
    best: Option<(PqzPoolIdentity, At, Option<&'a str>)>,
    /// the version, the address index and the step-1 seed of each matched one of this handle's
    mine: Vec<(u64, u32, Zeroizing<[u8; 32]>)>,
    /// one whose word was not given
    absent: Option<(At, &'a str, PqzPoolWaits)>,
}

/// A spend followed. One lives at a time: no box for a secret opening.
#[allow(clippy::large_enum_variant)]
enum Step {
    Next(At, PqzPoolSpentNote),
    Wait(PqzPoolWaits),
    Drop(PqzPoolSpentNote),
}

/// A spend's amount.
enum Paid {
    Is(u64, bool),
    /// not readable here: another owner's
    No,
    /// this UA's own payout, its words not given
    Wait,
    /// the record is not this note's spend
    Bad,
}

/// One run.
struct Run<'a> {
    p: &'a PqzPoolRecoverRead<'a>,
    c: &'a Checked<'a>,
    h: Hash,
    /// `LINEAGE`'s nullifier key
    nk: Option<Zeroizing<Elem>>,
}

/// `Argument` as `None`: words that are not this seed's; any other error is a fault.
fn ours<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Ok(x) => Ok(Some(x)),
        Err(Error::Argument) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Leased<'_> {
    /// `poolRecover` (module doc) after [`checked`].
    fn recover_in(&self, p: &PqzPoolRecoverRead<'_>, c: &Checked<'_>) -> Result<PqzPoolRecovered> {
        self.of_chain(&p.token.chain_uid)?;
        let h = Hash::of(p.token)?;
        let nk = (!p.creator)
            .then(|| self.el(h.set, &Line::Nk))
            .transpose()?;
        let r = Run { p, c, h, nk };
        let mut out = PqzPoolRecovered::default();
        // a carry handed is returned until its position is settled
        let mut carries = c.carries.clone();
        let mut lines: BTreeMap<u64, (Entries<'_>, Option<usize>)> = BTreeMap::new();
        for (i, o) in p.own.iter().enumerate() {
            lines.entry(o.deposit_no).or_default().1 = Some(i);
        }
        for s in p.entries {
            let e = self.entry_open(p.token, s)?;
            let unknown = e.mark == POOL_ENTRY_HEAD_UNKNOWN;
            // no change of a `CREATOR` line has a head of unknown value, no line of `LINEAGE` another owner's note
            if (unknown && p.creator && !e.by_deposit) || (e.other && !p.creator) {
                return Err(Error::Argument);
            }
            let (id, no) = (identity(&e), e.deposit_no);
            let m = c.w.rebuild(self, p.token, &h, &e, id)?;
            if matches!(m, Match::Unmatched) {
                out.unmatched.push(id);
                continue;
            }
            let of = &mut lines.entry(no).or_default().0;
            if let Match::At(at) = m {
                if !e.other {
                    of.mine.push((e.version, e.k, e.seed_leg.clone()));
                }
                // one line, one live note: the entry furthest along (a deposit in the sink before any leaf)
                let known = !unknown;
                let (mut n, mut s) = (At { e, known, at }, Some(*s));
                // its step 2 landed: sealed again with its leaf, under the same key (PQP-0112)
                if let (true, Some(i)) = (n.e.by_deposit && n.e.leaf_index == PENDING, at) {
                    n.e.leaf_index = i;
                    s = None;
                }
                if of.best.as_ref().is_none_or(|(_, b, _)| n.at > b.at) {
                    of.best = Some((id, n, s));
                }
            } else {
                let no_record = e.by_deposit && !c.w.deposits.contains_key(&no);
                let on = match m {
                    Match::Needs => PqzPoolWaits::Deposit,
                    _ if no_record => PqzPoolWaits::Deposit,
                    _ => PqzPoolWaits::Leaf,
                };
                let at = (!e.by_deposit || e.leaf_index != PENDING).then_some(e.leaf_index);
                let known = !unknown;
                of.absent = Some((At { e, known, at }, s, on));
            }
        }
        for (no, (of, own)) in lines {
            let mut l = PqzPoolRecoveredLine {
                deposit_no: no,
                from: None,
                notes: vec![],
                end: PqzPoolLineEnd::Dropped,
                nullifier: None,
                entry: None,
            };
            match (of.best, of.absent, own) {
                (Some((from, mut n, mut s)), _, _) => {
                    l.from = Some(from);
                    // a creator's traversal knows a passed note's owner by address alone, this handle's own too (module doc)
                    for (version, k, seed_leg) in of.mine {
                        if n.e.other && self.address(h.set, h.m, version, k)? == *n.e.word {
                            (n.e.other, n.e.version, n.e.k) = (false, version, k);
                            (n.e.seed_leg, n.e.word) = (seed_leg, Zeroizing::new([0; 8]));
                            s = None;
                        }
                    }
                    self.follow(&r, n, s, &mut l, &mut carries)?;
                }
                (None, Some((n, s, on)), _) => {
                    l.from = Some(identity(&n.e));
                    l.notes.push(n.shown());
                    l.end = PqzPoolLineEnd::Waiting {
                        position: n.e.leaf_index,
                        on,
                    };
                    l.entry = self.head(&r, n, Some(s))?;
                }
                (None, None, Some(i)) => self.root(&r, i, &mut l, &mut carries)?,
                (None, None, None) => {}
            }
            out.lines.push(l);
        }
        out.carries = carries.into_values().collect();
        Ok(out)
    }

    /// The line of own deposit `i` from its root.
    fn root(
        &self,
        r: &Run<'_>,
        i: usize,
        l: &mut PqzPoolRecoveredLine,
        carries: &mut BTreeMap<u32, PqzPoolCarry>,
    ) -> Result<()> {
        let (h, t) = (&r.h, r.p.token);
        let o = r.p.own.get(i).ok_or(Error::InternalFault)?;
        let d = r.c.w.deposits.get(&o.deposit_no);
        let d = d.ok_or(Error::InternalFault)?;
        let (other, beta) = match o.creator_memo {
            None => (None, false),
            Some(m) => {
                let id = MemoId::Deposit(o.salt);
                let Some((a, b)) = ours(self.memo_open(&t.chain_uid, &t.token, &id, m))? else {
                    return Ok(());
                };
                (Some(a), b)
            }
        };
        if beta && !r.p.creator {
            return Ok(());
        }
        let rho = self.deposit_rho(h.set, t, o.salt)?;
        let a = match other {
            Some(a) => a,
            None => self.address(h.set, h.m, 0, 0)?,
        };
        let pre = Zeroizing::new(precommitment(h.set, h.m, &h.pi, &a, &rho)?);
        let commitment = match d.source {
            1 => step1_commitment(h.set, h.m, &h.pi, &pre, beta)?,
            _ => *pre,
        };
        if commitment != d.commitment {
            return Ok(());
        }
        let v = match (d.source, r.c.credits.get(i), o.credit) {
            (1, Some(Some(s)), Some((key, _))) => {
                let leg = key.sink_leg(s, &sink_key(h.set, &t.chain_uid)?, self);
                let Some(leg) = ours(leg)? else {
                    return Ok(());
                };
                Some(leg.amount)
            }
            (1, ..) => None,
            _ => Some(o.denomination),
        };
        let at = d.leaf();
        let n = At {
            e: Entry {
                mark: POOL_ENTRY_HEAD,
                // of a deposit in the sink, and of unknown value under `CREATOR` (module doc)
                by_deposit: at.is_none() || (v.is_none() && r.p.creator),
                deposit_no: o.deposit_no,
                leaf_index: at.unwrap_or(PENDING),
                version: 0,
                k: 0,
                v: v.unwrap_or(0),
                beta,
                rho,
                seed_leg: Zeroizing::new([0; 32]),
                other: other.is_some(),
                word: Zeroizing::new(other.unwrap_or([0; 8])),
            },
            known: v.is_some(),
            at,
        };
        let outgoing = other.is_some() && !beta;
        if let Some(position) = at {
            let Some(word) = r.c.w.leaves.get(&position) else {
                l.notes.push(n.shown());
                l.end = PqzPoolLineEnd::Waiting {
                    position,
                    on: PqzPoolWaits::Leaf,
                };
                return Ok(());
            };
            if n.known && h.leaf(n.e.v, beta, &self.label(r, &n.e)?, &a, &n.e.rho)? != *word {
                return Ok(());
            }
        }
        if outgoing {
            l.notes.push(n.shown());
            l.end = PqzPoolLineEnd::Outgoing;
            return Ok(());
        }
        self.follow(r, n, None, l, carries)
    }

    fn label(&self, r: &Run<'_>, e: &Entry) -> Result<Elem> {
        let no = u32::try_from(e.deposit_no).map_err(|_| Error::Argument)?;
        Ok(r.c.w.trees.label(no))
    }

    /// The line from `n` (the entry `handed`, or a root) through the spends given.
    fn follow(
        &self,
        r: &Run<'_>,
        mut n: At,
        mut handed: Option<&str>,
        l: &mut PqzPoolRecoveredLine,
        carries: &mut BTreeMap<u32, PqzPoolCarry>,
    ) -> Result<()> {
        l.notes.push(n.shown());
        l.end = PqzPoolLineEnd::Pending;
        while let Some(at) = n.at {
            let nk = r.nk.as_deref();
            let nf = nullifier(r.h.set, r.h.m, &r.h.pi, at, &n.e.rho, nk)?;
            l.nullifier = Some(nf);
            let bytes: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
            let Some(s) = r.c.spends.get(&crate::keccak256(&bytes)) else {
                l.end = PqzPoolLineEnd::Live;
                break;
            };
            let (spent, next) = if s.kind == 2 {
                l.end = PqzPoolLineEnd::Ragequit;
                let spent = PqzPoolSpentNote {
                    nullifier: nf,
                    kind: 2,
                    w: None,
                    w_verified: false,
                };
                (spent, None)
            } else {
                match self.step(r, &n, &nf, s, carries)? {
                    Step::Next(m, spent) => (spent, Some(m)),
                    Step::Drop(spent) => {
                        l.end = PqzPoolLineEnd::Dropped;
                        (spent, None)
                    }
                    Step::Wait(on) => {
                        l.end = PqzPoolLineEnd::Waiting {
                            position: s.change_index,
                            on,
                        };
                        break;
                    }
                }
            };
            if let Some(last) = l.notes.last_mut() {
                last.spent = Some(spent);
            }
            let Some(m) = next else {
                l.nullifier = None;
                return Ok(());
            };
            l.notes.push(m.shown());
            (n, handed) = (m, None);
        }
        l.entry = self.head(r, n, handed)?;
        Ok(())
    }

    /// The change the spend `s` of `n` made.
    fn step(
        &self,
        r: &Run<'_>,
        n: &At,
        nf: &Elem,
        s: &PqzPoolSpendWords<'_>,
        carries: &mut BTreeMap<u32, PqzPoolCarry>,
    ) -> Result<Step> {
        let (h, t, e) = (&r.h, r.p.token, &n.e);
        let Some(word) = r.c.w.leaves.get(&s.change_index) else {
            return Ok(Step::Wait(PqzPoolWaits::Leaf));
        };
        let paid = self.paid(r, n, nf, s)?;
        let (w, w_verified) = match paid {
            Paid::Is(w, v) => (Some(w), v),
            Paid::Wait => return Ok(Step::Wait(PqzPoolWaits::Payout)),
            Paid::No | Paid::Bad => (None, false),
        };
        let spent = PqzPoolSpentNote {
            nullifier: *nf,
            kind: s.kind,
            w,
            w_verified,
        };
        // no amount of a spend whose change does not rebuild
        let dropped = PqzPoolSpentNote {
            w: None,
            w_verified: false,
            ..spent
        };
        if matches!(paid, Paid::Bad) {
            return Ok(Step::Drop(dropped));
        }
        // v − w and the fees, where this note is this handle's and both are known (a creator's traversal takes the memo's)
        let exact = match w {
            Some(w) if n.known && !e.other => {
                let v = [w, s.fee, s.fee_b, s.fee_l]
                    .iter()
                    .try_fold(e.v, |v, x| v.checked_sub(*x));
                let Some(v) = v else {
                    return Ok(Step::Drop(dropped));
                };
                Some(v)
            }
            _ => None,
        };
        let id = spent_id(t, nf, s.salt);
        let own_change = || self.el(h.set, &Line::RhoChange(id.clone()));
        let next = |v, beta, other: Option<Elem>, rho, known| At {
            e: Entry {
                mark: POOL_ENTRY_HEAD,
                by_deposit: false,
                leaf_index: s.change_index,
                v,
                beta,
                rho,
                other: other.is_some(),
                word: Zeroizing::new(other.unwrap_or([0; 8])),
                version: if other.is_some() { 0 } else { e.version },
                k: if other.is_some() { 0 } else { e.k },
                ..e.clone()
            },
            known,
            at: Some(s.change_index),
        };
        if exact.is_none() && !r.p.creator {
            return Ok(Step::Next(
                next(0, false, None, own_change()?, false),
                spent,
            ));
        }
        let label = self.label(r, e)?;
        let salt = salt_words(h.set, &s.salt);
        // a candidate change, once its leaf is the word at its position
        let change = |beta, other: Option<Elem>, rho: Zeroizing<Elem>| -> Result<Option<At>> {
            let v = match exact {
                Some(v) => v,
                None => {
                    // vMemo less its pads, each half below 2^32
                    let pad = value_memo(h.set, h.m, &h.pi, salt, &rho, nf, 0)?;
                    let q = q_of(h.set);
                    let half = |i: usize| (s.v_memo[i] + q - pad[i]) % q;
                    let (lo, hi) = (half(0), half(1));
                    if lo >> 32 != 0 || hi >> 32 != 0 {
                        return Ok(None);
                    }
                    lo | hi << 32
                }
            };
            let a = match other {
                Some(a) => a,
                None => self.address(h.set, h.m, e.version, e.k)?,
            };
            let same = h.leaf(v, beta, &label, &a, &rho)? == *word;
            Ok(same.then(|| next(v, beta, other, rho, true)))
        };
        let kept = if e.beta {
            let rho = rho_next(h.set, h.m, &h.pi, &e.rho, None)?;
            change(true, e.owner().copied(), rho)?
        } else {
            change(false, None, own_change()?)?
        };
        if let Some(m) = kept {
            return Ok(Step::Next(m, spent));
        }
        if e.beta || !r.p.creator {
            return Ok(Step::Drop(dropped));
        }
        // passed: the owner is in the creator memo of the delivery record at its position alone
        let carry = carries.remove(&s.change_index);
        let record = match settle(r.p, s.change_index, carry.as_ref()) {
            Settled::Present(d) => d,
            Settled::Absent => return Ok(Step::Drop(dropped)),
            Settled::Open(c) => {
                carries.extend(c.map(|c| (c.position, c)));
                return Ok(Step::Wait(PqzPoolWaits::Deliveries));
            }
        };
        let memo = MemoId::Passed {
            nf: *nf,
            salt: s.salt,
        };
        let memo = self.memo_open(&t.chain_uid, &t.token, &memo, &record.creator_memo);
        let Some((a, true)) = ours(memo)? else {
            return Ok(Step::Drop(dropped));
        };
        let rho = rho_next(h.set, h.m, &h.pi, &e.rho, Some(salt))?;
        Ok(match change(true, Some(a), rho)? {
            Some(m) => Step::Next(m, spent),
            None => Step::Drop(dropped),
        })
    }

    /// The amount of the spend `s` of `n` (module doc, `w`).
    fn paid(&self, r: &Run<'_>, n: &At, nf: &Elem, s: &PqzPoolSpendWords<'_>) -> Result<Paid> {
        let (h, t) = (&r.h, r.p.token);
        if s.kind == 1 && !s.hidden {
            return Ok(Paid::Is(s.w, true));
        }
        if n.e.other {
            return Ok(Paid::No);
        }
        if matches!(s.kind, 1 | 5) {
            let Some(b) = &s.paid else {
                return Ok(Paid::Wait);
            };
            let w = self.payout_amount(t, (nf, s.salt), b.keys, (b.u, b.v_recipient))?;
            return Ok(w.map_or(Paid::Bad, |w| Paid::Is(w, n.known)));
        }
        if self.held() == Branch::Pool {
            let a = PqzPoolStepARecord {
                nullifier: *nf,
                salt: s.salt,
                cw: s.cw,
                w_memo: s.w_memo,
                recipient: [0; 32],
            };
            let a = ours(self.checked_step_a(h, t, &a, None))?;
            return Ok(a.map_or(Paid::Bad, |(a, _)| Paid::Is(a.amount(), true)));
        }
        let w = self.w_memo(h.set, &spent_id(t, nf, s.salt), s.w_memo)?;
        // held by the change leaf, which takes the note's value
        Ok(Paid::Is(u64::from_be_bytes(w), n.known))
    }

    /// The entry of a live or waiting line's note: the one handed where the line did not move, else sealed here.
    fn head(&self, r: &Run<'_>, n: At, handed: Option<&str>) -> Result<Option<PqzPoolKept>> {
        let kept = |e: &Entry, entry| PqzPoolKept {
            identity: identity(e),
            mark: e.mark,
            entry,
        };
        if let Some(s) = handed {
            return Ok(Some(kept(&n.e, s.to_string())));
        }
        let mut e = n.e;
        if !n.known {
            e.mark = POOL_ENTRY_HEAD_UNKNOWN;
            if !e.by_deposit {
                let word = n.at.and_then(|i| r.c.w.leaves.get(&i));
                *e.word = *word.ok_or(Error::InternalFault)?;
            }
        }
        let entry = self.entry_seal(r.p.token, &e)?;
        Ok(Some(kept(&e, entry)))
    }
}

macro_rules! recovers {
    ($($t:ty),*) => {$(
        impl $t {
            /// `poolRecover` (module doc): every public check first, `Argument` before any key; a step-1 credit on a full handle,
            /// or of another wallet, `Argument`; `KeyRevoked` once the wallet was locked. A line that is waiting or of unknown value is no balance; a note `passed` is another owner's.
            pub fn pool_recover(&self, p: &PqzPoolRecoverRead<'_>) -> Result<PqzPoolRecovered> {
                let c = checked(p, &self.0)?;
                self.0.leased(|l| l.recover_in(p, &c))
            }
        }
    )*};
}
recovers!(PqzPoolSpend, PqzPoolFull);
