// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolScan` and the SDK's own records (pqz-pool L3 Task 16; PQP-0112, PQP-0092's per-record scan, PQP-0126's versions;
//! controller call 11; fix rounds 2 to 5: R2-1, R2-6, X5-3; Codex re-read of 2026-12-14: A-4).
//!
//! A scan takes the pool's raw words, named by their position ([`PqzPoolPages`]): the delivery records of one read with the
//! ordinal of the first and the read's delivery count, the leaf words and deposit records at the positions the records and
//! the kept entries name, the tree's leaf count and the deposit count of the same read, the own payment KEM versions with
//! the `kemPkHash` each was read under, and the kept entries the caller hands (the box given). Every public check runs
//! first, each refusal `Argument` before any key: the bounds and lengths, a word `≥ q`, a position given twice, a record
//! past the delivery count, an entry of another length.
//!
//! ```text
//! version    taken only when this handle's root rebuilds the kemPkHash read for it (P-11); a per-version handle its own only
//! record     opened with each version taken (PQP-0081's anchor); a sealed k = 0, β > 1 or ρ word ≥ q does not open
//! rebuild    a = a_k of (version, k), p = C_7(a, ρ), label H_6(depositNo):
//!              a deposit's delivery (depositNo ≠ 2^64 − 1): the deposit record at depositNo, below the deposit count;
//!                hidden (source 1): C_11(p, β) = its commitment; public (source 2): p = its commitment, its leaf set;
//!                then, once its leaf index is set (and equal to the entry's, if the entry names one), the leaf below
//!              a change (depositNo = 2^64 − 1): leaves[leafIndex] below the leaf count, label the sealed depositNo,
//!                itself below the deposit count
//!            the leaf H_1(v, β, label, p) equal to the word there; a position past a count is no match, whatever word
//!            was handed for it; a word not given leaves the note out, unnamed
//! answer     per note: its key, position, v, β, k, the version that opened it, depositNo and, on a spend or full
//!            handle and a leaf in the tree, its nullifier (none on an incoming handle, in both modes); never ρ, seedLeg
//! box        each note this call accepted sealed on its own ([`super::kept`]); an entry handed is rebuilt by the same
//!            rule before it is shown or counted: a mismatch is named unmatched by its key and not used; a pending
//!            deposit's entry whose step 2 landed is returned sealed again with its leaf index, under the same key
//! ```
//!
//! **`poolImport`** (Task 18; PQP-0092 "Importing a replacement opening"): a payer's resend read as the scan reads a record, by
//! the same rebuild, with its own KEM version and no record beside it. The position is the chain's: a deposit's is its
//! record's leaf index, and a resend that names another leaf is refused. Where the scan drops, it refuses (`Argument`), and
//! returns no entry. Its entry is marked imported, under the delivery's own key; no entry is refused or dropped for room.
//!
//! **A token with openings** (`pqzOpening`; Task 15b's reads; PQP-0020, PQP-0092). Once its leaf is rebuilt, a received note is
//! held to its label's deposit record as this read gives it: a public deposit's (`source` 2) settles nothing more; a hidden one's
//! (`source` 1) takes the payee's check of the step-1 credit with `seedLeg` ([`super::sink`]), of the note's own amount where the
//! deposit itself was delivered. A record or a credit not given leaves the note out, unaccepted, and its deposit number is
//! answered in `needs`: a `CREATOR` pass is so read in two calls (A-2), its number told only after the leaf bound it. A deposit's own
//! delivery without its record has no anchor: it does not open, and is not named. An entry
//! handed is held to the same words at every use, whatever its line was when it was kept (R3-1, R4-1). A note of this UA's own
//! line (`k = 0`) has no payee to check for. PQZ ≠ Zether. UNAUDITED.
use super::delivery::{
    Note, PqzPoolDeliveryAt, POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_NO_DEPOSIT, POOL_SEALED_NOTE,
};
use super::derive::{nullifier, precommitment, q_of, step1_commitment, Branch, Elem, Line};
use super::kept::{
    entry_form, Entry, POOL_ENTRY_HEAD_UNKNOWN, POOL_ENTRY_IMPORTED, POOL_ENTRY_LEN,
    POOL_ENTRY_REOPENABLE,
};
use super::recover::POOL_RECOVER_BLOBS_MAX;
use super::request::PqzPoolToken;
use super::sink::{sinks, PqzPoolSinkWords, Sink};
use super::slot::Leased;
use super::tree::Trees;
use super::viewkey::POOL_VIEW_KNOWN_VERSIONS_MAX;
use super::wire::PqzPoolResend;
use super::withdraw::Hash;
use super::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
use crate::wallet::{aead_open, store_seal, Alg, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The most delivery records, leaf words, deposit records and kept entries one scan takes (each): the largest command
/// (100 records of 3,632 hex bytes beside 100 entries) fits `CMD_MAX`.
pub const POOL_SCAN_MAX: usize = 100;
/// The leaf index of a kept entry whose deposit is in the sink, and of every hidden deposit's delivery record (PQP-0009). Never a
/// deposit record's: that one's `status` tells.
pub(super) const PENDING: u32 = u32::MAX;

/// A deposit record's words a scan reads (`poolDeposits`), as the contract stores them: its `commitment`, its `leafIndex` (0, no
/// leaf, while `status` is 1), its `source` (1 hidden, 2 public) and its `status` (1 in the sink, 2 in the tree).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolDepositWords {
    pub commitment: Elem,
    pub leaf_index: u32,
    pub source: u8,
    pub status: u8,
}

impl PqzPoolDepositWords {
    /// Its leaf; `None` while it is in the sink. By `status` alone (PQP-0009).
    pub(super) fn leaf(&self) -> Option<u32> {
        (self.status == 2).then_some(self.leaf_index)
    }
}

/// `Argument` for a record below the deposit count that the contract never writes: another `source` or `status`, a public deposit
/// in the sink. One past the count is no record, whatever words were handed for it (X5-3).
pub(super) fn deposits_ok(deposits: &BTreeMap<u64, PqzPoolDepositWords>, count: u64) -> Result<()> {
    let known = |d: &PqzPoolDepositWords| matches!((d.source, d.status), (1, 1 | 2) | (2, 2));
    match deposits.range(..count).all(|(_, d)| known(d)) {
        true => Ok(()),
        false => Err(Error::Argument),
    }
}

/// A delivery record as `poolDeliveries` gives it: its leaf index, its `depositNo` and its delivery's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolDeliveryWords {
    pub leaf_index: u32,
    pub deposit_no: u64,
    pub kem_scheme: u8,
    pub kem_ct: Vec<u8>,
    pub sealed_note: Vec<u8>,
    pub creator_memo: Vec<u8>,
}

/// What a scan reads, by position, all of one read (module doc).
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolPages<'a> {
    pub token: &'a PqzPoolToken,
    /// `ragequitMode` is `CREATOR`: the nullifier's form
    pub creator: bool,
    /// The token carries openings (`pqzOpening`).
    pub opening: bool,
    /// The caller's statement that these reads met the decryption-read rule (ARCH-POS-0015); without it `Argument`.
    pub reads_agreed: bool,
    /// `poolNextIndex` and `poolDepositCount()`: without either, `Argument`.
    pub next_index: Option<u64>,
    pub deposit_count: Option<u64>,
    /// `poolDeliveryCount()` and the ordinal of `deliveries[0]`.
    pub delivery_count: u64,
    pub first_delivery: u64,
    pub deliveries: &'a [PqzPoolDeliveryWords],
    pub leaves: &'a [(u32, Elem)],
    pub deposits: &'a [(u64, PqzPoolDepositWords)],
    /// On a token with openings alone: the step-1 credits of the hidden deposits these notes and entries come from, by deposit
    /// number, at most [`POOL_RECOVER_BLOBS_MAX`].
    pub sinks: &'a [(u64, PqzPoolSinkWords<'a>)],
    /// The own payment KEM versions to open with, each with the `kemPkHash` the UA's record was read under.
    pub versions: &'a [(u64, [u8; 32])],
    /// The kept entries handed: those at the identities of these records.
    pub kept: &'a [&'a str],
}

/// A kept entry's key (P-4): a deposit's delivery by its deposit number, a withdraw's change by its leaf index.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqzPoolIdentity {
    Deposit(u64),
    Leaf(u32),
}

name_alone!(PqzPoolIdentity);

/// An accepted note's public outputs (never `ρ`, never `seedLeg`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolScanNote {
    pub identity: PqzPoolIdentity,
    /// Its leaf index; `None` while its deposit is still in the sink.
    pub position: Option<u32>,
    pub v: u64,
    pub beta: bool,
    pub k: u32,
    /// The payment KEM version of the key that opened it.
    pub kem_version: u64,
    /// The label's deposit number.
    pub deposit_no: u64,
    /// On a spend or full handle, for a leaf in the tree; never on an incoming handle.
    pub nullifier: Option<Elem>,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell what it was paid (Codex P3-6, P5-2).
impl core::fmt::Debug for PqzPoolScanNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolScanNote").finish_non_exhaustive()
    }
}

/// An entry this call sealed, named by its public key and mark.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolKept {
    pub identity: PqzPoolIdentity,
    pub mark: u8,
    pub entry: String,
}

/// A scan's answer: the notes, the entries made, and the keys of the handed entries that no longer rebuild.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PqzPoolScanned {
    pub notes: Vec<PqzPoolScanNote>,
    pub kept: Vec<PqzPoolKept>,
    pub unmatched: Vec<PqzPoolIdentity>,
    /// The deposits a note of these records or entries waits for (module doc): nothing accepted or kept of it until a call has the
    /// deposit record and, of a hidden deposit, the step-1 credit. Take those words from pages already held, never by a read this
    /// number chooses: a node asked for that one deposit learns which line pays this wallet (A-2).
    pub needs: Vec<u64>,
}

// An entry's key, an unmatched one's and a deposit a note waits for are this wallet's, as a note's are.
name_alone!(PqzPoolKept, PqzPoolScanned);

/// A recheck's outcome.
pub(super) enum Match {
    /// rebuilt at this leaf index (`None`: pending)
    At(Option<u32>),
    Unmatched,
    /// a word it needs was not given: not used, not named
    Absent,
    /// its leaf is the one there; its label's deposit record or step-1 credit was not given (a token with openings)
    Needs,
}

/// An opened delivery's outcome.
enum New {
    Note(PqzPoolScanNote, PqzPoolKept),
    /// its label's deposit, not given
    Needs(u64),
    No,
}

/// The words of one read, by position, after the public checks.
pub(super) struct Words {
    pub(super) opening: bool,
    pub(super) sinks: BTreeMap<u64, Sink>,
    pub(super) trees: Trees,
    pub(super) next_index: u64,
    pub(super) deposit_count: u64,
    pub(super) leaves: BTreeMap<u32, Elem>,
    pub(super) deposits: BTreeMap<u64, PqzPoolDepositWords>,
}

/// A map of `items` by position: `Argument` for a position given twice.
pub(super) fn by_position<K: Ord + Copy, V: Copy>(items: &[(K, V)]) -> Result<BTreeMap<K, V>> {
    let mut m = BTreeMap::new();
    for (k, v) in items {
        if m.insert(*k, *v).is_some() {
            return Err(Error::Argument);
        }
    }
    Ok(m)
}

/// Each record's fields of its scheme's lengths.
pub(super) fn records_ok(deliveries: &[PqzPoolDeliveryWords]) -> Result<()> {
    for r in deliveries {
        let one = (r.kem_ct.len(), r.sealed_note.len());
        let memo = r.creator_memo.is_empty() || r.creator_memo.len() == POOL_CREATOR_MEMO;
        let ok = match r.kem_scheme {
            0 => one == (0, 0) && r.creator_memo.is_empty(),
            1 => one == (POOL_KEM_CT, POOL_SEALED_NOTE) && memo,
            _ => false,
        };
        if !ok {
            return Err(Error::Argument);
        }
    }
    Ok(())
}

/// Every public check, no key used (module doc).
pub(super) fn checked(p: &PqzPoolPages<'_>) -> Result<Words> {
    let n = POOL_SCAN_MAX;
    if p.kept.len() > n || p.kept.iter().any(|s| s.len() != POOL_ENTRY_LEN) {
        return Err(Error::Argument);
    }
    if p.deliveries.len() > n
        || p.leaves.len() > 2 * n
        || p.deposits.len() > 2 * n
        || p.sinks.len() > POOL_RECOVER_BLOBS_MAX
        || p.versions.len() > POOL_VIEW_KNOWN_VERSIONS_MAX
        || !p.reads_agreed
    {
        return Err(Error::Argument);
    }
    let (Some(next_index), Some(deposit_count)) = (p.next_index, p.deposit_count) else {
        return Err(Error::Argument);
    };
    let end = p
        .first_delivery
        .checked_add(p.deliveries.len() as u64)
        .ok_or(Error::Argument)?;
    if end > p.delivery_count {
        return Err(Error::Argument);
    }
    records_ok(p.deliveries)?;
    let q = q_of(p.token.set);
    let words = p
        .leaves
        .iter()
        .map(|(_, e)| e)
        .chain(p.deposits.iter().map(|(_, d)| &d.commitment));
    if words.flat_map(|e| e.iter()).any(|w| *w >= q) {
        return Err(Error::Argument);
    }
    for s in p.kept {
        entry_form(s)?;
    }
    let t = p.token;
    let deposits = by_position(p.deposits)?;
    deposits_ok(&deposits, deposit_count)?;
    Ok(Words {
        opening: p.opening,
        sinks: sinks(p.opening, p.sinks)?,
        trees: Trees::new(t.set, t.matrix, &t.chain_uid, &t.token),
        next_index,
        deposit_count,
        leaves: by_position(p.leaves)?,
        deposits,
    })
}

impl Words {
    /// [`Words::placed`], then on a token with openings the line of a received note held to its label's deposit (module doc).
    pub(super) fn rebuild(
        &self,
        l: &Leased<'_>,
        t: &PqzPoolToken,
        h: &Hash,
        e: &Entry,
        id: PqzPoolIdentity,
    ) -> Result<Match> {
        let m = self.placed(l, h, e, id)?;
        if !matches!(m, Match::At(_)) || !self.opening || e.k == 0 {
            return Ok(m);
        }
        let credit = match self.deposits.get(&e.deposit_no).map(|d| d.source) {
            None => None,
            Some(2) => return Ok(m),
            Some(_) => self.sinks.get(&e.deposit_no),
        };
        let Some(credit) = credit else {
            return Ok(Match::Needs);
        };
        // a deposit's own note holds the credit's amount, a note further along its line another
        Ok(match credit.amount(t, &e.seed_leg)? {
            Some(v) if v == e.v || !e.by_deposit => m,
            _ => Match::Unmatched,
        })
    }

    /// The entry `e`, keyed by `id`, rebuilt against these words (module doc, "rebuild"); a head of unknown value, which no
    /// leaf is rebuilt from, by its deposit's record, or keyed by its leaf by the leaf word it holds.
    pub(super) fn placed(
        &self,
        l: &Leased<'_>,
        h: &Hash,
        e: &Entry,
        id: PqzPoolIdentity,
    ) -> Result<Match> {
        // the counts decide before any word is read (X5-3)
        if e.deposit_no >= self.deposit_count {
            return Ok(Match::Unmatched);
        }
        let Ok(no) = u32::try_from(e.deposit_no) else {
            return Ok(Match::Unmatched);
        };
        let unknown = e.mark == POOL_ENTRY_HEAD_UNKNOWN;
        let owner = || match e.owner() {
            Some(a) => Ok(*a),
            None => l.address(h.set, h.m, e.version, e.k),
        };
        let at = match id {
            PqzPoolIdentity::Leaf(i) => i,
            PqzPoolIdentity::Deposit(_) => {
                let Some(d) = self.deposits.get(&e.deposit_no) else {
                    return Ok(Match::Absent);
                };
                let p = Zeroizing::new(precommitment(h.set, h.m, &h.pi, &owner()?, &e.rho)?);
                // a leaf that matches under a deposit record that does not is no match (R2-1)
                let sink = match d.source {
                    1 => step1_commitment(h.set, h.m, &h.pi, &p, e.beta)? == d.commitment,
                    _ => *p == d.commitment,
                };
                let kept_at = e.leaf_index == PENDING || Some(e.leaf_index) == d.leaf();
                if !sink || !kept_at {
                    return Ok(Match::Unmatched);
                }
                let Some(i) = d.leaf() else {
                    return Ok(Match::At(None));
                };
                i
            }
        };
        if u64::from(at) >= self.next_index {
            return Ok(Match::Unmatched);
        }
        let Some(word) = self.leaves.get(&at) else {
            return Ok(Match::Absent);
        };
        let leaf = if unknown && e.by_deposit {
            *word
        } else if unknown {
            *e.word
        } else {
            h.leaf(e.v, e.beta, &self.trees.label(no), &owner()?, &e.rho)?
        };
        Ok(if leaf == *word {
            Match::At(Some(at))
        } else {
            Match::Unmatched
        })
    }
}

impl Leased<'_> {
    /// `poolScan` (module doc) after [`checked`]; with a `resend`, `poolImport`: that opening in the place of the records.
    fn scan_in(
        &self,
        p: &PqzPoolPages<'_>,
        w: &Words,
        resend: Option<&PqzPoolResend>,
    ) -> Result<PqzPoolScanned> {
        let t = p.token;
        self.of_chain(&t.chain_uid)?;
        let h = Hash::of(t)?;
        let incoming = matches!(self.held(), Branch::Ivk | Branch::IvkV(_));
        let nk = (!incoming && !p.creator)
            .then(|| self.el(h.set, &Line::Nk))
            .transpose()?;
        let nf = |e: &Entry, at: Option<u32>| -> Result<Option<Elem>> {
            match (incoming, at) {
                (false, Some(i)) => {
                    nullifier(h.set, h.m, &h.pi, i, &e.rho, nk.as_deref()).map(Some)
                }
                _ => Ok(None),
            }
        };
        let note = |e: &Entry, id, at, nullifier| PqzPoolScanNote {
            identity: id,
            position: at,
            v: e.v,
            beta: e.beta,
            k: e.k,
            kem_version: e.version,
            deposit_no: e.deposit_no,
            nullifier,
        };
        // an opened delivery's note and entry, once its leaf is rebuilt (an opened value is the payer's word)
        let accept = |n: Note, id: PqzPoolIdentity, leaf_index, version, mark| {
            let mut e = Entry {
                mark,
                by_deposit: matches!(id, PqzPoolIdentity::Deposit(_)),
                deposit_no: match id {
                    PqzPoolIdentity::Deposit(no) => no,
                    PqzPoolIdentity::Leaf(_) => n.deposit_no,
                },
                leaf_index,
                version,
                k: n.k,
                v: n.v,
                beta: n.beta,
                rho: n.rho,
                seed_leg: n.seed_leg,
                other: false,
                word: Zeroizing::new([0; 8]),
            };
            let at = match w.rebuild(self, t, &h, &e, id)? {
                Match::At(at) => at,
                Match::Needs => return Ok(New::Needs(e.deposit_no)),
                Match::Unmatched | Match::Absent => return Ok(New::No),
            };
            e.leaf_index = at.unwrap_or(PENDING);
            // a public deposit's line has no step-1 seed: the payer's bytes there would stop the note's own pass
            if w.deposits.get(&e.deposit_no).is_some_and(|d| d.source == 2) {
                e.seed_leg = Zeroizing::new([0; 32]);
            }
            let kept = PqzPoolKept {
                identity: id,
                mark,
                entry: self.entry_seal(t, &e)?,
            };
            Ok::<_, Error>(New::Note(note(&e, id, at, nf(&e, at)?), kept))
        };
        let mut out = PqzPoolScanned::default();
        let (mut held, mut needs) = (BTreeMap::new(), BTreeSet::new());
        // the box given: each entry rebuilt before it is shown or counted
        for s in p.kept {
            let e = self.entry_open(t, s)?;
            let id = identity(&e);
            match w.rebuild(self, t, &h, &e, id)? {
                // a recovery's head of another owner's note or of unknown value is no note of this answer
                Match::At(_) if e.other || e.mark == POOL_ENTRY_HEAD_UNKNOWN => {}
                Match::At(at) => {
                    if held.insert(id, ()).is_none() {
                        out.notes.push(note(&e, id, at, nf(&e, at)?));
                        // a pending deposit's entry whose step 2 landed: sealed again with its leaf index, its key unchanged
                        if let (true, Some(i)) = (e.leaf_index == PENDING, at) {
                            let e = Entry { leaf_index: i, ..e };
                            let entry = self.entry_seal(t, &e)?;
                            out.kept.push(PqzPoolKept {
                                identity: id,
                                mark: e.mark,
                                entry,
                            });
                        }
                    }
                }
                Match::Unmatched => out.unmatched.push(id),
                Match::Needs => {
                    needs.insert(e.deposit_no);
                }
                Match::Absent => {}
            }
        }
        if let Some(r) = resend {
            let id = identity_of(r.deposit_no, r.leaf_index);
            let at = r.at(
                w.deposits.get(&r.deposit_no).map(|d| d.commitment),
                w.leaves.get(&r.leaf_index).copied(),
            );
            let n = self.open_note(&at)?;
            match accept(n, id, r.leaf_index, r.kem_version, POOL_ENTRY_IMPORTED)? {
                New::No => return Err(Error::Argument),
                New::Needs(no) => {
                    needs.insert(no);
                }
                // held already: its entry handed is the one kept
                New::Note(..) if held.contains_key(&id) => {}
                New::Note(note, kept) => {
                    out.notes.push(note);
                    out.kept.push(kept);
                }
            }
            out.needs.extend(needs);
            return Ok(out);
        }
        // a locked handle answers `KeyRevoked` before the records, never "no note" (as Zether's scan, its review A-3)
        self.with(|_| Ok(()))?;
        // the versions this handle's root rebuilds (P-11); `Argument`: a version it does not hold
        let mut versions = vec![];
        for (v, hash) in p.versions {
            match self.payment_kem_pk(*v) {
                Ok(pk) if crate::keccak256(&pk) == *hash => versions.push(*v),
                Ok(_) | Err(Error::Argument) => {}
                Err(e) => return Err(e),
            }
        }
        for r in p.deliveries.iter().filter(|r| r.kem_scheme == 1) {
            let id = identity_of(r.deposit_no, r.leaf_index);
            if held.contains_key(&id) {
                continue;
            }
            for &version in &versions {
                let at = PqzPoolDeliveryAt {
                    chain_uid: t.chain_uid,
                    token: t.token,
                    deposit_no: r.deposit_no,
                    kem_version: version,
                    kem_ct: r.kem_ct.clone(),
                    sealed_note: r.sealed_note.clone(),
                    commitment: w.deposits.get(&r.deposit_no).map(|d| d.commitment),
                    leaf: w.leaves.get(&r.leaf_index).copied(),
                };
                // not this version's (or a sealed k = 0, β > 1, ρ ≥ q): the next. What the contents decide is `Argument` alone
                let n = match self.open_note(&at) {
                    Ok(n) => n,
                    Err(Error::Argument) => continue,
                    Err(e) => return Err(e),
                };
                let leaf_index = match id {
                    PqzPoolIdentity::Deposit(no) => {
                        let d = w.deposits.get(&no);
                        d.and_then(PqzPoolDepositWords::leaf).unwrap_or(PENDING)
                    }
                    PqzPoolIdentity::Leaf(i) => i,
                };
                match accept(n, id, leaf_index, version, POOL_ENTRY_REOPENABLE)? {
                    New::No => {}
                    New::Needs(no) => {
                        needs.insert(no);
                    }
                    New::Note(note, kept) => {
                        held.insert(id, ());
                        out.notes.push(note);
                        out.kept.push(kept);
                    }
                }
                break;
            }
        }
        out.needs.extend(needs);
        Ok(out)
    }
}

/// A delivery's key (P-4): by its deposit number, a change's by its leaf index.
fn identity_of(deposit_no: u64, leaf_index: u32) -> PqzPoolIdentity {
    if deposit_no == POOL_NO_DEPOSIT {
        PqzPoolIdentity::Leaf(leaf_index)
    } else {
        PqzPoolIdentity::Deposit(deposit_no)
    }
}

/// An entry's key, read inside its seal.
pub(super) fn identity(e: &Entry) -> PqzPoolIdentity {
    if e.by_deposit {
        PqzPoolIdentity::Deposit(e.deposit_no)
    } else {
        PqzPoolIdentity::Leaf(e.leaf_index)
    }
}

/// A record's scope (A-4): the UA, or one pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolRecordScope {
    Ua,
    Pool {
        chain_uid: [u8; 32],
        token: [u8; 20],
    },
}

/// The most plaintext bytes one record holds. The largest is a taxed payment's: the keys of its four parties as hex, twice while a
/// change waits for the person, 262,144 bytes of it at n2048, 294,912 at n2304, 327,680 at n2560 and 360,448 at n2816.
pub const POOL_RECORD_MAX: usize = 1 << 20;
const RECORD_FORM_MAX: usize = store_seal::form_len(POOL_RECORD_MAX);
/// The record type of the index of the caller's store: no record call seals or opens one.
pub const POOL_INDEX_RECORD: u8 = 255;
const STORE_NAME: &[u8] = b"SCAAS-PQZ-POOL-STORE-NAME-V1";

/// A record's associated data (A-4): `"pqz-pool-record" ‖ u8(type) ‖ u8(0)` for the UA's scope, `‖ u8(1) ‖ chainUid ‖ token`
/// for a pool's. A kept entry's is `"pqz-pool-box" ‖ …`: the two never cross.
fn record_aad(kind: u8, scope: &PqzPoolRecordScope) -> Vec<u8> {
    let mut a = [&b"pqz-pool-record"[..], &[kind]].concat();
    match scope {
        PqzPoolRecordScope::Ua => a.push(0),
        PqzPoolRecordScope::Pool { chain_uid, token } => {
            a.push(1);
            a.extend_from_slice(chain_uid);
            a.extend_from_slice(token);
        }
    }
    a
}

impl Leased<'_> {
    /// The box key for a record of `scope`: a pool's on another chain than an imported handle's is `Argument`, no key used.
    fn record_key(&self, scope: &PqzPoolRecordScope) -> Result<Zeroizing<[u8; 32]>> {
        if let PqzPoolRecordScope::Pool { chain_uid, .. } = scope {
            self.of_chain(chain_uid)?;
        }
        self.box_key(self.held())
    }

    fn record_seal(&self, kind: u8, scope: &PqzPoolRecordScope, plain: &[u8]) -> Result<String> {
        let iv = store_seal::fresh_iv()?;
        store_seal::seal_form(
            &*self.record_key(scope)?,
            &record_aad(kind, scope),
            plain,
            &iv,
        )
    }

    fn record_open(
        &self,
        kind: u8,
        scope: &PqzPoolRecordScope,
        iv: &[u8; 12],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let p = aead_open(
            Alg::Aes256Gcm,
            &*self.record_key(scope)?,
            iv,
            &record_aad(kind, scope),
            ct,
        )
        .map_err(one_refusal)?;
        Ok(Zeroizing::new(p.to_vec()))
    }
}

macro_rules! reader {
    ($($t:ty),*) => {$(
        impl $t {
            /// `poolScan` (module doc): every public check first, `Argument` before any key; `KeyRevoked` once the wallet was
            /// locked. Nothing is written: the caller keeps the entries returned. **Unverified until rebuilt** holds for nothing it
            /// answers (each note's leaf, or a pending deposit's commitment, was rebuilt here from the opened fields and this
            /// handle's address) but a pending deposit's `v` on a token without openings: the commitment does not hold it, so it is
            /// the payer's word until its leaf is in the tree.
            pub fn pool_scan(&self, p: &PqzPoolPages<'_>) -> Result<PqzPoolScanned> {
                let w = checked(p)?;
                self.0.leased(|l| l.scan_in(p, &w, None))
            }

            /// `poolImport` (module doc) of the payer's replacement opening `r` over the words at its position: what
            /// [`Self::pool_scan`] answers for that one note, its entry marked imported, or on a token with
            /// openings the deposit it `needs`. `p.deliveries` is empty and `p.versions` not read; `p.kept` is the entry held at the resend's key, if any: rebuilt, it stays the one kept. `Argument`
            /// before any key for a resend of another pool or a delivery record beside it, then for one that does not open under
            /// its version (a sealed `k = 0` among them) or whose note is not the one at its position.
            pub fn pool_import(
                &self,
                r: &PqzPoolResend,
                p: &PqzPoolPages<'_>,
            ) -> Result<PqzPoolScanned> {
                let w = checked(p)?;
                if (r.chain_uid, r.token) != (p.token.chain_uid, p.token.token)
                    || !p.deliveries.is_empty()
                {
                    return Err(Error::Argument);
                }
                self.0.leased(|l| l.scan_in(p, &w, Some(r)))
            }

            /// The SDK's own record `plain` of type `kind` and scope `scope`, sealed under this handle's box key (A-4).
            /// `Argument` past [`POOL_RECORD_MAX`], for [`POOL_INDEX_RECORD`] and for a pool of another chain than an imported handle's.
            pub fn pool_record_seal(
                &self,
                kind: u8,
                scope: &PqzPoolRecordScope,
                plain: &[u8],
            ) -> Result<String> {
                if plain.len() > POOL_RECORD_MAX || kind == POOL_INDEX_RECORD {
                    return Err(Error::Argument);
                }
                self.0.leased(|l| l.record_seal(kind, scope, plain))
            }

            /// The plaintext of a record this handle sealed with this type and scope: one refusal (`Argument`) for any
            /// other (another UA, tier, type or scope, a kept entry, one byte changed).
            pub fn pool_record_open(
                &self,
                kind: u8,
                scope: &PqzPoolRecordScope,
                s: &str,
            ) -> Result<Zeroizing<Vec<u8>>> {
                if kind == POOL_INDEX_RECORD {
                    return Err(Error::Argument);
                }
                let (iv, ct) = store_seal::read_form(s, RECORD_FORM_MAX)?;
                self.0.leased(|l| l.record_open(kind, scope, &iv, &ct))
            }
        }
    )*};
}
reader!(PqzPoolSpend, PqzPoolFull, PqzPoolIncoming);

/// The index of the caller's store, as the Zether pool's ([`store_seal`]): this handle's own keys and labels.
impl PqzPoolSpend {
    /// The index of the caller's store (which item holds which record) in the record form, under its own type; `Argument` for
    /// one longer than 11 MiB.
    pub fn pool_index_seal(&self, scope: &PqzPoolRecordScope, plain: &[u8]) -> Result<String> {
        let aad = record_aad(POOL_INDEX_RECORD, scope);
        self.0
            .leased(|l| store_seal::seal_index(&*l.record_key(scope)?, &aad, plain))
    }

    /// The plaintext of an index [`Self::pool_index_seal`] sealed: one refusal (`Argument`) for any other (another wallet, UA
    /// or scope, a record, one byte changed).
    pub fn pool_index_open(
        &self,
        scope: &PqzPoolRecordScope,
        s: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = record_aad(POOL_INDEX_RECORD, scope);
        self.0
            .leased(|l| store_seal::open_index(&*l.record_key(scope)?, &aad, s))
            .map_err(one_refusal)
    }

    /// The name of the item of the caller's store that is found without an index, for the caller's `of`.
    pub fn pool_store_name(&self, scope: &PqzPoolRecordScope, of: &[u8]) -> Result<[u8; 16]> {
        let (chain_uid, token) = match scope {
            PqzPoolRecordScope::Ua => ([0; 32], [0; 20]),
            PqzPoolRecordScope::Pool { chain_uid, token } => (*chain_uid, *token),
        };
        self.0.leased(|l| {
            l.with(|s| {
                // a spend slot's first 32 bytes are its `poolSeed`
                let seed = s.first_chunk::<32>().ok_or(Error::Argument)?;
                store_seal::store_name(seed, STORE_NAME, &chain_uid, &token, of)
            })
        })
    }
}

/// An open's one refusal; a revoked key keeps its name.
fn one_refusal(e: Error) -> Error {
    match e {
        Error::KeyRevoked => e,
        _ => Error::Argument,
    }
}
