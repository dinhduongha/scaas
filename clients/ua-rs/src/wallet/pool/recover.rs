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
//! `k`, the matched nullifiers and recovered `w`; never `ρ`, `ρ′`, `nsec`, an owner or a pad. A line followed past its
//! first spend returns its head as a kept entry (mark head), named by its root's and its own position. The received hidden
//! credits (ZAP-0053 (3)): each kind-3 spend's credit record to the UA's key, read from its storage words by
//! zether-prover `state`'s `poolCredit` (prepared before any key, as the transfers), `w` by the Zether key, else the `w` of
//! the own line's spend that made it, else `unknown` (ARCH-POS-0013: no credit bytes from the caller). UNAUDITED.
use super::delivery::{memo_open, Note};
use super::kept::{
    Entry, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN, POOL_MARK_IMPORTED, POOL_MARK_OUTGOING,
    POOL_MARK_REOPENABLE,
};
use super::scan::{pages_ok, run_bounds, sealed, word_at, DeliveryRecord, PoolPages, Reader};
use super::{h2, memo_key, rho_change_of, rho_of, Word, ZetherPoolSpend};
use crate::facade::zether::ZetherKey;
use crate::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
use crate::facade::zether_pool::wire::{KEM_CT, SEALED_NOTE};
use crate::wallet::{Error, Result};
use ::zether_pool::poseidon::tag;
use ark_ff::{BigInteger, PrimeField};
use rand_core::OsRng;
use serde_json::Value;
use zeroize::Zeroizing;
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::pool::{h_pool_bytes, label, DepositSource};
use zether_prover::state;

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
#[derive(Clone, Copy, Debug)]
pub struct RecoverInput<'a> {
    pub creator: bool,
    pub group: bool,
    pub pages: PoolPages<'a>,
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
    /// its `Y_rcpt` the UA's `Y`: `R_w` is rebuilt from the slots of `poolCredits[nf]`, never taken as bytes.
    pub credits: &'a [Value],
    pub zether_y: Option<&'a [u8]>,
    pub versions: &'a [u64],
    pub entries: &'a [String],
}

/// A pool amount: known, `unknown` (the handle lacks it), `above bound` (a discrete log above the device's bound), or
/// `unverified` (a `wMemo` amount on a line of unknown value). `Debug` prints the variant, never the amount, so no answer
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
    Received { kem_version: u64 },
    Outgoing,
    Unattributed,
    Undetermined,
}

/// Where a line stops in the pages given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// returned as it was. Neither `NotFollowed` nor a fault.
    Waiting(u64),
}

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredSpend {
    pub nf: Word,
    pub kind: u8,
    pub change_index: u64,
    pub w: PoolAmount,
    pub fee: u64,
}

/// A line: its root's position and public outputs, the spends followed, where it stops and the live note's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredLine {
    pub root: u64,
    pub label: Word,
    pub v: PoolAmount,
    pub passed: bool,
    pub k: u32,
    pub outcome: LineRoot,
    pub spends: Vec<RecoveredSpend>,
    pub end: LineEnd,
    pub live_v: PoolAmount,
}

/// A kept entry the run returns, named by public fields: its line's root, its own position and its mark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptEntry {
    pub root: u64,
    pub position: u64,
    pub mark: u8,
    pub entry: String,
}

/// A received hidden credit (ZAP-0053 (3)): the spend's nullifier and its amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedCredit {
    pub nf: Word,
    pub w: PoolAmount,
}

/// What a run returns: the lines, the box returned, the positions of the entries found stale and the credits received.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverOut {
    pub lines: Vec<RecoveredLine>,
    pub kept: Vec<KeptEntry>,
    pub stale: Vec<u64>,
    pub credits: Vec<ReceivedCredit>,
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
        Err(_) => PoolAmount::Unknown,
    })
}

/// A head handed in the box, rechecked: `live` (its word given and equal), `used` once a line went on from it.
pub(super) struct Head<'a> {
    e: &'a Entry,
    s: &'a String,
    live: bool,
    used: bool,
}

impl Head<'_> {
    /// The position of its line's root: a head of unknown value holds it; a known head's is its label's record's.
    fn root(&self, input: &RecoverInput<'_>) -> u64 {
        if self.e.mark == POOL_MARK_HEAD_UNKNOWN {
            return self.e.note.v;
        }
        input
            .deposits
            .iter()
            .find(|d| d.label == self.e.note.label)
            .map_or(self.e.position, |d| d.leaf_index)
    }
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
}

/// The recovery of a handle that holds `fvkSeed`: the spend handle and a full view handle (ZAP-0087). Generic so that
/// both run one computation; a full handle is never given the Zether key, so an own hidden deposit's `v` is `unknown`
/// there and its rebuild never runs.
pub(super) trait Recover: Reader {
    /// The wallet's own UA.
    fn holder(&self) -> Word;
    /// `fvkSeed`.
    fn fvk_seed(&self) -> Result<Zeroizing<Vec<u8>>>;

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
        if input.deposits.len() > RUN_MAX_PAGES * PAGE_MAX
            || input.spends.len() > RUN_MAX_PAGES * PAGE_MAX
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
        // the credits likewise, each of a kind-3 spend record given
        let credits = match (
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
                    .map(|w| state::prepare("poolCredit", w, &y).map_err(|_| Error::Argument))
                    .collect::<Result<Vec<_>>>()?
            }
        };
        for p in &credits {
            let nf = p.credit().ok_or(Error::Argument)?.nf;
            if !input
                .spends
                .iter()
                .any(|s| s.nf == nf && unpack(&s.record).0 == 3)
            {
                return Err(Error::Argument);
            }
        }
        let outgoing = self.open_entries(input.entries)?;
        let mut out = RecoverOut::default();
        // the box handed: roots and outgoing entries returned as handed (never replaced); each head rechecked against
        // the pages' word at its position (R3-2, R4-4, R5-3): at or above the leaf count, or another word there, it is
        // stale (dropped, its line again from its root); its word not given, it is returned as it was, not advanced
        let mut heads = Vec::new();
        for (e, s) in outgoing.iter().zip(input.entries) {
            if e.mark != POOL_MARK_HEAD && e.mark != POOL_MARK_HEAD_UNKNOWN {
                out.kept.push(KeptEntry {
                    root: e.position,
                    position: e.position,
                    mark: e.mark,
                    entry: s.clone(),
                });
                continue;
            }
            if e.position >= input.pages.next_index {
                out.stale.push(e.position);
                continue;
            }
            let live = match word_at(&input.pages, e.position) {
                None => false,
                Some(w) if e.mark == POOL_MARK_HEAD && e.note.leaf(&e.owner)? == *w => true,
                Some(w) if e.mark == POOL_MARK_HEAD_UNKNOWN && e.note.label == *w => true,
                Some(_) => {
                    out.stale.push(e.position);
                    continue;
                }
            };
            heads.push(Head {
                e,
                s,
                live,
                used: false,
            });
        }
        let a0 = Reader::owner(self, 0, 0)?;
        let (c, t) = Reader::pool(self);
        let fvk = self.fvk_seed()?;
        crate::wallet::store::copied();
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
            if out.lines.iter().any(|l| l.root == d.leaf_index) {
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
                    root: d.leaf_index,
                    label: note.label,
                    v,
                    passed: note.passed,
                    k: note.k,
                    outcome: LineRoot::Received {
                        kem_version: version,
                    },
                    spends: Vec::new(),
                    end: LineEnd::Untraversed,
                    live_v: v,
                };
                let start = At {
                    note,
                    owner,
                    at: d.leaf_index,
                    ours: true,
                    known: true,
                };
                self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
                out.lines.push(l);
            }
        }
        // the roots the box holds (a reopenable or imported opening), each where no line starts at its position
        for e in &outgoing {
            if (e.mark != POOL_MARK_REOPENABLE && e.mark != POOL_MARK_IMPORTED)
                || out.lines.iter().any(|l| l.root == e.position)
                || word_at(&input.pages, e.position) != Some(&e.note.leaf(&e.owner)?)
            {
                continue;
            }
            let v = PoolAmount::Value(e.note.v);
            let mut l = RecoveredLine {
                root: e.position,
                label: e.note.label,
                v,
                passed: e.note.passed,
                k: e.note.k,
                outcome: LineRoot::Received {
                    kem_version: self.version_of(&e.owner, e.note.k, input.versions)?,
                },
                spends: Vec::new(),
                end: LineEnd::Untraversed,
                live_v: v,
            };
            let start = At {
                note: copy(&e.note),
                owner: e.owner,
                at: e.position,
                ours: true,
                known: true,
            };
            self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
            out.lines.push(l);
        }
        for (src, nonce, salt, v) in own {
            let lb = label(&c, &t, &self.holder(), src, nonce);
            let Some(r) = input.deposits.iter().find(|d| d.label == lb) else {
                continue;
            };
            if out.lines.iter().any(|l| l.root == r.leaf_index) {
                continue;
            }
            let Some(word) = word_at(&input.pages, r.leaf_index) else {
                continue;
            };
            let rho = |owner: &Word| rho_of(&fvk, &c, &t, src as u8, nonce, &salt, owner);
            let line = |v: PoolAmount, passed: bool, outcome: LineRoot| RecoveredLine {
                root: r.leaf_index,
                label: lb,
                v,
                passed,
                k: 0,
                outcome,
                spends: Vec::new(),
                end: LineEnd::Untraversed,
                live_v: v,
            };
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
                    self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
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
                let nf = Reader::nullifier(self, &start.note, r.leaf_index, input.creator)?;
                let mut l = line(v, false, LineRoot::Undetermined);
                let headed = heads
                    .iter()
                    .any(|h| h.e.mark == POOL_MARK_HEAD_UNKNOWN && h.e.note.v == r.leaf_index);
                if headed || input.spends.iter().any(|s| Some(s.nf) == nf) {
                    l.outcome = LineRoot::Own;
                    self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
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
                self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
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
                    self.follow(input, &fvk, start, &mut l, &mut out, &mut heads)?;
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
            out.credits.push(ReceivedCredit { nf, w });
        }
        // the heads no line reached this run: returned as handed
        for h in heads.iter().filter(|h| !h.used) {
            out.kept.push(KeptEntry {
                root: h.root(input),
                position: h.e.position,
                mark: h.e.mark,
                entry: h.s.clone(),
            });
        }
        Ok(out)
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
    /// ([`Self::change`]). Past its first spend the live note's head is kept (a head, or a head of unknown value).
    fn follow(
        &self,
        input: &RecoverInput<'_>,
        fvk: &[u8],
        mut n: At,
        line: &mut RecoveredLine,
        out: &mut RecoverOut,
        heads: &mut [Head<'_>],
    ) -> Result<()> {
        let creator = input.creator;
        // a head handed for this line (a known one by its label, one of unknown value by its root's position): the
        // run goes on from it, never replays the line's past
        let mut handed = None;
        if let Some(h) = heads.iter_mut().find(|h| {
            !h.used
                && if h.e.mark == POOL_MARK_HEAD {
                    h.e.note.label == line.label
                } else {
                    h.e.note.v == line.root
                }
        }) {
            h.used = true;
            let known = h.e.mark == POOL_MARK_HEAD;
            if !h.live {
                line.end = LineEnd::Live(h.e.position);
                out.kept.push(KeptEntry {
                    root: line.root,
                    position: h.e.position,
                    mark: h.e.mark,
                    entry: h.s.clone(),
                });
                return Ok(());
            }
            n = At {
                note: Note {
                    v: if known { h.e.note.v } else { 0 },
                    label: line.label,
                    rho: h.e.note.rho.clone(),
                    passed: h.e.note.passed,
                    k: h.e.note.k,
                },
                owner: h.e.owner,
                at: h.e.position,
                ours: self
                    .version_of(&h.e.owner, h.e.note.k, input.versions)
                    .is_ok(),
                known,
            };
            handed = Some((h.s, h.e.mark));
        }
        let nk = Reader::nk(self)?.ok_or(Error::Argument)?;
        // review A-1: one turn per spend record at most (each turn consumes a record whose change lies above the spent
        // note); a run past that is a lie of the records
        for _ in 0..=input.spends.len() {
            let nf = Reader::nullifier(self, &n.note, n.at, creator)?.ok_or(Error::Argument)?;
            let Some(s) = input.spends.iter().find(|s| s.nf == nf) else {
                line.end = LineEnd::Live(n.at);
                return self.stop(line, out, handed, &n, input);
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
                });
                line.end = LineEnd::Ragequit;
                return Ok(());
            }
            if kind != 1 && kind != 3 {
                return Err(Error::Argument);
            }
            // review A-1 (ZAP-0053 (2)): the contract appends the change after the spent leaf; a record naming a change
            // at or below the spent index is a node's lie, and on a line followed by its nullifiers alone it would loop
            if ci <= n.at {
                return Err(Error::Argument);
            }
            // the change's leaf word not given: deferred, the spend not followed (R7-3, R8-3)
            let Some(cl) = word_at(&input.pages, ci) else {
                line.end = LineEnd::Waiting(ci);
                return self.stop(line, out, handed, &n, input);
            };
            let nsec = Zeroizing::new(if creator { *n.note.rho } else { *nk });
            let w = if kind == 3 {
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
            match self.change(input, fvk, &n, &nf, ci, cl, v2)? {
                Next::Go(x) => {
                    line.spends.push(spend);
                    n = x;
                }
                Next::NotFollowed => {
                    line.spends.push(spend);
                    line.end = LineEnd::NotFollowed;
                    return Ok(());
                }
                Next::Wait => {
                    line.end = LineEnd::Waiting(ci);
                    return self.stop(line, out, handed, &n, input);
                }
            }
        }
        Err(Error::Argument)
    }

    /// A line stops at `n` (live, or waiting): its head kept, the entry handed as it was when the run did not move past
    /// it, else a new head (of unknown value when `v` is not known).
    fn stop(
        &self,
        line: &mut RecoveredLine,
        out: &mut RecoverOut,
        handed: Option<(&String, u8)>,
        n: &At,
        input: &RecoverInput<'_>,
    ) -> Result<()> {
        if n.known {
            line.live_v = PoolAmount::Value(n.note.v);
        }
        if line.spends.is_empty() {
            if let Some((s, mark)) = handed {
                out.kept.push(KeptEntry {
                    root: line.root,
                    position: n.at,
                    mark,
                    entry: s.clone(),
                });
            }
        } else {
            let entry = if n.known {
                self.keep(POOL_MARK_HEAD, n.at, &n.note, &n.owner)?
            } else {
                self.keep_unknown(line.root, n, input)?
            };
            out.kept.push(KeptEntry {
                root: line.root,
                position: n.at,
                mark: if n.known {
                    POOL_MARK_HEAD
                } else {
                    POOL_MARK_HEAD_UNKNOWN
                },
                entry,
            });
        }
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
        let word = *word_at(&input.pages, n.at).ok_or(Error::Argument)?;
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
