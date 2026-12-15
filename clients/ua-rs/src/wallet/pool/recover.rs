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
//! first spend returns its head as a kept entry (mark head), named by its root's and its own position. UNAUDITED.
use super::delivery::{memo_open, Note};
use super::kept::{
    Entry, Pocket, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN, POOL_MARK_IMPORTED, POOL_MARK_OUTGOING,
    POOL_MARK_REOPENABLE,
};
use super::scan::{pages_ok, sealed, word_at, PoolPages, Reader};
use super::{h2, memo_key, rho_change_of, rho_of, Word, ZetherPoolSpend};
use crate::facade::zether::ZetherKey;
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
/// `blob` / `memoWords`, `modes`, `entryAuditorEpoch`, `auditorKeyWords`, the device's `tableBits` / `boundBits`):
/// `R` and the memo are rebuilt from the slots of the named entry, never taken as bytes (ARCH-POS-0013). Only a
/// transfer whose one receiver key is the token's `H_pool` is a pool deposit. `zether_y`: the UA's public Zether key
/// `Y`, which parses those words when no Zether key is given (a full handle, or a spend handle without the key).
#[derive(Clone, Copy, Debug)]
pub struct RecoverInput<'a> {
    pub creator: bool,
    pub group: bool,
    pub pages: PoolPages<'a>,
    pub deposits: &'a [PoolDepositRecord],
    pub spends: &'a [PoolSpendRecord],
    pub public_nonces: u64,
    pub transfers: &'a [Value],
    pub zether_y: Option<&'a [u8]>,
    pub versions: &'a [u64],
    pub entries: &'a [String],
}

/// A pool amount: known, `unknown` (the handle lacks it), `above bound` (a discrete log above the device's bound), or
/// `unverified` (a `wMemo` amount on a line of unknown value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolAmount {
    Value(u64),
    Unknown,
    AboveBound,
    Unverified(u64),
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

/// What a run returns: the lines, the box returned and the positions of the entries found stale.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverOut {
    pub lines: Vec<RecoveredLine>,
    pub kept: Vec<KeptEntry>,
    pub stale: Vec<u64>,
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
/// record the key does not rebuild is `unknown` (not this key's).
fn hidden_value(k: &ZetherKey, p: &state::Prepared) -> Result<PoolAmount> {
    let r = k.with_key(|pk| Ok(state::run(p, pk, &mut OsRng)))?;
    Ok(match r {
        Ok(v) => v
            .pointer("/legs/0/amount")
            .and_then(|a| a.as_str())
            .and_then(|a| a.parse().ok())
            .map_or(PoolAmount::Unknown, PoolAmount::Value),
        Err(e) if e == zether_prover::ZError::DecryptBound.to_string() => PoolAmount::AboveBound,
        Err(_) => PoolAmount::Unknown,
    })
}

/// A head handed in the box, rechecked: `live` (its word given and equal), `used` once a line went on from it.
struct Head<'a> {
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
struct At {
    note: Note,
    owner: Word,
    at: u64,
    ours: bool,
    /// `note.v` is the note's value (else `unknown` or `above bound`, `note.v` 0: no leaf is rebuilt from it).
    known: bool,
}

impl ZetherPoolSpend {
    /// `poolRecover` on the spend handle (module doc). `hidden`: the UA's Zether key that reads its hidden deposits'
    /// `v` (`None`: each such `v` `unknown`, its deposit `Undetermined` under `LINEAGE`). `Argument` (before any key):
    /// pages past their bound or the leaf count, a word `≥ r`, the kept entries' bounds, a Zether key of another UA,
    /// transfer words that zether-prover's `state::prepare` refuses or of another UA, transfers with no `Y` to parse them.
    pub fn pool_recover(
        &self,
        input: &RecoverInput<'_>,
        hidden: Option<&ZetherKey>,
    ) -> Result<RecoverOut> {
        pages_ok(&input.pages)?;
        if hidden.is_some_and(|k| k.ua() != self.ua) {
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
        let a0 = self.address(0, 0)?;
        let (c, t) = (self.chain_uid, self.token);
        let fvk = self.with_seed(|ps| self.fvk(ps))?;
        // (1) the own deposits: public by nonce, hidden by the own transfers to the sink
        let mut own: Vec<(DepositSource, u64, [u8; 16], PoolAmount)> = (0..input.public_nonces)
            .filter_map(|n| {
                let r = input
                    .deposits
                    .iter()
                    .find(|d| d.label == label(&c, &t, &self.ua, DepositSource::Public, n))?;
                let v = u64::from_be_bytes(r.reference[..8].try_into().ok()?);
                let salt = r.reference[8..24].try_into().ok()?;
                Some((DepositSource::Public, n, salt, PoolAmount::Value(v)))
            })
            .collect();
        let sink = h_pool_bytes(&c, &t);
        for p in &prepared {
            let e = p.entry().ok_or(Error::Argument)?;
            if e.from != self.ua {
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
                Some(k) => hidden_value(k, p)?,
                None => PoolAmount::Unknown,
            };
            own.push((DepositSource::Hidden, e.send_counter, salt, v));
        }
        // (3) the received notes first: each delivery record opened with the own versions (a group UA's deposit on
        // this seed's request is received, not unattributed)
        for d in input.pages.deliveries {
            if out.lines.iter().any(|l| l.root == d.leaf_index) {
                continue;
            }
            let (Some((ct, sn)), Some(word)) =
                (sealed(d.code), word_at(&input.pages, d.leaf_index))
            else {
                continue;
            };
            for &version in input.versions {
                let Ok((note, owner)) = Reader::open_raw(self, version, word, ct, sn) else {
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
                break;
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
            let lb = label(&c, &t, &self.ua, src, nonce);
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
                // no rebuild ran: nothing is inferred from it (R3-3); own once its nullifier is spent (D-5), then followed
                // as a line of unknown value (R4-4)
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
        sealed(d.code)?;
        let memo = d.code.get(2 + KEM_CT + SEALED_NOTE..)?;
        let key = memo_key(fvk, &self.chain_uid, &self.token, leaf).ok()?;
        memo_open(&key, &self.chain_uid, &self.token, leaf, memo).ok()
    }

    /// Follows a line from `n` through the spend records (ZAP-0053 (2)): the nullifier under `nk` (`LINEAGE`) or the
    /// line's `ρ` (`CREATOR`); a zero change is a note like any other. A known value's change is rebuilt against the
    /// pages' word at its index; a line of unknown value (R4-4) goes on by its nullifiers without a rebuild, its `wMemo`
    /// amounts `unverified`, and under `CREATOR` the change's owner and flag from the delivery record at its index
    /// (a memo that opens: a transfer; no record in the run: own change; a memo that does not open: not followed). Past
    /// its first spend the live note's head is kept (a head, or a head of unknown value).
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
        let (c, t) = (self.chain_uid, self.token);
        loop {
            let nf = Reader::nullifier(self, &n.note, n.at, creator)?.ok_or(Error::Argument)?;
            let Some(s) = input.spends.iter().find(|s| s.nf == nf) else {
                line.end = LineEnd::Live(n.at);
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
                        self.keep_unknown(line.root, &n, input)?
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
                return Ok(());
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
            let Some(cl) = word_at(&input.pages, ci) else {
                line.end = LineEnd::Live(n.at);
                return Ok(());
            };
            let nsec = if creator { *n.note.rho } else { nk };
            let w = if kind == 3 {
                w_of_memo(&s.w_memo, &nsec, cl)?
            } else {
                Some(w)
            };
            let v2 = w.and_then(|w| n.note.v.checked_sub(w)?.checked_sub(fee));
            line.spends.push(RecoveredSpend {
                nf,
                kind,
                change_index: ci,
                w: match (w, n.known || kind == 1) {
                    (Some(w), true) => PoolAmount::Value(w),
                    (Some(w), false) => PoolAmount::Unverified(w),
                    (None, _) => PoolAmount::Unknown,
                },
                fee,
            });
            let v2 = match (n.known, v2) {
                (true, Some(v2)) => v2,
                (true, None) => {
                    line.end = LineEnd::NotFollowed;
                    return Ok(());
                }
                (false, _) => 0,
            };
            // the change: under LINEAGE ρ′ over nf; under CREATOR chained for a passed note, else ρ′_free over (nf,
            // owner2) where owner2 is this seed's own address (own change) or the creator memo's (an in-pool transfer)
            let own_change = match (creator, n.note.passed) {
                (false, _) => Some((
                    rho_change_of(fvk, &c, &t, &nf, None)?,
                    n.owner,
                    n.note.passed,
                )),
                (true, true) => Some((
                    Zeroizing::new(h2(tag::RHO, &n.note.rho, &[0; 32])?),
                    n.owner,
                    true,
                )),
                (true, false) if n.ours => Some((
                    rho_change_of(fvk, &c, &t, &nf, Some(&n.owner))?,
                    n.owner,
                    false,
                )),
                (true, false) => None,
            };
            let transfer = creator && !n.note.passed && n.ours;
            let memo = if transfer {
                self.creator_memo(fvk, input, ci, cl)
            } else {
                None
            };
            let record_at = input.pages.deliveries.iter().any(|d| d.leaf_index == ci);
            let mut next = None;
            if let Some((rho, owner, passed)) = own_change {
                let note = Note {
                    v: v2,
                    label: n.note.label,
                    rho,
                    passed,
                    k: n.note.k,
                };
                // a known value: the leaf decides; an unknown one: own change only where no record names the change
                let own = if n.known {
                    note.leaf(&owner)? == *cl
                } else {
                    !transfer || !record_at
                };
                if own {
                    next = Some(At {
                        note,
                        owner,
                        at: ci,
                        ours: n.ours,
                        known: n.known,
                    });
                }
            }
            if next.is_none() {
                if let Some((a, passed)) = memo {
                    let note = Note {
                        v: v2,
                        label: n.note.label,
                        rho: rho_change_of(fvk, &c, &t, &nf, Some(&a))?,
                        passed,
                        k: n.note.k,
                    };
                    if !n.known || note.leaf(&a)? == *cl {
                        next = Some(At {
                            note,
                            owner: a,
                            at: ci,
                            ours: false,
                            known: n.known,
                        });
                    }
                }
            }
            match next {
                Some(x) => n = x,
                None => {
                    line.end = LineEnd::NotFollowed;
                    return Ok(());
                }
            }
        }
    }

    /// The payment KEM version whose address at `k` is `owner` (`k` 0: version 0, the seed's `a_0`); `Argument` when
    /// none of `versions` gives it.
    fn version_of(&self, owner: &Word, k: u32, versions: &[u64]) -> Result<u64> {
        if k == 0 {
            return (self.address(0, 0)? == *owner)
                .then_some(0)
                .ok_or(Error::Argument);
        }
        for &v in versions {
            if self.address(v, k)? == *owner {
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
