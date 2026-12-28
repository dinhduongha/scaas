// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolScan` and `poolImport` (zether-pool L3 Task 21; ZAP-0074, ZAP-0056's scan, ZAP-0054 "Importing a replacement
//! opening", ZAP-0076's resend form; the plan's controller call 12, plan review U-4, fix rounds 2-4).
//!
//! Each call takes the pool's raw pages, named by their position: the leaf words from `start` and the tree's leaf count
//! of the same read, the delivery records (a record's leaf index and its SSTORE2 runtime code), and the kept entries the
//! caller hands (the box given). It returns public outputs only: per accepted note its position, `v`, `label`,
//! `passed`, `k`, the payment KEM version that opened it and, on a handle that holds the material, its nullifier (the
//! one secret-derived value, for matching in the spend pages; none on an incoming handle, ZAP-0087); and the box
//! returned (every entry not stale, as handed, plus the entries this call made) beside the positions found stale.
//!
//! The canonical leaf on every use (Task 10's rule): before a kept entry is shown or compared for a duplicate, its leaf
//! is rebuilt from its sealed opening against the pages' word at its position ([`Pocket::kept_read`]); an entry whose
//! index holds another leaf, or lies at or above the leaf count, is stale: dropped, no duplicate, nothing returned from
//! it. A note found twice (a delivery and a kept entry, two entries, an import of a note already held) is one note, by
//! its position. No capacity rule: an import adds its entry when no live entry holds its position, and removes none.
//! A failure of the import is local: `Err`, nothing returned that depends on the opening, the caller's box unchanged.
//!
//! The payer's resend (ZAP-0054, ZAP-0076 "What the payer resends", ARCH-POS-0031; fix rounds 3-5) is the spend
//! handle's: the paid request checked again as at payment (Task 11), the opening from the outgoing entries or rebuilt
//! from the seed, its leaf required equal to the pages' word at the given index before anything is sealed.
//! UNAUDITED.
use super::delivery::{deposit_passed, open_note, opening_inputs, Note};
use super::kept::{Entry, Pocket, POOL_MARK_IMPORTED, POOL_MARK_OUTGOING, POOL_MARK_REOPENABLE};
use super::withdraw::position;
use super::{canonical, h2, key_used, Word, ZetherPoolSpend};
use crate::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
use crate::facade::zether_pool::wire::{request_check, resend_check, KEM_CT, SEALED_NOTE};
use crate::wallet::kem::{payment_kem_key_of, payment_kem_open_key, KemKeyPair};
use crate::wallet::{Error, Result};
use ::zether_pool::poseidon::tag;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::{hash_map::Entry as Slot, HashMap};
use zeroize::Zeroizing;
use zether_prover::pool::{label, DepositSource};

/// A delivery record as the pages hold it: its leaf index and its SSTORE2 runtime code (`0x00 ‖ scheme ‖ kemCt ‖
/// sealedNote ‖ creatorMemo`).
#[derive(Clone, Copy, Debug)]
pub struct DeliveryRecord<'a> {
    pub leaf_index: u64,
    pub code: &'a [u8],
}

/// The pages a reading call takes: the leaf words from index `start`, the tree's leaf count `next_index` of the same
/// read, and the delivery records.
#[derive(Clone, Copy, Debug)]
pub struct PoolPages<'a> {
    pub start: u64,
    pub leaves: &'a [Word],
    pub next_index: u64,
    pub deliveries: &'a [DeliveryRecord<'a>],
}

/// An accepted note's public outputs (ZAP-0074; never `ρ` or an owner).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScanNote {
    pub position: u64,
    pub v: u64,
    pub label: Word,
    pub passed: bool,
    pub k: u32,
    /// The payment KEM version of the key that opened the note's delivery; `None` when no version given opens it (a kept
    /// note under versions without its own, or `k = 0`: review A-8, never 0 in its place).
    pub kem_version: Option<u64>,
    pub nullifier: Option<Word>,
}

// The positions and labels of a stale entry are this wallet's, as a note's are.
name_alone!(ScanOut, ImportOut, Resent);

/// Prints its name alone: a log line that holds a wallet's answer must not tell what it was paid (Codex P3-6, P5-2).
impl core::fmt::Debug for ScanNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScanNote").finish_non_exhaustive()
    }
}

/// What a scan returns: its notes, the box returned and the positions of the entries found stale.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ScanOut {
    pub notes: Vec<ScanNote>,
    pub kept: Vec<String>,
    pub stale: Vec<u64>,
}

/// What an import returns: the note (its position the resend's), the box returned, the stale positions.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportOut {
    pub note: ScanNote,
    pub kept: Vec<String>,
    pub stale: Vec<u64>,
}

/// The most own payment KEM versions a scan tries (a view key's `knownVersions` bound).
const VERSIONS_MAX: usize = super::POOL_KNOWN_VERSIONS_MAX;
/// A delivery record's code: the STOP byte, the scheme, the two sealed fields and at most a creator memo's 49 bytes.
const CODE_MAX: usize = 2 + KEM_CT + SEALED_NOTE + 49;

/// The two sealed fields of a scheme-1 record, or `None` (another scheme or shape: not this handle's to open).
pub(super) fn sealed(code: &[u8]) -> Option<(&[u8], &[u8])> {
    let body = code.strip_prefix(&[0x00, 0x01])?;
    let (ct, rest) = body.split_at_checked(KEM_CT)?;
    Some((ct, rest.get(..SEALED_NOTE)?))
}

/// A handle that reads the pool's pages: the spend handle and the view handles.
pub(super) trait Reader: Pocket {
    fn pool(&self) -> (Word, [u8; 20]);
    /// The note sealed to this handle's payment KEM key of `version` and its owner, rebuilt against `leaf`.
    fn open_raw(
        &self,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)>;
    fn owner(&self, version: u64, k: u32) -> Result<Word>;
    /// `nk`, or `None` on a handle without it (incoming).
    fn nk(&self) -> Result<Option<Zeroizing<Word>>>;
    /// This handle's payment KEM key of `version` for an open and whether its store holds it (review A-6: a spend
    /// handle's unheld key is built for the call and stored only once a note rebuilt its leaf; a view handle's is
    /// built from its own secret and kept nowhere).
    fn kem_key(&self, version: u64) -> Result<(KemKeyPair, bool)>;
    /// The key of `version`, unheld, stored once a note rebuilt its leaf with it (a view handle keeps none).
    fn kem_kept(&self, version: u64) -> Result<()>;

    /// The note sealed to `key` (this handle's of `version`) and its owner, rebuilt against `leaf` (`LeafMismatch`
    /// otherwise); the inputs' lengths checked by the caller.
    fn open_with(
        &self,
        key: &KemKeyPair,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)> {
        let (c, t) = self.pool();
        key_used();
        open_note(
            |x, e| key.decaps(x, e),
            kem_ct,
            sealed_note,
            &c,
            &t,
            leaf,
            |k| self.owner(version, k),
        )
    }

    /// The first of `versions` whose key opens the delivery `(kem_ct, sealed_note)` at `leaf`, with that note and its
    /// owner; each version's key built once per call in `keys` (re-review FR1-4: never once per record; FR2-3: a version
    /// whose key fails is remembered as `None`, not tried again; re-review RR3-4: indexed by version, tried in `versions`'
    /// order). `KeyRevoked` returned; every other refusal is no note, as the contents decide it (ARCH-POS-0013).
    fn open_first(
        &self,
        keys: &mut HashMap<u64, Option<(KemKeyPair, bool)>>,
        versions: &[u64],
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<Option<(u64, Note, Word)>> {
        if opening_inputs(kem_ct, sealed_note, leaf).is_err() {
            return Ok(None);
        }
        for &version in versions {
            let slot = match keys.entry(version) {
                Slot::Occupied(s) => s.into_mut(),
                Slot::Vacant(s) => s.insert(match self.kem_key(version) {
                    Ok(k) => Some(k),
                    Err(Error::KeyRevoked) => return Err(Error::KeyRevoked),
                    Err(_) => None,
                }),
            };
            let Some((key, held)) = slot else {
                continue;
            };
            match self.open_with(key, version, leaf, kem_ct, sealed_note) {
                Ok((note, owner)) => {
                    if !*held {
                        self.kem_kept(version)?;
                        *held = true;
                    }
                    return Ok(Some((version, note, owner)));
                }
                Err(Error::KeyRevoked) => return Err(Error::KeyRevoked),
                Err(_) => continue,
            }
        }
        Ok(None)
    }

    /// The nullifier of `note` at `index` (ZAP-0008: `hash2(NF, ρ, pos)` under `CREATOR`, `hash2(NF, nk, pos)` under
    /// `LINEAGE`), `None` on an incoming handle in both modes (ZAP-0087).
    fn nullifier(&self, note: &Note, index: u64, creator: bool) -> Result<Option<Word>> {
        let Some(nk) = self.nk()? else {
            return Ok(None);
        };
        crate::wallet::store::copied();
        let (c, t) = self.pool();
        let pool_id = zether_prover::pool::pool_id(&c, &t);
        let pos = position(&pool_id, u32::try_from(index).map_err(|_| Error::Argument)?)?;
        Ok(Some(h2(
            tag::NF,
            if creator { &note.rho } else { &nk },
            &pos,
        )?))
    }

    fn shown(&self, at: u64, e: &Entry, versions: &[u64], creator: bool) -> Result<ScanNote> {
        let kem_version = match e.note.k {
            0 => None,
            k => versions
                .iter()
                .copied()
                .find(|v| self.owner(*v, k).ok() == Some(e.owner)),
        };
        self.note_out(at, &e.note, kem_version, creator)
    }

    fn note_out(
        &self,
        at: u64,
        n: &Note,
        kem_version: Option<u64>,
        creator: bool,
    ) -> Result<ScanNote> {
        Ok(ScanNote {
            position: at,
            v: n.v,
            label: n.label,
            passed: n.passed,
            k: n.k,
            kem_version,
            nullifier: self.nullifier(n, at, creator)?,
        })
    }

    /// The kept entries the pages' positions name, rechecked: the notes they show, the box returned, the stale.
    fn kept_notes(
        &self,
        p: &PoolPages<'_>,
        entries: &[String],
        versions: &[u64],
        creator: bool,
    ) -> Result<ScanOut> {
        let end = pages_ok(p)?;
        if entries.is_empty() {
            return Ok(ScanOut::default());
        }
        // the entries opened for their owners (a kept note's version), then rechecked by `kept_read`
        let opened = self.open_entries(entries)?;
        let named: Vec<u64> = opened
            .iter()
            .filter(|e| e.mark == POOL_MARK_REOPENABLE || e.mark == POOL_MARK_IMPORTED)
            .map(|e| e.position)
            .filter(|at| (p.start..end).contains(at))
            .collect();
        let read = self.kept_read(&named, entries, p.start, p.leaves, Some(p.next_index))?;
        let mut notes: Vec<ScanNote> = Vec::new();
        for n in &read.notes {
            if notes.iter().any(|s| s.position == n.position) {
                continue;
            }
            // review cx-F-8 (ZAP-0074): the entry `kept_read` validated, never the first of its position and mark
            let e = opened.get(n.entry).ok_or(Error::Argument)?;
            notes.push(self.shown(n.position, e, versions, creator)?);
        }
        Ok(ScanOut {
            notes,
            kept: read.kept,
            stale: read.stale,
        })
    }

    /// `poolScan` (module doc): the delivery records opened with each own version in `versions`, the kept entries at the
    /// pages' positions rechecked, one note per position. `Argument` (before any key): more versions than a view key
    /// lists, more records than a page run holds, a record's code over its bound, the kept entries' bounds; `Aead`: an
    /// entry not sealed by this handle.
    fn scan(
        &self,
        versions: &[u64],
        creator: bool,
        p: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ScanOut> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.lease();
        run_bounds(versions, p)?;
        let mut out = self.kept_notes(p, entries, versions, creator)?;
        // review A-3 (ZAP-0053: `lock()` revokes): a locked handle answers `KeyRevoked` before the records, never "no
        // note"; the content-dependent open errors below stay swallowed (ARCH-POS-0013)
        self.with_branch(|_| Ok(()))?;
        let mut keys = HashMap::new();
        for d in p.deliveries {
            if out.notes.iter().any(|n| n.position == d.leaf_index) {
                continue;
            }
            let (Some((ct, sn)), Some(leaf)) = (sealed(d.code), word_at(p, d.leaf_index)) else {
                continue;
            };
            if let Some((version, note, owner)) =
                self.open_first(&mut keys, versions, leaf, ct, sn)?
            {
                out.notes
                    .push(self.note_out(d.leaf_index, &note, Some(version), creator)?);
                out.kept
                    .push(self.keep(POOL_MARK_REOPENABLE, d.leaf_index, &note, &owner)?);
            }
        }
        Ok(out)
    }

    /// `poolImport` (module doc): a resend in ZAP-0076's form for this pool, opened with its `kemVersion`, its leaf
    /// rebuilt and required equal to the pages' word at its `leafIndex`, kept as an imported entry unless a live entry
    /// already holds that position. `Argument`: a resend of another shape or pool, its position outside the pages, the
    /// kept entries' bounds (before any key); `Aead`, `LeafMismatch`: an opening that does not open or rebuild.
    fn import(
        &self,
        resend: &Value,
        creator: bool,
        p: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ImportOut> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.lease();
        let r = resend_check(resend)?;
        if (r.chain_uid, r.token) != self.pool() {
            return Err(Error::Argument);
        }
        let leaf = word_at(p, r.leaf_index).ok_or(Error::Argument)?;
        let held = self.kept_notes(p, entries, &[r.kem_version], creator)?;
        let (note, owner) = self.open_raw(r.kem_version, leaf, &r.kem_ct, &r.sealed_note)?;
        let mut kept = held.kept;
        if !held.notes.iter().any(|n| n.position == r.leaf_index) {
            kept.push(self.keep(POOL_MARK_IMPORTED, r.leaf_index, &note, &owner)?);
        }
        Ok(ImportOut {
            note: self.note_out(r.leaf_index, &note, Some(r.kem_version), creator)?,
            kept,
            stale: held.stale,
        })
    }
}

/// `Argument` for more versions than a view key lists, more delivery records than a run holds or a record's code over
/// its bound: `poolScan`'s and `poolRecover`'s bounds (review A-7), before any key.
pub(super) fn run_bounds(versions: &[u64], p: &PoolPages<'_>) -> Result<()> {
    if versions.len() > VERSIONS_MAX
        || p.deliveries.len() > RUN_MAX_PAGES * PAGE_MAX
        || p.deliveries.iter().any(|d| d.code.len() > CODE_MAX)
    {
        return Err(Error::Argument);
    }
    Ok(())
}

/// `Argument` for a run longer than its bound, pages past the leaf count or a word `≥ r`; else the pages' end.
pub(super) fn pages_ok(p: &PoolPages<'_>) -> Result<u64> {
    let end = p
        .start
        .checked_add(p.leaves.len() as u64)
        .ok_or(Error::Argument)?;
    if p.leaves.len() > RUN_MAX_PAGES * PAGE_MAX || end > p.next_index {
        return Err(Error::Argument);
    }
    p.leaves.iter().try_for_each(canonical)?;
    Ok(end)
}

/// The pages' leaf word at `index`, if given.
pub(super) fn word_at<'a>(p: &PoolPages<'a>, index: u64) -> Option<&'a Word> {
    p.leaves
        .get(usize::try_from(index.checked_sub(p.start)?).ok()?)
        .filter(|_| index < p.next_index)
}

impl Reader for ZetherPoolSpend {
    fn pool(&self) -> (Word, [u8; 20]) {
        (self.chain_uid, self.token)
    }
    fn open_raw(
        &self,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)> {
        ZetherPoolSpend::open_raw(self, version, leaf, kem_ct, sealed_note)
    }
    fn owner(&self, version: u64, k: u32) -> Result<Word> {
        self.address(version, k)
    }
    fn nk(&self) -> Result<Option<Zeroizing<Word>>> {
        self.with_seed(|ps| Ok(Some(ZetherPoolSpend::nk(self, ps)?)))
    }
    fn kem_key(&self, version: u64) -> Result<(KemKeyPair, bool)> {
        payment_kem_open_key(&self.secret, self.ua, 1, version)
    }
    fn kem_kept(&self, version: u64) -> Result<()> {
        payment_kem_key_of(&self.secret, self.ua, 1, version).map(|_| ())
    }
}

impl ZetherPoolSpend {
    /// `keccak256(kemPk)` of this seed's payment KEM key of `version`, kept nowhere (review A-6: a listed version may be another
    /// seed's of a group UA): what the registry's `payKemHash` of that version is when the key published is this seed's.
    pub fn kem_pk_hash(&self, version: u64) -> Result<Word> {
        Ok(crate::keccak256(
            &Reader::kem_key(self, version)?.0.kem_pk(),
        ))
    }

    /// `poolScan` on the spend handle ([`Reader::scan`]); `creator`: the token's ragequit mode is `CREATOR`.
    pub fn pool_scan(
        &self,
        versions: &[u64],
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ScanOut> {
        Reader::scan(self, versions, creator, pages, entries)
    }

    /// `poolImport` on the spend handle ([`Reader::import`]).
    pub fn pool_import(
        &self,
        resend: &Value,
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<ImportOut> {
        Reader::import(self, resend, creator, pages, entries)
    }
}

/// Where the payer's resend takes the opening from (ZAP-0054; ZAP-0076 "What the payer resends"; fix rounds 3-5).
#[derive(Clone, Copy)]
pub enum ResendFrom<'a> {
    /// Under `LINEAGE`, this handle's outgoing entries of the label (Task 16): the one whose leaf the pages hold at the
    /// label's index resends; each other is reported stale by its own name (fix round 5, R5-1).
    Entries(&'a [String]),
    /// The deposit rebuilt from the seed with no entry: its value (a public deposit's denomination, a hidden deposit's
    /// `v` as recovery finds it), the label's source and nonce and the build's salt (ZAP-0053 "A deposit's `ρ`").
    Deposit {
        v: u64,
        source: u8,
        nonce: u64,
        salt: [u8; 16],
    },
    /// Under `CREATOR`, the change of an in-pool transfer this handle made: its value `v′` (by the landed record's fee),
    /// the line's label and the spent note's nullifier (`ρ′_free` over it and the request's `a_k`).
    Change { v: u64, label: Word, nf: Word },
}

/// Prints the variant alone: a log line must not tell a value it holds (row 16's class).
impl core::fmt::Debug for ResendFrom<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ResendFrom::Entries(_) => "Entries(..)",
            ResendFrom::Deposit { .. } => "Deposit { .. }",
            ResendFrom::Change { .. } => "Change { .. }",
        })
    }
}

/// The payer's resend: ZAP-0076's form, and the names `(label, leaf)` of the entries found stale.
#[derive(Clone, PartialEq, Eq)]
pub struct Resent {
    pub resend: Value,
    pub stale: Vec<(Word, Word)>,
}

impl ZetherPoolSpend {
    /// The payer's resend (module doc): the paid request's fields `request` checked again as at payment (Task 11) and its
    /// `kemPkHash` required equal to `kept_kem_pk_hash`, the hash the payer kept with the payment (review E-9: the leaf
    /// binds `a_k` only, so a request of the same `a_k` with another key would pass the rest), the opening from `from`, its leaf rebuilt with the request's `a_k` and required equal to the pages' word at
    /// `leaf_index` (a deposit's: its label's `poolDeposits` record; a change's: the landed spend record's
    /// `changeIndex`) before anything is sealed; then the delivery sealed to the request again. `Argument`, nothing
    /// sealed: a request the checks refuse or of another pool, an index outside the pages, an entry not outgoing or not
    /// owned by the request's `a_k`, no entry or rebuild giving that leaf (a stale entry, another value, a losing
    /// attempt).
    pub fn pool_resend(
        &self,
        request: &Value,
        kept_kem_pk_hash: &Word,
        from: &ResendFrom<'_>,
        leaf_index: u64,
        pages: &PoolPages<'_>,
        creator: bool,
    ) -> Result<Resent> {
        let mut m = Zeroizing::new([0u8; 32]);
        let mut e = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;
        OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;
        self.resend_with(
            request,
            kept_kem_pk_hash,
            from,
            leaf_index,
            pages,
            creator,
            &m,
            &e,
        )
    }

    /// [`ZetherPoolSpend::pool_resend`] with the encapsulation's `m` and `e` given (feature `vectors`, never in a release
    /// build): a resend's bytes compared across its two sources.
    #[cfg(feature = "vectors")]
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_pool_resend(
        &self,
        request: &Value,
        kept_kem_pk_hash: &Word,
        from: &ResendFrom<'_>,
        leaf_index: u64,
        pages: &PoolPages<'_>,
        creator: bool,
        m: &[u8; 32],
        e: &[u8; 32],
    ) -> Result<Resent> {
        self.resend_with(
            request,
            kept_kem_pk_hash,
            from,
            leaf_index,
            pages,
            creator,
            m,
            e,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resend_with(
        &self,
        request: &Value,
        kept_kem_pk_hash: &Word,
        from: &ResendFrom<'_>,
        leaf_index: u64,
        pages: &PoolPages<'_>,
        creator: bool,
        m: &[u8; 32],
        e: &[u8; 32],
    ) -> Result<Resent> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.secret.lease();
        let req = request_check(request, &self.chain_uid, &self.token)?;
        if req.kem_pk_hash != *kept_kem_pk_hash {
            return Err(Error::Argument);
        }
        pages_ok(pages)?;
        let leaf = *word_at(pages, leaf_index).ok_or(Error::Argument)?;
        let mut stale = Vec::new();
        let note = match *from {
            ResendFrom::Entries(entries) => {
                let mut chosen = None;
                for s in entries {
                    let x = self.open_entry(s)?;
                    if x.mark != POOL_MARK_OUTGOING || x.owner != req.a_k {
                        return Err(Error::Argument);
                    }
                    let built = x.note.leaf(&x.owner)?;
                    if built == leaf && chosen.is_none() {
                        chosen = Some(x.note);
                    } else if built != leaf {
                        stale.push((x.note.label, built));
                    }
                }
                chosen.ok_or(Error::Argument)?
            }
            ResendFrom::Deposit {
                v,
                source,
                nonce,
                salt,
            } => {
                let src = match source {
                    1 => DepositSource::Hidden,
                    2 => DepositSource::Public,
                    _ => return Err(Error::Argument),
                };
                let deposit = Note {
                    v,
                    label: label(&self.chain_uid, &self.token, &self.ua, src, nonce),
                    rho: self.with_seed(|ps| self.rho(ps, source, nonce, &salt, &req.a_k))?,
                    passed: deposit_passed(creator, true),
                    k: req.k,
                };
                leaf_checked(deposit, &req.a_k, &leaf)?
            }
            ResendFrom::Change { v, label, nf } => {
                if !creator {
                    return Err(Error::Argument);
                }
                let change = Note {
                    v,
                    label,
                    rho: self.with_seed(|ps| self.rho_change(ps, &nf, Some(&req.a_k)))?,
                    passed: true,
                    k: req.k,
                };
                leaf_checked(change, &req.a_k, &leaf)?
            }
        };
        crate::wallet::store::copied();
        let s = self.seal_with(&req, note, m, e, creator, [0; 16])?;
        let hx = crate::wallet::eip712::to_hex;
        Ok(Resent {
            resend: json!({"chainUid": hx(&self.chain_uid), "token": hx(&self.token),
                "leafIndex": hx(&leaf_index.to_be_bytes()), "kemVersion": hx(&req.kem_version().to_be_bytes()),
                "kemCt": hx(&s.delivery.kem_ct), "sealedNote": hx(&s.delivery.sealed_note)}),
            stale,
        })
    }
}

/// A rebuilt opening whose leaf with `owner` is the pages' `leaf`, else `Argument` (nothing sealed).
fn leaf_checked(note: Note, owner: &Word, leaf: &Word) -> Result<Note> {
    if note.leaf(owner)? != *leaf {
        return Err(Error::Argument);
    }
    Ok(note)
}
