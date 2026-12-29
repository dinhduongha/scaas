// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payee's sink check on a token with openings (pqz-pool L3 Task 15b, the reads; PQP-0020, PQP-0092, PQP-0112's A-2): a
//! received note's hidden deposit was paid to the pool's sink, which has no reader, so the payee checks for the auditor that the
//! step-1 credit is the encryption its opening says.
//!
//! ```text
//! seedLeg    the step-1 leg's seed, sealed in the delivery; 32 zero bytes are none, and pass no check
//! (u, v0)    = Enc([pk_pool, (pk_a)], [0, (0)], seedLeg)
//! sink leg   u the credit's; v_t = v0_t + Δ·digits
//! auditor    exactly when the blob has the copy: v_a = v0_a + Δ·the same digits; O_a = the seed's one opening to the auditor
//! slot O_t   the zero bytes, or the auditor's own read finds the credit unreadable
//! ```
//!
//! The seed comes from an opened delivery and no secret key is applied to a ciphertext (ARCH-POS-0013). The auditor's keys are the
//! caller's, held to the registry record handed at the version the blob records. **They are those of the auditor of the epoch the
//! deposit's entry was recorded under:** two auditors can hold equal versions, this check cannot tell them apart, and under the
//! other's keys an honest credit fails.
//!
//! **At a proving call too** (owner 2026-12-24): a kept entry or a delivery record is the source of a note spent only once the scan's
//! recheck passes again over the words of this read ([`PqzPoolLineWords`]), for every call that opens one (the withdraws, step A, the
//! ragequit). Words not given are `PqzSinkCreditNeeded`, a check that fails is `Argument`. UNAUDITED.
use super::derive::Elem;
use super::kept::{Entry, POOL_ENTRY_REOPENABLE};
use super::read::{checked, identity, Match, PqzPoolDepositWords, PqzPoolPages, Words};
use super::request::{key_on_record, PqzPoolToken};
use super::slot::Leased;
use super::tree::sink_key;
use super::withdraw::{Hash, Note, PqzPoolReaderKey, PqzPoolRules};
use crate::facade::pqz::sender_amount;
use crate::pqz3k::{lanes, sink_blob};
use crate::ua_portable::KEM_PK_LENGTH;
use crate::wallet::{Error, Result};
use pqz_ffi::opening::{self as op, Party, Role};
use pqz_ffi::pqzl::try_enc_win;
use pqz_ffi::stmt::PK_BYTES;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

type Key = Box<[u8; PK_BYTES]>;

/// A hidden deposit's step-1 credit on a token with openings, as the pages and the blob's code give it.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolSinkWords<'a> {
    /// The slot `sinkCredit[depositNo]`, consumed or not.
    pub word: [u8; 32],
    /// The code of the op blob it points to.
    pub code: &'a [u8],
    /// The keys of the auditor of the entry's epoch, at the version the blob records (module doc). Needed when the blob has the
    /// auditor's copy, else not read.
    pub auditor: Option<PqzPoolReaderKey<'a>>,
}

/// On a token with openings, what a received note's line is held to at a proving call: a scan's rows, of the read the call's roots and
/// leaf count are of. An own line's note needs none; a token without openings takes none.
#[derive(Clone, Copy)]
pub struct PqzPoolLineWords<'a> {
    /// `poolDepositCount()`.
    pub deposit_count: u64,
    /// The deposit record at the note's `depositNo`, as the reads answer it.
    pub deposit: (u64, PqzPoolDepositWords),
    /// A hidden deposit's step-1 credit, by the same number.
    pub credit: Option<(u64, PqzPoolSinkWords<'a>)>,
}

name_alone!(PqzPoolLineWords<'a>);

struct Auditor {
    ua: [u8; 32],
    version: u64,
    key: Key,
    kem: Vec<u8>,
    v: Box<[u8; 128]>,
    opening: Vec<u8>,
}

/// A credit after its public checks.
pub(super) struct Sink {
    u: Key,
    v_t: Box<[u8; 128]>,
    /// the recipient's slot holds no opening
    empty_slot: bool,
    auditor: Option<Auditor>,
}

impl Sink {
    /// `Argument` for words that are no sink credit's, and for an audited one without its auditor's keys on their record.
    fn of(w: &PqzPoolSinkWords<'_>) -> Result<Sink> {
        let no = |_| Error::Argument;
        let b = sink_blob(&w.word, w.code).map_err(no)?;
        if b.to_ua != crate::pqz_pool_sink() {
            return Err(Error::Argument);
        }
        let auditor = match (b.pva, b.o_a, b.kv.get(1)) {
            (Some(v), Some(opening), Some(&version)) => {
                let a = w.auditor.ok_or(Error::Argument)?;
                let kem = a.open_kem.ok_or(Error::Argument)?;
                let shaped = kem.len() == KEM_PK_LENGTH && kem.first() == Some(&1);
                if a.record.version != version || a.record.scope == 1 || !shaped {
                    return Err(Error::Argument);
                }
                key_on_record(a.record.scope, a.key, a.open_kem, a.record)?;
                Some(Auditor {
                    ua: a.ua,
                    version,
                    key: a
                        .key
                        .to_vec()
                        .into_boxed_slice()
                        .try_into()
                        .map_err(|_| Error::Argument)?,
                    kem: kem.to_vec(),
                    v: lanes(v, "P(v_a)").map_err(no)?,
                    opening: opening.to_vec(),
                })
            }
            _ => None,
        };
        Ok(Sink {
            u: lanes(b.pu, "P(u)").map_err(no)?,
            v_t: lanes(b.pvt, "P(v_t)").map_err(no)?,
            empty_slot: b.o_t.iter().all(|x| *x == 0),
            auditor,
        })
    }

    /// The amount of the credit of the pool `t` whose leg's seed is `seed`; `None` when a part of the check fails (module doc), one
    /// answer for all. `InternalFault`: the check did not run, no verdict.
    pub(super) fn amount(&self, t: &PqzPoolToken, seed: &[u8; 32]) -> Result<Option<u64>> {
        if *seed == [0; 32] || !self.empty_slot {
            return Ok(None);
        }
        let pool = sink_key(t.set, &t.chain_uid)?.into_boxed_slice();
        let pool: Key = pool.try_into().map_err(|_| Error::InternalFault)?;
        let mut pks = vec![&*pool];
        pks.extend(self.auditor.as_ref().map(|a| &*a.key));
        let enc = try_enc_win(&pks, None, &vec![[0; 16]; pks.len()], seed);
        let Some(mut enc) = enc.map_err(|_| Error::InternalFault)? else {
            return Ok(None);
        };
        let leg = |v: &[u8; 128], i: usize| {
            let (amount, same) = sender_amount(v, enc.vs.get(i).map_or(&[][..], |z| &z[..]));
            bool::from(same).then_some(amount)
        };
        let sink = leg(&self.v_t, 0).filter(|_| enc.u[..] == self.u[..]);
        let good = match &self.auditor {
            None => true,
            Some(a) => leg(&a.v, 1) == sink && self.opening_is(a, t, &pool, seed),
        };
        enc.vs.iter_mut().for_each(Zeroize::zeroize); // the credit's masks
        Ok(sink.filter(|_| good))
    }

    /// `O_a` is the opening of `seed` to the auditor (CTR-PQZ-0040: it is deterministic).
    fn opening_is(&self, a: &Auditor, t: &PqzPoolToken, pool: &Key, seed: &[u8; 32]) -> bool {
        let to = Party {
            ua: &a.ua,
            key_version: a.version,
            pk: &a.key,
            kem_pk: &a.kem,
            v: &a.v,
            opening: &a.opening,
        };
        let c = op::Credit {
            chain_uid: &t.chain_uid,
            token: &t.token,
            u: &self.u,
            to: Party {
                ua: &crate::pqz_pool_sink(),
                key_version: 0,
                pk: pool,
                kem_pk: &[], // the sink has no opening key
                v: &self.v_t,
                opening: &[],
            },
            auditor: Some(to),
        };
        op::seal(Role::Auditor, &c, &to, seed).is_some_and(|o| o == a.opening)
    }
}

/// The credits handed, by deposit number, no key used: `Argument` on a token without openings, for a number given twice and as
/// [`Sink::of`]. Their count is the caller's bound.
pub(super) fn sinks(
    opening: bool,
    words: &[(u64, PqzPoolSinkWords<'_>)],
) -> Result<BTreeMap<u64, Sink>> {
    let mut m = BTreeMap::new();
    for (no, w) in words {
        if !opening || m.insert(*no, Sink::of(w)?).is_some() {
            return Err(Error::Argument);
        }
    }
    Ok(m)
}

/// The words `line` beside the leaf `at` (its index, its word, the leaf count), after a scan's public checks, no key used; `None`:
/// not given. `Argument` on a token without openings.
pub(super) fn line_words(
    t: &PqzPoolToken,
    rules: &PqzPoolRules,
    at: (u32, Elem, u64),
    line: Option<&PqzPoolLineWords<'_>>,
) -> Result<Option<Words>> {
    let Some(x) = line else {
        return Ok(None);
    };
    if !rules.opening {
        return Err(Error::Argument);
    }
    checked(&PqzPoolPages {
        token: t,
        creator: rules.creator,
        opening: true,
        reads_agreed: rules.reads_agreed,
        next_index: Some(at.2),
        deposit_count: Some(x.deposit_count),
        delivery_count: 0,
        first_delivery: 0,
        deliveries: &[],
        leaves: &[(at.0, at.1)],
        deposits: &[x.deposit],
        sinks: x.credit.as_slice(),
        versions: &[],
        kept: &[],
    })
    .map(Some)
}

impl Leased<'_> {
    /// The note `n` at the leaf `index`, already held to it, held to its line as a scan holds an entry (module doc): on a token with
    /// openings, a received one. A public deposit's line has no step-1 seed, whatever the delivery sealed.
    pub(super) fn held_to_line(
        &self,
        t: &PqzPoolToken,
        h: &Hash,
        opening: bool,
        n: &mut Note,
        index: u32,
        line: Option<&Words>,
    ) -> Result<()> {
        if !opening || n.k == 0 {
            return Ok(());
        }
        let w = line.ok_or(Error::PqzSinkCreditNeeded)?;
        let e = Entry {
            mark: POOL_ENTRY_REOPENABLE,
            by_deposit: n.by_deposit,
            deposit_no: n.deposit_no.into(),
            leaf_index: index,
            version: n.version,
            k: n.k,
            v: n.v,
            beta: n.beta,
            rho: n.rho.clone(),
            seed_leg: n.seed_leg.clone(),
            other: false,
            word: Zeroizing::new([0; 8]),
        };
        match w.rebuild(self, t, h, &e, identity(&e))? {
            Match::At(Some(_)) => {}
            Match::Needs | Match::Absent => return Err(Error::PqzSinkCreditNeeded),
            Match::At(None) | Match::Unmatched => return Err(Error::Argument),
        }
        if w.deposits.get(&e.deposit_no).is_some_and(|d| d.source == 2) {
            n.seed_leg = Zeroizing::new([0; 32]);
        }
        Ok(())
    }
}
