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
//! other's keys an honest credit fails. UNAUDITED.
use super::request::{key_on_record, PqzPoolToken};
use super::tree::sink_key;
use super::withdraw::PqzPoolReaderKey;
use crate::facade::pqz::sender_amount;
use crate::pqz3k::{lanes, sink_blob};
use crate::ua_portable::KEM_PK_LENGTH;
use crate::wallet::{Error, Result};
use pqz_ffi::opening::{self as op, Party, Role};
use pqz_ffi::pqzl::try_enc_win;
use pqz_ffi::stmt::PK_BYTES;
use std::collections::BTreeMap;
use zeroize::Zeroize;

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
