// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The statement of a landed pool payout with a second auditor C, rebuilt from state for C's reader on the one excepted class (SAU-0040):
//! ops 20 and 21, and op 22 in each shape. State holds every word that decides what C's copy says: the step-A record's `cw` or the merged
//! payout's own record, the readers' keys, the ciphertexts, the taxed payout's terms. It holds neither the struct whose hash is `ctx` nor the
//! root a merged payout was proved under: the two come with the proof, from a source nobody trusts, and are believed for nothing. A pool payout
//! has no log, so that source is the spender. PQZ ≠ Zether. UNAUDITED.
use super::derive::{salt_words, Elem};
use super::request::PqzPoolToken;
use super::verify::verified;
use super::withdraw::{coeffs, lanes, payout_psid, Hash, PaidCt};
use crate::facade::pqz::tax_rebuild::KeyAt;
use crate::facade::pqz::{SecondAt, SecondEntry, SecondLeg};
use crate::facade::pqz_pack::unpack;
use crate::pqz3k::Origin;
use crate::wallet::{Error, Result};
use pqz_ffi::stmt::pool::{
    aud2_tax_shape, op_tag, Body, Flags, Header, NoteOut, NoteOutTax, PoolName, PoolStmt,
    SecondCopy, TaxLeg, WithdrawHidden,
};
use pqz_ffi::stmt::tax::TaxBlock;
use pqz_ffi::stmt::u64_word;

type Word = [u8; 32];

/// What the pool's own records say of the payout, read with its nullifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecondPayout {
    /// A step B's, taxed or not: its step A's commitment.
    StepB { cw: Elem },
    /// A merged payout's nullifier record; `v_memo` as stored, read on a `CREATOR` token alone.
    Merged {
        change_leaf: Elem,
        v_memo: [u64; 2],
        fee: u64,
    },
}

/// The proof with the words no state holds.
#[derive(Clone, Copy, Debug)]
pub struct SecondPoolProof<'a> {
    pub proof: &'a [u8],
    /// The hash of the entry's struct.
    pub ctx: Word,
    /// Of a merged payout alone.
    pub root: Option<Elem>,
}

/// A pool payout of the excepted class with what its statement is rebuilt from, each word of one final block.
#[derive(Clone, Copy)]
pub struct SecondPoolProven<'a> {
    pub at: SecondAt<'a>,
    pub registry: [u8; 20],
    /// The token's pool instance.
    pub token: &'a PqzPoolToken,
    /// `ragequitMode` is `CREATOR`.
    pub creator: bool,
    pub payout: SecondPayout,
    /// The keys of each leg's owner and of the state's auditor, at the versions the entry names.
    pub keys: &'a [KeyAt<'a>],
    /// `None`: no source has given one.
    pub source: Option<SecondPoolProof<'a>>,
}

name_alone!(SecondPayout, SecondPoolProven<'a>);

impl SecondPoolProven<'_> {
    /// Whether the source's proof holds over the statement of the entry `e`, C's key `pk_c`; `block` its rule block, of a taxed one.
    /// `Argument`: what was read from state is not this entry's.
    pub(crate) fn holds(
        &self,
        e: &SecondEntry<'_>,
        s: &SecondPoolProof<'_>,
        pk_c: &[u8],
        block: Option<TaxBlock>,
    ) -> Result<bool> {
        let Some((name, stmt)) = self.statement(e, s, pk_c, block)? else {
            return Ok(false);
        };
        match verified(name.op(), &stmt, s.proof) {
            Ok(()) => Ok(true),
            Err(Error::Argument) => Ok(false),
            Err(fault) => Err(fault),
        }
    }

    /// `Ok(None)`: the source's words complete no statement.
    fn statement(
        &self,
        e: &SecondEntry<'_>,
        s: &SecondPoolProof<'_>,
        pk_c: &[u8],
        block: Option<TaxBlock>,
    ) -> Result<Option<(PoolName, Vec<u8>)>> {
        let (at, t) = (&self.at, self.token);
        let h = Hash::of(t)?;
        let Origin::Pool { nullifier } = e.origin else {
            return Err(Error::Argument);
        };
        if (at.chain_uid, at.token) != (t.chain_uid, t.token) || e.words.taxed() != block.is_some()
        {
            return Err(Error::Argument);
        }
        let key = |ua: &Word, version: u64| {
            let mut k = self.keys.iter();
            let k = k.find(|k| (k.ua, k.version) == (*ua, version));
            k.map(|k| k.pk).ok_or(Error::Argument)
        };
        let part = |p: &[u8]| unpack(p).ok_or(Error::Argument);
        let first = e.legs.first().ok_or(Error::Argument)?;
        let auditor = at.state_auditor(e)?.zip(first.auditor);
        let pk_a = auditor.map(|(ua, c)| key(&ua, c.key_version)).transpose()?;
        let v_a = |l: &SecondLeg<'_>| l.auditor.map(|c| part(c.pv)).transpose();
        let u = pk_a.is_some();
        let flags = |c| Flags {
            a: false,
            c,
            l: false,
            u,
        };
        let second = SecondCopy {
            pk_c: coeffs(pk_c),
            v_c: lanes(&part(first.second.ok_or(Error::Argument)?.pv)?)?,
        };
        let (tag, body) = match (self.payout, block) {
            (SecondPayout::StepB { cw }, Some(block)) => {
                let shape = aud2_tax_shape(false, e.legs.len() == 3, u).ok_or(Error::Argument)?;
                let windows = shape.leg_groups().iter().flat_map(|n| 0..*n);
                if !windows.eq(e.legs.iter().map(|l| l.window)) {
                    return Err(Error::Argument);
                }
                let legs = e.legs.iter().map(|l| {
                    Ok(TaxLeg {
                        pk: coeffs(key(&l.ua, l.own.key_version)?),
                        v: lanes(&part(l.own.pv)?)?,
                        v_a: v_a(l)?.map(|v| lanes(&v)).transpose()?,
                    })
                });
                let us = e.legs.iter().filter(|l| l.window == 0);
                let body = NoteOutTax {
                    pi: h.pi,
                    cw,
                    block,
                    legs: legs.collect::<Result<_>>()?,
                    pk_a: pk_a.map(coeffs),
                    u: us
                        .map(|l| Ok(coeffs(&part(l.pu)?)))
                        .collect::<Result<_>>()?,
                };
                ((shape, flags(false)), Body::NoteOutTaxAud2(body, second))
            }
            (payout, None) => {
                let (u, v_r, v_a) = (part(first.pu)?, part(first.own.pv)?, v_a(first)?);
                let c = PaidCt {
                    pk_r: key(&first.ua, first.own.key_version)?,
                    pk_a,
                    u: &u,
                    v_r: &v_r,
                    v_a: v_a.as_deref(),
                    second: None,
                };
                match payout {
                    SecondPayout::StepB { cw } => {
                        let body: NoteOut = c.note_out(&h, &cw)?;
                        let tag = (PoolName::NoteOutAud2, flags(false));
                        (tag, Body::NoteOutAud2(body, second))
                    }
                    SecondPayout::Merged {
                        change_leaf,
                        v_memo,
                        fee,
                    } => {
                        let Some(root) = s.root else {
                            return Ok(None);
                        };
                        let memo = (v_memo, salt_words(h.set, &e.salt));
                        let memo = self.creator.then_some(memo);
                        let body: WithdrawHidden =
                            c.hidden(&h, root, nullifier, change_leaf, memo, fee)?;
                        let tag = (PoolName::WithdrawHiddenAud2, flags(self.creator));
                        (tag, Body::WithdrawHiddenAud2(body, second))
                    }
                }
            }
            _ => return Err(Error::Argument),
        };
        let stmt = PoolStmt {
            header: Header {
                op_tag: op_tag(tag.0, tag.1),
                psid: payout_psid(t, tag.0.op()),
                chain_id: u64_word(at.chain_id),
                token: t.token,
                chain_uid: t.chain_uid,
                ctx: s.ctx,
            },
            body,
        };
        Ok(stmt.encode().ok().map(|s| (tag.0, s)))
    }
}
