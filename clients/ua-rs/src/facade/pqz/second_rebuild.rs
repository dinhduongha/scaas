// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! C's reader on the one excepted class (SAU-0040): a token with its own key, without the opening, whose verifier and not the chain checked
//! the proof. Such a verifier can plant a crafted copy, and what C does in public answers each. So C's key is used here only on an entry
//! whose proof this reader verified itself, over the statement rebuilt from state: the words state holds come from state, and the few it
//! does not come from the proof's source and are believed for nothing, a proof holding over no other statement than the one they complete.
//! Without such a proof the answer is [`SecondOutcome::ProofUnavailable`], which is not "unpaid". UNAUDITED.
use super::second_read::{SecondAt, SecondEntry, SecondKey, SecondLeg, SECOND_AUDITOR_KIND};
use super::tax_rebuild::{env_hash, sum, KeyAt, LandedFee, PendingAt, Predecessor};
use super::token_key::{AcceptTokenKeyExposure, PqzTokenKey};
use super::*;
use crate::facade::pqz_path::{record, Record};
use crate::facade::pqz_pool::SecondPoolProven;
use pqz_ffi::stmt::aud2::{aud2_form, Aud2, OP_TRANSFER_AUD2, OP_TRANSFER_TAX_AUD2};
use pqz_ffi::stmt::tax::TaxBlock;

/// The proof with the header words no state holds, from a source nobody trusts: the debit's log, the payer, or the landing's calldata.
#[derive(Clone, Copy, Debug)]
pub struct SecondProof<'a> {
    pub proof: &'a [u8],
    pub beneficiary_ua: Word,
    /// The public fee of a transfer; a taxed payment's is the landing's, which state keeps by version.
    pub fee: u64,
    pub valid_until_block: u64,
    pub memo_hash: Word,
    /// The header's envelope word.
    pub envelope_binding: Word,
}

/// What a taxed payment landed under, `secondAuditorTaxedEntry`'s `landing` and the rows its versions name.
#[derive(Clone, Copy, Debug)]
pub struct SecondLanded {
    pub fee: LandedFee,
    pub terms: LandedTerms,
}

/// An entry of the excepted class with what its statement is rebuilt from, each word of one final block.
#[derive(Clone, Copy)]
pub struct SecondProven<'a> {
    pub at: SecondAt<'a>,
    pub registry: [u8; 20],
    /// The two words of the payer's debit record at the origin's counter.
    pub record: [Word; 2],
    /// The blob of the payer's debit before, and the pending entries this one took.
    pub predecessor: Option<Predecessor<'a>>,
    pub window: &'a [PendingAt<'a>],
    /// The keys of the payer, of each leg's owner and of the state's auditor, at the versions the record and the entry name.
    pub keys: &'a [KeyAt<'a>],
    /// Of a taxed payment.
    pub landed: Option<SecondLanded>,
    /// `None`: no source has given one.
    pub source: Option<SecondProof<'a>>,
}

/// What C's reader answers on the excepted class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecondOutcome {
    Read(PqzSecondRead),
    /// No proof that verifies over the statement state gives. Nothing decrypted: C does not act, and does not take it for unpaid.
    ProofUnavailable,
}

impl SecondProven<'_> {
    /// The operation and the statement of the entry `e`, C's key `pk_c`. `Ok(None)`: the source's words complete none. `Argument`: what was read
    /// from state is not this entry's.
    fn statement(
        &self,
        e: &SecondEntry,
        s: &SecondProof,
        pk_c: &[u8],
    ) -> Result<Option<(u8, Vec<u8>)>> {
        let at = &self.at;
        let Origin::Balance {
            from_ua,
            send_counter,
        } = e.origin
        else {
            // a payout of the pool: [`PqzTokenKey::read_second_auditor_pool`] takes the pool's words
            return Ok(None);
        };
        let [w0, w1] = &self.record;
        let rec = record(w0, w1, send_counter)?;
        let taxed = e.words.taxed();
        let op = if taxed {
            OP_TRANSFER_TAX_AUD2
        } else {
            OP_TRANSFER_AUD2
        };
        let (m, aud) = (e.legs.len(), e.words.state_copy);
        let form = aud2_form(op, false, m, taxed && m == 3, aud).ok_or(Error::Argument)?;
        let (fee, block) = match (taxed, &self.landed) {
            (false, None) => (s.fee, None),
            (true, Some(l)) => (l.fee.fee, Some(tax_block(e, &l.terms)?)),
            _ => return Err(Error::Argument),
        };
        let mut hd = self
            .words(&rec, (from_ua, send_counter), s, fee)
            .fill(Aud2::header(form));
        let mut salt = [0; 32];
        salt[16..].copy_from_slice(&e.salt);
        let to: Vec<u8> = e.legs.iter().flat_map(|l| l.ua).collect();
        for (i, w) in [(H_SALT, salt), (H_MEMO_HASH, s.memo_hash)] {
            *hd.get_mut(i).ok_or(Error::Argument)? = w;
        }
        if !taxed {
            *hd.get_mut(H_TO).ok_or(Error::Argument)? = crate::keccak256(&to);
        }
        let key = |ua: &Word, version: u64| {
            let mut k = self.keys.iter();
            let k = k.find(|k| (k.ua, k.version) == (*ua, version));
            k.map(|k| k.pk).ok_or(Error::Argument)
        };
        let part = |p: &[u8]| unpack(p).ok_or(Error::Argument);
        let all = |of: &dyn Fn(&SecondLeg) -> Option<Result<Vec<u8>>>| -> Result<Vec<u8>> {
            let parts = e.legs.iter().filter_map(of);
            Ok(parts.collect::<Result<Vec<_>>>()?.concat())
        };
        let us = all(&|l| (l.window == 0).then(|| part(l.pu)))?;
        let vs = all(&|l| Some(part(l.own.pv)))?;
        let v_as = all(&|l| l.auditor.map(|c| part(c.pv)))?;
        let v_cs = all(&|l| l.second.map(|c| part(c.pv)))?;
        let pks = all(&|l| Some(key(&l.ua, l.own.key_version).map(<[u8]>::to_vec)))?;
        let auditor = at
            .state_auditor(e)?
            .zip(e.legs.first().and_then(|l| l.auditor));
        let pk_a = auditor.map(|(ua, c)| key(&ua, c.key_version)).transpose()?;
        let v_f = part(e.pv_f.ok_or(Error::Argument)?)?;
        let t = sum(
            &at.token,
            self.predecessor.as_ref(),
            self.window,
            &rec,
            false,
        )
        .map_err(|_| Error::Argument)?;
        let stmt = Aud2 {
            form,
            header: hd,
            pay_id: e.pay_id,
            block,
            pk_f: key(&from_ua, rec.key_version)?,
            pks: &pks,
            pk_a,
            pk_c,
            t: &t,
            us: &us,
            u_f: None,
            vs: &vs,
            v_f: &v_f,
            v_as: aud.then_some(&v_as[..]),
            v_cs: &v_cs,
        };
        Ok(stmt.encode().ok().map(|s| (op, s)))
    }

    fn words(
        &self,
        rec: &Record,
        (from_ua, send_counter): (Word, u64),
        s: &SecondProof,
        fee: u64,
    ) -> Header {
        Header {
            chain_id: self.at.chain_id,
            token: self.at.token,
            registry: self.registry,
            from_ua,
            beneficiary_ua: s.beneficiary_ua,
            fee,
            send_counter,
            p: rec.p,
            valid_until_block: s.valid_until_block,
            shield_in: rec.shield_in,
            chain_uid: self.at.chain_uid,
            envelope_binding: s.envelope_binding,
        }
    }
}

/// The rule block of a taxed entry under the terms of its landing.
fn tax_block(e: &SecondEntry, t: &LandedTerms) -> Result<TaxBlock> {
    let ua = |i: usize| e.legs.get(i).map(|l| l.ua);
    let envelopes = e.envelopes.each_ref();
    let envelopes = envelopes.map(|e| e.as_ref().map(|e| (e.bytes, e.kem_version)));
    let block = TaxBlock {
        payee: ua(0).ok_or(Error::Argument)?,
        tax_account: ua(1).ok_or(Error::Argument)?,
        fee_payee: ua(2).unwrap_or([0; 32]),
        tax_rate_lo: t.words.rate_lo.into(),
        tax_floor: t.words.floor,
        tax_rate_hi: t.words.rate_hi.into(),
        tax_cap: t.words.cap,
        min_amt: t.min_amt,
        fee_rate_lo: t.fee_rate_lo.into(),
        fee_floor: t.fee_floor,
        pay_id: e.pay_id,
        env_hash: env_hash(envelopes, e.sealed_ref),
    };
    TaxBlock::from_words(&block.words()).map_err(|_| Error::Argument)
}

impl PqzTokenKey {
    /// What this key, as C, learns of the entry `p` on its token, one of the excepted class: read only when the proof verifies here over the
    /// statement state gives. `Argument`, the key not used, for every condition of [`SecondAt`], a token of another class, a registered
    /// key that is not this one, and words that are not the entry's; then, before the proof is verified, `TokenKeyExposureNotAccepted`
    /// without `accept`.
    pub fn read_second_auditor(
        &self,
        p: &SecondProven,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<SecondOutcome> {
        let Some((key, e)) = self.second_proven(p, c, accept)? else {
            return Ok(SecondOutcome::ProofUnavailable);
        };
        Ok(SecondOutcome::Read(key.second_read(&p.at, &e)?))
    }

    /// [`PqzKey::disclose_second_auditor`] on this handle's token, after every refusal of [`Self::read_second_auditor`]; `None`: its
    /// [`SecondOutcome::ProofUnavailable`].
    pub fn disclose_second_auditor(
        &self,
        p: &SecondProven,
        c: &SecondKey,
        leg: usize,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Option<PqzSecondDisclosure>> {
        self.second_proven(p, c, accept)?
            .map(|(key, e)| key.opened(&p.at, &e, &p.registry, leg, SECOND_AUDITOR_KIND))
            .transpose()
    }

    /// [`Self::read_second_auditor`] of a payout of the pool (ops 20 to 22), its statement rebuilt from the pool's records.
    pub fn read_second_auditor_pool(
        &self,
        p: &SecondPoolProven,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<SecondOutcome> {
        let Some((key, e)) = self.second_pool_proven(p, c, accept)? else {
            return Ok(SecondOutcome::ProofUnavailable);
        };
        Ok(SecondOutcome::Read(key.second_read(&p.at, &e)?))
    }

    /// [`Self::disclose_second_auditor`] of a payout of the pool: C's copy is the payee's leg's.
    pub fn disclose_second_auditor_pool(
        &self,
        p: &SecondPoolProven,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Option<PqzSecondDisclosure>> {
        self.second_pool_proven(p, c, accept)?
            .map(|(key, e)| key.opened(&p.at, &e, &p.registry, 0, SECOND_AUDITOR_KIND))
            .transpose()
    }

    fn second_pool_proven<'a>(
        &self,
        p: &SecondPoolProven<'a>,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Option<(&PqzKey, SecondEntry<'a>)>> {
        let (key, e) = self.second_entry(&p.at, c, accept)?;
        if !e.words.pool() {
            return Err(Error::Argument);
        }
        let Some(s) = &p.source else {
            return Ok(None);
        };
        let block = e.terms.as_ref().map(|t| tax_block(&e, t)).transpose()?;
        Ok(p.holds(&e, s, &key.pk, block)?.then_some((key, e)))
    }

    /// The key and the entry `at` after every refusal on public words, and the holder's word. The key is not used.
    fn second_entry<'a>(
        &self,
        at: &SecondAt<'a>,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<(&PqzKey, SecondEntry<'a>)> {
        let key = self.of_words(&at.slot0, &at.chain_uid, &at.token)?;
        system(&at.slot2)?;
        if c.registered != key.pk {
            return Err(Error::Argument);
        }
        let e = at.checked(&c.ua, c.version)?;
        Ok((self.accepted(accept)?, e))
    }

    /// The key and the entry once its proof is verified; `None`: no such proof. The key is not used.
    fn second_proven<'a>(
        &self,
        p: &SecondProven<'a>,
        c: &SecondKey,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Option<(&PqzKey, SecondEntry<'a>)>> {
        let (key, e) = self.second_entry(&p.at, c, accept)?;
        let Some(s) = &p.source else {
            return Ok(None);
        };
        let Some((op, stmt)) = p.statement(&e, s, &key.pk)? else {
            return Ok(None);
        };
        let holds = pqzl::verify_fast(op, &stmt, s.proof).map_err(|_| Error::InternalFault)?;
        Ok(holds.then_some((key, e)))
    }
}
