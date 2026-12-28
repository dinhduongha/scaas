// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payer's own reading of a taxed payment from the pool, from state (PPX-0013, PPX-0044, PPX-0051).
//!
//! ```text
//! page    every "taxed step B landed" entry, matched or not: nf, the main blob and its record, the fee blob and its record, the
//!         key of every (UA, version) their tails name, the envelopes' payment KEM keys
//! match   seed_pay from fvkSeed, nf, the blob's salt and those keys -> each group encrypted again
//!         -> every stored u, v and auditor's copy equal, else another payer's: nothing is read of it
//! read    N, T, F from what was encrypted; then `payNo` from an envelope's coins or the sealed reference's key
//! ```
//!
//! The stored `ownTag` is zero on every payout of the pool and says nothing of who paid. No KEM secret and no PQZ secret is used;
//! what is read are ciphertexts this wallet made. The full view handle reads the same and proves nothing. UNAUDITED.
use super::derive::Elem;
use super::request::PqzPoolToken;
use super::slot::Leased;
use super::{PqzPoolFull, PqzPoolSpend};
use crate::facade::pqz::{sender_amount, FeeBlob, LandedTerms, MainBlob, Reference, TaxedBlob};
use crate::facade::pqz_pack::unpack;
use crate::pqz3k::Origin;
use crate::wallet::{Error, Result};
use pqz_ffi::pqzl::{try_enc_win, PK_BYTES};
use pqz_ffi::tax::{open_own_envelope, EnvelopeAt, FAMILY_PQZ};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

type Word = [u8; 32];

/// The PQZ key a UA had at `version`, as the registry stores it.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolTaxKey<'a> {
    pub ua: Word,
    pub version: u64,
    pub pk: &'a [u8],
}

/// A landed taxed step B as the pages give it.
#[derive(Clone, Copy)]
pub struct PqzPoolTaxAt<'a> {
    pub nullifier: Elem,
    /// The code of the main blob and its record (`taxedBlob`).
    pub main: (&'a [u8], &'a TaxedBlob),
    /// The fee blob and its record, where the main blob's record names one.
    pub fee: Option<(&'a [u8], &'a TaxedBlob)>,
    /// Of every party the blobs' tails name; the auditor is the record's, never the token's current one.
    pub keys: &'a [PqzPoolTaxKey<'a>],
    /// By role, the payment KEM key of the envelope's recipient at the version the blob names.
    pub kem_keys: [Option<&'a [u8]>; 2],
}

name_alone!(PqzPoolTaxAt<'a>);

/// The wallet's own taxed payment, read back.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolTaxPaid {
    pub payee: Word,
    pub tax_account: Word,
    pub fee_payee: Option<Word>,
    pub net: u64,
    pub tax: u64,
    /// 0 without a fee leg.
    pub hidden_fee: u64,
    pub class: u8,
    pub terms: LandedTerms,
    pub pay_id: Word,
    /// `salt ‖ payNo`; `None`: the payment carries none, or it does not reopen with the keys given. It decides nothing else.
    pub reference: Option<Reference>,
}
/// Its name alone: it holds amounts and a document's number.
impl core::fmt::Debug for PqzPoolTaxPaid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzPoolTaxPaid")
    }
}

type Pk = [u8; PK_BYTES];
/// A leg as stored: whose, its key and version, `P(v)`, the auditor's copy.
struct Leg<'a> {
    ua: Word,
    pk: &'a Pk,
    version: u64,
    pv: &'a [u8],
    pv_a: Option<&'a [u8]>,
}

/// `seed_grp(g)` (PTX-0022) of `seed` over the group's legs; `g` 1 the payment's, 2 the fee's.
fn group_seed(seed: &Word, g: u32, legs: &[Leg]) -> Zeroizing<Word> {
    let mut h = Shake256::default();
    h.update(b"SCAAS-PQZ-ENC-TAXGRP-V1");
    h.update(seed);
    h.update(&g.to_be_bytes());
    for l in legs {
        h.update(&l.ua);
        h.update(&crate::keccak256(l.pk));
    }
    let mut out = Zeroizing::new([0; 32]);
    h.finalize_xof().read(&mut *out);
    out
}

/// The amounts of a group stored as `pu` and its legs, encrypted again under `seed`: `None` unless `u`, every `v` and every copy
/// for the auditor (leg `i`'s at window `i`) are what this seed encrypts.
fn group_amounts(
    seed: &Word,
    pu: &[u8],
    legs: &[Leg],
    pk_a: Option<&Pk>,
) -> Result<Option<Vec<u64>>> {
    let part = |p: &[u8]| unpack(p).ok_or(Error::Argument);
    let mut pks: Vec<&Pk> = legs.iter().map(|l| l.pk).collect();
    let mut win = vec![0u8; legs.len()];
    if let Some(a) = pk_a {
        pks.extend(legs.iter().map(|_| a));
        win.extend(0..legs.len() as u8);
    }
    let zeros = vec![[0; 16]; pks.len()];
    let enc = try_enc_win(&pks, Some(&win), &zeros, seed).map_err(|_| Error::InternalFault)?;
    let Some(mut enc) = enc else { return Ok(None) };
    let mut same = enc.u[..] == part(pu)?[..];
    let mut amounts = vec![];
    for (i, l) in legs.iter().enumerate() {
        let mut at = |p: &[u8], i: usize| -> Result<u64> {
            let zero = enc.vs.get(i).ok_or(Error::InternalFault)?;
            let (amount, ok) = sender_amount(&part(p)?, zero);
            same &= bool::from(ok);
            Ok(amount)
        };
        let amount = at(l.pv, i)?;
        let copy = match (pk_a, l.pv_a) {
            (Some(_), Some(p)) => at(p, legs.len() + i)?,
            _ => amount,
        };
        same &= copy == amount;
        amounts.push(amount);
    }
    enc.vs.iter_mut().for_each(Zeroize::zeroize); // the legs' masks
    Ok(same.then_some(amounts))
}

impl Leased<'_> {
    fn tax_paid(&self, t: &PqzPoolToken, at: &PqzPoolTaxAt<'_>) -> Result<Option<PqzPoolTaxPaid>> {
        let no = |_| Error::Argument;
        let (code, r) = at.main;
        let b = MainBlob::parse(code, r).map_err(no)?;
        let terms = b.terms.ok_or(Error::Argument)?;
        let own = Origin::Pool {
            nullifier: at.nullifier,
        };
        if b.tail.origin != Some(own) {
            return Err(Error::Argument);
        }
        let fee_blob = match (at.fee, r.fee_leg && !r.fee_shared) {
            (Some((code, f)), true) => {
                // the two blobs of one payment say the same of it
                let of = |r: &TaxedBlob| {
                    (
                        r.pool,
                        r.opening,
                        r.auditor_on,
                        r.auditor_epoch,
                        r.auditor_ua,
                    )
                };
                if of(f) != of(r) {
                    return Err(Error::Argument);
                }
                let f = FeeBlob::parse(code, f).map_err(no)?;
                Some((f.origin == own).then_some(f).ok_or(Error::Argument)?)
            }
            (None, false) => None,
            _ => return Err(Error::Argument),
        };
        let key = |ua: &Word, version: u64| {
            let k = at.keys.iter().find(|k| (k.ua, k.version) == (*ua, version));
            k.and_then(|k| <&Pk>::try_from(k.pk).ok())
                .ok_or(Error::Argument)
        };
        let mut kv = b.tail.kv.iter().copied();
        let mut leg = |ua: Word, pv, pv_a| -> Result<Leg<'_>> {
            let version = kv.next().ok_or(Error::Argument)?;
            Ok(Leg {
                ua,
                pk: key(&ua, version)?,
                version,
                pv,
                pv_a,
            })
        };
        let mut group = vec![
            leg(b.payee, b.pv[0], b.pv_a[0])?,
            leg(b.tax_account, b.pv[1], b.pv_a[1])?,
        ];
        if let Some(f) = &b.fee {
            group.push(leg(f.fee_payee, f.pv, f.pv_a)?);
        }
        let fee_group = match &fee_blob {
            Some(f) => {
                let version = *f.kv.first().ok_or(Error::Argument)?;
                Some(Leg {
                    ua: f.fee_payee,
                    pk: key(&f.fee_payee, version)?,
                    version,
                    pv: f.pv,
                    pv_a: f.pv_a,
                })
            }
            None => None,
        };
        let auditor = match r.auditor_on {
            true => {
                let version = kv.next().ok_or(Error::Argument)?;
                Some((key(&r.auditor_ua, version)?, version))
            }
            false => None,
        };
        let pk_a = auditor.map(|a| a.0);

        let legs = group.iter().chain(&fee_group);
        let seed = self.seed_pay(
            t,
            &at.nullifier,
            b.salt,
            legs.map(|l| (l.ua, &l.pk[..], l.version)),
            auditor.map(|a| (&a.0[..], a.1)),
        )?;
        let Some(mut amounts) =
            group_amounts(&group_seed(&seed, 1, &group), b.pu_pay, &group, pk_a)?
        else {
            return Ok(None);
        };
        if let (Some(l), Some(f)) = (&fee_group, &fee_blob) {
            let l = core::slice::from_ref(l);
            match group_amounts(&group_seed(&seed, 2, l), f.pu_fee, l, pk_a)? {
                Some(a) => amounts.extend(a),
                // the payment group is this wallet's own: this is no other payer's blob
                None => return Err(Error::Argument),
            }
        }
        let amount = |i: usize| amounts.get(i).copied();

        // the payment is this wallet's own; what follows changes nothing above
        let envelope = |role: u8| {
            let i = usize::from(role);
            let e = (*b.envelopes.get(i)?)?;
            let to = EnvelopeAt {
                family: FAMILY_PQZ,
                role,
                chain_uid: &t.chain_uid,
                token: &t.token,
                recipient: if role == 0 { &b.payee } else { &b.tax_account },
                kem_version: e.kem_version,
                pay_id: &b.pay_id,
            };
            open_own_envelope(&to, &seed, (*at.kem_keys.get(i)?)?, e.bytes)
        };
        let reference = match (b.sealed_ref, &group[..]) {
            (Some(s), [payee, tax, ..]) => b
                .ref_context(r, &t.chain_uid, &t.token)
                .open_own(&seed, payee.pk, tax.pk, s),
            _ => envelope(0).or_else(|| envelope(1)),
        };
        Ok(Some(PqzPoolTaxPaid {
            payee: b.payee,
            tax_account: b.tax_account,
            fee_payee: b.fee.map(|f| f.fee_payee).or(fee_blob.map(|f| f.fee_payee)),
            net: amount(0).ok_or(Error::InternalFault)?,
            tax: amount(1).ok_or(Error::InternalFault)?,
            hidden_fee: amount(2).unwrap_or(0),
            class: r.tax_class,
            terms,
            pay_id: b.pay_id,
            reference,
        }))
    }
}

macro_rules! payer {
    ($($t:ty),*) => {$(
        impl $t {
            /// This wallet's own taxed payment at one entry of the spend log (module doc), asked of every such entry of a page.
            /// `None`: another payer's; nothing was read of it. `Argument`: bytes that are not their record's, a payout that is
            /// not the pool's taxed one, a key of the blobs' tails that was not given, or a fee blob that is not the one of this
            /// wallet's payment: the page is read again, never skipped.
            pub fn read_tax_payment(
                &self,
                t: &PqzPoolToken,
                at: &PqzPoolTaxAt<'_>,
            ) -> Result<Option<PqzPoolTaxPaid>> {
                self.0.leased(|l| l.tax_paid(t, at))
            }
        }
    )*};
}
payer!(PqzPoolSpend, PqzPoolFull);
