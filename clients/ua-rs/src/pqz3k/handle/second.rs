// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! C's read of a payment with a second auditor on an opening token (SAU-0023, SAU-0024, SAU-0040). C opens its own sealed opening with
//! its KEM key, encrypts the payment again from the seed and compares bytes: first its own part, then the payee's whole holder check, the
//! tax account's leg and the state's auditor's part with it. Its PQZ key is no input, so no answer says anything about that key
//! (ARCH-POS-0013). UNAUDITED.
use super::tax::{keys_of, reader, LandingAuditor, LegKeys, Reader, Stored};
use super::*;
use crate::facade::pqz::second_build::SecondPlan;
use crate::facade::pqz::second_read::{
    PqzSecondRead, SecondAt, SecondCopy, SecondEntry, SecondLeg,
};
use crate::facade::pqz::{BuildRead, Draw, KeyCache, Mode, ProvenSecond, SecondTransfer, TaxError};
use pqz_ffi::tax::{check_second_auditor, RefContext, Reference};

/// The keys of the payment's other readers at the versions the entry names, public words of the same read.
#[derive(Clone, Copy, Debug)]
pub struct SecondKeys<'a> {
    pub payee: LegKeys<'a>,
    /// Of a taxed payment.
    pub tax_account: Option<LegKeys<'a>>,
    /// The state's auditor of the landing, where the entry has its copies.
    pub auditor: Option<LandingAuditor<'a>>,
}

/// What the seed opens to C. Its `Debug` shows nothing.
#[derive(PartialEq, Eq)]
pub struct PqzSecondOpened {
    pub read: PqzSecondRead,
    /// The tax of a taxed payment.
    pub tax: Option<u64>,
    /// `salt ‖ payNo` out of the sealed reference; `None`: no reference, or one that does not open.
    pub reference: Option<Reference>,
}
impl core::fmt::Debug for PqzSecondOpened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzSecondOpened { .. }")
    }
}

const MISSING: Refused = Refused::Input("the reader's part of the entry");

/// A party of a transfer's check, from its unpacked `v`.
fn party<'a>(
    ua: &'a [u8; 32],
    pk: &'a [u8; PK_BYTES],
    kem_pk: &'a [u8],
    v: &'a [u8; 128],
    c: &SecondCopy<'a>,
) -> Result<Party<'a>, Refused> {
    Ok(Party {
        ua,
        key_version: c.key_version,
        pk,
        kem_pk,
        v,
        opening: c.opening.ok_or(MISSING)?,
    })
}

/// A party of a taxed payment's check.
fn part<'a>(ua: [u8; 32], k: LegKeys<'a>, c: &SecondCopy<'a>) -> Result<Reader<'a>, Refused> {
    let opening = c.opening.ok_or(MISSING)?;
    reader(ua, c.key_version, k, c.pv, opening)
}

impl PqzKeyHandle {
    /// A transfer with C to one payee from the debit `d` under `terms`, to the parties `r` gives (SAU-0023), as [`Self::prove_tax_payment`]
    /// is a taxed payment's.
    pub fn prove_transfer_second_auditor(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &SecondTransfer,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Result<ProvenSecond, TaxError> {
        let draw = Draw::os()?;
        let h = self.payment_header(d, terms, r, mode)?;
        let plan = SecondPlan::new(r, pay, cache, (&self.ua, &self.pk[..]), h.fee())?;
        self.sender(d, |s| {
            Ok(plan.prove(s, &draw, &h, mode, self.version, self.secret.store_id()))
        })?
    }

    /// What this handle, as C, learns of the entry `at` on its opening token, or `None`, **unreadable**: one answer for every failure of
    /// its own opening and of the payee's check, for to C such a payment did not happen (SAU-0023). No verdict, and the KEM key unused:
    /// `NotThisHandle` for another chain, token, UA or key version, `NoOpening` for a token without the opening, `Wallet(Argument)` for every other
    /// condition of [`SecondAt`], `Input` for keys that are none or not the entry's, and [`NOT_CHECKED`].
    pub fn read_second_auditor(
        &self,
        at: &SecondAt,
        keys: &SecondKeys,
    ) -> Result<Option<PqzSecondOpened>, Refused> {
        self.live()?;
        if at.chain_uid != self.chain_uid
            || at.second_auditor != self.ua
            || !self.token_ok(&at.token)
        {
            return Err(Refused::NotThisHandle);
        }
        let e = at
            .checked(&self.ua, self.version)
            .map_err(Refused::Wallet)?;
        let (Some(l), Some(c)) = (e.legs.first(), e.legs.first().and_then(|l| l.second)) else {
            return Err(MISSING);
        };
        if c.opening.is_none() {
            return Err(Refused::NoOpening);
        }
        let auditor = match (l.auditor, keys.auditor) {
            (None, _) => None,
            (Some(a), Some(k)) if a.key_version == k.version => Some(k),
            (Some(_), Some(_)) => return Err(Refused::Input(NOT_CHECKED)),
            (Some(_), None) => {
                return Err(Refused::Input(
                    "an audited entry without the auditor's keys",
                ))
            }
        };
        match e.words.taxed() {
            false => self.second_transfer(at, &e, l, &c, keys, auditor),
            true => self.second_taxed(at, &e, &c, keys, auditor),
        }
    }

    fn second_transfer(
        &self,
        at: &SecondAt,
        e: &SecondEntry,
        l: &SecondLeg,
        c: &SecondCopy,
        keys: &SecondKeys,
        auditor: Option<LandingAuditor>,
    ) -> Result<Option<PqzSecondOpened>, Refused> {
        let pk = keys_of(keys.payee.pk, keys.payee.kem_pk)?;
        let u = lanes::<PK_BYTES>(l.pu, "P(u)")?;
        let v = lanes::<128>(l.own.pv, "P(v)")?;
        let v_c = lanes::<128>(c.pv, "P(v_c)")?;
        let a = match (l.auditor, auditor) {
            (Some(copy), Some(k)) => Some((
                copy,
                k.keys,
                keys_of(k.keys.pk, k.keys.kem_pk)?,
                lanes::<128>(copy.pv, "P(v_a)")?,
            )),
            _ => None,
        };
        let credit = op::Credit {
            chain_uid: &self.chain_uid,
            token: &at.token,
            u: &u,
            to: party(&l.ua, &pk, keys.payee.kem_pk, &v, &l.own)?,
            auditor: match &a {
                Some((copy, k, pk, v)) => Some(party(&k.ua, pk, k.kem_pk, v, copy)?),
                None => None,
            },
        };
        let own = party(&self.ua, &self.pk, &self.kem_pk, &v_c, c)?;
        let d = self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            op::check_second_auditor(ok, &credit, &own).map_err(|_| Refused::Input(NOT_CHECKED))
        })?;
        Ok(d.map(|d| PqzSecondOpened {
            read: PqzSecondRead::of(at, e, [Some(amount(&d))]),
            tax: None,
            reference: None,
        }))
    }

    fn second_taxed(
        &self,
        at: &SecondAt,
        e: &SecondEntry,
        c: &SecondCopy,
        keys: &SecondKeys,
        auditor: Option<LandingAuditor>,
    ) -> Result<Option<PqzSecondOpened>, Refused> {
        let record = at.tax.ok_or(MISSING)?.record;
        let tax = keys.tax_account.ok_or(Refused::Input(
            "a taxed entry without the tax account's keys",
        ))?;
        let ([payee, tax_leg, ..], own) = (
            &e.legs[..],
            LegKeys {
                pk: &self.pk[..],
                kem_pk: &self.kem_pk,
            },
        ) else {
            return Err(MISSING);
        };
        let legs = vec![
            part(payee.ua, keys.payee, &payee.own)?,
            part(tax_leg.ua, tax, &tax_leg.own)?,
        ];
        let state = match auditor {
            None => None,
            Some(k) if k.keys.ua != record.auditor_ua => {
                return Err(Refused::Input(
                    "the keys of another auditor than the landing's",
                ))
            }
            Some(k) => {
                let copies = [payee, tax_leg].map(|l| l.auditor.ok_or(MISSING));
                let [net, tax] = copies;
                let (net, tax) = (net?, tax?);
                let of = LegKeys {
                    pk: k.keys.pk,
                    kem_pk: k.keys.kem_pk,
                };
                let vs = vec![
                    *lanes::<128>(net.pv, "P(v_a)")?,
                    *lanes::<128>(tax.pv, "P(v_a)")?,
                ];
                Some((part(k.keys.ua, of, &net)?, vs))
            }
        };
        let own = part(self.ua, own, c)?;
        let v_c = vec![*lanes::<128>(c.pv, "P(v_c)")?];
        let stored = Stored {
            u: lanes::<PK_BYTES>(payee.pu, "P(u)")?,
            legs,
            auditor: state,
            second: Some((own, v_c)),
        };
        let read = self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            stored
                .with(&self.chain_uid, &at.token, |g| check_second_auditor(ok, g))
                .map_err(|_| Refused::Input(NOT_CHECKED))
        })?;
        Ok(read.map(|r| PqzSecondOpened {
            read: PqzSecondRead::of(at, e, [Some(amount(&r.d))]),
            tax: r.other.as_ref().map(amount),
            reference: e.sealed_ref.and_then(|sealed| {
                let at = RefContext {
                    chain_uid: &self.chain_uid,
                    token: &at.token,
                    payee: &payee.ua,
                    tax_account: &tax_leg.ua,
                    auditor: &record.auditor_ua,
                    second_auditor: Some(&self.ua),
                    pay_id: &e.pay_id,
                };
                at.open(&r.seed, sealed)
            }),
        }))
    }
}
