// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment of the scoped handle, on a token with the opening (PTX-0016, PTX-0020 `S = 1`): the gates and the lease are
//! the other debits' ([`super::debit`]), the payment's checks and its build `facade::pqz::tax_build`'s. And its reading
//! (PTX-0016, PTX-0022): the holder check of the reader's own leg decides the credit; the reference is read after it, and
//! nothing of it moves the outcome, a skip mark or a rollover (ARCH-POS-0013). UNAUDITED.
use super::debit::DebitTerms;
use super::second::VersionedKeys;
use super::{
    amount, lanes, offsets, slot_trivial, AuditorKeys, Checked, Debit, KeyClass, PqzKeyHandle,
    Reads, Refused, LAYOUT, NOT_CHECKED, OPEN_KEM, SEED,
};
use crate::facade::pqz::tax_build::Plan;
use crate::facade::pqz::{
    BuildRead, Draw, FeeBlob, Header, KeyCache, MainBlob, Mode, ProvenSecondTax, ProvenTax,
    Reference, SentAt, SentTax, TaxError, TaxPayment, TaxedBlob, TokenKeyClass,
};
use crate::pqz3k::entry_hash;
use pqz_ffi::stmt::PK_BYTES;
use pqz_ffi::tax::{
    check_auditor, check_recipient, Group, GroupAuditor, GroupLeg, GroupSecond, Party,
};
use std::sync::atomic::Ordering;

/// The keys of another reader of the group at the version the blob names.
#[derive(Clone, Copy, Debug)]
pub struct LegKeys<'a> {
    pub pk: &'a [u8],
    pub kem_pk: &'a [u8],
}

/// The auditor of a landing: its keys, and the version of its record they are of.
#[derive(Clone, Copy, Debug)]
pub struct LandingAuditor<'a> {
    pub version: u64,
    pub keys: AuditorKeys<'a>,
}

/// A pending credit of a taxed payment as the wallet read it: the slot, the code of the blob it names and that blob's record.
#[derive(Clone, Copy, Debug)]
pub struct TaxCredit<'a> {
    pub token: [u8; 20],
    pub index: u64,
    pub slot: [u8; 32],
    pub code: &'a [u8],
    pub record: &'a TaxedBlob,
    /// In the payment group the other party's keys: the tax account's for the payee, the payee's for the tax account.
    pub other: Option<VersionedKeys<'a>>,
    /// The auditor of the landing, `record.auditor_ua`, at the version the blob's tail names.
    pub auditor: Option<LandingAuditor<'a>>,
    pub reads: Reads,
}

/// The check of a taxed credit.
#[derive(PartialEq, Eq)]
pub struct TaxChecked {
    /// The credit's outcome, final before anything below was read.
    pub outcome: Checked,
    /// `N`, `T`, `F`: the reader's own leg, 0 the payee's, 1 the tax account's, 2 the fee payee's.
    pub leg: u8,
    /// The other leg of an accepted payment group: the tax for the payee, the net for the tax account; `None` if it has no digits.
    pub other: Option<u64>,
    /// The payment's `payId`; the fee blob does not hold it.
    pub pay_id: Option<[u8; 32]>,
    /// `salt ‖ payNo` of an accepted credit; `None` is "no reference", whatever the reason.
    pub reference: Option<Reference>,
}
/// Its name alone: it holds amounts and a document's number.
impl core::fmt::Debug for TaxChecked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TaxChecked")
    }
}

/// An auditor's read of a blob's group: per leg the amount of its copy (`None`: that copy has no digits) and whether an honest
/// recipient accepts the leg, for the auditor's own report, never sent.
#[derive(PartialEq, Eq)]
pub struct TaxAudited {
    pub legs: Vec<(Option<u64>, bool)>,
    pub reference: Option<Reference>,
}
impl core::fmt::Debug for TaxAudited {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TaxAudited")
    }
}

pub(super) type Pk = Box<[u8; PK_BYTES]>;
/// A reader's keys as the wallet gives them, their shape checked: a malformed local input is never a skip, which could become a
/// mark (core-l0 CPZ-2).
pub(super) fn keys_of(pk: &[u8], kem_pk: &[u8]) -> Result<Pk, Refused> {
    if kem_pk.len() != crate::ua_portable::KEM_PK_LENGTH || kem_pk.first() != Some(&1) {
        return Err(Refused::Input("another reader's opening KEM key"));
    }
    let canonical = |c: &[u8; 8]| u64::from_be_bytes(*c) < pqz_ffi::stmt::Q;
    Some(pk.to_vec().into_boxed_slice())
        .filter(|p| p.as_chunks::<8>().0.iter().all(canonical))
        .and_then(|p| p.try_into().ok())
        .ok_or(Refused::Input("another reader's PQZ key"))
}

/// The auditor and its copies, in leg order.
pub(super) type Auditor<'a> = (Reader<'a>, Vec<[u8; 128]>);

/// The second auditor in a group of its payment (SAU-0024).
pub(super) enum StoredSecond<'a> {
    /// The payment has none.
    No,
    /// The payment group: its part, one copy of the payee's leg.
    Reads(Auditor<'a>),
    /// The fee group: it reads nothing there.
    Named,
}

/// A group as stored, unpacked: the legs' `(UA, version, PQZ key, KEM key, v, opening)`, the auditor's part, and the second auditor's.
pub(super) struct Stored<'a> {
    pub(super) u: Pk,
    pub(super) legs: Vec<Reader<'a>>,
    pub(super) auditor: Option<Auditor<'a>>,
    pub(super) second: StoredSecond<'a>,
}
pub(super) struct Reader<'a> {
    pub(super) ua: [u8; 32],
    pub(super) version: u64,
    pub(super) pk: Pk,
    pub(super) kem_pk: &'a [u8],
    pub(super) v: Box<[u8; 128]>,
    pub(super) opening: &'a [u8],
}
impl Reader<'_> {
    fn party(&self) -> Party<'_> {
        Party {
            ua: &self.ua,
            key_version: self.version,
            pk: &self.pk,
            kem_pk: self.kem_pk,
        }
    }
}
/// A reader of several legs, as pqz-ffi takes it.
fn copies<'a>((a, vs): &'a Auditor<'_>) -> GroupAuditor<'a> {
    GroupAuditor {
        who: a.party(),
        vs,
        opening: a.opening,
    }
}
/// The part `(pv, opening)` of the reader `ua` with its keys `k` at `version`.
pub(super) fn reader<'a>(
    ua: [u8; 32],
    version: u64,
    k: LegKeys<'a>,
    pv: &[u8],
    opening: &'a [u8],
) -> Result<Reader<'a>, Refused> {
    Ok(Reader {
        ua,
        version,
        pk: keys_of(k.pk, k.kem_pk)?,
        kem_pk: k.kem_pk,
        v: lanes::<128>(pv, "P(v)")?,
        opening,
    })
}
impl Stored<'_> {
    pub(super) fn with<R>(
        &self,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        f: impl FnOnce(&Group) -> R,
    ) -> R {
        let legs: Vec<GroupLeg> = self
            .legs
            .iter()
            .map(|l| GroupLeg {
                who: l.party(),
                v: &l.v,
                opening: l.opening,
            })
            .collect();
        f(&Group {
            chain_uid,
            token,
            u: &self.u,
            legs: &legs,
            auditor: self.auditor.as_ref().map(copies),
            second: match &self.second {
                StoredSecond::No => None,
                StoredSecond::Reads(c) => Some(GroupSecond::Reads(copies(c))),
                StoredSecond::Named => Some(GroupSecond::Named),
            },
        })
    }
}

/// The auditor's part of a group: `None` with the auditor off; its keys as given must be the landing's. [`NOT_CHECKED`] for keys of
/// another version than the blob names: the check would fail for them and its skip could become a mark (MOK-0006).
fn auditor_part<'a>(
    r: &TaxedBlob,
    keys: Option<LandingAuditor<'a>>,
    copies: &[Option<&[u8]>],
    version: Option<&u64>,
    opening: Option<&&'a [u8]>,
) -> Result<Option<Auditor<'a>>, Refused> {
    if !r.auditor_on {
        return Ok(None);
    }
    let LandingAuditor {
        version: of,
        keys: a,
    } = keys.ok_or(Refused::Input("an audited leg without the auditor's keys"))?;
    if a.ua != r.auditor_ua {
        return Err(Refused::Input(
            "the keys of another auditor than the landing's",
        ));
    }
    let vs = copies
        .iter()
        .map(|c| lanes::<128>(c.unwrap_or_default(), "P(v_a)").map(|v| *v))
        .collect::<Result<Vec<_>, _>>()?;
    let missing = Refused::Input("the auditor's part of the blob");
    let version = *version.ok_or(missing)?;
    if version != of {
        return Err(Refused::Input(NOT_CHECKED));
    }
    Ok(Some((
        Reader {
            ua: a.ua,
            version,
            pk: keys_of(a.pk, a.kem_pk)?,
            kem_pk: a.kem_pk,
            v: Box::new([0; 128]),
            opening: opening.ok_or(missing)?,
        },
        vs,
    )))
}

/// The payment group of a main blob, `keys` in leg order.
fn payment_group<'a>(
    b: &MainBlob<'a>,
    r: &TaxedBlob,
    keys: [LegKeys<'a>; 2],
    auditor: Option<LandingAuditor<'a>>,
) -> Result<Stored<'a>, Refused> {
    let missing = Refused::Input("the leg's part of the blob");
    let legs = [b.payee, b.tax_account]
        .into_iter()
        .zip(keys)
        .enumerate()
        .map(|(i, (ua, k))| {
            let version = *b.tail.kv.get(i).ok_or(missing)?;
            reader(ua, version, k, b.pv[i], b.openings.get(i).ok_or(missing)?)
        })
        .collect::<Result<Vec<_>, Refused>>()?;
    Ok(Stored {
        u: lanes::<PK_BYTES>(b.pu_pay, "P(u)")?,
        legs,
        auditor: auditor_part(r, auditor, &b.pv_a, b.tail.kv.get(2), b.openings.get(2))?,
        second: StoredSecond::No,
    })
}

/// The fee group of a fee blob, `k` the fee payee's keys.
fn fee_group<'a>(
    b: &FeeBlob<'a>,
    r: &TaxedBlob,
    k: LegKeys<'a>,
    auditor: Option<LandingAuditor<'a>>,
) -> Result<Stored<'a>, Refused> {
    let missing = Refused::Input("the leg's part of the blob");
    let version = *b.kv.first().ok_or(missing)?;
    let opening = b.openings.first().ok_or(missing)?;
    let leg = reader(b.fee_payee, version, k, b.pv, opening)?;
    Ok(Stored {
        u: lanes::<PK_BYTES>(b.pu_fee, "P(u)")?,
        legs: vec![leg],
        auditor: auditor_part(r, auditor, &[b.pv_a], b.kv.get(1), b.openings.get(1))?,
        second: StoredSecond::No,
    })
}

impl PqzKeyHandle {
    /// A taxed payment from the debit `d` under `terms`, to the parties `r` gives; `mode` the token's `disclosureMode`. Refused
    /// before the seed is used: every name of the builder but the balance's, a read of another token or class
    /// (`NotThisHandle`), an `msig` as a credited party (`MsigRecipient`), and all that a debit's gates refuse.
    pub fn prove_tax_payment(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Result<ProvenTax, TaxError> {
        let draw = Draw::os()?;
        self.tax_payment(d, terms, r, pay, mode, cache, &draw)
    }

    /// [`Self::prove_tax_payment`] with the second auditor `second_auditor` on the payee's leg, a reader of the payment group (SAU-0024).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_tax_payment_second_auditor(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &TaxPayment,
        second_auditor: &[u8; 32],
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Result<ProvenSecondTax, TaxError> {
        let draw = Draw::os()?;
        let h = self.payment_header(d, terms, r, mode)?;
        let pk = Some(&self.pk[..]);
        let plan = Plan::new(r, pay, cache, pk, h.fee())?;
        let plan = plan.with_second(r, cache, *second_auditor, Some(&self.ua), pk)?;
        self.sender(d, |s| {
            let store = self.secret.store_id();
            Ok(ProvenSecondTax::prove(
                plan,
                s,
                &draw,
                &h,
                mode,
                self.version,
                store,
                false,
            ))
        })?
    }

    /// The header of a payment of this handle's from the debit `d` to the parties of `r`, its envelope word the final one.
    pub(super) fn payment_header(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        mode: Mode,
    ) -> Result<Header, TaxError> {
        self.live()?;
        let class = match self.class {
            KeyClass::OffchainShared => TokenKeyClass::OffchainShared,
            KeyClass::OffchainToken => TokenKeyClass::OffchainToken { opening: true },
        };
        if (r.class, r.token, r.chain_uid, r.registry)
            != (class, d.token, self.chain_uid, terms.registry)
        {
            return Err(Refused::NotThisHandle.into());
        }
        let (_, h) = self.header(d, terms)?;
        Ok(h.bound(mode, terms.verifier_fee))
    }

    #[allow(clippy::too_many_arguments)]
    fn tax_payment(
        &self,
        d: &Debit,
        terms: &DebitTerms,
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
        draw: &Draw,
    ) -> Result<ProvenTax, TaxError> {
        let h = self.payment_header(d, terms, r, mode)?;
        let plan = Plan::new(r, pay, cache, Some(&self.pk[..]), h.fee())?;
        self.sender(d, |s| {
            Ok(plan.prove(s, draw, &h, mode, self.version, self.secret.store_id()))
        })?
    }

    /// The holder check of a taxed credit on this handle's own leg (PTX-0022, CLI-SGN-0051), as [`Self::check`] is an op 1
    /// credit's: refused as there for inputs that are missing, malformed or another handle's; every failure of the check itself
    /// is one skip. The PQZ secret is no input. Then, of an accepted credit alone, the other leg's amount and the reference.
    /// [`NOT_CHECKED`], never a skip: the auditor's or the other party's keys of another version than the blob names and, for a group's
    /// handle, an audited credit whose reads are not of a finalized block by a strict majority (MOK-0006).
    pub fn check_tax(&self, c: &TaxCredit) -> Result<TaxChecked, Refused> {
        self.live()?;
        if slot_trivial(&c.slot) {
            return Err(Refused::Input("a TRIVIAL entry: accepted without a check"));
        }
        if !c.record.opening {
            return Err(Refused::NoOpening);
        }
        if !self.token_ok(&c.token) {
            return Err(Refused::NotThisHandle);
        }
        if self.group && c.record.auditor_on && !(c.reads.finalized && c.reads.strict_majority) {
            return Err(Refused::Input(NOT_CHECKED));
        }
        let own = LegKeys {
            pk: &self.pk[..],
            kem_pk: &self.kem_pk,
        };
        let not_blob = |_| Refused::Input("not the blob its record says");
        let (pkp, vp) = (LAYOUT.pkp, LAYOUT.vp);
        let main;
        let (leg, at, stored) = if c.record.part == 2 {
            main = None;
            let b = FeeBlob::parse(c.code, c.record).map_err(not_blob)?;
            if b.fee_payee != self.ua {
                return Err(Refused::NotThisHandle);
            }
            (2, (0, pkp), fee_group(&b, c.record, own, c.auditor)?)
        } else {
            let b = MainBlob::parse(c.code, c.record).map_err(not_blob)?;
            let other = c.other.ok_or(Refused::Input("the other party's keys"))?;
            let copies = 1 + usize::from(c.record.auditor_on);
            let (leg, keys, v_at) = if b.payee == self.ua {
                (0, [own, other.keys], 16 + pkp)
            } else if b.tax_account == self.ua {
                (1, [other.keys, own], 48 + pkp + copies * vp)
            } else {
                return Err(Refused::NotThisHandle);
            };
            let g = payment_group(&b, c.record, keys, c.auditor)?;
            main = Some(b);
            (leg, (16, v_at), g)
        };
        // a payment group's index, or the one leg of a fee group
        let mine = stored.legs.get(usize::from(leg % 2));
        if mine.map(|l| l.version) != Some(self.version) {
            return Err(Refused::NotThisHandle);
        }
        let other = stored.legs.get(usize::from(leg ^ 1));
        if main.is_some() && other.map(|l| l.version) != c.other.map(|o| o.version) {
            return Err(Refused::Input(NOT_CHECKED));
        }
        if offsets(&c.slot) != at {
            return Err(Refused::Input("the slot's offsets are not this leg's"));
        }
        let content = entry_hash(c.index, &c.slot, Some(c.code));
        let read = self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            stored
                .with(&self.chain_uid, &c.token, |g| check_recipient(ok, g, leg))
                .map_err(|_| Refused::Input(NOT_CHECKED))
        })?;
        let digits = read.as_ref().map(|r| r.d);
        let outcome = self.outcome(c.token, c.index, content, c.reads, digits);
        // the outcome is final: what follows is read out of an accepted credit and changes nothing above
        let reference = main.as_ref().and_then(|b| {
            let seed = &read.as_ref()?.seed;
            b.ref_context(c.record, &self.chain_uid, &c.token)
                .open(seed, b.sealed_ref?)
        });
        Ok(TaxChecked {
            outcome,
            leg,
            other: read.as_ref().and_then(|r| r.other.as_ref().map(amount)),
            pay_id: main.map(|b| b.pay_id),
            reference,
        })
    }

    /// The group of a blob as its auditor of the landing reads it (PTX-0034), this handle the auditor's of the version the blob
    /// names: `Ok(None)`, unreadable, when its own opening does not pass the check, alike for every reason. `keys`: of the payment
    /// group in a main blob the payee's, then the tax account's; of the hidden fee in a fee blob (`record.part` 2) the fee
    /// payee's, and there is no reference. [`NOT_CHECKED`] for keys of another version than the blob names: with them a good leg would be
    /// said to be one its recipient cannot read.
    pub fn audit_tax(
        &self,
        token: &[u8; 20],
        code: &[u8],
        record: &TaxedBlob,
        keys: &[VersionedKeys],
    ) -> Result<Option<TaxAudited>, Refused> {
        self.live()?;
        if !record.opening {
            return Err(Refused::NoOpening);
        }
        let not_blob = |_| Refused::Input("not the blob its record says");
        let (main, fee) = if record.part == 2 {
            (None, Some(FeeBlob::parse(code, record).map_err(not_blob)?))
        } else {
            (Some(MainBlob::parse(code, record).map_err(not_blob)?), None)
        };
        let version = match (&main, &fee) {
            (Some(b), _) => b.tail.kv.get(2),
            (_, Some(b)) => b.kv.get(1),
            _ => None,
        };
        if !self.token_ok(token)
            || !record.auditor_on
            || record.auditor_ua != self.ua
            || version != Some(&self.version)
        {
            return Err(Refused::NotThisHandle);
        }
        let own = Some(LandingAuditor {
            version: self.version,
            keys: AuditorKeys {
                ua: self.ua,
                pk: &self.pk[..],
                kem_pk: &self.kem_pk,
            },
        });
        let stored = match (&main, &fee, keys) {
            (Some(b), _, [payee, tax]) => payment_group(b, record, [payee.keys, tax.keys], own)?,
            (_, Some(b), [payee]) => fee_group(b, record, payee.keys, own)?,
            _ => return Err(Refused::Input("one key for each leg of the group")),
        };
        if stored
            .legs
            .iter()
            .zip(keys)
            .any(|(l, k)| l.version != k.version)
        {
            return Err(Refused::Input(NOT_CHECKED));
        }
        let read = self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            stored
                .with(&self.chain_uid, token, |g| check_auditor(ok, g))
                .map_err(|_| Refused::Input(NOT_CHECKED))
        })?;
        Ok(read.map(|(legs, seed)| TaxAudited {
            legs: legs
                .iter()
                .map(|l| (l.d.as_ref().map(amount), l.recipient_reads))
                .collect(),
            reference: main.as_ref().and_then(|b| {
                b.ref_context(record, &self.chain_uid, token)
                    .open(&seed, b.sealed_ref?)
            }),
        }))
    }

    /// A past taxed debit of this handle's own (PTX-0034, the sender's path), the handle of the version it was made with: the
    /// balance it left, the amounts, the reference. `Wallet(Argument)`: not this key's debit, nothing decrypted.
    pub fn read_sent_tax(&self, at: &SentAt) -> Result<SentTax, Refused> {
        self.live()?;
        if (at.chain_uid, at.from_ua) != (self.chain_uid, self.ua)
            || !self.token_ok(&at.token)
            || !at.record.opening
        {
            return Err(Refused::NotThisHandle);
        }
        self.leased(SEED, |s| {
            let seed: &[u8; 32] = s.try_into().map_err(|_| Refused::KeyRevoked)?;
            at.open(seed, || {
                self.loads.fetch_add(1, Ordering::SeqCst);
            })
            .map_err(Refused::Wallet)
        })
    }
}
