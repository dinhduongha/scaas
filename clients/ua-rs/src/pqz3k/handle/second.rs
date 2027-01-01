// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The readers of a payment with a second auditor C on an opening token (SAU-0023, SAU-0024, SAU-0040): C itself, whoever holds one of
//! its credits, and the state's auditor. Each opens its own sealed opening with its KEM key, encrypts the payment again from the seed and
//! compares bytes; the PQZ key is no input, so no answer says anything about that key (ARCH-POS-0013). C's check is its own part, then the
//! payee's whole holder check with the tax account's leg and the state's auditor's part. A holder's is its own leg's, as without C: what C can read
//! is reported beside it and decides nothing. UNAUDITED.
use super::tax::{reader, LandingAuditor, LegKeys, Reader, Stored, StoredSecond};
use super::*;
use crate::facade::pqz::second_build::SecondPlan;
use crate::facade::pqz::second_read::{
    PqzSecondNamed, PqzSecondRead, SecondAt, SecondCopy, SecondEntry, SecondLeg,
};
use crate::facade::pqz::{
    BuildRead, Draw, KeyCache, Mode, ProvenSecond, SecondSentAt, SecondTransfer, SentTax, TaxError,
};
use pqz_ffi::tax::{self as grp, GroupSeed, RefContext, Reference};
use std::sync::atomic::Ordering;

/// A reader's keys and the version of its record they are of.
#[derive(Clone, Copy, Debug)]
pub struct VersionedKeys<'a> {
    pub version: u64,
    pub keys: LegKeys<'a>,
}

/// The keys of the entry's readers at the versions the entry names, public words of the same read. A reader needs those of its own group: of
/// the payment every other one's, of a hidden fee the fee payee's and the state's auditor's. Its own are its handle's, whatever stands here.
/// [`NOT_CHECKED`], and no outcome, for keys of another version than the entry names and for one PQZ key given for two readers of the group:
/// a check with them would say of a good payment that a reader cannot read it (SAU-0040).
#[derive(Clone, Copy, Debug, Default)]
pub struct SecondKeys<'a> {
    pub payee: Option<VersionedKeys<'a>>,
    /// Of a taxed payment.
    pub tax_account: Option<VersionedKeys<'a>>,
    pub fee_payee: Option<VersionedKeys<'a>>,
    /// The state's auditor of the landing, where the entry has its copies.
    pub auditor: Option<LandingAuditor<'a>>,
    pub second_auditor: Option<VersionedKeys<'a>>,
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

/// A pending credit of a payment with C as the wallet read it: the slot, and the entry whose reference the origin in the slot's own blob gives.
#[derive(Clone, Copy, Debug)]
pub struct SecondCredit<'a> {
    pub index: u64,
    pub slot: [u8; 32],
    pub at: SecondAt<'a>,
    /// The addresses `secondAuditorOf` gives for that reference, `blob` and `other`: the slot's blob is one of them (SAU-0038).
    pub blobs: [[u8; 20]; 2],
    pub reads: Reads,
}

/// The check of a credit of a payment with C.
#[derive(PartialEq, Eq)]
pub struct SecondChecked {
    /// The credit's outcome, final before anything below was read.
    pub outcome: Checked,
    /// 0 the payee's leg, 1 the tax account's, 2 the fee payee's.
    pub leg: u8,
    /// Whom the payment named, whether the state's auditor has a copy, `payId`.
    pub named: PqzSecondNamed,
    /// Of an accepted credit of the payment group: whether C can read the payment. `false`: to C it did not happen (SAU-0023).
    pub second_reads: Option<bool>,
    /// The other leg of an accepted taxed payment: the tax for the payee, the net for the tax account.
    pub other: Option<u64>,
    pub reference: Option<Reference>,
}
/// Its name alone: it holds amounts and a document's number.
impl core::fmt::Debug for SecondChecked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondChecked { .. }")
    }
}

/// The state's auditor's read of one group of an entry with C: per leg the amount of its copy (`None`: that copy has no digits) and whether
/// an honest recipient accepts the leg; whether C can read the payment. For its own report, never sent.
#[derive(PartialEq, Eq)]
pub struct SecondAudited {
    pub legs: Vec<(Option<u64>, bool)>,
    /// `None` of a hidden fee, in which C reads nothing.
    pub second_reads: Option<bool>,
    pub reference: Option<Reference>,
}
impl core::fmt::Debug for SecondAudited {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondAudited { .. }")
    }
}

/// The group of an entry one opening covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondGroup {
    /// The payee's leg and, taxed, the tax account's.
    Payment,
    /// The hidden fee's.
    Fee,
}

/// Which reader of the entry this handle is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Leg(usize),
    Auditor,
    Second,
}

const MISSING: Refused = Refused::Input("the reader's part of the entry");
/// A check that did not run is a refusal: no outcome, no skip.
const NOT_RUN: fn(pqz_ffi::NodeFault) -> Refused = |_| Refused::Input(NOT_CHECKED);
const NO_KEYS: Refused = Refused::Input("a reader of the entry without its keys");

/// The keys `k`, of the version `named` by the entry or refused, as the auditor's are.
fn of_version(k: Option<VersionedKeys>, named: u64) -> Result<LegKeys, Refused> {
    let k = k.ok_or(NO_KEYS)?;
    if k.version != named {
        return Err(Refused::Input(NOT_CHECKED));
    }
    Ok(k.keys)
}

/// The part of the reader `ua` with its keys `k`.
fn part<'a>(ua: [u8; 32], k: LegKeys<'a>, c: &SecondCopy<'a>) -> Result<Reader<'a>, Refused> {
    let opening = c.opening.ok_or(MISSING)?;
    reader(ua, c.key_version, k, c.pv, opening)
}

/// A transfer's group as pqz-ffi takes it, C apart from the credit.
fn credit<R>(
    s: &Stored,
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    f: impl FnOnce(&op::Credit, &Party) -> R,
) -> Result<R, Refused> {
    let ([to], StoredSecond::Reads((c, v_c))) = (&s.legs[..], &s.second) else {
        return Err(MISSING);
    };
    let auditor = match &s.auditor {
        None => None,
        Some((a, v_a)) => Some(sealed(a, v_a.first().ok_or(MISSING)?)),
    };
    Ok(f(
        &op::Credit {
            chain_uid,
            token,
            u: &s.u,
            to: sealed(to, &to.v),
            auditor,
        },
        &sealed(c, v_c.first().ok_or(MISSING)?),
    ))
}

/// The reader `r` with its ciphertext `v`.
fn sealed<'a>(r: &'a Reader<'_>, v: &'a [u8; 128]) -> Party<'a> {
    Party {
        ua: &r.ua,
        key_version: r.version,
        pk: &r.pk,
        kem_pk: r.kem_pk,
        v,
        opening: r.opening,
    }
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
        self.second_here(at)?;
        if at.second_auditor != self.ua {
            return Err(Refused::NotThisHandle);
        }
        let e = at
            .checked(&self.ua, self.version)
            .map_err(Refused::Wallet)?;
        let s = self.second_stored(at, &e, keys, Role::Second, SecondGroup::Payment)?;
        let opened = |d: &[u8; 16], tax, reference| PqzSecondOpened {
            read: PqzSecondRead::of(at, &e, [Some(amount(d))]),
            tax,
            reference,
        };
        self.opened(|ok| {
            if !e.words.taxed() {
                let d = credit(&s, &self.chain_uid, &at.token, |c, own| {
                    op::check_second_auditor(ok, c, own)
                })?;
                return Ok(d.map_err(NOT_RUN)?.map(|d| opened(&d, None, None)));
            }
            let r = s.with(&self.chain_uid, &at.token, |g| {
                grp::check_second_auditor(ok, g)
            });
            Ok(r.map_err(NOT_RUN)?.map(|r| {
                let tax = r.other.as_ref().map(amount);
                opened(&r.d, tax, self.second_reference(at, &e, &r.seed))
            }))
        })
    }

    /// The holder check of a pending credit of a payment with C on this handle's own leg, the payee's, the tax account's or the fee payee's:
    /// decided as [`Self::check`] and [`Self::check_tax`] decide one without C, under the labels of a payment with C. The entry is found
    /// from the slot's own blob: its origin gives the reference, the reference's words the form, and the entry of that reference
    /// must name this blob (SAU-0038). Every failure of the check itself is one skip.
    ///
    /// No outcome, and so neither a rollover nor a mark: `Wallet(Argument)` for words or bytes that are no such entry's, `Input` for a blob the
    /// reference's entry does not name, offsets that are not this leg's and keys that are none or not the entry's, `NotThisHandle`, `NoOpening`, and
    /// [`NOT_CHECKED`], a group's audited credit without finalized reads of a strict majority too (MOK-0006).
    pub fn check_second_auditor_credit(
        &self,
        c: &SecondCredit,
        keys: &SecondKeys,
    ) -> Result<SecondChecked, Refused> {
        self.second_here(&c.at)?;
        if slot_trivial(&c.slot) {
            return Err(Refused::Input("a TRIVIAL entry: accepted without a check"));
        }
        let e = c.at.entry().map_err(Refused::Wallet)?;
        if self.group && e.words.state_copy && !(c.reads.finalized && c.reads.strict_majority) {
            return Err(Refused::Input(NOT_CHECKED));
        }
        let blob = Some(&c.slot[..20]).filter(|b| b.iter().any(|x| *x != 0));
        let (group, code) = match c.blobs {
            [main, _] if blob == Some(&main) => (SecondGroup::Payment, Some(c.at.code)),
            [_, other] if blob == Some(&other) => (SecondGroup::Fee, c.at.other),
            _ => return Err(Refused::Input("a blob its reference's entry does not name")),
        };
        let (pkp, vp) = (LAYOUT.pkp, LAYOUT.vp);
        // the tax account's part stands after the payee's three copies, or two without the state's auditor's
        let tax = 48 + pkp + (2 + usize::from(e.words.state_copy)) * vp;
        let leg = match (group, offsets(&c.slot)) {
            (SecondGroup::Payment, (U_OFF, V_OFF)) => 0,
            (SecondGroup::Payment, (U_OFF, v)) if e.words.taxed() && v == tax => 1,
            (SecondGroup::Fee, (0, v)) if v == pkp => 2,
            _ => return Err(Refused::Input("the slot's offsets are not this leg's")),
        };
        let own = e.legs.get(leg).ok_or(MISSING)?;
        if (own.ua, own.own.key_version) != (self.ua, self.version) {
            return Err(Refused::NotThisHandle);
        }
        let s = self.second_stored(&c.at, &e, keys, Role::Leg(leg), group)?;
        let content = entry_hash(c.index, &c.slot, Some(code.ok_or(MISSING)?));
        let (digits, second_reads, other, reference) = self.opened(|ok| {
            if !e.words.taxed() {
                let r = credit(&s, &self.chain_uid, &c.at.token, |c, own| {
                    op::check_recipient_aud2(ok, c, own)
                })?;
                let r = r.map_err(NOT_RUN)?;
                return Ok((r.map(|r| r.0), r.map(|r| r.1), None, None));
            }
            let r = s.with(&self.chain_uid, &c.at.token, |g| {
                grp::check_recipient(ok, g, leg as u8)
            });
            let r = r.map_err(NOT_RUN)?;
            let r = r.as_ref();
            Ok((
                r.map(|r| r.d),
                r.and_then(|r| r.second_reads),
                r.and_then(|r| r.other.as_ref().map(amount)),
                r.filter(|_| group == SecondGroup::Payment)
                    .and_then(|r| self.second_reference(&c.at, &e, &r.seed)),
            ))
        })?;
        Ok(SecondChecked {
            outcome: self.outcome(c.at.token, c.index, content, c.reads, digits),
            leg: leg as u8,
            named: PqzSecondNamed::of(&e),
            second_reads,
            other,
            reference,
        })
    }

    /// One group of the entry `at` as the state's auditor of the landing reads it, this handle the auditor's of the version the entry names.
    /// `None`, unreadable, when its own opening does not pass the check, alike for every reason. No verdict: `NotThisHandle` for an entry without a copy for
    /// this UA and version, and what [`Self::read_second_auditor`] refuses but the list, which is C's.
    pub fn audit_second_auditor_entry(
        &self,
        at: &SecondAt,
        keys: &SecondKeys,
        group: SecondGroup,
    ) -> Result<Option<SecondAudited>, Refused> {
        self.second_here(at)?;
        let e = at.entry().map_err(Refused::Wallet)?;
        let at_version = |l: &SecondLeg| l.auditor.map(|c| c.key_version) == Some(self.version);
        if at.state_auditor(&e).map_err(Refused::Wallet)? != Some(self.ua)
            || !e.legs.iter().all(at_version)
        {
            return Err(Refused::NotThisHandle);
        }
        let s = self.second_stored(at, &e, keys, Role::Auditor, group)?;
        self.opened(|ok| {
            if !e.words.taxed() {
                let r = credit(&s, &self.chain_uid, &at.token, |c, own| {
                    op::check_auditor_aud2(ok, c, own)
                })?;
                let (r, second) = r.map_err(NOT_RUN)?;
                let leg = match r {
                    op::AuditorOutcome::Unreadable => return Ok(None),
                    op::AuditorOutcome::Read(d) => (Some(amount(&d)), true),
                    op::AuditorOutcome::RecipientUnreadable => (None, false),
                };
                return Ok(Some(SecondAudited {
                    legs: vec![leg],
                    second_reads: Some(second),
                    reference: None,
                }));
            }
            let r = s.with(&self.chain_uid, &at.token, |g| grp::check_auditor(ok, g));
            Ok(r.map_err(NOT_RUN)?.map(|(legs, seed)| SecondAudited {
                second_reads: legs.first().and_then(|l| l.second_reads),
                legs: legs
                    .iter()
                    .map(|l| (l.d.as_ref().map(amount), l.recipient_reads))
                    .collect(),
                reference: match group {
                    SecondGroup::Payment => self.second_reference(at, &e, &seed),
                    SecondGroup::Fee => None,
                },
            }))
        })
    }

    /// A past payment with C of this handle's own, the handle of the version it was made with, as [`Self::read_sent_tax`] reads a taxed one:
    /// `Wallet(Argument)` for an entry that is not this key's, nothing decrypted.
    pub fn read_sent_second_auditor(&self, sent: &SecondSentAt) -> Result<SentTax, Refused> {
        self.second_here(&sent.at)?;
        self.leased(SEED, |s| {
            let seed: &[u8; 32] = s.try_into().map_err(|_| Refused::KeyRevoked)?;
            sent.open(seed, || {
                self.loads.fetch_add(1, Ordering::SeqCst);
            })
            .map_err(Refused::Wallet)
        })
    }

    /// The gates of every reader here: a live handle, its chain and token, a token with the opening.
    fn second_here(&self, at: &SecondAt) -> Result<(), Refused> {
        self.live()?;
        if at.chain_uid != self.chain_uid || !self.token_ok(&at.token) {
            return Err(Refused::NotThisHandle);
        }
        let modes = crate::facade::pqz::TokenModes::of(&at.slot0).map_err(Refused::Wallet)?;
        modes.opening.then_some(()).ok_or(Refused::NoOpening)
    }

    fn opened<R>(&self, f: impl FnOnce(&[u8; 96]) -> Result<R, Refused>) -> Result<R, Refused> {
        self.leased(OPEN_KEM, |ok| {
            f(ok.try_into().map_err(|_| Refused::KeyRevoked)?)
        })
    }

    /// The group `group` of the entry `e`, this handle's own keys in the place of `role`, every other reader's from `keys`.
    fn second_stored<'a>(
        &'a self,
        at: &SecondAt<'a>,
        e: &SecondEntry<'a>,
        keys: &SecondKeys<'a>,
        role: Role,
        group: SecondGroup,
    ) -> Result<Stored<'a>, Refused> {
        let own = LegKeys {
            pk: &self.pk[..],
            kem_pk: &self.kem_pk,
        };
        let fee = group == SecondGroup::Fee;
        let from = if fee { 2 } else { 0 };
        let of_legs = [keys.payee, keys.tax_account, keys.fee_payee];
        let mut legs = Vec::new();
        let mut copies = Vec::new();
        for (i, l) in e.legs.iter().enumerate().skip(from).take(2) {
            let k = match role {
                Role::Leg(own_leg) if own_leg == i => own,
                _ => of_version(of_legs[i], l.own.key_version)?,
            };
            legs.push(part(l.ua, k, &l.own)?);
            copies.extend(l.auditor);
        }
        let first = e.legs.get(from).ok_or(MISSING)?;
        let auditor = match (
            at.state_auditor(e).map_err(Refused::Wallet)?,
            copies.first(),
        ) {
            (None, None) => None,
            (Some(ua), Some(c)) => {
                let k = match (role, keys.auditor) {
                    (Role::Auditor, _) => own,
                    (_, Some(k)) if k.keys.ua != ua => {
                        return Err(Refused::Input(
                            "the keys of another auditor than the landing's",
                        ))
                    }
                    // keys of another version fail the check, and a holder's skip could become a mark (MOK-0006)
                    (_, Some(k)) if k.version != c.key_version => {
                        return Err(Refused::Input(NOT_CHECKED))
                    }
                    (_, Some(k)) => LegKeys {
                        pk: k.keys.pk,
                        kem_pk: k.keys.kem_pk,
                    },
                    (_, None) => return Err(NO_KEYS),
                };
                let vs = copies
                    .iter()
                    .map(|c| lanes::<128>(c.pv, "P(v_a)").map(|v| *v))
                    .collect::<Result<Vec<_>, _>>()?;
                Some((part(ua, k, c)?, vs))
            }
            _ => return Err(MISSING),
        };
        let second = if fee {
            StoredSecond::Named
        } else {
            let c = first.second.ok_or(MISSING)?;
            let k = match role {
                Role::Second => own,
                _ => of_version(keys.second_auditor, c.key_version)?,
            };
            let v_c = vec![*lanes::<128>(c.pv, "P(v_c)")?];
            StoredSecond::Reads((part(e.words.ua, k, &c)?, v_c))
        };
        // the token lands no payment with one PQZ key twice (`KeyReused`), so two equal ones are the caller's mix-up. An opening KEM key
        // is compared by no contract: two readers with one are no reason to refuse
        let mut pks: Vec<&[u8]> = legs.iter().map(|l| &l.pk[..]).collect();
        pks.extend(auditor.iter().map(|(a, _)| &a.pk[..]));
        if let StoredSecond::Reads((c, _)) = &second {
            pks.push(&c.pk[..]);
        }
        let given = pks.len();
        pks.sort_unstable();
        pks.dedup();
        if pks.len() != given {
            return Err(Refused::Input(NOT_CHECKED));
        }
        Ok(Stored {
            u: lanes::<PK_BYTES>(first.pu, "P(u)")?,
            legs,
            auditor,
            second,
        })
    }

    /// `salt ‖ payNo` out of the entry's sealed reference with the payment group's seed.
    fn second_reference(
        &self,
        at: &SecondAt,
        e: &SecondEntry,
        seed: &GroupSeed,
    ) -> Option<Reference> {
        let [payee, tax, ..] = &e.legs[..] else {
            return None;
        };
        let r = RefContext {
            chain_uid: &self.chain_uid,
            token: &at.token,
            payee: &payee.ua,
            tax_account: &tax.ua,
            auditor: &at.tax?.record.auditor_ua,
            second_auditor: Some(&e.words.ua),
            pay_id: &e.pay_id,
        };
        r.open(seed, e.sealed_ref?)
    }
}
