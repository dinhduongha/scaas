// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The stored blobs of a taxed payment (PTX-0034), placed by their record (`taxedBlob`), never by a length: the main blob with
//! its tail, the fee blob without one; and what the sender reads back of its own payment from its seed and state. A taxed payout
//! of the PQZ pool leaves the same two (PPX-0043): its main blob names the terms, may hold the fee leg and holds no sender
//! object. UNAUDITED.
use super::opening::Sender;
use super::*;
use crate::facade::pqz_pack::{unpack, PKP, VP};
use crate::facade::pqz_path::Tail;
use crate::pqz3k::Origin;
use crate::tax::TaxWords;
use pqz_ffi::tax::{
    open_own_envelope, EnvelopeAt, RefContext, Reference, ENVELOPE, FAMILY_PQZ, SEALED_REF,
};
use subtle::ConstantTimeEq;

/// Why bytes are not read as the blob asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobRefusal {
    /// `part = 0`: another op's blob, read by that op's rule.
    NotTaxed,
    /// The fee blob: it is no own debit and has no `ownTag`.
    FeeBlob,
    MainBlob,
    /// A payout of the pool, which is nobody's own debit: no sender object, a zero `ownTag`.
    PoolBlob,
    /// The bytes before the count are no origin of the kind the record says (PFS-0003): none, another kind, a pool payout's on a
    /// payment from a balance or the reverse.
    Origin,
    /// The bytes are not what the record says.
    Malformed,
}
impl BlobRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::NotTaxed => "TAX_BLOB_NOT_TAXED",
            Self::FeeBlob => "TAX_FEE_BLOB",
            Self::MainBlob => "TAX_MAIN_BLOB",
            Self::PoolBlob => "TAX_POOL_BLOB",
            Self::Origin => "TAX_BLOB_ORIGIN",
            Self::Malformed => "TAX_BLOB_MALFORMED",
        }
    }
}

/// `taxedBlob(address)`: the record of a blob of a taxed payment, as the token's view names its fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxedBlob {
    /// 0 not a blob of a taxed payment, 1 the main blob, 2 the fee blob.
    pub part: u8,
    /// A taxed payout of the PQZ pool.
    pub pool: bool,
    /// Its fee leg is in the main blob.
    pub fee_shared: bool,
    pub opening: bool,
    pub auditor_on: bool,
    pub fee_leg: bool,
    pub envelope0: bool,
    pub envelope1: bool,
    pub sealed_ref: bool,
    pub tax_class: u8,
    pub auditor_epoch: u32,
    /// The auditor of the landing, 0 with `auditor_on` off; never the token's current one.
    pub auditor_ua: Word,
    /// The payment's other blob, 0 without one.
    pub other: [u8; 20],
}

/// The names of [`TaxedBlob::words`].
const RECORD: [&str; 13] = [
    "part",
    "pool",
    "feeShared",
    "opening",
    "auditorOn",
    "feeLeg",
    "envelope0",
    "envelope1",
    "sealedRef",
    "taxClass",
    "auditorEpoch",
    "auditorUA",
    "other",
];

impl TaxedBlob {
    /// The record as the words of an opening token's account name it.
    pub fn words(&self) -> Value {
        json!({
            "part": self.part, "pool": self.pool, "feeShared": self.fee_shared, "opening": self.opening,
            "auditorOn": self.auditor_on, "feeLeg": self.fee_leg, "envelope0": self.envelope0,
            "envelope1": self.envelope1, "sealedRef": self.sealed_ref, "taxClass": self.tax_class,
            "auditorEpoch": self.auditor_epoch, "auditorUA": to_hex(&self.auditor_ua), "other": to_hex(&self.other),
        })
    }

    /// [`Self::words`] back.
    pub(super) fn of_words(v: &Value) -> Result<Self> {
        let f = Fields::new(v.as_object().ok_or(Error::Argument)?, &RECORD)?;
        let on = |k| f.get(k)?.as_bool().ok_or(Error::Argument);
        let byte = |k| u8::try_from(f.u64(k)?).map_err(|_| Error::Argument);
        Ok(Self {
            part: byte("part")?,
            pool: on("pool")?,
            fee_shared: on("feeShared")?,
            opening: on("opening")?,
            auditor_on: on("auditorOn")?,
            fee_leg: on("feeLeg")?,
            envelope0: on("envelope0")?,
            envelope1: on("envelope1")?,
            sealed_ref: on("sealedRef")?,
            tax_class: byte("taxClass")?,
            auditor_epoch: u32::try_from(f.u64("auditorEpoch")?).map_err(|_| Error::Argument)?,
            auditor_ua: f.word("auditorUA")?,
            other: f.arr("other")?,
        })
    }

    /// Whether the flags are a form the token writes: the reference's two forms apart (PTX-0016), a shared fee leg only in a pool
    /// payout that has one, on a token without the opening (PPX-0012).
    pub(super) fn formed(&self) -> BlobResult<()> {
        let reference = !(self.opening && (self.envelope0 || self.envelope1)
            || !self.opening && self.sealed_ref);
        let shared = !self.fee_shared || self.pool && self.fee_leg && !self.opening;
        (reference && shared)
            .then_some(())
            .ok_or(BlobRefusal::Malformed)
    }
}

/// The seven words a taxed payment landed under; the class's id is the record's. A pool payout's stand in its blob (PPX-0043), a
/// payment's from a balance in the token's rows, by the versions its pointer word records (PFS-0012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandedTerms {
    pub words: TaxWords,
    pub min_amt: u64,
    /// 0 without a fee leg, as the floor.
    pub fee_rate_lo: u32,
    pub fee_floor: u64,
}

/// The fee leg in a pool payout's main blob: `P(v)`, the auditor's copy, the fee payee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedFee<'a> {
    pub pv: &'a [u8],
    pub pv_a: Option<&'a [u8]>,
    pub fee_payee: Word,
}

/// An envelope as stored: its bytes and the KEM version it is sealed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredEnvelope<'a> {
    pub bytes: &'a [u8],
    pub kem_version: u64,
}

/// The main blob's objects, the packed forms as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainBlob<'a> {
    pub salt: [u8; 16],
    pub pu_pay: &'a [u8],
    /// The payee's leg, then the tax account's: `P(v)` and the auditor's copy.
    pub pv: [&'a [u8]; 2],
    pub pv_a: [Option<&'a [u8]>; 2],
    pub payee: Word,
    pub tax_account: Word,
    /// A pool payout's fee leg where it shares the payment's randomness.
    pub fee: Option<SharedFee<'a>>,
    pub pay_id: Word,
    /// Of a pool payout alone.
    pub terms: Option<LandedTerms>,
    /// By role: the payee's, the tax account's.
    pub envelopes: [Option<StoredEnvelope<'a>>; 2],
    pub sealed_ref: Option<&'a [u8]>,
    pub pu_f: Option<&'a [u8]>,
    /// `None`: a pool payout, which has no sender.
    pub pv_f: Option<&'a [u8]>,
    /// The payee's, the tax account's, `[the auditor's]`; none on a token without the opening.
    pub openings: Vec<&'a [u8]>,
    /// `kv`: the payee's, the tax account's, the shared fee leg's, the auditor's.
    pub tail: Tail,
}

/// The fee blob's objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeBlob<'a> {
    pub pu_fee: &'a [u8],
    pub pv: &'a [u8],
    pub pv_a: Option<&'a [u8]>,
    pub fee_payee: Word,
    /// The fee payee's, `[the auditor's]`.
    pub openings: Vec<&'a [u8]>,
    pub kv: Vec<u64>,
    pub origin: Origin,
}

/// The data of a blob's code, read from its start.
pub(super) struct Cut<'a>(pub(super) &'a [u8]);
impl<'a> Cut<'a> {
    /// The data before the blob's origin, and the origin, which is of the pool where `pool` says so; `n`: the count byte the blob ends
    /// with, the key versions it names.
    pub(super) fn of(code: &'a [u8], pool: bool, n: usize) -> BlobResult<(Self, Origin)> {
        let Some((0, d)) = code.split_first() else {
            return Err(BlobRefusal::Malformed);
        };
        let d = match d.split_last() {
            Some((count, d)) if usize::from(*count) == n => d,
            _ => return Err(BlobRefusal::Malformed),
        };
        let (d, origin) = Origin::split(d).ok_or(BlobRefusal::Origin)?;
        match (&origin, pool) {
            (Origin::Balance { .. }, false) | (Origin::Pool { .. }, true) => Ok((Self(d), origin)),
            _ => Err(BlobRefusal::Origin),
        }
    }
    pub(super) fn take(&mut self, n: usize) -> BlobResult<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(BlobRefusal::Malformed)?;
        self.0 = b;
        Ok(a)
    }
    pub(super) fn arr<const N: usize>(&mut self) -> BlobResult<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| BlobRefusal::Malformed)
    }
    pub(super) fn when(&mut self, on: bool, n: usize) -> BlobResult<Option<&'a [u8]>> {
        on.then(|| self.take(n)).transpose()
    }
    pub(super) fn envelope(&mut self, on: bool) -> BlobResult<Option<StoredEnvelope<'a>>> {
        Ok(match self.when(on, ENVELOPE)? {
            Some(bytes) => Some(StoredEnvelope {
                bytes,
                kem_version: u64::from_be_bytes(self.arr()?),
            }),
            None => None,
        })
    }
    /// The terms at their own widths: `be4 ‖ be8 ‖ be4 ‖ be8 ‖ be8 ‖ be4 ‖ be8`.
    pub(super) fn terms(&mut self) -> BlobResult<LandedTerms> {
        let (rate_lo, floor) = (self.arr()?, self.arr()?);
        let (rate_hi, cap, min_amt) = (self.arr()?, self.arr()?, self.arr()?);
        let (fee_rate_lo, fee_floor) = (self.arr()?, self.arr()?);
        Ok(LandedTerms {
            words: TaxWords {
                rate_lo: u32::from_be_bytes(rate_lo),
                floor: u64::from_be_bytes(floor),
                rate_hi: u32::from_be_bytes(rate_hi),
                cap: u64::from_be_bytes(cap),
            },
            min_amt: u64::from_be_bytes(min_amt),
            fee_rate_lo: u32::from_be_bytes(fee_rate_lo),
            fee_floor: u64::from_be_bytes(fee_floor),
        })
    }
    pub(super) fn openings(&mut self, n: usize) -> BlobResult<Vec<&'a [u8]>> {
        (0..n)
            .map(|_| self.take(pqz_ffi::opening::OPENING))
            .collect()
    }
    /// `kv(8·n)`, and nothing after it.
    pub(super) fn versions(&mut self, n: usize) -> BlobResult<Vec<u64>> {
        let kv = (0..n)
            .map(|_| self.arr().map(u64::from_be_bytes))
            .collect::<BlobResult<_>>()?;
        if !self.0.is_empty() {
            return Err(BlobRefusal::Malformed);
        }
        Ok(kv)
    }
}
pub(super) type BlobResult<T> = core::result::Result<T, BlobRefusal>;

impl<'a> MainBlob<'a> {
    /// The objects of the main blob whose code (`STOP ‖ data`) and record are these. A fee blob, whose bytes end as an op blob's
    /// tail does, is refused by its name.
    pub fn parse(code: &'a [u8], r: &TaxedBlob) -> BlobResult<Self> {
        match r.part {
            1 => {}
            2 => return Err(BlobRefusal::FeeBlob),
            _ => return Err(BlobRefusal::NotTaxed),
        }
        r.formed()?;
        let n = 2 + usize::from(r.fee_shared) + usize::from(r.auditor_on);
        let (mut c, origin) = Cut::of(code, r.pool, n)?;
        let len = c.0.len();
        let (salt, pu_pay) = (c.arr()?, c.take(PKP)?);
        let leg = |c: &mut Cut<'a>| -> BlobResult<_> {
            Ok((c.take(VP)?, c.when(r.auditor_on, VP)?, c.arr()?))
        };
        let (v_net, a_net, payee) = leg(&mut c)?;
        let (v_tax, a_tax, tax_account) = leg(&mut c)?;
        let fee = match r.fee_shared {
            true => {
                let (pv, pv_a, fee_payee) = leg(&mut c)?;
                Some(SharedFee {
                    pv,
                    pv_a,
                    fee_payee,
                })
            }
            false => None,
        };
        let pay_id = c.arr()?;
        let terms = r.pool.then(|| c.terms()).transpose()?;
        let envelopes = [c.envelope(r.envelope0)?, c.envelope(r.envelope1)?];
        let sealed_ref = c.when(r.sealed_ref, SEALED_REF)?;
        let r_len = len - c.0.len();
        let pu_f = c.when(r.opening && !r.pool, PKP)?;
        let pv_f = c.when(!r.pool, VP)?;
        let openings = c.openings(if r.opening { n } else { 0 })?;
        let own_tag = c.arr()?;
        let kv = c.versions(n)?;
        Ok(Self {
            salt,
            pu_pay,
            pv: [v_net, v_tax],
            pv_a: [a_net, a_tax],
            payee,
            tax_account,
            fee,
            pay_id,
            terms,
            envelopes,
            sealed_ref,
            pu_f,
            pv_f,
            openings,
            tail: Tail {
                r_len,
                own_tag,
                kv,
                origin: Some(origin),
            },
        })
    }

    /// The context of the sealed reference: the parties and the auditor of the landing.
    pub(crate) fn ref_context<'b>(
        &'b self,
        r: &'b TaxedBlob,
        chain_uid: &'b Word,
        token: &'b [u8; 20],
    ) -> RefContext<'b> {
        RefContext {
            chain_uid,
            token,
            payee: &self.payee,
            tax_account: &self.tax_account,
            auditor: &r.auditor_ua,
            pay_id: &self.pay_id,
            second_auditor: None,
        }
    }
}

impl<'a> FeeBlob<'a> {
    pub fn parse(code: &'a [u8], r: &TaxedBlob) -> BlobResult<Self> {
        match r.part {
            2 => {}
            1 => return Err(BlobRefusal::MainBlob),
            _ => return Err(BlobRefusal::NotTaxed),
        }
        // a shared fee leg has no blob of its own
        if r.fee_shared {
            return Err(BlobRefusal::Malformed);
        }
        let n = 1 + usize::from(r.auditor_on);
        let (mut c, origin) = Cut::of(code, r.pool, n)?;
        Ok(Self {
            pu_fee: c.take(PKP)?,
            pv: c.take(VP)?,
            pv_a: c.when(r.auditor_on, VP)?,
            fee_payee: c.arr()?,
            openings: c.openings(if r.opening { n } else { 0 })?,
            kv: c.versions(n)?,
            origin,
        })
    }
}

/// What the sender reopens its reference with: the public keys, at the versions the payment used, of whom it was sealed to.
#[derive(Clone, Copy)]
pub enum ReferenceKeys<'a> {
    None,
    /// The sealed reference: the payee's and the tax account's PQZ keys (`kv[0]`, `kv[1]`).
    Group {
        pk_payee: &'a [u8],
        pk_tax: &'a [u8],
    },
    /// The envelope of `role`: the recipient's payment KEM key at its stored version.
    Envelope {
        role: u8,
        kem_pk: &'a [u8],
    },
}

/// A past taxed debit of the wallet's own, all of it from state.
#[derive(Clone, Copy)]
pub struct SentAt<'a> {
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub from_ua: Word,
    pub send_counter: u64,
    /// The main blob's code and record, and the fee payee's UA out of the fee blob.
    pub code: &'a [u8],
    pub record: &'a TaxedBlob,
    pub fee_payee: Option<Word>,
    /// The stored sender memo, on a token that keeps one.
    pub sealed_memo: Option<&'a [u8]>,
    pub reference: ReferenceKeys<'a>,
}

/// What [`SentAt`] opens to.
#[derive(Clone, PartialEq, Eq)]
pub struct SentTax {
    /// The balance the debit left.
    pub balance: u64,
    /// `N`, `T`, `[F]` out of the memo; `None` without a memo or for one that does not name the blob's parties.
    pub amounts: Option<Vec<u64>>,
    /// `None`: no reference, or one that does not reopen (a KEM key replaced since). It decides nothing else.
    pub reference: Option<Reference>,
}
impl core::fmt::Debug for SentTax {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SentTax")
    }
}

/// What a past debit left its sender, out of whichever layout its blob has.
pub(super) struct SentOwn<'a> {
    pub(super) chain_uid: Word,
    pub(super) token: [u8; 20],
    pub(super) from_ua: Word,
    pub(super) send_counter: u64,
    pub(super) pu: &'a [u8],
    pub(super) pv_f: &'a [u8],
    pub(super) own_tag: Word,
    pub(super) salt: [u8; 16],
    /// Whom the memo names, in leg order.
    pub(super) parties: Vec<Word>,
    pub(super) auditor_on: bool,
}

impl SentOwn<'_> {
    /// The debit but its reference, and its encryption seed, under `seed32`; `own_key` runs once the tag verified, before
    /// anything is decrypted.
    pub(super) fn open(
        &self,
        seed32: &[u8; 32],
        own_key: impl FnOnce(),
        sealed_memo: Option<&[u8]>,
    ) -> Result<(SentTax, Zeroizing<[u8; 32]>)> {
        let part = |p: &[u8]| unpack(p).ok_or(Error::Argument);
        let (u, v_f) = (part(self.pu)?, part(self.pv_f)?);
        let mut hd = [[0u8; 32]; 20];
        let counter = u64_word(self.send_counter);
        for (i, w) in [
            (H_CHAIN_UID, self.chain_uid),
            (H_TOKEN, addr(&self.token)),
            (H_FROM, self.from_ua),
            (H_SEND_COUNTER, counter),
        ] {
            *hd.get_mut(i).ok_or(Error::Argument)? = w;
        }
        let tag = own_tag(seed32, &hd, &u, &v_f)?;
        if !bool::from(tag.ct_eq(&self.own_tag)) {
            return Err(Error::Argument);
        }
        own_key();
        let t = [&u[..], &v_f].concat();
        let balance = Sender::open(seed32, &t)?.balance();
        let amounts = sealed_memo.and_then(|m| {
            let memo = [&self.salt[..], m].concat();
            let (aud, legs) = pqz_ffi::memo::open(seed32, &hd, &memo)?;
            // no MAC: a memo of another key or entry names other parties
            let same = legs.len() == self.parties.len()
                && aud == self.auditor_on
                && legs
                    .iter()
                    .zip(&self.parties)
                    .fold(subtle::Choice::from(1), |c, (l, p)| c & l.1.ct_eq(p))
                    .into();
            same.then(|| legs.iter().map(|l| l.0).collect())
        });
        let seed = Zeroizing::new(seed_enc(
            seed32,
            &self.chain_uid,
            &self.token,
            &self.from_ua,
            &counter,
            &self.salt,
        )?);
        let sent = SentTax {
            balance,
            amounts,
            reference: None,
        };
        Ok((sent, seed))
    }
}

impl SentAt<'_> {
    /// The debit under `seed32`, the key of the version it was made with. `Argument`: bytes that are not the record's, or an
    /// `ownTag` that is not this key's for this counter; then nothing was decrypted.
    pub(crate) fn open(&self, seed32: &[u8; 32], own_key: impl FnOnce()) -> Result<SentTax> {
        let b = MainBlob::parse(self.code, self.record).map_err(|_| Error::Argument)?;
        let own = Origin::Balance {
            from_ua: self.from_ua,
            send_counter: self.send_counter,
        };
        if b.tail.origin != Some(own) {
            return Err(Error::Argument);
        }
        let parties = [Some(b.payee), Some(b.tax_account), self.fee_payee];
        let own = SentOwn {
            chain_uid: self.chain_uid,
            token: self.token,
            from_ua: self.from_ua,
            send_counter: self.send_counter,
            pu: b.pu_f.unwrap_or(b.pu_pay),
            pv_f: b.pv_f.ok_or(Error::Argument)?,
            own_tag: b.tail.own_tag,
            salt: b.salt,
            parties: parties.into_iter().flatten().collect(),
            auditor_on: self.record.auditor_on,
        };
        let (sent, seed) = own.open(seed32, own_key, self.sealed_memo)?;
        Ok(SentTax {
            reference: self.reopen(&b, &seed),
            ..sent
        })
    }

    fn reopen(&self, b: &MainBlob, seed: &[u8; 32]) -> Option<Reference> {
        match self.reference {
            ReferenceKeys::None => None,
            ReferenceKeys::Group { pk_payee, pk_tax } => b
                .ref_context(self.record, &self.chain_uid, &self.token)
                .open_own(
                    seed,
                    pk_ref(pk_payee).ok()?,
                    pk_ref(pk_tax).ok()?,
                    b.sealed_ref?,
                ),
            ReferenceKeys::Envelope { role, kem_pk } => own_envelope(
                &b.envelopes,
                role,
                (&self.chain_uid, &self.token),
                [&b.payee, &b.tax_account],
                &b.pay_id,
                (seed, kem_pk),
            ),
        }
    }
}

/// The sender's own envelope to `role` of a payment to `to`, opened again from the debit's seed and the recipient's KEM key.
pub(crate) fn own_envelope(
    envelopes: &[Option<StoredEnvelope>; 2],
    role: u8,
    (chain_uid, token): (&Word, &[u8; 20]),
    to: [&Word; 2],
    pay_id: &Word,
    (seed, kem_pk): (&[u8; 32], &[u8]),
) -> Option<Reference> {
    let e = (*envelopes.get(usize::from(role))?)?;
    let at = EnvelopeAt {
        family: FAMILY_PQZ,
        role,
        chain_uid,
        token,
        recipient: to.get(usize::from(role))?,
        kem_version: e.kem_version,
        pay_id,
    };
    open_own_envelope(&at, seed, kem_pk, e.bytes)
}

impl PqzKey {
    /// A past taxed debit of this key's own on a token without the opening (PTX-0034, the sender's path): the balance it left, the
    /// amounts, the reference. The key decrypts its own `v_f` alone, once the blob's `ownTag` verifies under it.
    pub fn read_sent_tax(&self, at: &SentAt) -> Result<SentTax> {
        if at.record.opening {
            return Err(Error::Argument);
        }
        self.secret.with(|seed32| {
            let seed32 = seed32.try_into().map_err(|_| Error::Argument)?;
            at.open(seed32, || {
                #[cfg(feature = "vectors")]
                KEY_USES.with(|n| n.set(n.get() + 1));
            })
        })?
    }
}

impl token_key::PqzTokenKey {
    /// [`PqzKey::read_sent_tax`] on this handle's token; `TokenKeyExposureNotAccepted` without `accept`.
    pub fn read_sent_tax(
        &self,
        at: &SentAt,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<SentTax> {
        self.own(&at.chain_uid, &at.token)?;
        self.accepted(accept)?.read_sent_tax(at)
    }
}
