// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An entry of a PQZ payment with a second auditor C as the token stores it (SAU-0034, SAU-0038), and C's reader over it (SAU-0040,
//! SAU-0042) with the key of a token without the opening. An opening token's is [`crate::pqz3k::PqzKeyHandle::read_second_auditor`],
//! over the same checks.
//!
//! The form is the meta word's and the token's opening flag's, never a length's: a stored length is held to that form's and decides
//! nothing. Every blob of such a payment ends in a count byte with its top bit set, so no built reader takes one, and none of these
//! takes a built one. [`SecondAt::checked`] is every refusal of SAU-0040 that is on public words, made before a key is used. The entry's
//! origin gives its reference over the chain and the token named, a pool payout's too, so no word of another place is read under this
//! name. That the words are the chain's at a final block, and that enough nodes agree on them, is the reading layer's duty. UNAUDITED.
use super::tax_blob::{BlobRefusal, BlobResult, Cut, LandedTerms, StoredEnvelope, TaxedBlob};
use super::*;
use pqz_ffi::stmt::aud2::{PQZL_AUD2_ID, S_AUD2};
use pqz_ffi::stmt::{DW_KIND, S_AUD};
use pqz_ffi::tax::SEALED_REF;

/// The count byte's mark of every blob of a payment with a second auditor.
const MARK: usize = 0x80;

/// The forms of an entry with a second auditor, by the meta word's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecondForm {
    Transfer = 1,
    /// A transfer of a token with the opening.
    TransferOpening = 2,
    Taxed = 3,
    Pool = 4,
    PoolTaxed = 5,
}

/// `entrySecondAuditor` and `entrySecondAuditorMeta` of an entry, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondWords {
    pub ua: Word,
    /// The entry's position in C's list.
    pub index: u64,
    /// The state's auditor has its copies too.
    pub state_copy: bool,
    pub legs: usize,
    pub form: SecondForm,
    pub landed_block: u64,
    /// A transfer whose later groups are in a second blob (SAU-0078).
    pub split: bool,
}

impl SecondWords {
    /// `None`: an entry without a second auditor, both words 0. `Argument`: words no landing writes.
    pub fn of(ua: &Word, meta: &Word) -> Result<Option<Self>> {
        if *ua == [0; 32] {
            return if *meta == [0; 32] {
                Ok(None)
            } else {
                Err(Error::Argument)
            };
        }
        let (hi, lo) = meta.split_first_chunk::<16>().ok_or(Error::Argument)?;
        let hi = u128::from_be_bytes(*hi);
        let lo = u128::from_be_bytes(lo.try_into().map_err(|_| Error::Argument)?);
        // from the low bit: index(64), stateCopy(1), pool(1), legs(8), form(8), landedBlock(64), split(1)
        let bit = |i: u32| lo >> i & 1 == 1;
        let legs = (lo >> 66 & 0xff) as usize;
        let split = hi >> 18 & 1 == 1;
        let form = match (lo >> 74 & 0xff, bit(65), legs, split) {
            (1, false, 1..=8, _) => SecondForm::Transfer,
            (2, false, 1, false) => SecondForm::TransferOpening,
            (3, false, 2 | 3, false) => SecondForm::Taxed,
            (4, true, 1, false) => SecondForm::Pool,
            (5, true, 2 | 3, false) => SecondForm::PoolTaxed,
            _ => return Err(Error::Argument),
        };
        if hi >> 19 != 0 {
            return Err(Error::Argument);
        }
        Ok(Some(Self {
            ua: *ua,
            index: lo as u64,
            state_copy: bit(64),
            legs,
            form,
            landed_block: (lo >> 82) as u64 | (hi as u64) << 46,
            split,
        }))
    }

    pub fn pool(&self) -> bool {
        matches!(self.form, SecondForm::Pool | SecondForm::PoolTaxed)
    }
    pub fn taxed(&self) -> bool {
        matches!(self.form, SecondForm::Taxed | SecondForm::PoolTaxed)
    }
}

/// The record of a taxed payment (`secondAuditorTaxedEntry`): the fields of its twin's, and whether its legs stand in two groups.
#[derive(Clone, Copy, Debug)]
pub struct SecondTax<'a> {
    pub record: &'a TaxedBlob,
    /// The payee's leg alone in the main blob, the tax leg and the fee leg under the second `u` (SAU-0024).
    pub split: bool,
}

/// One reader's part of a leg, packed as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondCopy<'a> {
    pub pv: &'a [u8],
    /// `None` on a token without the opening.
    pub opening: Option<&'a [u8]>,
    pub key_version: u64,
}

/// One leg of an entry with a second auditor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondLeg<'a> {
    pub ua: Word,
    pub pu: &'a [u8],
    /// The leg's place in its randomness group, the coefficient window of its copies.
    pub window: usize,
    /// The payee's own ciphertext.
    pub own: SecondCopy<'a>,
    /// The state's auditor's copy.
    pub auditor: Option<SecondCopy<'a>>,
    /// C's: of every leg of a transfer, of the payee's alone of a taxed payment.
    pub second: Option<SecondCopy<'a>>,
}

/// The entry's objects out of its one or two blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondEntry<'a> {
    pub words: SecondWords,
    pub origin: Origin,
    /// 0: the payer gave no reference.
    pub pay_id: Word,
    pub salt: [u8; 16],
    pub legs: Vec<SecondLeg<'a>>,
    /// Of a taxed payout of the pool alone.
    pub terms: Option<LandedTerms>,
    pub envelopes: [Option<StoredEnvelope<'a>>; 2],
    pub sealed_ref: Option<&'a [u8]>,
    /// The sender's `P(u_f)` on an opening token, and its `P(v_f)`; none of a payout of the pool, which has no sender.
    pub pu_f: Option<&'a [u8]>,
    pub pv_f: Option<&'a [u8]>,
    pub own_tag: Word,
}

/// The legs of one blob before its openings and versions are given to them.
struct Raw<'a> {
    c: Cut<'a>,
    aud: bool,
    legs: Vec<SecondLeg<'a>>,
}

impl<'a> Raw<'a> {
    fn new(c: Cut<'a>, aud: bool) -> Self {
        let legs = Vec::new();
        Self { c, aud, legs }
    }

    /// `P(v) ‖ [P(v_a)] ‖ [P(v_c)] ‖ UA`.
    fn leg(&mut self, pu: &'a [u8], window: usize, second: bool) -> BlobResult<()> {
        let copy = |pv| SecondCopy {
            pv,
            opening: None,
            key_version: 0,
        };
        let c = &mut self.c;
        self.legs.push(SecondLeg {
            pu,
            window,
            own: copy(c.take(VP)?),
            auditor: c.when(self.aud, VP)?.map(copy),
            second: c.when(second, VP)?.map(copy),
            ua: c.arr()?,
        });
        Ok(())
    }

    /// `legs` legs in groups of `each`, the groups' `u` before them all.
    fn groups(&mut self, legs: usize, each: usize) -> BlobResult<()> {
        let us = (0..legs.div_ceil(each))
            .map(|_| self.c.take(PKP))
            .collect::<BlobResult<Vec<_>>>()?;
        for (g, pu) in us.into_iter().enumerate() {
            for window in 0..each.min(legs - g * each) {
                self.leg(pu, window, true)?;
            }
        }
        Ok(())
    }

    /// The readers of this blob: each leg's owner, the state's auditor, C.
    fn readers(&self) -> usize {
        self.legs.len() + usize::from(self.aud) + usize::from(self.second())
    }
    fn second(&self) -> bool {
        self.legs.first().is_some_and(|l| l.second.is_some())
    }

    /// The legs with the blob's openings (none without the opening) and its versions, both in the order of [`Self::readers`]; the blob
    /// holds nothing more.
    fn end(mut self, openings: &[&'a [u8]]) -> BlobResult<Vec<SecondLeg<'a>>> {
        let (n, k) = (self.readers(), self.legs.len());
        let kv = self.c.versions(n)?;
        let at = |i: usize, c: &mut SecondCopy<'a>| -> BlobResult<()> {
            c.opening = openings.get(i).copied();
            c.key_version = *kv.get(i).ok_or(BlobRefusal::Malformed)?;
            Ok(())
        };
        for (j, l) in self.legs.iter_mut().enumerate() {
            at(j, &mut l.own)?;
            if let Some(c) = &mut l.auditor {
                at(k, c)?;
            }
            if let Some(c) = &mut l.second {
                at(n - 1, c)?;
            }
        }
        Ok(self.legs)
    }
}

impl<'a> SecondEntry<'a> {
    /// The entry whose words, blobs' codes (`STOP ‖ data`) and, of a taxed payment, record these are. `opening`: the token's flag;
    /// `pay_id`: the word `entrySecondAuditorPayId` of the reference.
    fn parse(
        words: SecondWords,
        opening: bool,
        pay_id: Word,
        code: &'a [u8],
        other: Option<&'a [u8]>,
        tax: Option<SecondTax<'a>>,
    ) -> BlobResult<Self> {
        let of_form = match words.form {
            SecondForm::Transfer => !opening,
            SecondForm::TransferOpening => opening,
            _ => true,
        };
        if !of_form || words.taxed() != tax.is_some() {
            return Err(BlobRefusal::Malformed);
        }
        match tax {
            Some(t) => Self::taxed(words, opening, pay_id, code, other, t),
            None => Self::transfer(words, opening, pay_id, code, other),
        }
    }

    fn transfer(
        words: SecondWords,
        opening: bool,
        pay_id: Word,
        code: &'a [u8],
        other: Option<&'a [u8]>,
    ) -> BlobResult<Self> {
        let (aud, pool) = (words.state_copy, words.pool());
        let each = if aud { S_AUD2 } else { S_AUD };
        let groups = words.legs.div_ceil(each);
        let here = match words.split {
            true => groups.div_ceil(2) * each,
            false => words.legs,
        };
        let whole = here == words.legs;
        if here > words.legs || whole == words.split || whole != other.is_none() {
            return Err(BlobRefusal::Malformed);
        }
        let n = |legs: usize| MARK | (legs + usize::from(aud) + 1);
        let (mut c, origin) = Cut::of(code, pool, n(here))?;
        let salt = c.arr()?;
        let mut raw = Raw::new(c, aud);
        raw.groups(here, each)?;
        let pu_f = raw.c.when(opening, PKP)?;
        let pv_f = raw.c.take(VP)?;
        let openings = raw.c.openings(if opening { raw.readers() } else { 0 })?;
        let own_tag = raw.c.arr()?;
        let mut legs = raw.end(&openings)?;
        if let Some(code) = other {
            let rest = words.legs - here;
            let (c, o) = Cut::of(code, pool, n(rest))?;
            if o != origin {
                return Err(BlobRefusal::Origin);
            }
            let mut raw = Raw::new(c, aud);
            raw.groups(rest, each)?;
            legs.extend(raw.end(&[])?);
        }
        Ok(Self {
            words,
            origin,
            pay_id,
            salt,
            legs,
            terms: None,
            envelopes: [None; 2],
            sealed_ref: None,
            pu_f: pu_f.filter(|_| !pool),
            pv_f: (!pool).then_some(pv_f),
            own_tag,
        })
    }

    fn taxed(
        words: SecondWords,
        opening: bool,
        pay_id: Word,
        code: &'a [u8],
        other: Option<&'a [u8]>,
        SecondTax { record: r, split }: SecondTax<'a>,
    ) -> BlobResult<Self> {
        r.formed()?;
        let (aud, pool) = (words.state_copy, words.pool());
        let same = (r.part, r.pool, r.opening, r.auditor_on, r.fee_leg)
            == (1, pool, opening, aud, words.legs == 3);
        let here = match (split, r.fee_shared) {
            (true, false) if aud && !opening => 1,
            (false, true) => 3,
            (false, false) => 2,
            _ => return Err(BlobRefusal::Malformed),
        };
        if !same || (here == words.legs) != other.is_none() {
            return Err(BlobRefusal::Malformed);
        }
        let a = usize::from(aud);
        let (mut c, origin) = Cut::of(code, pool, MARK | (here + a + 1))?;
        let (salt, pu) = (c.arr()?, c.take(PKP)?);
        let mut raw = Raw::new(c, aud);
        for j in 0..here {
            raw.leg(pu, j, j == 0)?;
        }
        let c = &mut raw.c;
        let stored: Word = c.arr()?;
        if pay_id != [0; 32] && pay_id != stored {
            return Err(BlobRefusal::Malformed);
        }
        let terms = pool.then(|| c.terms()).transpose()?;
        let envelopes = [c.envelope(r.envelope0)?, c.envelope(r.envelope1)?];
        let sealed_ref = c.when(r.sealed_ref, SEALED_REF)?;
        let pu_f = c.when(opening && !pool, PKP)?;
        let pv_f = c.when(!pool, VP)?;
        let openings = raw.c.openings(if opening { raw.readers() } else { 0 })?;
        let own_tag = raw.c.arr()?;
        let mut legs = raw.end(&openings)?;
        if let Some(code) = other {
            let rest = words.legs - here;
            let (mut c, o) = Cut::of(code, pool, MARK | (rest + a))?;
            if o != origin {
                return Err(BlobRefusal::Origin);
            }
            let pu = c.take(PKP)?;
            let mut raw = Raw::new(c, aud);
            for window in 0..rest {
                raw.leg(pu, window, false)?;
            }
            let openings = raw.c.openings(if opening { rest + a } else { 0 })?;
            legs.extend(raw.end(&openings)?);
        }
        Ok(Self {
            words,
            origin,
            pay_id: stored,
            salt,
            legs,
            terms,
            envelopes,
            sealed_ref,
            pu_f,
            pv_f,
            own_tag,
        })
    }
}

/// An entry as C's reading layer read it, each word raw, all of one final block.
#[derive(Clone, Copy, Debug)]
pub struct SecondAt<'a> {
    pub chain_id: u64,
    pub chain_uid: Word,
    pub token: [u8; 20],
    /// The token's raw slots 0 and 2.
    pub slot0: Word,
    pub slot2: Word,
    pub entry_ref: Word,
    /// `entrySecondAuditor`, `entrySecondAuditorMeta` and `entrySecondAuditorPayId` of the reference.
    pub second_auditor: Word,
    pub second_auditor_meta: Word,
    pub pay_id: Word,
    /// The word of C's list at the meta word's index.
    pub list_word: Word,
    /// The code of the main blob, and of the second one where the entry has it.
    pub code: &'a [u8],
    pub other: Option<&'a [u8]>,
    /// Of a taxed payment.
    pub tax: Option<SecondTax<'a>>,
}

impl<'a> SecondAt<'a> {
    /// The entry of `ua` as C, with a copy for its key of `version`: every condition of SAU-0040 on public words. `Argument`: a word that
    /// is absent or another UA's, an entry the list does not name at its index, bytes that are not the form's, an origin that does
    /// not give the reference on this chain and token, a copy under another key version.
    pub(crate) fn checked(&self, ua: &Word, version: u64) -> Result<SecondEntry<'a>> {
        let words = SecondWords::of(&self.second_auditor, &self.second_auditor_meta)?;
        let words = words.ok_or(Error::Argument)?;
        if words.ua != *ua || self.list_word != self.entry_ref {
            return Err(Error::Argument);
        }
        let opening = TokenModes::of(&self.slot0)?.opening;
        let e = SecondEntry::parse(words, opening, self.pay_id, self.code, self.other, self.tax)
            .map_err(|_| Error::Argument)?;
        let named = e
            .origin
            .entry_ref(self.chain_id, &self.chain_uid, &self.token);
        let copies = || e.legs.iter().filter_map(|l| l.second);
        if named != self.entry_ref
            || copies().next().is_none()
            || copies().any(|c| c.key_version != version)
        {
            return Err(Error::Argument);
        }
        Ok(e)
    }
}

#[cfg(feature = "vectors")]
impl<'a> SecondAt<'a> {
    /// [`SecondAt::checked`], for the tests: no key.
    pub fn vectors_checked(&self, ua: &Word, version: u64) -> Result<SecondEntry<'a>> {
        self.checked(ua, version)
    }
}

/// C as the registry records it: its UA, the version of its key and the key registered there in the token's class.
#[derive(Clone, Copy, Debug)]
pub struct SecondKey<'a> {
    pub ua: Word,
    pub version: u64,
    pub registered: &'a [u8],
}

/// What C learns of one payment (SAU-0042). Its `Debug` shows nothing: it holds amounts.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzSecondRead {
    /// The chain and the token the request named: the entry's reference is recomputed over them.
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub entry_ref: Word,
    pub landed_block: u64,
    /// The payer and its `sendCounter`; `None`: a payment from the pool, which names none.
    pub payer: Option<(Word, u64)>,
    /// 0: the payer gave no reference.
    pub pay_id: Word,
    /// The payees whose leg C has a copy of, with its amount; `None`: that copy decrypts to no amount, never a 0.
    pub legs: Vec<(Word, Option<u64>)>,
}
impl core::fmt::Debug for PqzSecondRead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzSecondRead { .. }")
    }
}

impl PqzSecondRead {
    pub(crate) fn of(
        at: &SecondAt,
        e: &SecondEntry,
        amounts: impl IntoIterator<Item = Option<u64>>,
    ) -> Self {
        let payer = match e.origin {
            Origin::Balance {
                from_ua,
                send_counter,
            } => Some((from_ua, send_counter)),
            Origin::Pool { .. } => None,
        };
        let payees = e.legs.iter().filter(|l| l.second.is_some()).map(|l| l.ua);
        Self {
            chain_uid: at.chain_uid,
            token: at.token,
            entry_ref: at.entry_ref,
            landed_block: e.words.landed_block,
            payer,
            pay_id: e.pay_id,
            legs: payees.zip(amounts).collect(),
        }
    }
}

/// The kind of C's opening among a PQZ token's disclosures (SAU-0050).
pub const SECOND_AUDITOR_KIND: u8 = 3;

/// C's opening of one copy: what `verifyTransferAmountSecondAuditor` takes, and the statement it is a proof of. Its `Debug` shows nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzSecondDisclosure {
    pub entry_ref: Word,
    pub leg: usize,
    pub amount: u64,
    /// The version of C's key the entry records.
    pub key_version: u64,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
}
impl core::fmt::Debug for PqzSecondDisclosure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzSecondDisclosure { .. }")
    }
}

/// C's copies as ciphertexts and the window each stands at. `Argument` for a coefficient the contract stores none of.
fn copies(e: &SecondEntry) -> Result<Vec<(Vec<u8>, usize)>> {
    let part = |p: &[u8]| unpack(p).ok_or(Error::Argument);
    let copies = e.legs.iter().filter_map(|l| Some((l, l.second?)));
    copies
        .map(|(l, c)| {
            let ct = [part(l.pu)?, part(c.pv)?].concat();
            coeffs_ok(&ct)
                .then_some((ct, l.window))
                .ok_or(Error::Argument)
        })
        .collect()
}

impl PqzKey {
    /// What this key, as C, learns of the entry `at` on a token whose holders use their registry key, the token's proofs verified on the
    /// chain (SAU-0040, the class `registry`). `Argument`, before the key is used, for every condition of [`SecondAt`], a token of
    /// another class and a registered key that is not this one. The caller answers for `at`'s chain and token as for its words.
    pub fn read_second_auditor(&self, at: &SecondAt, c: &SecondKey) -> Result<PqzSecondRead> {
        let e = self.registry_entry(at, c)?;
        let amounts = self.second_amounts(&copies(&e)?)?;
        Ok(PqzSecondRead::of(at, &e, amounts))
    }

    fn registry_entry<'a>(&self, at: &SecondAt<'a>, c: &SecondKey) -> Result<SecondEntry<'a>> {
        system(&at.slot2)?;
        let m = TokenModes::of(&at.slot0)?;
        if m.offchain || m.own_key || m.opening || c.registered != self.pk {
            return Err(Error::Argument);
        }
        at.checked(&c.ua, c.version)
    }

    /// C's opening of its copy of the leg `leg` (SAU-0050) for the token's `verifyTransferAmountSecondAuditor`, kind
    /// [`SECOND_AUDITOR_KIND`]: made after every refusal of [`PqzKey::read_second_auditor`]. `Argument` also for a leg without a copy for C and for a
    /// copy that decrypts to no amount. `registry`: the token's.
    pub fn disclose_second_auditor(
        &self,
        at: &SecondAt,
        c: &SecondKey,
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        let e = self.registry_entry(at, c)?;
        self.second_disclosure(at, &e, registry, leg)
    }

    /// [`Self::disclose_second_auditor`] of an entry that passed its class's checks.
    fn second_disclosure(
        &self,
        at: &SecondAt,
        e: &SecondEntry,
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        let l = e.legs.get(leg).ok_or(Error::Argument)?;
        let copy = l.second.ok_or(Error::Argument)?;
        // C's copies are of the first legs, in leg order
        let (ct, window) = copies(e)?.into_iter().nth(leg).ok_or(Error::Argument)?;
        let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let form = Form::DiscloseAuditor2;
        let mut words = Disclose::words(form, &PQZL_AUD2_ID);
        let place = [
            u64_word(at.chain_id),
            at.chain_uid,
            addr(&at.token),
            addr(registry),
            at.entry_ref,
        ];
        for (w, x) in words.iter_mut().skip(2).zip(place) {
            *w = x;
        }
        let kind = u64::from(SECOND_AUDITOR_KIND) + 256 * window as u64;
        *words.get_mut(DW_KIND).ok_or(Error::Argument)? = u64_word(kind);
        let d = Draw::os()?;
        self.with_sk(|_, sk| {
            let amount = audit::copy(sk, &ct, window)?.ok_or(Error::Argument)?;
            *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
            let stmt = Stmt::Disclose(Disclose {
                form,
                words,
                pk: &self.pk,
                u,
                v,
            });
            let stmt = stmt.encode().map_err(|_| Error::InternalFault)?;
            let wit = Zeroizing::new(wit_key(&sk.0));
            let proof =
                prove(form.op(), &stmt, &wit, &d.rnd32).map_err(|_| Error::InternalFault)?;
            Ok(PqzSecondDisclosure {
                entry_ref: at.entry_ref,
                leg,
                amount,
                key_version: copy.key_version,
                statement: stmt,
                proof,
            })
        })
    }

    /// The amounts of checked copies, each at its window.
    fn second_amounts(&self, copies: &[(Vec<u8>, usize)]) -> Result<Vec<Option<u64>>> {
        self.with_sk(|_, sk| {
            copies
                .iter()
                .map(|(ct, window)| audit::copy(sk, ct, *window))
                .collect()
        })
    }
}
