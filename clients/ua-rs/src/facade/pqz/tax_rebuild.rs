// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A past taxed statement out of history and state (PTX-0034 "Rebuilding a past taxed statement: the complete inputs"): its six
//! inputs and nothing else, public data only. The fee and the terms' words are the landing's, which the token's state keeps by
//! version (PFS-0015, PFS-0012: `taxedEntry` and the rows its versions name), under every mode; what is in force now, or what a
//! call carried, is no input. UNAUDITED.
use super::second_read::SecondAt;
use super::tax_blob::{BlobRefusal, FeeBlob, LandedTerms, MainBlob, TaxedBlob};
use super::*;
use crate::facade::pqz_pack::{unpack, PKP, VP};
use crate::facade::pqz_path::{record, tail, Record};
use crate::pqz3k::{
    opening_blob, opening_memo_hash, slot_marked, slot_trivial, Debit as Sum, Origin, Own,
    PqzKeyHandle, WindowEntry, LAYOUT,
};
use pqz_ffi::stmt::tax::{Tax, TaxBlock, OP_TAG_TRANSFER_TAX, OP_TRANSFER_TAX, TAX_BLOCK_BYTES};
use pqz_ffi::stmt::{HEADER_BYTES, H_AUDITOR_ON, H_ID, H_OPTAG};

/// Why a statement is not rebuilt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebuildRefusal {
    /// The debit record: none, malformed, or its predecessor and window are not the ones given.
    Record,
    /// The record's mode names another source of the header than the one given: 1 the log, 0 the call.
    Source,
    /// A logged header that is not a taxed payment's 1,024 bytes of this debit, these blobs, the landing's fee and its terms.
    Header,
    /// The call, the fee and the terms of the landing do not fit together.
    Call,
    Blob(BlobRefusal),
    /// The predecessor's or a pending credit's blob.
    Window,
    /// A key at the version the record or a tail names is not among those given.
    Key,
}
impl RebuildRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Record => "TAX_REBUILD_RECORD",
            Self::Source => "TAX_REBUILD_SOURCE",
            Self::Header => "TAX_REBUILD_HEADER",
            Self::Call => "TAX_REBUILD_CALL",
            Self::Blob(b) => b.name(),
            Self::Window => "TAX_REBUILD_WINDOW",
            Self::Key => "TAX_REBUILD_KEY",
        }
    }
}

/// The verified header of a `PqzDebitProof` log, its length told by the op tag (word 0): 1,024 bytes of a taxed payment, the
/// rule block after the header, and 640 of every other debit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoggedHeader {
    pub header: [Word; 20],
    /// A taxed payment's.
    pub block: Option<TaxBlock>,
}
impl LoggedHeader {
    /// `None`: a length that is not the op tag's, or a block word out of its range.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let words = |b: &[u8]| b.as_chunks::<32>().0.to_vec();
        let taxed = b.get(..32)? == OP_TAG_TRANSFER_TAX;
        let block = if taxed { TAX_BLOCK_BYTES } else { 0 };
        if b.len() != HEADER_BYTES + block {
            return None;
        }
        let (h, x) = b.split_at(HEADER_BYTES);
        let block = match taxed {
            true => Some(TaxBlock::from_words(&words(x).try_into().ok()?).ok()?),
            false => None,
        };
        Some(Self {
            header: words(h).try_into().ok()?,
            block,
        })
    }
}

/// The named arguments of the payment's call that neither a blob nor the token's state holds.
#[derive(Clone, Copy, Debug)]
pub struct TaxCall<'a> {
    pub beneficiary_ua: Word,
    pub valid_until_block: u64,
    /// The meta-transaction's binding, 0 for a direct call.
    pub binding: Word,
    pub mode: Mode,
    /// The memo's sealed bytes; empty under [`Mode::Bundle`].
    pub sealed_memo: &'a [u8],
}

/// The fee words of the payment's landing, `taxedEntry(entryRef)`'s: the public fee charged and the verifier's part of it, by the
/// versions its pointer word records. The token's `verifierFee` now is no source: it has a setter.
#[derive(Clone, Copy, Debug)]
pub struct LandedFee {
    pub fee: u64,
    pub verifier_fee: u64,
}

/// Input 1: the header and the block.
#[derive(Clone, Copy, Debug)]
pub enum HeaderFrom<'a> {
    /// The `header` of the debit's `PqzDebitProof`.
    Log(&'a [u8]),
    Call(TaxCall<'a>),
}

/// The blob of the account's last debit before this one: its code and, of a taxed payment, its record. Of a payment with a second auditor
/// `second` is its entry, that code its main blob's: such a blob is read by the entry's words alone (SAU-0038).
#[derive(Clone, Copy, Debug)]
pub struct Predecessor<'a> {
    pub code: &'a [u8],
    pub record: Option<&'a TaxedBlob>,
    pub second: Option<&'a SecondAt<'a>>,
}

/// An entry of the window `[p - deltaP, p)`: the pending slot, a skip mark on it, and the code of the blob it names.
#[derive(Clone, Copy, Debug)]
pub struct PendingAt<'a> {
    pub index: u64,
    pub slot: Word,
    pub code: Option<&'a [u8]>,
}

/// A registered PQZ key by its UA and version.
#[derive(Clone, Copy, Debug)]
pub struct KeyAt<'a> {
    pub ua: Word,
    pub version: u64,
    pub pk: &'a [u8],
}

/// The inputs of a rebuild, the proof apart ([`Rebuilt::proves`]).
#[derive(Clone, Copy, Debug)]
pub struct TaxRebuild<'a> {
    pub chain_id: u64,
    pub chain_uid: Word,
    pub registry: [u8; 20],
    pub token: [u8; 20],
    /// The token's `pqzVerifyMode` is `OFFCHAIN` (a creation word).
    pub offchain: bool,
    pub from_ua: Word,
    pub send_counter: u64,
    pub header: HeaderFrom<'a>,
    pub landed: LandedFee,
    /// The words the payment was proven against, by the versions its pointer word records.
    pub terms: LandedTerms,
    /// The two words of `debitRec[fromUA][sendCounter]`.
    pub record: [Word; 2],
    pub predecessor: Option<Predecessor<'a>>,
    pub window: &'a [PendingAt<'a>],
    pub keys: &'a [KeyAt<'a>],
    pub main: (&'a [u8], &'a TaxedBlob),
    pub fee: Option<(&'a [u8], &'a TaxedBlob)>,
}

/// A rebuilt statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rebuilt {
    stmt: Vec<u8>,
}
impl Rebuilt {
    pub fn stmt(&self) -> &[u8] {
        &self.stmt
    }
    /// Input 6: whether `proof`, the log's or the calldata's, is of this statement. `InternalFault`: the check did not run.
    pub fn proves(&self, proof: &[u8]) -> Result<bool> {
        pqz_ffi::pqzl::verify_fast(OP_TRANSFER_TAX, &self.stmt, proof)
            .map_err(|_| Error::InternalFault)
    }
}

type Rebuild<T> = core::result::Result<T, RebuildRefusal>;

/// A blob's packed object as 64-bit lanes.
fn lanes(p: &[u8]) -> Rebuild<Vec<u8>> {
    unpack(p).ok_or(RebuildRefusal::Blob(BlobRefusal::Malformed))
}

/// `(P(u), P(v_f))` a debit left in its blob: a taxed payment's by its record (`u_f`, or `u_pay` without the opening), an opening
/// op 1's `u_f`, a burn's `u` at 0, every other transfer's at 16.
fn left<'a>(p: &Predecessor<'a>, opening: bool) -> Option<(&'a [u8], &'a [u8])> {
    if let Some(at) = p.second {
        let same = at.code == p.code && TokenModes::of(&at.slot0).ok()?.opening == opening;
        let own = at.own_part().ok().filter(|_| same)?;
        return Some((own.pu, own.pvf));
    }
    if let Some(r) = p.record.filter(|r| r.part != 0) {
        if r.opening != opening {
            return None;
        }
        let b = MainBlob::parse(p.code, r).ok()?;
        return Some((b.pu_f.unwrap_or(b.pu_pay), b.pv_f?));
    }
    let d = p.code.strip_prefix(&[0])?;
    if let Some(b) = opening.then(|| opening_blob(d, LAYOUT)).flatten() {
        return Some((b.puf, b.pvf));
    }
    let at = tail(d).ok()?.r_len;
    let u = match at {
        PKP => 0,
        // on a token with the opening only a burn has no opening
        _ if opening => return None,
        _ => 16,
    };
    Some((d.get(u..u + PKP)?, d.get(at..at + VP)?))
}

/// `envHash` of a payment's reference (PTX-0011, PTX-0016): its envelopes `(bytes, KEM key version)` by role and the sealed one, 0
/// without any.
pub(crate) fn env_hash(envelopes: [Option<(&[u8], u64)>; 2], sealed_ref: Option<&[u8]>) -> Word {
    let mut parts = vec![0u8];
    let mut n = 0u8;
    for (role, e) in (0u8..).zip(envelopes) {
        if let Some((bytes, version)) = e {
            parts.extend([&[role][..], bytes, &version.to_be_bytes()].concat());
            n += 1;
        }
    }
    if let Some(s) = sealed_ref {
        parts.extend([&[2][..], s].concat());
        n += 1;
    }
    if let Some(x) = parts.first_mut() {
        *x = n;
    }
    if n == 0 {
        [0; 32]
    } else {
        crate::keccak256(&parts)
    }
}

impl<'a> TaxRebuild<'a> {
    /// The statement the payment was verified over.
    pub fn build(&self) -> Rebuild<Rebuilt> {
        use RebuildRefusal as R;
        let [w0, w1] = &self.record;
        let rec = record(w0, w1, self.send_counter).map_err(|_| R::Record)?;
        let (code, tb) = self.main;
        let b = MainBlob::parse(code, tb).map_err(R::Blob)?;
        let pv_f = b.pv_f.ok_or(R::Blob(BlobRefusal::PoolBlob))?;
        let own = Origin::Balance {
            from_ua: self.from_ua,
            send_counter: self.send_counter,
        };
        if b.tail.origin != Some(own) {
            return Err(R::Blob(BlobRefusal::Origin));
        }
        let f = match (self.fee, tb.fee_leg) {
            (Some((code, r)), true) => {
                let same = (r.opening, r.auditor_on, r.auditor_ua)
                    == (tb.opening, tb.auditor_on, tb.auditor_ua);
                if !same {
                    return Err(R::Blob(BlobRefusal::Malformed));
                }
                let f = FeeBlob::parse(code, r).map_err(R::Blob)?;
                if f.origin != own {
                    return Err(R::Blob(BlobRefusal::Origin));
                }
                Some(f)
            }
            (None, false) => None,
            _ => return Err(R::Blob(BlobRefusal::Malformed)),
        };
        // S = 1 is a token with the opening, whose debits a verifier attests
        if tb.opening && !self.offchain {
            return Err(R::Call);
        }
        let (header, block) = self.header(&rec, &b, f.as_ref())?;
        let sigma = self.sigma(&rec, tb.opening)?;
        let key = |ua: &Word, version: Option<&u64>| {
            self.keys
                .iter()
                .find(|k| k.ua == *ua && Some(&k.version) == version)
                .map(|k| k.pk)
                .ok_or(R::Key)
        };
        let kv = |i: usize| b.tail.kv.get(i);
        let aud = tb.auditor_on;
        let mut vs = [lanes(b.pv[0])?, lanes(b.pv[1])?].concat();
        let mut v_as = vec![];
        for p in b.pv_a.iter().flatten() {
            v_as.extend(lanes(p)?);
        }
        if let Some(f) = &f {
            vs.extend(lanes(f.pv)?);
            v_as.extend(f.pv_a.map(lanes).transpose()?.unwrap_or_default());
        }
        let (u_pay, v_f) = (lanes(b.pu_pay)?, lanes(pv_f)?);
        let u_f = b.pu_f.map(lanes).transpose()?;
        let u_fee = f.as_ref().map(|f| lanes(f.pu_fee)).transpose()?;
        let pk_fee = f
            .as_ref()
            .map(|f| key(&f.fee_payee, f.kv.first()))
            .transpose()?;
        let stmt = Tax {
            header,
            block,
            pk_f: key(&self.from_ua, Some(&rec.key_version))?,
            pk_payee: key(&b.payee, kv(0))?,
            pk_tax: key(&b.tax_account, kv(1))?,
            pk_fee,
            pk_a: aud.then(|| key(&tb.auditor_ua, kv(2))).transpose()?,
            sigma: &sigma,
            u_pay: &u_pay,
            u_fee: u_fee.as_deref(),
            u_f: u_f.as_deref(),
            vs: &vs,
            v_f: &v_f,
            v_as: aud.then_some(&v_as[..]),
        }
        .encode()
        .map_err(|_| R::Key)?;
        Ok(Rebuilt { stmt })
    }

    /// Input 1, from where the record's own mode says, never the token's in force.
    fn header(
        &self,
        rec: &Record,
        b: &MainBlob,
        f: Option<&FeeBlob>,
    ) -> Rebuild<([Word; 20], TaxBlock)> {
        use RebuildRefusal as R;
        let tb = self.main.1;
        let fee_payee = f.map_or([0; 32], |f| f.fee_payee);
        let envelopes = b.envelopes.each_ref();
        let envelopes = envelopes.map(|e| e.as_ref().map(|e| (e.bytes, e.kem_version)));
        let env_hash = env_hash(envelopes, b.sealed_ref);
        let LandedFee { fee, verifier_fee } = self.landed;
        let t = &self.terms;
        let block = TaxBlock {
            payee: b.payee,
            tax_account: b.tax_account,
            fee_payee,
            tax_rate_lo: t.words.rate_lo.into(),
            tax_floor: t.words.floor,
            tax_rate_hi: t.words.rate_hi.into(),
            tax_cap: t.words.cap,
            min_amt: t.min_amt,
            fee_rate_lo: t.fee_rate_lo.into(),
            fee_floor: t.fee_floor,
            pay_id: b.pay_id,
            env_hash,
        };
        let call = match (rec.proof_store, &self.header) {
            (1, HeaderFrom::Log(h)) => {
                let Some(LoggedHeader {
                    header: h,
                    block: Some(x),
                }) = LoggedHeader::parse(h)
                else {
                    return Err(R::Header);
                };
                // what state holds of the debit is the header's too
                let own = self.words(rec).fill(Tax::header(tb.opening, tb.auditor_on));
                let same = [
                    H_OPTAG,
                    H_ID,
                    H_CHAIN_ID,
                    H_TOKEN,
                    H_REGISTRY,
                    H_FROM,
                    H_SEND_COUNTER,
                    H_P,
                    H_AUDITOR_ON,
                    H_SHIELD_IN,
                    H_CHAIN_UID,
                ]
                .iter()
                .all(|i| h.get(*i) == own.get(*i));
                let salt = h.get(H_SALT).is_some_and(|w| w.ends_with(&b.salt));
                let fee_word = h.get(H_FEE) == Some(&u64_word(fee));
                if !(same && salt && x == block && fee_word) {
                    return Err(R::Header);
                }
                return Ok((h, x));
            }
            (0, HeaderFrom::Call(c)) => c,
            _ => return Err(R::Source),
        };
        // the token's part of the fee is charged only with a beneficiary, the verifier's only on `OFFCHAIN`
        let public = fee.checked_sub(verifier_fee).ok_or(R::Call)?;
        if (public != 0 && call.beneficiary_ua == [0; 32]) || (verifier_fee != 0 && !self.offchain)
        {
            return Err(R::Call);
        }
        let verification = if self.offchain {
            Verification::Offchain { verifier_fee }
        } else {
            Verification::Precompile
        };
        let mut hd = Header {
            beneficiary_ua: call.beneficiary_ua,
            fee,
            valid_until_block: call.valid_until_block,
            envelope_binding: bind_mode(&call.binding, call.mode, verification),
            ..self.words(rec)
        }
        .fill(Tax::header(tb.opening, tb.auditor_on));
        let legs = 2 + usize::from(f.is_some());
        let memo = match call.mode {
            Mode::Hash if call.sealed_memo.len() + 16 == pqz_ffi::memo::memo_len(legs) => {
                [&b.salt[..], call.sealed_memo].concat()
            }
            Mode::Bundle if call.sealed_memo.is_empty() => vec![],
            _ => return Err(R::Call),
        };
        let openings: Vec<&[u8]> = b
            .openings
            .iter()
            .chain(f.iter().flat_map(|f| &f.openings))
            .copied()
            .collect();
        let memo_hash = if tb.opening {
            opening_memo_hash(&memo, &b.tail.own_tag, &openings)
        } else {
            crate::keccak256(&[&memo[..], &b.tail.own_tag].concat())
        };
        let mut salt = [0u8; 32];
        salt[16..].copy_from_slice(&b.salt);
        for (i, w) in [(H_SALT, salt), (H_MEMO_HASH, memo_hash)] {
            *hd.get_mut(i).ok_or(R::Header)? = w;
        }
        // the ranges, and the fee words' 0 without a fee leg
        TaxBlock::from_words(&block.words()).map_err(|_| R::Call)?;
        Ok((hd, block))
    }

    /// The header words of the token, the debit and its record.
    fn words(&self, rec: &Record) -> Header {
        Header {
            chain_id: self.chain_id,
            token: self.token,
            registry: self.registry,
            from_ua: self.from_ua,
            beneficiary_ua: [0; 32],
            fee: 0,
            send_counter: self.send_counter,
            p: rec.p,
            valid_until_block: 0,
            shield_in: rec.shield_in,
            chain_uid: self.chain_uid,
            envelope_binding: [0; 32],
        }
    }

    fn sigma(&self, rec: &Record, opening: bool) -> Rebuild<Vec<u8>> {
        sum(
            &self.token,
            self.predecessor.as_ref(),
            self.window,
            rec,
            opening,
        )
    }
}

/// Input 3, the sender's total ciphertext (CTR-PQZ-0033): what the predecessor left, the window with a marked slot as zero, and
/// `Trivial(shieldIn)`.
pub(super) fn sum(
    token: &[u8; 20],
    predecessor: Option<&Predecessor>,
    window: &[PendingAt],
    rec: &Record,
    opening: bool,
) -> Rebuild<Vec<u8>> {
    use RebuildRefusal as R;
    if predecessor.is_some() != rec.has_prev {
        return Err(R::Record);
    }
    let from = rec.p.checked_sub(rec.delta_p).ok_or(R::Record)?;
    if !(from..rec.p).eq(window.iter().map(|e| e.index)) {
        return Err(R::Record);
    }
    let own = predecessor
        .map(|p| left(p, opening).ok_or(R::Window))
        .transpose()?
        .map(|(pu, pvf)| Own {
            pu,
            pvf,
            own_tag: [0; 32],
            by_proof: None,
        });
    let entries: Vec<_> = window
        .iter()
        .map(|e| WindowEntry {
            token: *token,
            index: e.index,
            slot: e.slot,
            code: e.code,
            accepted: None,
        })
        .collect();
    // a marked slot adds zero and needs no blob; a zero word is no entry
    let read = |e: &PendingAt| {
        slot_marked(&e.slot)
            || slot_trivial(&e.slot)
            || e.code.is_some_and(|c| c.first() == Some(&0))
    };
    if !window.iter().all(|e| e.slot != [0; 32] && read(e)) {
        return Err(R::Window);
    }
    PqzKeyHandle::total(&Sum {
        token: *token,
        last_debit: 0,
        own,
        window: &entries,
        shield_in: rec.shield_in,
    })
    .map_err(|_| R::Window)
}
