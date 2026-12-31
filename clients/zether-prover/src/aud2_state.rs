// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The words of a payment with a second auditor C (SAU-0034, SAU-0038, SAU-0039), and C's reader over them (SAU-0040, SAU-0042,
//! SAU-0050): the part of [`crate::state`] that names a second auditor.
//!
//! Every reader of an entry takes two words first, `entrySecondAuditor` and `entrySecondAuditorMeta` of its reference, zero when
//! absent on chain: with the UA word 0 the entry has the built layout, else the one the meta word's `form`, `legs` and `stateCopy`
//! name, in the mappings of [`SECOND_LAYOUT`] and [`POOL_SECOND_LAYOUT`]. A stored length is held to that layout's and decides nothing.
//!
//! - `secondAuditorRead` `{entryRef, entrySecondAuditor, entrySecondAuditorMeta, listWords, …}`: `listWords` is the one word of C's
//!   list at the meta word's index. A payment from a balance (forms 1 and 3) has its origin `taxWords`, the three words of
//!   `entryRecords[ref]`, and its entry as every reader's; a taxed one `secondTaxWords`, the two words of
//!   `secondAuditorTaxRecords[ref]`. A payment from the pool (4 and 5) has `creditWords` and `blob`, a taxed one its six `taxWords`, and
//!   no origin. `payIdWords` is the one word of `entrySecondAuditorPayId[ref]`, for the forms 1 and 4.
//! - `secondAuditorDisclose`, the same words and `index`: C's opening of its copy on that leg, made after every check of the read, and
//!   one refusal whatever the cause.
//!
//! Every refusal of [`second_read`] is on public data, before the key is used; a member of a threshold key runs it with the group's
//! key `Y_c` before it gives its share. Whether the words are the chain's at a final block is the reading layer's duty.
//!
//! UNAUDITED.
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::api::hx;
use crate::curve::{decode_point, generator, keccak256, point_len, secret_mul, ua_of, Fr, G};
use crate::elgamal::Ciphertext;
use crate::keys::ZetherKey;
use crate::schnorr::{self, OpeningKind, SecondEntry};
use crate::state::{
    add, amount_bounded, amount_of_copy, credit_record, entry, map_slot, ns, one_word, only,
    pool_taxed, record_of, slot_words, stored_record, wordf, Entry, Prepared, B, R, W,
};
use crate::tax::MAX_TAX_CLASS;
use crate::tax_state::{seed_header, TaxedEntry, TokenAt};

/// The words of an entry with a second auditor in `scaas.zether`, as [`crate::state::LAYOUT`]'s rows, pinned as they are.
pub const SECOND_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("entrySecondAuditor[V]", 26, 0, 0, 32),
    ("entrySecondAuditorMeta[V]", 27, 0, 0, 32),
    ("entrySecondAuditorPayId[V]", 28, 0, 0, 32),
    ("secondAuditorEntries[U].length", 29, 0, 0, 32),
    ("secondAuditorRecords[V]", 30, 0, 0, 32),
    ("secondAuditorPtrs[V]", 31, 0, 0, 20),
    ("secondAuditorPtrs[V].termsVersion", 31, 0, 20, 2),
    ("secondAuditorPtrs[V].minAmtVersion", 31, 0, 22, 2),
    ("secondAuditorPtrs[V].feeFloorsVersion", 31, 0, 24, 2),
    ("secondAuditorMemos[V]", 32, 0, 0, 32),
    ("secondAuditorTaxRecords[V].envelopes", 33, 0, 0, 20),
    ("secondAuditorTaxRecords[V].taxClass", 33, 0, 20, 1),
    ("secondAuditorTaxRecords[V].flags", 33, 0, 21, 1),
    ("secondAuditorTaxRecords[V].payId", 33, 1, 0, 32),
];

/// The words of a pool payout with a second auditor in `scaas.zether.pool`; the tax record's other fields are its twin's.
pub const POOL_SECOND_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("poolCreditsSecondAuditor[V].pointer", 173, 0, 0, 20),
    ("poolCreditsSecondAuditor[V].keyEpoch", 173, 0, 20, 4),
    ("poolCreditsSecondAuditor[V].record", 173, 1, 0, 32),
    ("poolTaxCreditsSecondAuditor[V].pointer", 174, 0, 0, 20),
    ("poolTaxCreditsSecondAuditor[V].keyEpoch", 174, 0, 20, 4),
    ("poolTaxRecordsSecondAuditor[V].taxClass", 175, 0, 0, 1),
    ("poolTaxRecordsSecondAuditor[V].flags", 175, 0, 1, 1),
    ("poolTaxRecordsSecondAuditor[V].envelopes", 175, 0, 2, 20),
    ("poolTaxRecordsSecondAuditor[V].payId", 175, 4, 0, 32),
];

/// The two words every reader of an entry requires.
pub const SECOND: &[&str] = &["entrySecondAuditor", "entrySecondAuditorMeta"];

/// The words of C's own commands beside its location, [`SECOND`] and the reference.
pub(crate) const SECOND_READ: &[&str] = &[
    "listWords",
    "payIdWords",
    "taxWords",
    "secondTaxWords",
    "entryWords",
    "entryPtr",
    "blob",
    "memoWords",
    "creditWords",
];

/// The one refusal of `secondAuditorDisclose` (SAU-0050).
pub const NO_DISCLOSURE: &str = "no disclosure of this copy";

/// The forms with a second auditor, by the meta word's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Form {
    Transfer = 1,
    Taxed = 3,
    PoolWithdraw = 4,
    PoolTaxed = 5,
}

/// The two second-auditor words of an entry, parsed. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Second {
    pub ua: W,
    /// The entry's position in C's list.
    pub index: u64,
    /// The state's auditor has its copy.
    pub state_copy: bool,
    pub form: Form,
    pub legs: usize,
    pub landed_block: u64,
}

/// The two words of `v`, both required: `None` for an entry without a second auditor.
pub fn second(v: &Value) -> R<Option<Second>> {
    let (ua, meta) = (
        wordf(v, "entrySecondAuditor")?,
        wordf(v, "entrySecondAuditorMeta")?,
    );
    if ua == [0; 32] {
        return if meta == [0; 32] {
            Ok(None)
        } else {
            Err("a second auditor's meta word without its UA".into())
        };
    }
    // from the low bit: index(64), stateCopy(1), pool(1), legs(8), form(8), landedBlock(64)
    let half = |b: &[u8]| b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x));
    let (hi, lo) = (half(&meta[..16]), half(&meta[16..]));
    let pool = lo >> 65 & 1 == 1;
    let legs = (lo >> 66 & 0xff) as usize;
    let form = match (lo >> 74 & 0xff, pool, legs) {
        (1, false, 1..=crate::zether::MAX_RECIPIENTS) => Form::Transfer,
        (3, false, 2 | 3) => Form::Taxed,
        (4, true, 1) => Form::PoolWithdraw,
        (5, true, 2 | 3) => Form::PoolTaxed,
        _ => return Err("no form of an entry with a second auditor".into()),
    };
    if hi >> 18 != 0 {
        return Err("not an entrySecondAuditorMeta word".into());
    }
    Ok(Some(Second {
        ua,
        index: lo as u64,
        state_copy: lo >> 64 & 1 == 1,
        form,
        legs,
        landed_block: (lo >> 82) as u64 | (hi as u64) << 46,
    }))
}

impl Second {
    /// `ref` is a pool spend's nullifier.
    pub fn pool(&self) -> bool {
        matches!(self.form, Form::PoolWithdraw | Form::PoolTaxed)
    }

    /// The legs that hold a copy for C, the first ones: every leg, or the payee's alone of a taxed payment.
    pub fn copies(&self) -> usize {
        match self.form {
            Form::Transfer => self.legs,
            _ => 1,
        }
    }

    /// The points of the stored record before leg `j` (`legs`: of the whole record).
    pub(crate) fn points(&self, j: usize) -> usize {
        5 * j + j.min(self.copies())
    }

    /// `record` has this form's layout: `salt ‖ layout byte ‖ points`, the byte 2 of a transfer and 3 of a taxed payment.
    pub(crate) fn holds(&self, record: &[u8], by_pointer: bool) -> R<()> {
        let byte = match self.form {
            Form::Transfer => 2,
            Form::Taxed if by_pointer => 3,
            _ => return Err("this form has no such entry".into()),
        };
        if record.len() != 17 + point_len::<B>() * self.points(self.legs) || record[16] != byte {
            return Err("the stored record is not its form's".into());
        }
        Ok(())
    }

    /// The tax record of a taxed payment, from `secondTaxWords`, with its envelopes' pointer; an ordinary transfer has none. `t` is the
    /// entry's own record, which holds the sender and the counter alone.
    pub(crate) fn record(
        &self,
        v: &Value,
        entry_ref: &W,
        t: TaxedEntry,
    ) -> R<(TaxedEntry, [u8; 20])> {
        if t.tax_class != 0 {
            return Err("an entry with a second auditor has its tax record apart".into());
        }
        if self.form != Form::Taxed {
            only(v, &["secondTaxWords"], &[])?;
            return Ok((t, [0; 20]));
        }
        let base = map_slot(entry_ref, &ns("secondAuditorTaxRecords[V].envelopes")?);
        let words = slot_words(v, "secondTaxWords")?;
        let [(s0, w), (s1, pay_id)] = words.as_slice() else {
            return Err("`secondTaxWords` are the two words of a tax record".into());
        };
        if [*s0, *s1] != [base, add(&base, 1)] {
            return Err("`secondTaxWords` start at secondAuditorTaxRecords[entryRef]".into());
        }
        let (flags, tax_class) = (w[10], w[11]);
        if w[..10] != [0; 10] || flags > 31 || !(1..=MAX_TAX_CLASS).contains(&tax_class) {
            return Err("not a tax record".into());
        }
        let on = |f: u8| flags & f != 0;
        if on(2) != self.state_copy || on(1) != (self.legs == 3) {
            return Err("the tax record is not the meta word's".into());
        }
        let mut envelopes = [0; 20];
        envelopes.copy_from_slice(&w[12..]);
        let t = TaxedEntry {
            tax_class,
            fee_leg: on(1),
            auditor_on: on(2),
            envelope_payee: on(4),
            envelope_tax: on(8),
            pay_id: *pay_id,
            ..t
        };
        Ok((t, envelopes))
    }
}

/// The reference's word (SAU-0034) of a form that keeps it apart, from `payIdWords`; 0 when the payer gave none.
pub(crate) fn pay_id(v: &Value, reference: &W) -> R<W> {
    let slot = map_slot(reference, &ns("entrySecondAuditorPayId[V]")?);
    one_word(v, "payIdWords", &slot)
}

/// An entry of C's list, held to every condition of SAU-0040.
#[derive(Clone)]
pub struct SecondRead {
    pub reference: W,
    pub second: Second,
    /// The payer and its counter, from the origin `reference` was recomputed from; none of a pool payout.
    pub payer: Option<(W, u64)>,
    pub pay_id: W,
    /// The payees whose leg has a copy, and `(C_aud2, D_aud)`: what a member of a threshold key gives its share for.
    pub copies: Vec<(W, Ciphertext<B>)>,
}

/// The entry `entryRef` for the reader with key `y`, from raw words. Public data only: every refusal is before any secret.
pub(crate) fn second_read(v: &Value, at: &TokenAt, y: &G<B>) -> R<SecondRead> {
    let reference = wordf(v, "entryRef")?;
    let s = second(v)?.ok_or("an entry without a second auditor")?;
    if s.ua != ua_of::<B>(y) {
        return Err("not the second auditor of this entry".into());
    }
    let list = keccak256(&map_slot(&s.ua, &ns("secondAuditorEntries[U].length")?));
    if one_word(v, "listWords", &add(&list, s.index))? != reference {
        return Err("the entry is not in this auditor's list at its index".into());
    }
    let entry_words = ["listWords", "entryWords", "entryPtr", "blob", "memoWords"];
    let credit = ["listWords", "creditWords", "blob"];
    let fields = |of: &[&'static str], more: &[&'static str]| [of, more].concat();
    let p = point_len::<B>();
    let point = |b: &[u8], i: usize| -> R<G<B>> {
        decode_point::<B>(b.get(i * p..(i + 1) * p).ok_or("record")?).map_err(|e| e.to_string())
    };
    let (payer, pay_id, legs) = match s.form {
        Form::Transfer | Form::Taxed => {
            let apart = if s.form == Form::Taxed {
                "secondTaxWords"
            } else {
                "payIdWords"
            };
            only(v, SECOND_READ, &fields(&entry_words, &["taxWords", apart]))?;
            let (t, _) = stored_record(v, &reference, Some(&s))?;
            let mut of = v.clone();
            of["fromUA"] = json!(hx(&t.from_ua));
            of["sendCounter"] = json!(t.send_counter);
            let e = entry(&of, at.chain_id, &at.chain_uid, &at.token)?;
            record_of(&t, &reference, &e)?;
            let legs = (0..s.copies())
                .map(|j| {
                    let c = e.second_copy(j)?.ok_or("no copy")?;
                    Ok((e.leg(j)?[0], Ciphertext { c, d: e.leg(j)?[4] }))
                })
                .collect::<R<Vec<_>>>()?;
            let id = match s.form {
                Form::Taxed => t.pay_id,
                _ => pay_id(v, &reference)?,
            };
            (Some((t.from_ua, t.send_counter)), id, legs)
        }
        Form::PoolWithdraw => {
            only(v, SECOND_READ, &fields(&credit, &["payIdWords"]))?;
            let (_, rw) = credit_record(v, &reference, Some(&s))?.ok_or("no credit record")?;
            let ct = Ciphertext {
                c: point(&rw, 5)?,
                d: point(&rw, 4)?,
            };
            (None, pay_id(v, &reference)?, vec![(point(&rw, 0)?, ct)])
        }
        Form::PoolTaxed => {
            only(v, SECOND_READ, &fields(&credit, &["taxWords"]))?;
            let t = pool_taxed(v, &reference, Some(&s), y, false)?;
            let ct = Ciphertext {
                c: point(&t.record, 5)?,
                d: point(&t.record, 4)?,
            };
            (None, t.pay_id, vec![(point(&t.record, 0)?, ct)])
        }
    };
    let o = G::<B>::default();
    if legs.iter().any(|(_, ct)| ct.c == o || ct.d == o) {
        return Err("a leg without the second auditor's copy".into());
    }
    Ok(SecondRead {
        reference,
        second: s,
        payer,
        pay_id,
        copies: legs
            .into_iter()
            .map(|(y, ct)| (ua_of::<B>(&y), ct))
            .collect(),
    })
}

/// `secondAuditorRead`'s answer: the outcomes of SAU-0042, a leg's amount or that it is above the caller's bound.
pub(crate) fn read(r: &SecondRead, k: &ZetherKey<B>, f: &Value) -> R<Value> {
    let legs = r
        .copies
        .iter()
        .map(|(to, ct)| {
            let mut leg = amount_bounded(ct, k, f)?;
            leg["toUA"] = json!(hx(to));
            Ok(leg)
        })
        .collect::<R<Vec<_>>>()?;
    let payer = r
        .payer
        .map(|(ua, n)| json!({"ua": hx(&ua), "sendCounter": n}));
    Ok(
        json!({"entryRef": hx(&r.reference), "form": r.second.form as u8, "landedBlock": r.second.landed_block, "payer": payer,
        "payId": hx(&r.pay_id), "legs": legs}),
    )
}

/// The leg `index` of the request `v` and C's copy on it; [`crate::state::prepare`] asks too, so a leg without one is refused before the key.
pub(crate) fn copy_on<'a>(r: &'a SecondRead, v: &Value) -> R<(u64, &'a Ciphertext<B>)> {
    let index = v.get("index").and_then(Value::as_u64).ok_or("`index`")?;
    let j = usize::try_from(index).map_err(|_| "`index`")?;
    let c = r.copies.get(j);
    Ok((
        index,
        &c.ok_or("no copy of the second auditor's on this leg")?.1,
    ))
}

/// `secondAuditorDisclose`'s answer: C's opening (SAU-0050) of its copy on leg `index`.
pub(crate) fn disclose<Rn: RngCore + CryptoRng>(
    r: &SecondRead,
    at: &TokenAt,
    k: &ZetherKey<B>,
    f: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let (index, ct) = copy_on(r, f)?;
    let amount = amount_of_copy(ct, k, f)?;
    let e = SecondEntry {
        chain_id: at.chain_id,
        chain_uid: at.chain_uid,
        token: at.token,
        entry_ref: r.reference,
        index,
        c_aud2: ct.c,
        d_aud: ct.d,
        second_auditor: r.second.ua,
    };
    let opening = schnorr::open_second_auditor(&e, amount, k, rng).map_err(|e| e.to_string())?;
    Ok(
        json!({"kind": OpeningKind::SecondAuditor as u8, "amount": amount.to_string(), "entryRef": hx(&r.reference),
        "index": index, "opening": hx(&opening)}),
    )
}

/// The sender's recovery of an entry with a second auditor: `out` is the built recovery's over [`Entry::built_record`]; here every
/// `D_aud` is rebuilt from the sender's key, and every copy of C's under the one key the record names.
pub(crate) fn recovered(
    p: &Prepared,
    e: &Entry,
    s: &Second,
    k: &ZetherKey<B>,
    out: &mut Value,
) -> R<()> {
    use ark_ff::Field;
    let at = TokenAt {
        chain_id: p.chain_id(),
        chain_uid: p.chain_uid(),
        token: p.token(),
    };
    let h = seed_header(&at, e.send_counter);
    let salt: [u8; 16] = e.record[..16].try_into().map_err(|_| "salt")?;
    let g = generator::<B>();
    for j in 0..s.copies() {
        let amount: u64 = out["legs"][j]["amount"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .ok_or("amount")?;
        let t = Zeroizing::new(crate::zether::derive_t::<B>(&k.x, &h, &k.ua(), &salt, j));
        let inverse = Zeroizing::new(t.inverse().ok_or("t")?);
        let copy = e.second_copy(j)?.ok_or("no copy")?;
        let y_c = secret_mul::<B>(&(copy - g * Fr::<B>::from(amount)), &inverse)
            .map_err(|e| e.to_string())?;
        if e.leg(j)?[4] != g * *t || ua_of::<B>(&y_c) != s.ua {
            return Err("the rebuilt copies are not the record's".into());
        }
    }
    out["bundles"] = json!(hx(&e.record));
    out["commitment"] = json!(hx(&keccak256(&e.record)));
    out["secondAuditorUA"] = json!(hx(&s.ua));
    Ok(())
}
