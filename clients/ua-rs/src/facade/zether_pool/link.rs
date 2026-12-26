// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zetherPoolLinkRead` (zether-pool L3 Task 23; ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065): the auditor's handle reads a
//! spend's auditor link and a hidden-amount withdraw's auditor copy from the spend record's storage words, never from
//! record bytes the caller hands (ARCH-POS-0013): zether-prover `state`'s `poolLink` recomputes every slot from the
//! spend's position, reads each record's presence first (an all-zero link, a copy `(O, O)`: `absent`, no epoch check)
//! and binds every present record's `keyEpoch` to this handle's key, read in the same words, before the key is used;
//! the products with `x_a` run through `secret_mul`. A refusal is one code (`Argument`). It returns the label whose
//! `[label]G` is `C_a − x_a·D_a` among the caller's `poolDeposits` labels (or none) and the copy's `w`, or `above bound`
//! (the record kept, Task 22's rule); never `x_a` or a pad. `zetherPoolDepositRead` ([`ZetherKey::pool_deposit_read`]) reads a
//! hidden deposit's copy the same way, bound to the deposit's own record. UNAUDITED.
use crate::facade::zether::ZetherKey;
use crate::wallet::{from_hex, to_hex, Error, Result};
use rand_core::OsRng;
use serde_json::{json, Value};
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::state;

type Word = [u8; 32];

/// The amount of a present copy's JSON.
fn copy_of(c: &Value) -> Result<LinkCredit> {
    if c.get("aboveBound").is_some() {
        return Ok(LinkCredit::AboveBound);
    }
    let a = c.get("amount").and_then(Value::as_str);
    let a = a.and_then(|a| a.parse().ok()).ok_or(Error::Argument)?;
    Ok(LinkCredit::Value(a))
}

/// The spend's auditor link: `absent` (its record all zero), or present with the matching label (`None`: no label given
/// matches).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LinkLabel {
    Absent,
    Present(Option<Word>),
}

/// Prints the variant, never the label a spend is linked to.
impl core::fmt::Debug for LinkLabel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            LinkLabel::Absent => "Absent",
            LinkLabel::Present(None) => "Present(None)",
            LinkLabel::Present(Some(_)) => "Present(Some(..))",
        })
    }
}

/// An auditor copy's amount, a hidden-amount withdraw's or a hidden deposit's: `absent` (no credit record, or the copy `(O,
/// O)`), its value, or `above bound`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LinkCredit {
    Absent,
    Value(u64),
    AboveBound,
}

/// Prints the variant, never the auditor's copy of the amount (row 16's class); so does [`LinkRead`].
impl core::fmt::Debug for LinkCredit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            LinkCredit::Absent => "Absent",
            LinkCredit::Value(_) => "Value(..)",
            LinkCredit::AboveBound => "AboveBound",
        })
    }
}

/// What [`ZetherKey::pool_link_read`] returns: the spend's nullifier, its link and its credit's copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkRead {
    pub nf: Word,
    pub link: LinkLabel,
    pub credit: LinkCredit,
}

/// The auditor's copies of a taxed payment from the pool (ZPX-0012): each leg's UA with its own amount, in leg order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxedCopies {
    pub nf: Word,
    /// Of the auditor's key every copy is under.
    pub key_epoch: u32,
    /// `absent` on every leg for a payment without the copies.
    pub legs: Vec<(Word, LinkCredit)>,
}

impl ZetherKey {
    /// The copies of a kind-4 spend, whose link record [`Self::pool_link_read`] reads as any spend's (it has no copy there): `words`
    /// the `poolTaxedCopies` request (the location, `nf`, `creditWords` / `blob`, `taxWords` / `envelopeBlob`, `modes`,
    /// `auditorKeyWords`, the device's `tableBits` / `boundBits`). `Argument` for another record, epoch or key, before the key is
    /// used; not used either for a payment without the copies.
    pub fn pool_taxed_copies(&self, words: &Value) -> Result<TaxedCopies> {
        let y = decode_point::<Bls12381>(&self.y()).map_err(|_| Error::Argument)?;
        let p = state::prepare("poolTaxedCopies", words, &y).map_err(|_| Error::Argument)?;
        let t = p.pool_taxed().ok_or(Error::Argument)?;
        let copies = if t.auditor_on {
            let r =
                self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(|_| Error::Argument))?;
            let c = r.get("copies").and_then(Value::as_array);
            c.ok_or(Error::Argument)?
                .iter()
                .map(copy_of)
                .collect::<Result<Vec<_>>>()?
        } else {
            vec![LinkCredit::Absent; t.parties.len()]
        };
        Ok(TaxedCopies {
            nf: t.nf,
            key_epoch: t.key_epoch,
            legs: t.parties.iter().copied().zip(copies).collect(),
        })
    }

    /// `zetherPoolLinkRead` on this auditor handle: `words` the `poolLink` words request (the location, the spend's
    /// `index` and words, `linkWords` / `linkBlob`, `creditWords` / `blob`, `modes`, `auditorKeyWords`, the device's
    /// `tableBits` / `boundBits`), `labels` the `poolDeposits` labels the caller holds.
    pub fn pool_link_read(&self, words: &Value, labels: &[Word]) -> Result<LinkRead> {
        let mut v = words.clone();
        let o = v.as_object_mut().ok_or(Error::Argument)?;
        if o.contains_key("labels") {
            return Err(Error::Argument);
        }
        o.insert(
            "labels".into(),
            labels.iter().map(|w| json!(to_hex(w))).collect(),
        );
        let y = decode_point::<Bls12381>(&self.y()).map_err(|_| Error::Argument)?;
        let p = state::prepare("poolLink", &v, &y).map_err(|_| Error::Argument)?;
        let l = p.pool_link().ok_or(Error::Argument)?;
        let mut out = LinkRead {
            nf: l.nf,
            link: LinkLabel::Absent,
            credit: LinkCredit::Absent,
        };
        if l.link.is_none() && l.copy.is_none() {
            return Ok(out); // nothing present: no key use
        }
        let r = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(|_| Error::Argument))?;
        if let Some(x) = r.get("link").filter(|x| !x.is_null()) {
            out.link = LinkLabel::Present(match &x["label"] {
                Value::Null => None,
                s => Some(
                    s.as_str()
                        .and_then(from_hex)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Error::Argument)?,
                ),
            });
        }
        if let Some(c) = r.get("credit").filter(|x| !x.is_null()) {
            out.credit = copy_of(c)?;
        }
        Ok(out)
    }

    /// `zetherPoolDepositRead` on this auditor handle (ZAP-0074): `words` the `poolDeposit` words request (the location, the
    /// deposit's `index`, `labelWords`, `depositWords`, its transfer's entry and auditor words, the device's `tableBits` /
    /// `boundBits`). The deposit's label and the pool's copy of its amount: `absent` for an `OPTIONAL` omission, no key
    /// used. `Argument`, one refusal for every other record, before the key is used: words of another position, source,
    /// label, reference or sink, half a copy, one missing under `FULL`, any under `NONE`, another auditor epoch or key.
    pub fn pool_deposit_read(&self, words: &Value) -> Result<(Word, LinkCredit)> {
        let y = decode_point::<Bls12381>(&self.y()).map_err(|_| Error::Argument)?;
        let p = state::prepare("poolDeposit", words, &y).map_err(|_| Error::Argument)?;
        let d = p.pool_deposit().ok_or(Error::Argument)?;
        if d.copy.is_none() {
            return Ok((d.label, LinkCredit::Absent));
        }
        let r = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(|_| Error::Argument))?;
        Ok((d.label, copy_of(r.get("copy").ok_or(Error::Argument)?)?))
    }
}
