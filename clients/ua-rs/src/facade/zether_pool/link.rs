// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zetherPoolLinkRead` (zether-pool L3 Task 23; ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065): the auditor's handle reads a
//! spend's auditor link and a hidden-amount withdraw's auditor copy from the spend record's storage words, never from
//! record bytes the caller hands (ARCH-POS-0013): zether-prover `state`'s `poolLink` recomputes every slot from the
//! spend's position, reads each record's presence first (an all-zero link, a copy `(O, O)`: `absent`, no epoch check)
//! and binds every present record's `keyEpoch` to this handle's key, read in the same words, before the key is used;
//! the products with `x_a` run through `secret_mul`. A refusal is one code (`Argument`). It returns the label whose
//! `[label]G` is `C_a − x_a·D_a` among the caller's `poolDeposits` labels (or none) and the copy's `w`, or `above bound`
//! (the record kept, Task 22's rule); never `x_a` or a pad. UNAUDITED.
use crate::facade::zether::ZetherKey;
use crate::wallet::{from_hex, to_hex, Error, Result};
use rand_core::OsRng;
use serde_json::{json, Value};
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::state;

type Word = [u8; 32];

/// The spend's auditor link: `absent` (its record all zero), or present with the matching label (`None`: no label given
/// matches).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkLabel {
    Absent,
    Present(Option<Word>),
}

/// A hidden-amount withdraw's auditor copy: `absent` (no credit record, or the copy `(O, O)`), its `w`, or `above bound`.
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

impl ZetherKey {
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
            out.credit = if c.get("aboveBound").is_some() {
                LinkCredit::AboveBound
            } else {
                LinkCredit::Value(
                    c["amount"]
                        .as_str()
                        .and_then(|a| a.parse().ok())
                        .ok_or(Error::Argument)?,
                )
            };
        }
        Ok(out)
    }
}
