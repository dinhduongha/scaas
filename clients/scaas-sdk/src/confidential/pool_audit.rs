// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zether_anon_audit_scan` (Zether anonymity L4 Task 27; ZAP-0077's auditor row, ZAP-0040, ZAP-0013;
//! [ARCH-POS-0031](../../../../docs/decisions/ARCH-POS-0031.md#zether-auditor-scan)): the token's auditor reads the whole
//! pool from position 0 with its own Zether key. Nothing is kept: no cursor, page or result, no wallet handle, no store
//! access. The read is whole and checked before the key is used, and no request follows it, so what the chain's nodes see
//! is the same for every auditor and every outcome. Each hidden deposit's copy is `zetherPoolDepositRead`'s, each spend's
//! link and credit copy `zetherPoolLinkRead`'s, a taxed payment's copies leg by leg (ZPX-0012), over the words read; a record those refuse (another auditor's epoch among
//! them) stays at its position as `Refused`, its public fields shown, and the scan goes on. UNAUDITED.
use super::pool_notes::{credit_words, location, taxed_words, transfer_words, words_json};
use super::pool_read::{
    is_credit, is_second, Cursor, DepositRow, LinkWords, Pages, Reader, Sources, SpendRow, HIDDEN,
};
use super::words::{add, be, map_slot, W};
use super::{handle, set, Confidential};
use crate::text::hex;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::link::{LinkCredit, LinkLabel};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zether_prover::state::{device_bits, POOL_LAYOUT, POOL_ROOT};

/// The auditor's scan of one pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAuditRequest {
    /// the open set and its Zether account whose key is the auditor's
    pub seed: String,
    pub account: u32,
    pub chain: String,
    /// the Zether token, `0x` + 40 hex
    pub token: String,
    /// the device's discrete-log table and bound, as `zether_balance`'s (none: the prover's)
    #[serde(default)]
    pub table_bits: Option<u32>,
    #[serde(default)]
    pub bound_bits: Option<u32>,
}

// CLI-SDK-0002: a log line never holds a hidden amount, nor which deposit a spend is of
crate::text::variant_only!(ZetherAnonAuditAmount {
    Public { .. },
    Value { .. },
    Absent,
    Taxed { .. },
    AboveBound,
    Refused,
});
crate::text::variant_only!(ZetherAnonAuditLink {
    Label { .. },
    Unlisted,
    Absent,
    Refused,
});

/// An amount as the auditor sees it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonAuditAmount {
    /// public on chain: a public deposit's denomination, a public payout or ragequit
    Public { amount: String },
    /// the auditor's copy, a genuine 0 too
    Value { amount: String },
    /// the record has no copy for an auditor (never a 0)
    Absent,
    /// a taxed payment's: its legs in order, the net, the tax and with a hidden fee that fee, each to its own account
    Taxed { legs: Vec<ZetherAnonAuditLeg> },
    /// a copy above the device's bound
    AboveBound,
    /// not this auditor's record, or one whose words do not hold together: the reason is not told
    Refused,
}

/// One leg of a taxed payment as the auditor sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAuditLeg {
    /// the account it is paid to, `0x` + 64 hex
    pub to: String,
    pub amount: ZetherAnonAuditAmount,
}

/// A spend's auditor link.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonAuditLink {
    /// the spend's deposit, `0x` + 64 hex
    Label { label: String },
    /// a link to none of the pool's labels
    Unlisted,
    /// the spend carries no link
    Absent,
    /// as [`ZetherAnonAuditAmount::Refused`]
    Refused,
}

/// A deposit at its position in `poolDeposits`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAuditDeposit {
    pub position: u64,
    pub label: String,
    pub depositor: String,
    pub leaf_index: u64,
    pub excluded: bool,
    /// the reference its exclusion was made with; `None`: not excluded
    pub exclude_ref: Option<String>,
    pub amount: ZetherAnonAuditAmount,
}

/// A spend at its position in `poolSpends`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAuditSpend {
    pub position: u64,
    pub nf: String,
    /// 1 a withdraw, 2 a ragequit, 3 a withdraw of a hidden amount, 4 a taxed payment; 5 and 6 are 3 and 4 with a second auditor
    pub kind: u8,
    /// the token fee, decimal
    pub fee: String,
    pub payout: ZetherAnonAuditAmount,
    pub link: ZetherAnonAuditLink,
}

/// What [`Confidential::zether_anon_audit_scan`] returns, in the pool's order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAudit {
    /// the final block the scan's last pages were read at
    pub block: u64,
    pub deposits: Vec<ZetherAnonAuditDeposit>,
    pub spends: Vec<ZetherAnonAuditSpend>,
}

/// The `[{slot, word}]` of one word of the pool's namespace.
fn one(slot: W, word: W) -> Value {
    words_json(&[(slot, word)])
}

/// The slot of the pool row `label`.
fn ns(label: &str) -> Result<W, SdkError> {
    let r = POOL_LAYOUT.iter().find(|r| r.0 == label);
    Ok(add(&POOL_ROOT, r.ok_or(SdkError::Internal)?.1))
}

/// The big-endian integer of `w`'s bytes `at..at + 8`.
fn eight(w: &W, at: usize) -> Result<u64, SdkError> {
    let b = w.get(at..at + 8).and_then(|b| b.try_into().ok());
    Ok(u64::from_be_bytes(b.ok_or(SdkError::Internal)?))
}

/// The scan's records as read, each with the words request of its recovery (none: nothing hidden in it).
#[derive(Default)]
struct Read {
    block: u64,
    deposits: BTreeMap<u64, (ZetherAnonAuditDeposit, Option<Value>)>,
    labels: BTreeMap<u64, W>,
    /// each with the words request of its link and, of a taxed payment, the one of its copies
    spends: Vec<(ZetherAnonAuditSpend, Value, Option<Value>)>,
}

impl Read {
    fn deposit(&mut self, i: u64, d: &DepositRow, p: &Pages, mut v: Value) -> Result<(), SdkError> {
        let words = match &d.transfer {
            Some(t) if d.source == HIDDEN => {
                let list = scaas_ua::keccak256(&ns("depositLabels.length")?);
                let base = map_slot(&d.label, &ns("deposits[V].depositor")?);
                let record = [
                    (base, d.depositor),
                    (add(&base, 1), d.reference),
                    (add(&base, 2), d.word),
                ];
                set(&mut v, "index", json!(i))?;
                set(&mut v, "labelWords", one(add(&list, i), d.label))?;
                set(&mut v, "depositWords", words_json(&record))?;
                transfer_words(&mut v, t, &p.zether_modes)?;
                Some(v)
            }
            _ => None,
        };
        let row = ZetherAnonAuditDeposit {
            position: i,
            label: hex(&d.label),
            depositor: hex(&d.depositor),
            leaf_index: d.leaf_index,
            excluded: d.excluded,
            exclude_ref: d.exclude_ref.map(|r| hex(&r)),
            // a public one's `ref` is `denomination ‖ salt`
            amount: match words {
                Some(_) => ZetherAnonAuditAmount::Refused,
                None => ZetherAnonAuditAmount::Public {
                    amount: eight(&d.reference, 0)?.to_string(),
                },
            },
        };
        self.labels.insert(i, d.label);
        self.deposits.insert(i, (row, words));
        Ok(())
    }

    fn spend(&mut self, i: u64, s: &SpendRow, p: &Pages, mut v: Value) -> Result<(), SdkError> {
        let (Some(LinkWords { link, blob, key }), Some(credit)) = (&s.link, &s.credit) else {
            return Err(SdkError::Internal);
        };
        let taxed = match &s.taxed {
            // the second auditor's copies alone: nothing here for the key
            Some(t) if is_second(&s.record) && !t.copied() && !s.state_copy()? => None,
            Some(t) => {
                let mut v = v.clone();
                taxed_words(&mut v, s, t)?;
                set(&mut v, "modes", json!(hex(&p.zether_modes)))?;
                if let Some(k) = key {
                    set(&mut v, "auditorKeyWords", words_json(k))?;
                }
                Some(v)
            }
            None => None,
        };
        set(&mut v, "index", json!(i))?;
        let slot = map_slot(&be(i), &ns("spends[U]")?);
        set(&mut v, "spendWords", one(slot, s.nf))?;
        set(&mut v, "linkWords", one(link.0, link.1))?;
        if let Some(code) = blob {
            let blob = json!({"address": hex(&link.1[12..]), "code": hex(code)});
            set(&mut v, "linkBlob", blob)?;
        }
        credit_words(&mut v, credit)?;
        s.set_second(&mut v)?;
        set(&mut v, "modes", json!(hex(&p.zether_modes)))?;
        if let Some(k) = key {
            set(&mut v, "auditorKeyWords", words_json(k))?;
        }
        // ZAP-0008: `kind ‖ changeIndex ‖ amount ‖ fee` from the low end
        let kind = s.record[31];
        self.spends.push((
            ZetherAnonAuditSpend {
                position: i,
                nf: hex(&s.nf),
                kind,
                fee: eight(&s.record, 11)?.to_string(),
                payout: match kind {
                    _ if is_credit(&s.record) || taxed.is_some() => ZetherAnonAuditAmount::Refused,
                    _ if s.taxed.is_some() => absent(s),
                    _ => ZetherAnonAuditAmount::Public {
                        amount: eight(&s.record, 19)?.to_string(),
                    },
                },
                link: ZetherAnonAuditLink::Refused,
            },
            v,
            taxed,
        ));
        Ok(())
    }
}

/// The payout of a taxed payment none of whose legs has a copy for the state's auditor.
fn absent(s: &SpendRow) -> ZetherAnonAuditAmount {
    let to = s.taxed.iter().flat_map(|t| &t.tax[1..4]);
    let to = to.filter(|(_, ua)| *ua != [0; 32]);
    ZetherAnonAuditAmount::Taxed {
        legs: to
            .map(|(_, ua)| ZetherAnonAuditLeg {
                to: hex(ua),
                amount: ZetherAnonAuditAmount::Absent,
            })
            .collect(),
    }
}

fn amount(c: LinkCredit) -> ZetherAnonAuditAmount {
    match c {
        LinkCredit::Absent => ZetherAnonAuditAmount::Absent,
        LinkCredit::AboveBound => ZetherAnonAuditAmount::AboveBound,
        LinkCredit::Value(v) => ZetherAnonAuditAmount::Value {
            amount: v.to_string(),
        },
    }
}

/// `r`, or `None` for the one refusal of a record.
fn local<T>(r: scaas_ua::wallet::Result<T>) -> Result<Option<T>, SdkError> {
    match r {
        Ok(t) => Ok(Some(t)),
        Err(Error::Argument) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The whole pool of `r` read from position 0 for the auditor `ua`.
async fn whole(sdk: &Sdk, r: &ZetherAnonAuditRequest, ua: &W) -> Result<Read, SdkError> {
    let (chain_profile, chain_id, _) = crate::op::evm(sdk, &r.chain)?;
    let uid: W = crate::op::unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let token = crate::op::addr20(&r.token.to_ascii_lowercase())?;
    let bits = (r.table_bits, r.bound_bits);
    let mut src = Sources::default();
    'pass: loop {
        let mut reader = Reader::audit(sdk, &r.chain, &r.token, &mut src);
        let (mut out, mut from) = (Read::default(), Cursor::default());
        loop {
            let Some(p) = reader.next(&from).await? else {
                continue 'pass;
            };
            let at = location(chain_id, &uid, &token, ua, &p, bits)?;
            for (i, d) in (p.deposit_from..).zip(&p.deposits) {
                out.deposit(i, d, &p, at.clone())?;
            }
            for (i, s) in (p.from.spend..).zip(&p.spends) {
                out.spend(i, s, &p, at.clone())?;
            }
            (out.block, from) = (p.block, p.cursor());
            if !p.more {
                return Ok(out);
            }
        }
    }
}

impl Confidential {
    /// The pool of `r`'s token as its auditor sees it, from position 0 at a final block: every deposit and spend in order.
    /// A failed read fails the scan with nothing recovered; a record the auditor's key does not read is `Refused` at its
    /// position. `Argument`: a table or a bound of a size there is none of; `WalletLocked`; the read's own refusals.
    pub async fn zether_anon_audit_scan(
        &self,
        r: ZetherAnonAuditRequest,
    ) -> Result<ZetherAnonAudit, SdkError> {
        // the caller's own setting, before anything is asked: no record is refused by it
        let bits = json!({"tableBits": r.table_bits, "boundBits": r.bound_bits});
        device_bits(&bits).map_err(|_| SdkError::Argument)?;
        let key = handle(&self.sdk, &r.seed, r.account)?;
        let read = whole(&self.sdk, &r, &key.1.ua()).await?;
        // ponytail: `zetherPoolLinkRead` multiplies every label anew for each spend; a label table there if a pool is long
        self.sdk
            .heavy(move || {
                let (_seed, key) = key;
                let labels: Vec<W> = read.labels.into_values().collect();
                let mut out = ZetherAnonAudit {
                    block: read.block,
                    deposits: vec![],
                    spends: vec![],
                };
                for (mut row, words) in read.deposits.into_values() {
                    if let Some(w) = words {
                        if let Some((_, c)) = local(key.pool_deposit_read(&w))? {
                            row.amount = amount(c);
                        }
                    }
                    out.deposits.push(row);
                }
                for (mut row, w, taxed) in read.spends {
                    if let Some(w) = taxed {
                        if let Some(c) = local(key.pool_taxed_copies(&w))? {
                            let leg = |(to, c): (W, LinkCredit)| ZetherAnonAuditLeg {
                                to: hex(&to),
                                amount: amount(c),
                            };
                            row.payout = ZetherAnonAuditAmount::Taxed {
                                legs: c.legs.into_iter().map(leg).collect(),
                            };
                        }
                    }
                    if let Some(l) = local(key.pool_link_read(&w, &labels))? {
                        row.link = match l.link {
                            LinkLabel::Absent => ZetherAnonAuditLink::Absent,
                            LinkLabel::Present(None) => ZetherAnonAuditLink::Unlisted,
                            LinkLabel::Present(Some(l)) => {
                                ZetherAnonAuditLink::Label { label: hex(&l) }
                            }
                        };
                        if matches!(row.kind, 3 | 5) {
                            row.payout = amount(l.credit);
                        }
                    }
                    out.spends.push(row);
                }
                Ok(out)
            })
            .await
    }
}

#[cfg(test)]
#[path = "pool_audit_tests.rs"]
mod tests;
