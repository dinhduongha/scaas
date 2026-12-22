// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! One scan of a final read's pages on a handle (ZAP-0056, ZAP-0074; Zether anonymity L4 Task 6's replay, which Task 7's
//! `zether_anon_scan` builds on): `poolScan` run page by page (L3's run bound, one page of [`PAGE_MAX`] leaves), each
//! call handed only the kept entries at that page's positions (L3 controller call 12) and the tree's leaf count of the
//! same read, so `ua-rs` rebuilds every kept opening's leaf against the canonical word before it is used, shown or
//! counted. What comes back: the notes, the new entries under their public names, and the names of the entries the
//! facade found stale (their positions now hold another leaf, or lie past the tree's end). UNAUDITED.
#![cfg_attr(not(test), allow(dead_code))]

use super::pool::on_spend;
use super::pool_read::{Pages, SpendRow};
use super::pool_store::Name;
use crate::SdkError;
use scaas_ua::facade::zether_pool::tree::PAGE_MAX;
use scaas_ua::wallet::{ZetherPoolSpend, POOL_MARK_REOPENABLE};
use serde_json::{json, Value};

/// The field `k` of `v` (`Null` when absent).
pub(crate) fn fld<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&Value::Null)
}

/// What one scan of the pages found.
#[derive(Debug, Default)]
pub(crate) struct Scanned {
    /// `poolScan`'s notes, in page order
    pub notes: Vec<Value>,
    /// the entries the facade returned new (a delivery opened), each under its public name
    pub staged: Vec<(Name, String)>,
    /// the entries handed that the facade found stale
    pub stale: Vec<Name>,
}

fn position(n: &Name) -> Option<u64> {
    match n {
        Name::Entry { position, .. } => Some(*position),
        _ => None,
    }
}

/// `pages` scanned on `h` with the payment KEM versions `versions` (a creator's handle: `creator`), the kept `entries`
/// rechecked at their positions on the way. Each page's call is one `poolScan`; an entry at a position the pages do not
/// hold is not handed.
pub(crate) fn scan(
    h: &ZetherPoolSpend,
    versions: &[u64],
    creator: bool,
    pages: &Pages,
    entries: &[(Name, String)],
) -> Result<Scanned, SdkError> {
    let mut out = Scanned::default();
    let start = pages.from.tree.next;
    for (i, page) in pages.leaves.chunks(PAGE_MAX).enumerate() {
        let first = start + (i * PAGE_MAX) as u64;
        let end = first + page.len() as u64;
        let within = |p: u64| (first..end).contains(&p);
        let handed: Vec<&(Name, String)> = entries
            .iter()
            .filter(|(n, _)| position(n).is_some_and(within))
            .collect();
        let deliveries: Vec<Value> = pages
            .deliveries
            .iter()
            .filter(|(at, _)| within(*at))
            .map(|(at, code)| json!({"leafIndex": at, "code": crate::text::hex(code)}))
            .collect();
        let body = json!({
            "versions": versions,
            "creator": creator,
            "run": {
                "start": first,
                "pages": [page.iter().map(|w| crate::text::hex(w)).collect::<Vec<_>>()],
                "nextIndex": pages.next_index,
                "deliveries": deliveries,
            },
            "entries": handed.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>(),
        });
        let r = on_spend(h, "poolScan", &body)?;
        let field = |k: &str| r.get(k).cloned().ok_or(SdkError::Internal);
        let stale: Vec<u64> =
            serde_json::from_value(field("stale")?).map_err(|_| SdkError::Internal)?;
        let kept: Vec<String> =
            serde_json::from_value(field("kept")?).map_err(|_| SdkError::Internal)?;
        let notes: Vec<Value> =
            serde_json::from_value(field("notes")?).map_err(|_| SdkError::Internal)?;
        // the entries handed come back as handed, the stale ones left out; the new ones follow, one per note a
        // delivery opened, in the notes' order (`ua-rs` `scan`)
        let back = handed
            .iter()
            .filter(|(n, _)| !position(n).is_some_and(|p| stale.contains(&p)))
            .count();
        let new = kept.get(back..).ok_or(SdkError::Internal)?;
        let opened = notes
            .get(
                notes
                    .len()
                    .checked_sub(new.len())
                    .ok_or(SdkError::Internal)?..,
            )
            .ok_or(SdkError::Internal)?;
        for (e, n) in new.iter().zip(opened) {
            let p = fld(n, "position").as_u64().ok_or(SdkError::Internal)?;
            out.staged.push((
                Name::Entry {
                    root: p,
                    position: p,
                    mark: POOL_MARK_REOPENABLE,
                },
                e.clone(),
            ));
        }
        out.stale.extend(
            handed
                .iter()
                .filter(|(n, _)| position(n).is_some_and(|p| stale.contains(&p)))
                .map(|(n, _)| n.clone()),
        );
        out.notes.extend(notes);
    }
    Ok(out)
}

/// What one recovery over the pages found (ZAP-0053's recovery as a wallet's; L3 Task 22's `poolRecover` run page by
/// page, each run handed the box the run before returned).
#[derive(Debug, Default)]
pub(crate) struct Recovered {
    /// each line by its root position, the runs' answers merged: the first run's root and value, every run's spends
    /// in order, the last run's end and live value
    pub lines: std::collections::BTreeMap<u64, Value>,
    /// the box after the last run, under the entries' public names
    pub kept: Vec<(Name, String)>,
    /// the credits to the UA's key the runs returned
    pub credits: Vec<Value>,
}

/// What a recovery takes beside the pages and the box: the pool's mode, the UA's kind, its verified versions and its
/// public deposit count (`poolNonce`), and the Zether-account words of its own transfers and credits (ZAP-0053 (1), (3)).
pub(crate) struct Ctx<'a> {
    pub group: bool,
    pub versions: &'a [u64],
    /// each own transfer to the sink with its deposit's leaf index, and each credit to the UA's key with its spend's
    /// position in the pages (words requests of zether-prover `state`); none without the Zether key
    pub transfers: &'a [(u64, Value)],
    pub credits: &'a [(usize, Value)],
}

/// A spend record's change index (the record word's bytes after its kind, ZAP-0013).
fn change_index(record: &[u8; 32]) -> u64 {
    record
        .get(27..31)
        .map_or(0, |b| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// The root position `ua-rs` returned, else (a line continued from an entry of known value, which holds none: ZAP-0074's
/// Change of 2026-12-22 (2)) the one the box names the entry at `at` by.
fn root_of(returned: &Value, at: Option<u64>, handed: &[(Name, String)]) -> Option<u64> {
    returned.as_u64().or_else(|| {
        handed.iter().find_map(|(n, _)| match n {
            Name::Entry { root, position, .. } if Some(*position) == at => Some(*root),
            _ => None,
        })
    })
}

fn spend_json(s: &SpendRow) -> Value {
    json!({"nf": crate::text::hex(&s.nf), "record": crate::text::hex(&s.record), "wMemo": crate::text::hex(&s.w_memo)})
}

/// `pages` recovered on `h` (with `zether`: the UA's Zether key, which reads its hidden deposits' and credits' values),
/// from the box `entries`. Each page of leaves is one run, handed the deposit records whose leaf lies in it, the spend
/// records whose change lies in it, the delivery records in it with the first one's ordinal and the read's count; no
/// page: no run.
pub(crate) fn recover(
    h: &ZetherPoolSpend,
    zether: Option<&scaas_ua::facade::zether::ZetherKey>,
    pages: &Pages,
    ctx: &Ctx<'_>,
    entries: &[(Name, String)],
) -> Result<Recovered, SdkError> {
    use scaas_ua::facade::zether_pool::cmd::{POOL_RUN_RECORDS, POOL_RUN_WORDS};
    let mut out = Recovered {
        kept: entries.to_vec(),
        ..Recovered::default()
    };
    let start = pages.from.tree.next;
    // ponytail: one public nonce window from 0 per run, at most a run's records; a UA past that many public deposits
    // needs the windows walked (L3's `publicNonceFirst`), a later task's
    let nonces = pages.pool_nonce.unwrap_or(0).min(POOL_RUN_RECORDS as u64);
    for (i, page) in pages.leaves.chunks(PAGE_MAX).enumerate() {
        let first = start + (i * PAGE_MAX) as u64;
        let end = first + page.len() as u64;
        let within = |p: u64| (first..end).contains(&p);
        let before = pages
            .deliveries
            .iter()
            .filter(|(at, _)| *at < first)
            .count();
        let deliveries: Vec<Value> = pages
            .deliveries
            .iter()
            .filter(|(at, _)| within(*at))
            .map(|(at, code)| json!({"leafIndex": at, "code": crate::text::hex(code)}))
            .collect();
        let deposits: Vec<Value> = pages
            .deposits
            .iter()
            .filter(|d| within(d.leaf_index))
            .map(|d| {
                json!({"label": crate::text::hex(&d.label), "depositor": crate::text::hex(&d.depositor),
                    "reference": crate::text::hex(&d.reference), "leafIndex": d.leaf_index, "source": d.source})
            })
            .collect();
        let spends: Vec<Value> = pages
            .spends
            .iter()
            .filter(|s| within(change_index(&s.record)))
            .map(spend_json)
            .collect();
        // ponytail: past POOL_RUN_WORDS own hidden deposits in one page the facade refuses the run (`Argument`), nothing
        // committed; shorter runs need the lines carried across runs (L3's `poolRecover`)
        let transfers: Vec<&Value> = ctx
            .transfers
            .iter()
            .filter(|(at, _)| within(*at))
            .map(|(_, t)| t)
            .collect();
        let body = json!({
            "creator": pages.creator,
            "group": ctx.group,
            "run": {
                "start": first,
                "pages": [page.iter().map(|w| crate::text::hex(w)).collect::<Vec<_>>()],
                "nextIndex": pages.next_index,
                "deliveries": deliveries,
            },
            "deliveryFirst": pages.from.delivery + before as u64,
            "deliveryCount": pages.delivery_count,
            "deposits": deposits,
            "spends": spends,
            "publicNonceFirst": 0,
            "publicNonces": nonces,
            "transfers": transfers,
            "credits": [],
            "versions": ctx.versions,
            "entries": out.kept.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>(),
        });
        let r = super::pool::on_spend_with(h, zether, "poolRecover", &body)?;
        let list = |k: &str| {
            r.get(k)
                .and_then(Value::as_array)
                .cloned()
                .ok_or(SdkError::Internal)
        };
        for mut l in list("lines")? {
            let root = root_of(fld(&l, "root"), fld(&l, "from").as_u64(), &out.kept)
                .ok_or(SdkError::Internal)?;
            super::set(&mut l, "root", json!(root))?;
            match out.lines.get_mut(&root) {
                None => {
                    out.lines.insert(root, l);
                }
                Some(was) => {
                    let more = fld(&l, "spends").as_array().cloned().unwrap_or_default();
                    if let Some(s) = was.get_mut("spends").and_then(Value::as_array_mut) {
                        s.extend(more);
                    }
                    for k in ["end", "liveV", "nullifier"] {
                        super::set(was, k, fld(&l, k).clone())?;
                    }
                }
            }
        }
        out.kept = list("kept")?
            .iter()
            .map(|k| {
                let n = |f: &str| fld(k, f).as_u64().ok_or(SdkError::Internal);
                let at = fld(k, "from").as_u64().or(Some(n("position")?));
                Ok((
                    Name::Entry {
                        root: root_of(fld(k, "root"), at, &out.kept).ok_or(SdkError::Internal)?,
                        position: n("position")?,
                        mark: u8::try_from(n("mark")?).map_err(|_| SdkError::Internal)?,
                    },
                    fld(k, "entry")
                        .as_str()
                        .ok_or(SdkError::Internal)?
                        .to_owned(),
                ))
            })
            .collect::<Result<_, SdkError>>()?;
    }
    // the credits in runs of their own, of no leaf page: anyone may pay the UA any number of them, so they never fill a
    // page's run past its bound
    for c in ctx.credits.chunks(POOL_RUN_WORDS) {
        let spends: Vec<Value> = c
            .iter()
            .filter_map(|(i, _)| pages.spends.get(*i))
            .map(spend_json)
            .collect();
        let body = json!({
            "creator": pages.creator,
            "group": ctx.group,
            "run": {"start": pages.next_index, "pages": [], "nextIndex": pages.next_index, "deliveries": []},
            "deposits": [],
            "spends": spends,
            "publicNonces": 0,
            "transfers": [],
            "credits": c.iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "versions": ctx.versions,
            "entries": [],
        });
        let r = super::pool::on_spend_with(h, zether, "poolRecover", &body)?;
        out.credits.extend(
            fld(&r, "credits")
                .as_array()
                .cloned()
                .ok_or(SdkError::Internal)?,
        );
    }
    Ok(out)
}
