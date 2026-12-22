// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! One scan of a final read's pages on a handle (ZAP-0056, ZAP-0074; Zether anonymity L4 Task 6's replay, which Task 7's
//! `zether_anon_scan` builds on): `poolScan` run page by page (L3's run bound, one page of [`PAGE_MAX`] leaves), each
//! call handed only the kept entries at that page's positions (L3 controller call 12) and the tree's leaf count of the
//! same read, so `ua-rs` rebuilds every kept opening's leaf against the canonical word before it is used, shown or
//! counted. What comes back: the notes, the new entries under their public names, and the names of the entries the
//! facade found stale (their positions now hold another leaf, or lie past the tree's end). UNAUDITED.
#![cfg_attr(not(test), allow(dead_code))]

use super::pool::on_spend;
use super::pool_read::Pages;
use super::pool_store::Name;
use crate::SdkError;
use scaas_ua::facade::zether_pool::tree::PAGE_MAX;
use scaas_ua::wallet::{ZetherPoolSpend, POOL_MARK_REOPENABLE};
use serde_json::{json, Value};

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
            let p = n["position"].as_u64().ok_or(SdkError::Internal)?;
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
