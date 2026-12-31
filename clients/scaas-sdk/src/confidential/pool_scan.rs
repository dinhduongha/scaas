// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! One scan of a final read's pages on a handle (ZAP-0056, ZAP-0074; Zether anonymity L4 Task 6's replay, which Task 7's
//! `zether_anon_scan` builds on): `poolScan` run page by page (L3's run bound, one page of [`PAGE_MAX`] leaves), each
//! call handed only the kept entries at that page's positions (L3 controller call 12) and the tree's leaf count of the
//! same read, so `ua-rs` rebuilds every kept opening's leaf against the canonical word before it is used, shown or
//! counted. What comes back: the notes, the new entries under their public names, and the names of the entries the
//! facade found stale (their positions now hold another leaf, or lie past the tree's end). UNAUDITED.
#![cfg_attr(not(test), allow(dead_code))]

use super::pool::{on_handle, on_handle_with, on_handles, Door};
use super::pool_read::{Pages, SpendRow};
use super::pool_store::Name;
use crate::SdkError;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::cmd::{PoolHandles, POOL_RUN_RECORDS, POOL_RUN_WORDS};
use scaas_ua::facade::zether_pool::tree::PAGE_MAX;
use scaas_ua::wallet::{PaymentKemKey, POOL_KEPT_MAX, POOL_MARK_OUTGOING, POOL_MARK_REOPENABLE};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The field `k` of `v` (`Null` when absent).
pub(crate) fn fld<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&Value::Null)
}

// their notes and lines hold amounts and nullifiers (CLI-SDK-0002)
crate::text::name_only!(Scanned, Roots);

/// What one scan of the pages found.
#[derive(Default)]
pub(crate) struct Scanned {
    /// `poolScan`'s notes, in page order
    pub notes: Vec<Value>,
    /// the entries the facade returned new (a delivery opened), each under its public name
    pub staged: Vec<(Name, String)>,
    /// the entries handed that the facade found stale
    pub stale: Vec<Name>,
}

pub(crate) fn position(n: &Name) -> Option<u64> {
    match n {
        Name::Entry { position, .. } => Some(*position),
        _ => None,
    }
}

/// `pages` scanned on `h` with the payment KEM versions `versions` (a creator's handle: `creator`), the kept `entries`
/// rechecked at their positions on the way ([`scan_span`] over the read's own leaves).
pub(crate) fn scan<H: Door>(
    h: &H,
    versions: &[u64],
    creator: bool,
    pages: &Pages,
    entries: &[(Name, String)],
) -> Result<Scanned, SdkError> {
    let span = Span {
        first: pages.from.tree.next,
        leaves: &pages.leaves,
        deliveries: &pages.deliveries,
        delivery_first: pages.from.delivery,
        versions,
    };
    scan_span(h, creator, pages.next_index, &span, entries)
}

/// The leaves of `span` scanned on `h`. Each page's call is one `poolScan`; an entry at a position the span does not hold
/// is not handed.
pub(crate) fn scan_span<H: Door>(
    h: &H,
    creator: bool,
    next_index: u64,
    span: &Span<'_>,
    entries: &[(Name, String)],
) -> Result<Scanned, SdkError> {
    let mut out = Scanned::default();
    for (i, page) in span.leaves.chunks(PAGE_MAX).enumerate() {
        let first = span.first + (i * PAGE_MAX) as u64;
        let end = first + page.len() as u64;
        let within = |p: u64| (first..end).contains(&p);
        let handed: Vec<&(Name, String)> = entries
            .iter()
            .filter(|(n, _)| position(n).is_some_and(within))
            .collect();
        let deliveries: Vec<Value> = span
            .deliveries
            .iter()
            .filter(|(at, _)| within(*at))
            .map(|(at, code)| json!({"leafIndex": at, "code": crate::text::hex(code)}))
            .collect();
        let body = json!({
            "versions": span.versions,
            "creator": creator,
            "run": {
                "start": first,
                "pages": [page.iter().map(|w| crate::text::hex(w)).collect::<Vec<_>>()],
                "nextIndex": next_index,
                "deliveries": deliveries,
            },
            "entries": handed.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>(),
        });
        let r = on_handle(h, "poolScan", &body)?;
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

type W = [u8; 32];

/// A recovery's inputs beside the pages and the box (ZAP-0053's recovery as a wallet's; L3 Task 22's `poolRecover`): the
/// UA's kind, its own public deposits (each nonce with its deposit's leaf index, rising), and the Zether-account words
/// of its own transfers (ZAP-0053 (1)).
#[derive(Default)]
pub(crate) struct Ctx<'a> {
    pub group: bool,
    pub public: &'a [(u64, u64)],
    /// each own transfer to the sink with its deposit's leaf index (words requests of zether-prover `state`); none without the
    /// Zether key
    pub transfers: &'a [(u64, Value)],
    /// the UA's public Zether key, which parses those words where no Zether key is handed (a full view handle: the
    /// amounts stay `unknown`)
    pub y: Option<&'a [u8]>,
    /// on a group's UA, the sealed records of this seed's own outgoing deposits, each with its deposit's leaf index: such
    /// a deposit is `Outgoing`, another holder's `Unattributed` (ZAP-0053)
    pub outgoing: &'a [(u64, String)],
}

impl Ctx<'_> {
    /// `body` with `Y`, where the words need it.
    fn with_y(&self, zether: Option<&ZetherKey>, body: &mut Value) -> Result<(), SdkError> {
        match self.y.filter(|_| zether.is_none()) {
            Some(y) => super::set(body, "zetherY", json!(crate::text::hex(y))),
            None => Ok(()),
        }
    }
}

/// Consecutive leaves of the read's tree (the new pages', or kept ones) with the delivery records read with them, the
/// first one's ordinal and the payment KEM versions tried on them.
pub(crate) struct Span<'a> {
    pub first: u64,
    pub leaves: &'a [W],
    pub deliveries: &'a [(u64, Vec<u8>)],
    pub delivery_first: u64,
    pub versions: &'a [u64],
}

/// The lines whose root lies in the leaves given, with no spend followed yet: each by its root position; the box's
/// entries there, by name (those handed, as handed; a new line's opening); and the handed ones found stale.
#[derive(Default)]
pub(crate) struct Roots {
    pub lines: BTreeMap<u64, Value>,
    pub kept: BTreeMap<Name, String>,
    pub stale: Vec<Name>,
}

/// A note of `poolScan` or `poolImport` as the line of one received note, no spend of it followed: with its nullifier
/// where the handle returns one, else with no live value (nothing says it is unspent).
fn received_line(n: &Value) -> Value {
    let v = json!({"value": fld(n, "v")});
    let nf = fld(n, "nullifier");
    json!({
        "root": fld(n, "position"),
        "label": fld(n, "label"),
        "v": v,
        "liveV": if nf.is_null() { json!("unknown") } else { v.clone() },
        "passed": fld(n, "passed"),
        "k": fld(n, "k"),
        "outcome": {"received": fld(n, "kemVersion")},
        "end": {"live": fld(n, "position")},
        "spends": [],
        "nullifier": nf,
    })
}

/// The payer's resend (`poolResend`, ZAP-0076 "What the payer resends"): the opening of the payment `paid` rebuilt, matched
/// to the canonical `page` of leaves from `first` at `at`, and sealed again to the kept request's key.
pub(crate) fn resend<H: Door>(
    h: &H,
    (request, kem_pk_hash, from): (&Value, &str, &Value),
    at: u64,
    creator: bool,
    next_index: u64,
    (first, page): (u64, &[W]),
) -> Result<Value, SdkError> {
    let body = json!({
        "request": request,
        "keptKemPkHash": kem_pk_hash,
        "from": from,
        "leafIndex": at,
        "run": {"start": first, "pages": [hexes(page)], "nextIndex": next_index, "deliveries": []},
        "creator": creator,
    });
    let r = on_handle(h, "poolResend", &body)?;
    Ok(fld(&r, "resend").clone())
}

/// A replacement opening taken (`poolImport`, ZAP-0054 "Importing a replacement opening").
pub(crate) struct Imported {
    pub line: Value,
    /// the entry made (none: the one handed holds the note)
    pub entry: Option<String>,
    /// the entry handed is stale
    pub stale: bool,
}

/// The opening `resend` against the canonical `page` of leaves from `first`, with the kept entry of its position, if any.
/// `None`: refused (another shape, pool, position or key, or an opening that does not rebuild the leaf there).
pub(crate) fn import<H: Door>(
    h: &H,
    resend: &Value,
    creator: bool,
    next_index: u64,
    (first, page): (u64, &[W]),
    entry: Option<&str>,
) -> Result<Option<Imported>, SdkError> {
    let body = json!({
        "resend": resend,
        "creator": creator,
        "run": {"start": first, "pages": [hexes(page)], "nextIndex": next_index, "deliveries": []},
        "entries": entry.iter().collect::<Vec<_>>(),
    });
    let r = match on_handle(h, "poolImport", &body) {
        Ok(r) => r,
        Err(e) if matches!(e.code(), "Argument" | "Aead" | "LeafMismatch") => return Ok(None),
        Err(e) => return Err(e),
    };
    let stale = fld(&r, "stale").as_array().is_none_or(|s| !s.is_empty());
    let made: Vec<Value> = list(&r, "kept")?;
    let made = made
        .iter()
        .filter_map(Value::as_str)
        .find(|t| Some(*t) != entry);
    Ok(Some(Imported {
        line: received_line(fld(&r, "note")),
        entry: made.map(str::to_owned),
        stale,
    }))
}

/// [`roots`] on an incoming handle, which has no `poolRecover` and returns no nullifier: the notes its deliveries open and
/// its box's entries rebuild (`poolScan`), each as a line of one received note that says nothing of a spend.
pub(crate) fn received<H: Door>(
    h: &H,
    pages: &Pages,
    span: &Span<'_>,
    entries: &[(Name, String)],
) -> Result<Roots, SdkError> {
    let got = scan_span(h, pages.creator, pages.next_index, span, entries)?;
    let mut out = Roots {
        lines: BTreeMap::new(),
        kept: got.staged.into_iter().collect(),
        stale: got.stale,
    };
    for (n, t) in entries {
        if position(n)
            .is_some_and(|p| (span.first..span.first + span.leaves.len() as u64).contains(&p))
            && !out.stale.contains(n)
        {
            out.kept.insert(n.clone(), t.clone());
        }
    }
    for n in got.notes {
        let root = fld(&n, "position").as_u64().ok_or(SdkError::Internal)?;
        out.lines.entry(root).or_insert(received_line(&n));
    }
    Ok(out)
}

fn hexes(ws: &[W]) -> Vec<String> {
    ws.iter().map(|w| crate::text::hex(w)).collect()
}

fn deliveries_json(d: &[(u64, Vec<u8>)]) -> Value {
    d.iter()
        .map(|(at, code)| json!({"leafIndex": at, "code": crate::text::hex(code)}))
        .collect()
}

fn list(r: &Value, k: &str) -> Result<Vec<Value>, SdkError> {
    fld(r, k).as_array().cloned().ok_or(SdkError::Internal)
}

/// The roots in `span` on `h` (with `zether`: the UA's Zether key, which reads its hidden deposits' values), page by page
/// (L3's run bound), each run handed no spend record: the deposit records whose leaf lies in the page, the own public
/// nonces and transfers of those deposits, the delivery records in it, and the box's root `entries` at its positions.
/// Own transfers or entries past one run's bound go in further runs of the same page.
pub(crate) fn roots<H: Door>(
    h: &H,
    zether: Option<&ZetherKey>,
    pages: &Pages,
    span: &Span<'_>,
    ctx: &Ctx<'_>,
    entries: &[(Name, String)],
) -> Result<Roots, SdkError> {
    let mut out = Roots::default();
    for (i, page) in span.leaves.chunks(PAGE_MAX).enumerate() {
        let first = span.first + (i * PAGE_MAX) as u64;
        let end = first + page.len() as u64;
        let within = |p: u64| (first..end).contains(&p);
        let lo = span.deliveries.partition_point(|(at, _)| *at < first);
        let hi = span.deliveries.partition_point(|(at, _)| *at < end);
        let deliveries = span.deliveries.get(lo..hi).ok_or(SdkError::Internal)?;
        let deposits: Vec<Value> = pages
            .deposits
            .iter()
            .filter(|d| within(d.leaf_index))
            .map(|d| {
                json!({"label": crate::text::hex(&d.label), "depositor": crate::text::hex(&d.depositor),
                    "reference": crate::text::hex(&d.reference), "leafIndex": d.leaf_index, "source": d.source})
            })
            .collect();
        let nonces: Vec<u64> = ctx
            .public
            .iter()
            .filter(|(_, at)| within(*at))
            .map(|(n, _)| *n)
            .collect();
        // a page's own public deposits took consecutive nonces, one a leaf
        let nonce = nonces.first().copied().unwrap_or(0);
        let count = nonces.last().map_or(0, |l| l - nonce + 1);
        if count > POOL_RUN_RECORDS as u64 {
            return Err(super::pool_read::node_fault());
        }
        let transfers: Vec<&Value> = ctx
            .transfers
            .iter()
            .filter(|(at, _)| within(*at))
            .map(|(_, t)| t)
            .collect();
        let own = ctx.outgoing.iter().filter(|(at, _)| within(*at));
        let handed: Vec<(Option<&Name>, &String)> = entries
            .iter()
            .filter(|(n, _)| position(n).is_some_and(within))
            .map(|(n, t)| (Some(n), t))
            .chain(own.map(|(_, t)| (None, t)))
            .collect();
        let runs = transfers
            .len()
            .div_ceil(POOL_RUN_WORDS)
            .max(handed.len().div_ceil(POOL_KEPT_MAX))
            .max(1);
        for j in 0..runs {
            let ts = transfers.chunks(POOL_RUN_WORDS).nth(j).unwrap_or_default();
            let es = handed.chunks(POOL_KEPT_MAX).nth(j).unwrap_or_default();
            // the first run tries the deliveries and the public nonces; a later one its own transfers and entries
            let versions = if j == 0 || !es.is_empty() {
                span.versions
            } else {
                &[]
            };
            let mut body = json!({
                "creator": pages.creator,
                "group": ctx.group,
                "run": {
                    "start": first,
                    "pages": [hexes(page)],
                    "nextIndex": pages.next_index,
                    "deliveries": deliveries_json(deliveries),
                },
                "deliveryFirst": span.delivery_first + lo as u64,
                "deliveryCount": pages.delivery_count,
                "deposits": deposits,
                "spends": [],
                "publicNonceFirst": nonce,
                "publicNonces": if j == 0 { count } else { 0 },
                "transfers": ts,
                "credits": [],
                "versions": versions,
                "entries": es.iter().map(|(_, e)| e).collect::<Vec<_>>(),
            });
            ctx.with_y(zether, &mut body)?;
            let r = on_handle_with(h, zether, "poolRecover", &body)?;
            for l in list(&r, "lines")? {
                let root = fld(&l, "root").as_u64().ok_or(SdkError::Internal)?;
                // the run handed a deposit's outgoing record is the one that attributes it
                let of = |l: &Value| fld(l, "outcome").as_str().map(str::to_owned);
                let known = out.lines.entry(root).or_insert_with(|| l.clone());
                if of(known).as_deref() == Some("unattributed") && of(&l) != of(known) {
                    *known = l;
                }
            }
            for (at, mark, text) in kept_of(&r)? {
                // an outgoing record names no position and stays where it is stored
                if mark == POOL_MARK_OUTGOING {
                    continue;
                }
                // no spend was handed: every entry is at its line's root
                let n = Name::Entry {
                    root: at,
                    position: at,
                    mark,
                };
                out.kept.entry(n).or_insert(text);
            }
            let stale: Vec<u64> =
                serde_json::from_value(fld(&r, "stale").clone()).map_err(|_| SdkError::Internal)?;
            out.stale.extend(
                es.iter()
                    .filter_map(|(n, _)| *n)
                    .filter(|n| position(n).is_some_and(|p| stale.contains(&p)))
                    .filter(|n| !out.kept.contains_key(n))
                    .cloned(),
            );
        }
    }
    Ok(out)
}

/// The entries a run returned: each one's position, mark and sealed text.
fn kept_of(r: &Value) -> Result<Vec<(u64, u8, String)>, SdkError> {
    list(r, "kept")?
        .iter()
        .map(|k| {
            let n = |f: &str| fld(k, f).as_u64().ok_or(SdkError::Internal);
            Ok((
                n("position")?,
                u8::try_from(n("mark")?).map_err(|_| SdkError::Internal)?,
                fld(k, "entry")
                    .as_str()
                    .ok_or(SdkError::Internal)?
                    .to_owned(),
            ))
        })
        .collect()
}

/// A line continued: `ua-rs`'s line, and the position, mark and text of the entry of its live note (none: the line ended).
pub(crate) struct Moved {
    pub line: Value,
    pub entry: Option<(u64, u8, String)>,
    /// the taxed payment the spend made, recovered (`poolRecover`'s `paid`)
    pub paid: Option<Value>,
}

/// The delivery records of the read that close around position `at` (ZAP-0053 (2) under `CREATOR`): the last one below
/// it, its own, the first one above, with the first one's ordinal. Of a record below the checkpoint only its leaf index
/// is kept (`last`): it stands with no code, which opens for nobody, where it lies below `at`.
fn around(pages: &Pages, last: Option<u64>, at: u64) -> (u64, Vec<(u64, Vec<u8>)>) {
    let (d, first) = (&pages.deliveries, pages.from.delivery);
    let i = d.partition_point(|(l, _)| *l < at);
    let (lo, hi) = (i.saturating_sub(1), d.len().min(i + 2));
    let mut out = d.get(lo..hi).unwrap_or_default().to_vec();
    match (i, last) {
        (0, Some(l)) if first > 0 && l < at => {
            out.insert(0, (l, vec![]));
            (first - 1, out)
        }
        _ => (first + lo as u64, out),
    }
}

#[cfg(test)]
thread_local! {
    /// how many lines this thread handed `ua-rs` alone
    pub(crate) static ADVANCES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A spend record that matched a line's nullifier, with its row where the pages hold it, the words request of its taxed payment and
/// that request's reader.
pub(crate) type Spent<'a> = (
    &'a [W; 3],
    Option<&'a SpendRow>,
    Option<&'a (String, Value)>,
);

/// One line continued from its live opening `entry` alone (ZAP-0074's Change of 2026-12-22 (2)): handed the entry, the
/// spend record that matched its nullifier (none: the entry checked against its leaf word) with a taxed payment's own records,
/// the leaf words named by index and, under `CREATOR`, the delivery records around the change. `None`: the entry's position
/// holds another leaf.
pub(crate) fn advance<H: Door>(
    h: &H,
    pages: &Pages,
    versions: &[u64],
    last: Option<u64>,
    words: &[(u64, W)],
    spend: Option<Spent<'_>>,
    entry: &str,
) -> Result<Option<Moved>, SdkError> {
    #[cfg(test)]
    ADVANCES.with(|n| n.set(n.get() + 1));
    let x = |w: &W| crate::text::hex(w);
    let taxed = spend.and_then(|(_, _, t)| t);
    let row = spend.and_then(|(_, r, _)| r);
    let spend = spend.map(|(s, _, _)| s);
    let mut body = json!({
        "creator": pages.creator,
        "group": false,
        "run": {"start": pages.next_index, "pages": [], "nextIndex": pages.next_index, "deliveries": []},
        "words": words.iter().map(|(i, w)| json!({"index": i, "word": x(w)})).collect::<Vec<_>>(),
        "deposits": [],
        "spends": spend.iter().map(|s| spend_json(s, row)).collect::<Result<Vec<_>, _>>()?,
        "publicNonces": 0,
        "transfers": [],
        "credits": taxed.iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "versions": versions,
        "entries": [entry],
    });
    if let Some((y, _)) = taxed {
        super::set(&mut body, "zetherY", json!(y))?;
    }
    if let Some([_, record, _]) = spend.filter(|_| pages.creator) {
        let (first, d) = around(pages, last, super::pool_read::change_index(record));
        let run = json!({"start": pages.next_index, "pages": [], "nextIndex": pages.next_index,
            "deliveries": deliveries_json(&d)});
        super::set(&mut body, "run", run)?;
        super::set(&mut body, "deliveryFirst", json!(first))?;
        super::set(&mut body, "deliveryCount", json!(pages.delivery_count))?;
    }
    let r = on_handle(h, "poolRecover", &body)?;
    if fld(&r, "stale").as_array().is_none_or(|s| !s.is_empty()) {
        return Ok(None);
    }
    let line = list(&r, "lines")?.pop().ok_or(SdkError::Internal)?;
    let live = !fld(&line, "nullifier").is_null();
    Ok(Some(Moved {
        line,
        // a root entry handed comes back beside the new head: the live note's is the later one
        entry: kept_of(&r)?
            .into_iter()
            .max_by_key(|(at, _, _)| *at)
            .filter(|_| live),
        paid: list(&r, "paid")?.pop(),
    }))
}

/// A spend record as `poolRecover` takes it, with the words of its second auditor where its row has them (a hidden payout's; below
/// the checkpoint only its three words are kept, and the line goes on without).
fn spend_json([nf, record, memo]: &[W; 3], row: Option<&SpendRow>) -> Result<Value, SdkError> {
    let x = |w: &W| crate::text::hex(w);
    let mut v = json!({"nf": x(nf), "record": x(record), "wMemo": x(memo)});
    if let Some((s, (_, id))) = row.and_then(|s| Some((s, s.credit.as_ref()?.pay_id.as_ref()?))) {
        s.set_second(&mut v)?;
        super::set(&mut v, "entrySecondAuditorPayId", json!(x(id)))?;
    }
    Ok(v)
}

/// The received hidden credits of the read (ZAP-0053 (3)) and the legs of its taxed payments that pay the UA (ZPX-0012), in runs
/// of their own, of no leaf page: anyone may pay the UA any number of them, so they never fill a page's run past its bound. With
/// `kem`, the UA's payment KEM key, the taxed payments' alone are given, each with its envelope opened.
pub(crate) fn credits<H: Door>(
    h: &H,
    (zether, kem): (Option<&ZetherKey>, Option<&PaymentKemKey>),
    pages: &Pages,
    ctx: &Ctx<'_>,
    of: &[(usize, Value)],
) -> Result<(Vec<Value>, Vec<Value>), SdkError> {
    let (mut out, mut taxed) = (vec![], vec![]);
    for c in of.chunks(POOL_RUN_WORDS) {
        let spends: Vec<Value> = c
            .iter()
            .filter_map(|(i, _)| pages.spends.get(*i))
            .map(|s| spend_json(&s.words(), Some(s)))
            .collect::<Result<_, _>>()?;
        let mut body = json!({
            "creator": pages.creator,
            "group": ctx.group,
            "run": {"start": pages.next_index, "pages": [], "nextIndex": pages.next_index, "deliveries": []},
            "deposits": [],
            "spends": spends,
            "publicNonces": 0,
            "transfers": [],
            "credits": c.iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "versions": [1],
            "entries": [],
        });
        ctx.with_y(zether, &mut body)?;
        let handles = PoolHandles {
            zether,
            payment_kem: kem,
            ..PoolHandles::default()
        };
        let r = on_handles(h, &handles, "poolRecover", &body)?;
        out.extend(list(&r, "credits")?);
        taxed.extend(list(&r, "taxed")?);
    }
    Ok((out, taxed))
}
