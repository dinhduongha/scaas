// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `NAMED_ASP` lists (PQZ anonymity L4 Task 10; PQP-0038 "Witness data", PQP-0092): a posted root's whole leaf list as its
//! caller hands it, bounded and parsed here, its root rebuilt by `ua-rs`'s sparse tree call. What a label's state is over the
//! window is both pools' [`over_window`](crate::confidential::pool_asp::over_window). The SDK fetches no list and never asks for
//! one label. UNAUDITED.
use super::door::free;
use super::kept::Kept;
use super::pages::{El, TREE_RUN};
use super::records::Name;
use super::scan::PqzAnonAspLists;
use crate::confidential::words::W;
use crate::text::hex;
use crate::SdkError;
use base64::engine::{general_purpose::STANDARD_NO_PAD, Engine};
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A record's bytes: `u32be(position) ‖ label`, the label's 64 bytes.
const RECORD: usize = 68;

/// A list's labels and the root its records rebuild.
pub(crate) struct AspList {
    pub root: El,
    pub labels: BTreeSet<El>,
}

/// The label of deposit `no` in the pool of `token`.
pub(crate) fn label(token: &Value, no: u64) -> Result<El, SdkError> {
    let b = json!({"token": token, "depositNo": no});
    let a = free("poolLabel", &b, &PqzPoolHandles::default())?;
    let l = a.get("label").and_then(Value::as_str);
    let l = crate::text::unhex(l.ok_or(SdkError::Internal)?)?;
    El::try_from(l.as_slice()).map_err(|_| SdkError::Internal)
}

/// The records of `bytes` by position. `None`: no whole number of them.
fn records(bytes: &[u8]) -> Option<Vec<(u32, El)>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(RECORD) {
        return None;
    }
    let mut records: Vec<(u32, El)> = bytes
        .chunks(RECORD)
        .filter_map(|c| c.split_first_chunk::<4>())
        .map(|(p, label)| (u32::from_be_bytes(*p), El::from_slice(label)))
        .collect();
    // each run's positions are above those of the runs before it
    records.sort_unstable();
    Some(records)
}

/// The root the sorted `records` rebuild and, `at` a position, that position's path.
fn rebuilt(token: &Value, records: &[(u32, El)], at: Option<u32>) -> Option<(El, Value)> {
    let (mut from, mut last) = (Value::Null, Value::Null);
    let mut follow = at.map(|i| json!({"index": i}));
    for run in records.chunks(TREE_RUN) {
        let list: Vec<Value> = run
            .iter()
            .map(|(p, l)| json!({"position": p, "label": hex(l.as_slice())}))
            .collect();
        let mut b = json!({"token": token, "list": list});
        if !from.is_null() {
            super::door::set(&mut b, "from", from).ok()?;
        }
        if let Some(f) = follow {
            super::door::set(&mut b, "follow", f).ok()?;
        }
        last = free("poolAspTree", &b, &PqzPoolHandles::default()).ok()?;
        from = last.get_mut("state")?.take();
        follow = at.and_then(|_| Some(last.get_mut("follow")?.take()));
    }
    let root = crate::text::unhex(last.get("root")?.as_str()?).ok()?;
    Some((
        El::try_from(root.as_slice()).ok()?,
        last.get_mut("path")?.take(),
    ))
}

/// `bytes` as a list of the pool of `token`, at most `limit` of them (the caller's, checked before any is parsed). `None`
/// (`AspListRefused`): over the limit, no whole number of records, a label with a word not below `q`, a position named twice.
pub(crate) fn parse(token: &Value, bytes: &[u8], limit: u64) -> Option<AspList> {
    if bytes.len() as u64 > limit {
        return None;
    }
    let records = records(bytes)?;
    Some(AspList {
        root: rebuilt(token, &records, None)?.0,
        labels: records.into_iter().map(|(_, l)| l).collect(),
    })
}

/// The path of `label` in the kept list of the newest of the roots `head` that has one with it. One list at a time is in memory.
/// `None`: no kept list of them names it.
pub(crate) async fn path(
    kept: &Kept<'_>,
    token: &Value,
    head: &[El],
    label: &El,
) -> Result<Option<Value>, SdkError> {
    for r in head {
        let of = |n: &&Name| matches!(n, Name::AspList { root, .. } if *root == r.0);
        for n in kept.names.iter().filter(of) {
            let Some(b) = kept.get(n).await? else {
                continue;
            };
            let l = STANDARD_NO_PAD.decode(b).ok().and_then(|b| records(&b));
            let l = l.unwrap_or_default();
            let Some(at) = l.iter().find(|(_, x)| x == label).map(|(p, _)| *p) else {
                continue;
            };
            // a store another program changed: no witness
            if let Some((_, p)) = rebuilt(token, &l, Some(at)).filter(|(x, _)| x == r) {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

/// The lists held after a read, by root, with what changes in the store and the places of the handed ones refused.
#[derive(Default)]
pub(crate) struct Lists {
    pub held: BTreeMap<El, AspList>,
    pub staged: Vec<(Name, String)>,
    pub removed: BTreeSet<Name>,
    pub refused: Vec<u32>,
}

/// The kept lists and those `handed`, each of a root in `window` (the final block's, for a note's state) or `head` (the head's,
/// for a proof alone); a kept one of neither goes (PQP-0092).
pub(crate) async fn lists(
    kept: &Kept<'_>,
    token: &Value,
    (window, head): (&[El], &[El]),
    handed: Option<&PqzAnonAspLists>,
) -> Result<Lists, SdkError> {
    let current = |r: &El| window.contains(r) || head.contains(r);
    let mut l = Lists::default();
    for n in &kept.names {
        let Name::AspList { root, hash } = n else {
            continue;
        };
        let list = match current(&El::from(*root)) {
            true => kept.get(n).await?,
            false => None,
        };
        let list = list
            .and_then(|t| STANDARD_NO_PAD.decode(t).ok())
            .filter(|b| scaas_ua::keccak256(b) == *hash)
            .and_then(|b| parse(token, &b, u64::MAX))
            .filter(|l| l.root.0 == *root);
        match list {
            Some(a) => _ = l.held.insert(a.root, a),
            None => _ = l.removed.insert(n.clone()),
        }
    }
    let Some(handed) = handed else {
        return Ok(l);
    };
    for (i, t) in handed.lists.iter().enumerate() {
        let list = Some(t)
            .filter(|t| t.len() as u64 / 2 <= handed.limit.saturating_add(1))
            .and_then(|t| crate::text::unhex(t).ok())
            .and_then(|b| Some((parse(token, &b, handed.limit)?, b)))
            .filter(|(a, _)| current(&a.root));
        let Some((a, b)) = list else {
            l.refused
                .push(u32::try_from(i).map_err(|_| SdkError::Argument)?);
            continue;
        };
        if !l.held.contains_key(&a.root) {
            let hash: W = scaas_ua::keccak256(&b);
            let name = Name::AspList {
                root: a.root.0,
                hash,
            };
            l.staged.push((name, STANDARD_NO_PAD.encode(&b)));
            l.held.insert(a.root, a);
        }
    }
    Ok(l)
}
