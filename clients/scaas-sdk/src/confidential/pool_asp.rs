// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `NAMED_ASP` lists (Zether anonymity L4 Task 8; ZAP-0026 "Witness data", ZAP-0056 "`NAMED_ASP` lists"): a posted root's
//! whole leaf list as its caller hands it, bounded and parsed here, its root rebuilt by `ua-rs`'s public tree call; and a
//! label's state over the ASP's window ([`over_window`], the PQZ pool's too). The SDK fetches no list and never asks for one
//! label. UNAUDITED.

#[cfg(feature = "zether-anon")]
use super::words::W;
#[cfg(feature = "zether-anon")]
use scaas_ua::facade::zether_pool::tree::{asp_tree, AspEntry, AspPath};
#[cfg(feature = "zether-anon")]
use std::collections::{BTreeMap, BTreeSet};

/// A record's bytes: `u32be(position) ‖ Fr32be(label)`.
#[cfg(feature = "zether-anon")]
const RECORD: usize = 36;

/// A list whose records rebuild `root`.
#[cfg(feature = "zether-anon")]
pub(crate) struct AspList {
    pub root: W,
    pub labels: BTreeSet<W>,
    entries: Vec<AspEntry>,
}

#[cfg(feature = "zether-anon")]
impl AspList {
    /// The place of `label` in the list's tree, for a withdraw's proof.
    pub(crate) fn path(&self, label: &W) -> Option<AspPath> {
        asp_tree(&self.entries, Some(label)).ok()?.1
    }
}

/// `bytes` as a list, at most `limit` of them (the caller's, checked before any is parsed). `None` (`AspListRefused`): over
/// the limit, no whole number of records, a label not below `r`, a position named twice, more records than a tree call
/// takes, or none at all.
#[cfg(feature = "zether-anon")]
pub(crate) fn parse(bytes: &[u8], limit: u64) -> Option<AspList> {
    if bytes.is_empty() || bytes.len() as u64 > limit || !bytes.len().is_multiple_of(RECORD) {
        return None;
    }
    let entries = bytes
        .chunks(RECORD)
        .map(|c| {
            let (position, label) = c.split_first_chunk::<4>()?;
            Some(AspEntry {
                position: u32::from_be_bytes(*position),
                label: label.try_into().ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let (root, _) = asp_tree(&entries, None).ok()?;
    Some(AspList {
        root,
        labels: entries.iter().map(|e| e.label).collect(),
        entries,
    })
}

/// A label under its pool's association mode (ZAP-0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum LabelState {
    /// nothing keeps it from the exit: no association, not excluded, or in the newest window root's verified list
    Open,
    /// in a verified older root's list, while the newer ones omit it or are not held: spend before that root leaves
    OlderRoot,
    /// `excluded`, or every window root's list is held and none includes it
    Excluded,
    /// no held list includes it and some window root's list is not held: the ASP's data, not proven absence
    NoWitness,
}

/// `label` over the window's roots, newest first, by the lists held.
#[cfg(feature = "zether-anon")]
pub(crate) fn classify(label: &W, window: &[W], held: &BTreeMap<W, AspList>) -> LabelState {
    over_window(window, |r| Some(held.get(r)?.labels.contains(label)))
}

/// A label over the window's roots, newest first: `has` says whether a root's list includes it, `None` where that list is not
/// held. A window with no root yet has nothing to prove with.
pub(crate) fn over_window<R>(window: &[R], has: impl Fn(&R) -> Option<bool>) -> LabelState {
    let mut all = !window.is_empty();
    for (i, root) in window.iter().enumerate() {
        match has(root) {
            Some(true) => {
                return if i == 0 {
                    LabelState::Open
                } else {
                    LabelState::OlderRoot
                }
            }
            Some(false) => {}
            None => all = false,
        }
    }
    if all {
        LabelState::Excluded
    } else {
        LabelState::NoWitness
    }
}
