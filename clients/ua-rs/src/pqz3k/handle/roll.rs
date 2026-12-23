// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder's signed rollover of a token with the opening (CTR-PQZ-0041): `PqzRollOver` over the `n` entries from `rolled`
//! and the skip marks. A mark is permanent, and a bad entry rolled without its mark stops every debit that passes it: so each
//! index of the call has its outcome of this handle's own `check`, and only a skip can be marked. UNAUDITED.
use super::{Checked, PqzKeyHandle, Reads, Refused};
use crate::facade::pqz::TokenModes;
use crate::pqz3k::{entries_hash, entry_hash, slot_marked, slot_trivial};
use crate::ua_portable::UASig;
use crate::wallet::{to_hex, Signer};
use serde_json::json;

/// One entry of the call, as read at the call's block: its index, slot word and, for a credit, the blob's code, with what
/// [`PqzKeyHandle::check`] gave for it (`None`: TRIVIAL, or already skip-marked).
#[derive(Clone, Copy, Debug)]
pub struct RollEntry<'a> {
    pub index: u64,
    pub slot: [u8; 32],
    pub code: Option<&'a [u8]>,
    pub outcome: Option<&'a Checked>,
}

/// A rollover's fields, all read at one block: the token and its slot 0 word, the account's `rollSeq` and `rolled`, then the
/// caller's `n` (0: only the marks) and `marks` (strictly ascending, from `rolled` on). `entries`: exactly the indexes
/// `[rolled, rolled + n)`, then each mark past them, ascending.
#[derive(Clone, Copy, Debug)]
pub struct RollOver<'a> {
    pub token: [u8; 20],
    pub token_slot0: [u8; 32],
    pub chain_id: u64,
    pub roll_seq: u64,
    pub rolled: u64,
    pub n: u64,
    pub marks: &'a [u64],
    pub entries: &'a [RollEntry<'a>],
    pub valid_until_block: u64,
    pub reads: Reads,
}

/// What the wallet showed its user of a rollover: how many entries are rolled, how many are marked, and which. A marked credit
/// is lost for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollShown<'a> {
    pub n: u64,
    pub mark_count: u64,
    pub marks: &'a [u64],
}

impl PqzKeyHandle {
    /// The `PqzRollOver` signature of `r` by `key` (as [`Self::sign_debit`]'s): the transaction takes `r.n`, `r.marks` as
    /// `skip` and `r.valid_until_block`. Refused with nothing signed: a token without the opening (`NoOpening`), another token
    /// or key class than the handle's (`NotThisHandle`), marks from reads that are not of a finalized block under the
    /// strict-majority option, the call's or the check's (`Unconfirmed`), an index without its outcome: rolled without being
    /// accepted by this handle with the same bytes, TRIVIAL or already marked, or marked without this handle's skip
    /// (`Unaccounted`), `shown` other than `r` (`NotShown`).
    pub fn sign_roll_over(
        &self,
        r: &RollOver,
        shown: &RollShown,
        key: &dyn Signer,
    ) -> Result<UASig, Refused> {
        self.live()?;
        let modes = TokenModes::of(&r.token_slot0).map_err(Refused::Wallet)?;
        if !(modes.offchain && modes.opening) {
            return Err(Refused::NoOpening);
        }
        if !self.token_ok(&r.token) || modes.own_key != (self.scope != [0; 20]) {
            return Err(Refused::NotThisHandle);
        }
        let end = r
            .rolled
            .checked_add(r.n)
            .ok_or(Refused::Input("rolled + n"))?;
        if r.n == 0 && r.marks.is_empty() {
            return Err(Refused::Input("nothing to roll or mark"));
        }
        if r.marks.first().is_some_and(|m| *m < r.rolled) || !r.marks.is_sorted_by(|a, b| a < b) {
            return Err(Refused::Input(
                "the marks: strictly ascending from rolled on",
            ));
        }
        let confirmed = |x: &Reads| x.finalized && x.strict_majority;
        if !r.marks.is_empty() && !confirmed(&r.reads) {
            return Err(Refused::Unconfirmed);
        }
        if *shown
            != (RollShown {
                n: r.n,
                mark_count: r.marks.len() as u64,
                marks: r.marks,
            })
        {
            return Err(Refused::NotShown);
        }
        let past = || r.marks.iter().copied().filter(|m| *m >= end);
        if !r
            .entries
            .iter()
            .map(|e| e.index)
            .eq((r.rolled..end).chain(past()))
        {
            return Err(Refused::Input(
                "the entries: [rolled, rolled + n), then each mark past them",
            ));
        }
        let mut hs = Vec::with_capacity(r.entries.len());
        for e in r.entries {
            let trivial = slot_trivial(&e.slot);
            if !trivial && e.code.is_none() {
                return Err(Refused::Input("a credit without its blob's code"));
            }
            let h = entry_hash(e.index, &e.slot, e.code);
            let same = |handle: &[u8; 32], token: &[u8; 20], index: u64, content: &[u8; 32]| {
                *handle == self.id && *token == r.token && index == e.index && *content == h
            };
            if r.marks.contains(&e.index) {
                match e.outcome {
                    Some(Checked::Skip(s)) if same(&s.handle, &s.token, s.index, &s.content) => {
                        if !confirmed(&s.reads) {
                            return Err(Refused::Unconfirmed);
                        }
                    }
                    _ => return Err(Refused::Unaccounted(e.index)),
                }
            } else {
                let good = matches!(e.outcome, Some(Checked::Accepted(a, _))
                    if same(&a.handle, &a.token, a.index, &a.content));
                if !(good || trivial || slot_marked(&e.slot)) {
                    return Err(Refused::Unaccounted(e.index));
                }
            }
            hs.push((e.index, h));
        }
        // the token's order: the rolled entries, then every mark (one inside the range twice)
        let of = |i: &u64| hs.iter().find(|(x, _)| x == i).map(|(_, h)| *h);
        let all: Vec<[u8; 32]> = (r.rolled..end)
            .chain(r.marks.iter().copied())
            .filter_map(|i| of(&i))
            .collect();
        let m = json!({"ua": to_hex(&self.ua), "keyVersion": self.version, "rollSeq": r.roll_seq,
            "rolled": r.rolled, "n": r.n, "skip": r.marks, "entriesHash": to_hex(&entries_hash(&all)),
            "validUntilBlock": r.valid_until_block, "chainUid": to_hex(&self.chain_uid)});
        self.holder_sig(key, "PqzRollOver", &r.token, r.chain_id, &m)
    }
}
