// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a row of `sdk.state` keeps of a pool entry and of a payment that may be built again, and what the store itself asks of it.
//! Every build that reads the item compiles this, one without `evm` too: a row is read whole or not at all, so a field that a build
//! has not would make an item another build wrote unreadable. No chain type here. The door ([`super::pool_door`]) and the
//! rebuild ([`super::rebuild`]), of the build with `evm`, use these. UNAUDITED.
#![cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
use super::state::Row;
use crate::text::hex;
use serde::{Deserialize, Serialize};

/// What a taxed payment's fees count at a gateway that announces its relayer and its hidden-fee account, in token base units,
/// decimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Counted {
    pub public: String,
    /// the hidden fee's payee and the least its leg can hold
    pub hidden: Option<(String, String)>,
}

/// What the row of a pool entry keeps beside its bytes: the payee and the fee the person confirmed (`None`: a fee-0 entry),
/// and what ends it on the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolRow {
    /// the relayer's native id (`0x` + 64 hex) and its fee
    pub paid: Option<(String, u64)>,
    pub ends: Ends,
    /// the count of deposit records and of spend records at the final block of the prepare: nothing of this entry is below
    pub from: (u64, u64),
    /// the last block the entry may land in
    pub until: u64,
    /// a withdraw's place in its operation; `None`: any other entry
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<PoolAttempt>,
}

/// One attempt of a withdraw (OPL-0001's Change of 2026-12-09: a row each, one group). Public: the group is random, the rest
/// the call bytes show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolAttempt {
    pub group: String,
    /// its number in the group, from 0
    pub n: u32,
    /// the count of delivery records at the final block of the prepare
    pub deliveries: u64,
    /// the note root and the association root (zero: none) its proof is against
    pub roots: (String, String),
    /// the gas rows it may run, for a self-relay `resend`
    pub variants: Vec<String>,
    /// a job of it read `dead` (ZAP-0060): the SDK builds nothing more for the operation
    #[serde(default)]
    pub dead: bool,
}

/// What the chain's state says of an entry (ZAP-0077 "When an operation ends").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Ends {
    /// the label's record with this build's leaf; `counter`: the depositor's `sendCounter` (`hidden`) or `poolNonce` it was
    /// built at
    Deposit {
        ua: String,
        label: String,
        leaf: String,
        hidden: bool,
        counter: u64,
    },
    /// the nullifier's record
    Ragequit { nf: String },
    /// the ASP ring's slot of `seq`
    AspRoot { root: String, seq: u64 },
    /// the nullifier's record with every public field of this build; `amount`: a public payout's; `credit`: a hidden one's
    /// `wMemo` and the hash of its `R_w`, a taxed payment's (`taxed`: what its fees count) of all it writes (`pool_read::taxed_hash`); `delivery`: an
    /// in-pool transfer's, the hash of its record's bytes
    Withdraw {
        nf: String,
        leaf: String,
        fee: u64,
        amount: Option<u64>,
        credit: Option<(String, String)>,
        delivery: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        taxed: Option<Counted>,
    },
}

/// The token's refusals that name a value the payment was built from as no longer the token's (ZTX-0005, ABS-0007).
pub(crate) const CHANGED: [&str; 11] = [
    "TaxAccountMismatch(bytes32,bytes32)",
    "TaxTermsMismatch()",
    "FeeFloorMismatch()",
    "ConfTaxClassRetired(uint8)",
    "ConfTaxClassUnknown(uint8)",
    // the last live class retired
    "ConfTaxNotConfigured()",
    "PayEnvelopeNoKey(bytes32,uint64)",
    "AccountNotRegistered(bytes32)",
    "AuditorKeyAsParty()",
    "AuditorNotListed(bytes32)",
    "AuditorNotAssigned(bytes32,bytes32)",
];
/// Those of the sender's own counters and bound, whose nonce is read before anything is proven again (ZTX-0022).
const MOVED: [&str; 3] = [
    "StaleAccSeq(uint256,uint256)",
    "StaleSendCounter(uint256,uint256)",
    "TransferExpired(uint256)",
];
/// The token's of a proof: it opens a rebuild where the wallet's own verifier accepts that proof (ZTX-0005).
pub(crate) const REJECTED: &str = "ProofRejected()";
/// The node's, of a payment that no longer fits the chain's limits (ZTX-0030): it sends nothing.
pub(crate) const LIMIT: &str = "TX_EXCEEDS_CHAIN_LIMIT";

/// The whole words of the refusal `why`, those of an error's arguments left out.
fn said(why: &str) -> Vec<&str> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let (mut out, mut depth) = (vec![], 0usize);
    for piece in why.split_inclusive(|c| !word(c)) {
        let w = piece.trim_end_matches(|c| !word(c));
        if depth == 0 && !w.is_empty() {
            out.push(w);
        }
        // a parenthesis after a word opens its arguments; one of the text around does not
        if piece.ends_with('(') && (depth > 0 || !w.is_empty()) {
            depth += 1;
        } else if piece.ends_with(')') {
            depth = depth.saturating_sub(1);
        }
    }
    out
}

/// Whether the refusal `why` is `error`, by its whole name as the endpoint decoded it or by the selector its data begins with.
pub(crate) fn names(why: &str, error: &str) -> bool {
    let name = error.split('(').next().unwrap_or(error);
    let id = scaas_ua::keccak256(error.as_bytes());
    let id = hex(id.get(..4).unwrap_or_default());
    let selector = |w: &str| w.get(..10).is_some_and(|h| h.eq_ignore_ascii_case(&id));
    said(why).into_iter().any(|w| w == name || selector(w))
}

/// What a payment's row keeps to be known again by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attempt {
    /// the prepared id of the payment's first attempt, the same on each of its rows
    pub group: String,
    /// the holder's keyed tag of the payment (`0x` hex): random to all others, so the row stays public data
    pub tag: String,
}

/// Whether the last send of `r` was refused by a name of [`CHANGED`], [`MOVED`], [`REJECTED`] or [`LIMIT`].
pub(crate) fn refused(r: &Row) -> bool {
    r.refusal.as_deref().is_some_and(|why| {
        let known = CHANGED.iter().chain(&MOVED).chain([&REJECTED, &LIMIT]);
        known.into_iter().any(|e| names(why, e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal is recognised by the whole name of its error or by its selector, never by a longer name, an argument's bytes or
    /// the node's limit inside another word.
    #[test]
    fn a_refusal_is_recognised_whole() {
        let error = "AuditorNotListed(bytes32)";
        let id = hex(&scaas_ua::keccak256(error.as_bytes())[..4]);
        let word = format!("{id}{}", "ab".repeat(28));
        for why in [
            "AuditorNotListed".into(),
            format!("AuditorNotListed({word})"),
            format!("execution reverted: AuditorNotListed({word})"),
            format!("simulation: AuditorNotListed({word}): execution reverted"),
            format!("refused (AuditorNotListed({word}))"),
            format!("{id}{}", "00".repeat(32)),
            format!("execution reverted: 0x{}", id[2..].to_uppercase()),
        ] {
            assert!(names(&why, error), "{why}");
        }
        for why in [
            "AuditorNotListedYet()".into(),
            "NotAuditorNotListed()".into(),
            format!("TaxAccountMismatch({word},{word})"),
            "Wrapped(AuditorNotListed)".into(),
            format!("Wrapped(uint8(1), {word})"),
            format!("0xab{}", &id[2..]),
            id[..8].into(),
            String::new(),
        ] {
            assert!(!names(&why, error), "{why}");
        }
        assert!(names("TX_EXCEEDS_CHAIN_LIMIT: gas 31200000", LIMIT));
        assert!(!names("NOT_TX_EXCEEDS_CHAIN_LIMIT", LIMIT));
    }
}
