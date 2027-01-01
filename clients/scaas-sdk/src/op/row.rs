// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a row of `sdk.state` keeps of a pool entry, of a payment that may be built again and of a sum of gas rows, and what the
//! store itself asks of it. Every build that reads the item compiles this, one without `evm` too: a row is read whole or not at all, so a field that a build
//! has not would make an item another build wrote unreadable. No chain type here. The door ([`super::pool_door`]) and the
//! rebuild ([`super::rebuild`]), of the build with `evm`, use these. UNAUDITED.
#![cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
use super::state::Row;
use crate::text::hex;
use serde::{Deserialize, Serialize};

/// Where a part of a quote's gas figure came from (owner 2026-11-19), so the app and the operator see a figure not measured on
/// the chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum GasFrom {
    /// a row of the chain profile, measured on that chain
    Chain,
    /// a row of the named module table, the chain profile having opted in
    Module(String),
    /// a row of the SCaaS reference table, the chain profile having opted in; not measured on this chain
    Reference,
    /// the figure the app passed on the call
    App,
    /// a native send's own estimate (`eth_estimateGas`, a plain transfer's too)
    Estimate,
}

/// An execution `(regular, regular + state)` and the coarsest source among its rows.
pub(crate) type Sum = ((u64, u64), GasFrom);

/// What the check of a verdict adds to an entry of an `OFFCHAIN` token, beside a row that has none of its own (CLI-SDK-0009's Change of
/// 2026-12-29): the registry's rows of the verifier's kind, for an `msig` its own and those of the slots that sign.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Check {
    /// no verdict: a `PRECOMPILE` token, an entry that proves nothing
    #[default]
    None,
    /// no row of the chain's path prices the verifier's kind: no figure at all
    Unquoted,
    /// the dearest list's gas and its calldata
    Of { gas: u64, bytes: u64 },
}

impl Check {
    pub(crate) fn is_none(&self) -> bool {
        *self == Check::None
    }
}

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
    /// the id a fee-0 entry names as its signer on the chain (`0x` + 64 hex); `None`: one that names none, any other entry
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// the gas rows an entry that is no withdraw may run, for a self-relay `resend`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<String>,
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

crate::text::name_only!(Ends);

/// The token's refusals that name a value the payment was built from as no longer the token's (ZTX-0005, ABS-0007).
pub(crate) const CHANGED: [&str; 13] = [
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
    // SAU-0004: the second auditor's key left the registry's line or the list, or the state's auditor is now that one
    "SecondAuditorKeyMissing(bytes32)",
    "SecondAuditorAsParty(bytes32)",
];
/// Those of the sender's own counters and bound, whose nonce is read before anything is proven again (ZTX-0022).
const MOVED: [&str; 3] = [
    "StaleAccSeq(uint256,uint256)",
    "StaleSendCounter(uint256,uint256)",
    "TransferExpired(uint256)",
];
/// A PQZ token's alone, of an auditor key replaced (OPL-0005's Change of 2026-12-25, condition (2); ABS-0007): a Zether auditor's key
/// is never replaced in place (ABS-0011) and its token raises no such error, so of a Zether payment it opens nothing. The rebuild
/// encrypts under a fresh salt at the same counter (CTR-PQZ-0019).
const KEY_MOVED: &str = "AuditorKeyMoved(bytes32,uint64,uint64)";
/// The token's of a proof: it opens a rebuild where the wallet's own verifier accepts that proof (ZTX-0005).
pub(crate) const REJECTED: &str = "ProofRejected()";
/// The node's, of a payment that no longer fits the chain's limits (ZTX-0030): it sends nothing.
pub(crate) const LIMIT: &str = "TX_EXCEEDS_CHAIN_LIMIT";

/// The SDK's own, of an operation whose statement the token no longer builds: read at a final block by the operation's own arguments
/// after a verifier refused it (PQP-0100), so its proof is taken by nobody while that state stands.
pub(crate) const STATEMENT_MOVED: &str = "StatementMoved";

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

/// Whether the last send of `r` was refused by a name that opens its nonce to a rebuild, asked by the prepare and by the submit alike:
/// one of [`CHANGED`], [`MOVED`] or [`LIMIT`], a PQZ payment's by [`KEY_MOVED`] or [`STATEMENT_MOVED`] too; [`REJECTED`] a Zether payment's alone, whose
/// prepare has checked that proof (OPL-0005: a PQZ proof the token rejected opens nothing).
pub(crate) fn refused(r: &Row) -> bool {
    r.refusal.as_deref().is_some_and(|why| {
        let known = CHANGED.iter().chain(&MOVED).chain([&LIMIT]);
        known.into_iter().any(|e| names(why, e))
            || match r.kind == "pqz" {
                true => names(why, KEY_MOVED) || names(why, STATEMENT_MOVED),
                false => names(why, REJECTED),
            }
    })
}

/// The PQZ pool's stored types (OPL-0001 with revision 9 of S3); their rules are `confidential::pqz_pool::ops`. PQZ != Zether.
#[cfg_attr(not(feature = "pqz"), allow(dead_code))]
pub(crate) mod pqz {
    use serde::{Deserialize, Serialize};

    type W = [u8; 32];

    /// The first deposit and the first spend record a row can have written: the lists' lengths at the final block of its prepare.
    pub(crate) type From = (u64, u64);

    /// A pool element (a leaf, a root) as its 64 bytes.
    pub(crate) type Digest = Vec<u8>;

    /// The transactions of S3 §2's rows. `pqz_anon_ragequit_prove` writes no row and is none of them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(crate) enum Class {
        StepOne,
        StepTwo,
        /// the public withdraw, the merged hidden withdraw, step A
        FirstSpend,
        /// step B, the taxed step B, the link
        Continuation,
        /// the cooperative exit's entry too
        Ragequit,
        PublicDeposit,
        AspRoot,
        ExcludeDirect,
        ExcludeRelayed,
        KemVersion,
        PublishedRequest,
    }

    /// How a transaction reaches the chain.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(crate) enum Path {
        Gateway,
        /// a job-API submitter
        Submitter,
        SelfRelay,
    }

    /// What a class's nonce view is read with (OPL-0005).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Lane {
        /// the envelope's UA nonce, as a PQZ debit's
        Envelope,
        /// `(ua, batch, nonce)` of the signed struct
        Ua,
        Router,
    }

    impl Class {
        /// `None`: the class holds nothing, removes no row at its submit and has no cancel.
        pub(crate) fn lane(self) -> Option<Lane> {
            match self {
                Class::StepOne => Some(Lane::Envelope),
                Class::PublicDeposit | Class::AspRoot => Some(Lane::Ua),
                Class::ExcludeRelayed => Some(Lane::Router),
                _ => None,
            }
        }
    }

    /// What a row of the pool keeps beside its bytes; public, nothing of a note's opening.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PoolRow {
        pub class: Class,
        /// random, one for the transactions and the attempts of an operation
        pub group: String,
        pub path: Path,
        /// the address the entry's `ctx` names; `None`: zero, or an entry that names none
        pub relayer: Option<[u8; 20]>,
        /// the one gateway a relayer-bound entry goes to, by its source id
        pub door: Option<String>,
        pub ends: Ends,
        /// the first deposit and the first spend record it can have written
        pub from: From,
        /// its `validUntilBlock`; `None`: a registry write or a native send has no block bound
        pub until: Option<u64>,
        /// its number among its operation's attempts of the same transaction, from 0
        #[serde(default)]
        pub n: u32,
        /// what the entry pays the address its `ctx` names
        #[serde(default)]
        pub fee: u64,
        /// a first spend's: whether a step B and a link are owed after it
        #[serde(default)]
        pub owes: (bool, bool),
        /// a job of it read `dead` (PQP-0092): the SDK builds no further first spend of the operation
        #[serde(default)]
        pub dead: bool,
        /// the rows of the gas table its entry is priced by
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub variants: Vec<String>,
    }

    /// What this build committed to on the chain.
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub(crate) enum Ends {
        /// step 1, the exclusions and the registry writes: the facts of a debit, a native send, a router op, a registry record
        Shared,
        StepTwo {
            deposit_no: u64,
            leaf: Digest,
        },
        /// the nullifier record's own values; `w` as the record holds it: 0 for a hidden payout, step A included
        FirstSpend {
            key: W,
            event: u8,
            salt: [u8; 16],
            w: u64,
            fee: u64,
            recipient: W,
            change: Digest,
        },
        /// the spend log's entry of the parent's nullifier: 4 the link, 5 step B, 6 the taxed step B
        Continuation {
            key: W,
            event: u8,
        },
        Ragequit {
            key: W,
            salt: [u8; 16],
        },
        /// `batch` and `nonce`, here and below: big-endian words
        PublicDeposit {
            depositor: W,
            batch: W,
            nonce: W,
            salt: [u8; 16],
            commitment: Digest,
        },
        /// `seq`: `aspSeq` as read when the post was built
        AspRoot {
            asp: W,
            batch: W,
            nonce: W,
            root: Digest,
            seq: u64,
        },
    }

    crate::text::name_only!(Ends);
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
