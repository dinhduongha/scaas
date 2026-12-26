// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's operation classes in the one machine (PQZ anonymity L4 Task 26; OPL-0001 with revision 9 of S3, PQP-0116 "When an
//! operation ends"): what each transaction is, the paths it has, the lane it holds, what ends its row and what a call on the row
//! answers. A row is one transaction or one attempt; the rows of one operation share a public random group id. A gateway's job
//! status is no input of anything here: it changes what is shown and ends nothing. The row's writer, the follow and the pages
//! they read call these. PQZ != Zether. UNAUDITED.
use super::door::W;
use super::tax::{spend_event, SpendEvent};
use crate::SdkError;
use alloy::primitives::U256;
use serde::{Deserialize, Serialize};

/// A pool element (a leaf, a root) as its 64 bytes.
pub(crate) type Digest = Vec<u8>;

/// The live slots of a root ring (`PqzPoolTree.RING`).
const RING: u64 = 30;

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
    /// The class of a row by its domain kind and entry; `None`: no pool transaction.
    pub(crate) fn of(kind: &str, entry: &str) -> Option<Class> {
        Some(match (kind, entry) {
            ("pqz", "mtxPoolDepositHidden") => Class::StepOne,
            ("pqz", "mtxPoolDepositComplete") => Class::StepTwo,
            ("pqz", "mtxPoolWithdraw" | "mtxPoolWithdrawHidden" | "mtxPoolWithdrawStepA") => {
                Class::FirstSpend
            }
            ("pqz", "mtxPoolWithdrawStepB" | "mtxPoolPayWithTax" | "mtxPoolLink") => {
                Class::Continuation
            }
            ("pqz", "mtxPoolRagequit") => Class::Ragequit,
            ("pqz", "mtxPoolDepositPublic") => Class::PublicDeposit,
            ("pqz", "mtxPoolPostAspRoot") => Class::AspRoot,
            ("native", "poolExclude") => Class::ExcludeDirect,
            ("gov_router", "mtxPqzPoolExclude") => Class::ExcludeRelayed,
            ("registry", "setPaymentKemKey") => Class::KemVersion,
            ("registry", "setPaymentRequest") => Class::PublishedRequest,
            _ => return None,
        })
    }

    pub(crate) fn paths(self) -> &'static [Path] {
        use Path::*;
        match self {
            Class::StepTwo | Class::Ragequit | Class::PublicDeposit | Class::AspRoot => {
                &[Gateway, Submitter, SelfRelay]
            }
            Class::StepOne | Class::FirstSpend | Class::Continuation | Class::ExcludeRelayed => {
                &[Gateway, SelfRelay]
            }
            // no gateway route takes a registered UA's standalone write
            Class::ExcludeDirect | Class::KemVersion | Class::PublishedRequest => &[SelfRelay],
        }
    }

    /// `None`: the class holds nothing, removes no row at its submit and has no cancel.
    pub(crate) fn lane(self) -> Option<Lane> {
        match self {
            Class::StepOne => Some(Lane::Envelope),
            Class::PublicDeposit | Class::AspRoot => Some(Lane::Ua),
            Class::ExcludeRelayed => Some(Lane::Router),
            _ => None,
        }
    }

    /// Whether its row on an `OFFCHAIN` token is written Committed: its verdict request carries the signature that lands it
    /// (OPL-0005 (b)). Every unsigned entry is Ready from its write ahead, also while its verdict is asked.
    pub(crate) fn commits_at_request(self) -> bool {
        self == Class::Ragequit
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
    pub from: super::facts::From,
    /// its `validUntilBlock`; `None`: a registry write or a native send has no block bound
    pub until: Option<u64>,
    /// its number among its operation's attempts of the same transaction, from 0
    #[serde(default)]
    pub n: u32,
    /// what the entry pays the address its `ctx` names
    #[serde(default)]
    pub fee: u64,
    /// a job of it read `dead` (PQP-0092): the SDK builds no further first spend of the operation
    #[serde(default)]
    pub dead: bool,
}

impl PoolRow {
    /// This row as `submit` writes it, sent by `path`.
    pub(crate) fn sent_by(&self, path: &crate::op::SubmitPath) -> PoolRow {
        let path = match path {
            crate::op::SubmitPath::SelfRelay { .. } => Path::SelfRelay,
            _ => Path::Gateway,
        };
        // no gateway has a job of a transaction it was never posted: none is asked for one
        let door = self.door.clone().filter(|_| path == Path::Gateway);
        PoolRow {
            path,
            door,
            ..self.clone()
        }
    }
}

impl Ends {
    /// The UA nonce a signed direct entry is on.
    pub(crate) fn lane(&self) -> Option<(W, U256)> {
        match self {
            Ends::PublicDeposit {
                depositor: ua,
                batch,
                ..
            }
            | Ends::AspRoot { asp: ua, batch, .. } => Some((*ua, *batch)),
            _ => None,
        }
    }
}

/// What this build committed to on the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    PublicDeposit {
        depositor: W,
        batch: U256,
        nonce: U256,
        salt: [u8; 16],
        commitment: Digest,
    },
    /// `seq`: `aspSeq` as read when the post was built
    AspRoot {
        asp: W,
        batch: U256,
        nonce: U256,
        root: Digest,
        seq: u64,
    },
}

/// An entry of the spend log with the record under its key, as `poolSpends` returns them, and the leaf at its `changeIndex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spent {
    pub key: W,
    pub event: u8,
    pub salt: [u8; 16],
    pub w: u64,
    pub fee: u64,
    /// where the record or its step-A record holds one
    pub recipient: Option<W>,
    pub change: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Deposit {
    pub no: u64,
    pub depositor: W,
    pub salt: [u8; 16],
    pub commitment: Digest,
    /// `leaves[leafIndex]` once its status is 2
    pub leaf: Option<Digest>,
}

/// One final read: whole ordered pages, never a read keyed by a note.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Final {
    pub block: u64,
    pub spends: Vec<Spent>,
    pub deposits: Vec<Deposit>,
    /// `(ua, batch, next nonce)` of the UA ledger, each keyed by a signer of the wallet's own
    pub nonces: Vec<(W, U256, U256)>,
    pub asp_roots: Vec<Digest>,
    pub asp_seq: u64,
}

/// How a row stands at a final block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Live,
    Landed,
    /// `relayer` unknown: state does not tell two attempts of one continuation apart
    LandedByAnAttempt,
    Consumed(Why),
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// another attempt of the note, of this device or another
    AnotherSpend,
    /// a `CREATOR` depositor's ragequit ahead of the payee: the note is revoked, never paid
    Revoked,
    /// the signer's nonce went to another operation
    Nonce,
    NotInTheWindow,
    RootByAnEarlierPost,
}

impl Why {
    pub(crate) fn said(self) -> &'static str {
        match self {
            Why::AnotherSpend => "another spend of the note landed",
            Why::Revoked => "revoked by its depositor",
            Why::Nonce => "the nonce went to another operation",
            Why::NotInTheWindow => "not in the current window",
            Why::RootByAnEarlierPost => "root in the window by an earlier post",
        }
    }
}

impl PoolRow {
    /// What the final read `f` says of this row; [`Ends::Shared`] is never asked here. Each row is judged against the same read,
    /// so one read ends a group's rows together: the attempt whose values the record holds, and the others by it.
    pub(crate) fn at(&self, f: &Final) -> Result<End, SdkError> {
        let absent = match self.until {
            Some(u) if f.block > u => End::Expired,
            _ => End::Live,
        };
        let first = |key: &W| {
            // the nullifier's own entry: a landed link or step B appends another under the same key
            let mut all = f.spends.iter().filter(|s| s.key == *key);
            all.find(|s| matches!(s.event, 1..=3))
        };
        let next = |ua: &W, batch: &U256| {
            let mut n = f.nonces.iter().filter(|n| n.0 == *ua && n.1 == *batch);
            n.next().map(|n| n.2).ok_or(SdkError::Internal)
        };
        for s in &f.spends {
            spend_event(s.event)?;
        }
        Ok(match &self.ends {
            Ends::Shared => return Err(SdkError::Internal),
            Ends::StepTwo { deposit_no, leaf } => {
                let mut d = f.deposits.iter().filter(|d| d.no == *deposit_no);
                match d.next().and_then(|d| d.leaf.as_ref()) {
                    Some(l) if l == leaf => End::Landed,
                    Some(_) => End::Consumed(Why::AnotherSpend),
                    None => absent,
                }
            }
            Ends::FirstSpend {
                key,
                event,
                salt,
                w,
                fee,
                recipient,
                change,
            } => match first(key) {
                None => absent,
                Some(s) if spend_event(s.event)? == SpendEvent::Ragequit => {
                    End::Consumed(Why::Revoked)
                }
                Some(s) => {
                    let own = s.event == *event
                        && s.salt == *salt
                        && (s.w, s.fee) == (*w, *fee)
                        && s.recipient.is_none_or(|r| r == *recipient)
                        && s.change == *change;
                    match own {
                        true => End::Landed,
                        false => End::Consumed(Why::AnotherSpend),
                    }
                }
            },
            Ends::Continuation { key, event } => {
                let step_b = |e: u8| matches!(e, 5 | 6);
                let mut of = f.spends.iter().filter(|s| s.key == *key);
                match of.find(|s| s.event == *event || (step_b(*event) && step_b(s.event))) {
                    // the payout went by the record's other form
                    Some(s) if s.event != *event => End::Consumed(Why::AnotherSpend),
                    Some(_) => End::LandedByAnAttempt,
                    None => absent,
                }
            }
            Ends::Ragequit { key, salt } => match first(key) {
                None => absent,
                Some(s) if s.event == 2 && s.salt == *salt => End::Landed,
                Some(_) => End::Consumed(Why::AnotherSpend),
            },
            Ends::PublicDeposit {
                depositor,
                batch,
                nonce,
                salt,
                commitment,
            } => {
                let own = |d: &&Deposit| {
                    d.depositor == *depositor && d.salt == *salt && d.commitment == *commitment
                };
                match (
                    next(depositor, batch)? > *nonce,
                    f.deposits.iter().any(|d| own(&d)),
                ) {
                    (true, true) => End::Landed,
                    (true, false) => End::Consumed(Why::Nonce),
                    (false, _) => absent,
                }
            }
            Ends::AspRoot {
                asp,
                batch,
                nonce,
                root,
                seq,
            } => {
                if next(asp, batch)? <= *nonce {
                    absent
                } else {
                    match held(f, root)? {
                        Some(at) if at > *seq => End::Landed,
                        Some(_) => End::Consumed(Why::RootByAnEarlierPost),
                        None => End::Consumed(Why::NotInTheWindow),
                    }
                }
            }
        })
    }
}

/// The latest sequence `root` sits at in the ASP's ring: the post that made `aspSeq` equal to `s` wrote slot `(s - 1) mod 30`.
fn held(f: &Final, root: &Digest) -> Result<Option<u64>, SdkError> {
    if f.asp_roots.len() as u64 != RING {
        return Err(SdkError::Internal);
    }
    let live = f.asp_seq.saturating_sub(RING)..f.asp_seq;
    let mut at = live.rev().filter(|i| {
        let slot = usize::try_from(i % RING).ok();
        slot.and_then(|s| f.asp_roots.get(s)) == Some(root)
    });
    Ok(at.next().and_then(|i| i.checked_add(1)))
}

/// A transaction of an operation, whichever attempt of it lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tx {
    /// the one that takes the note, or step 1
    First,
    StepTwo,
    StepB,
    Link,
}

impl PoolRow {
    pub(crate) fn tx(&self) -> Tx {
        match self.ends {
            Ends::StepTwo { .. } => Tx::StepTwo,
            Ends::Continuation { event: 4, .. } => Tx::Link,
            Ends::Continuation { .. } => Tx::StepB,
            _ => Tx::First,
        }
    }
}

/// The state of an operation, read over its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpEnd {
    Open,
    Landed,
    /// its first transaction did not land and no attempt of it can any more
    Over,
}

/// `needs`: the operation's transactions, the first one first, built or still owed. A continuation whose attempts all expired is
/// owed on: only its own fact ends it.
pub(crate) fn over(rows: &[(Tx, End)], needs: &[Tx]) -> OpEnd {
    let done = |t: &Tx| {
        rows.iter().any(|(k, e)| match e {
            End::Landed | End::LandedByAnAttempt => k == t,
            // the other form of step B paid it
            End::Consumed(_) => k == t && *t != Tx::First,
            _ => false,
        })
    };
    let live = |t: &Tx| rows.iter().any(|(k, e)| k == t && *e == End::Live);
    match needs.first() {
        Some(t) if !done(t) && !live(t) => OpEnd::Over,
        _ if needs.iter().all(done) => OpEnd::Landed,
        _ => OpEnd::Open,
    }
}

/// `resend` of the row `r` to `to` (S3 §5): the same bytes where the class allows them, else `Argument` with nothing sent. `door`:
/// the gateway asked. `linked`: the display named the account that sends and what it links; `ConfirmationMissing` without it.
pub(crate) fn resend(
    r: &PoolRow,
    to: Path,
    door: Option<&str>,
    linked: bool,
) -> Result<(), SdkError> {
    if !r.class.paths().contains(&to) {
        return Err(SdkError::Argument);
    }
    if !matches!(r.class, Class::FirstSpend | Class::Continuation) {
        return Ok(());
    }
    match (r.relayer, to) {
        // the token takes the entry from that address alone: a self-relay is a build of its own
        (Some(_), _) if to != r.path => Err(SdkError::Argument),
        (Some(_), Path::Gateway) if door != r.door.as_deref() => Err(SdkError::Argument),
        (Some(_), _) | (None, Path::Gateway) => Ok(()),
        // only a continuation is ever built with no relayer
        (None, _) if r.class == Class::FirstSpend => Err(SdkError::Argument),
        (None, _) if !linked => Err(SdkError::ConfirmationMissing),
        (None, _) => Ok(()),
    }
}

/// The group id of a new operation.
pub(crate) fn group() -> Result<String, SdkError> {
    crate::vault::uuid4()
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
