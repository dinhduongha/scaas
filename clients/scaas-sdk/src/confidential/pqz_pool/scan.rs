// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_scan`, `pqz_anon_notes` and `pqz_anon_import_opening` (PQZ anonymity L4 Tasks 8, 10, 11 and 12; PQP-0091 to
//! PQP-0093, PQP-0117; ARCH-POS-0031; PKR-0005, PKR-0006).
//!
//! ```text
//! 1  read      the kept lists on to their end at one source, else the next one (`pages`): every request of the scan
//! 2  entries   each kept entry against its words of this read; one that fails is kept, its note `waiting`
//! 3  trials    the records not covered, under every listed version of the UA's payment KEM keys
//! 4  lines     each root followed through the spend log to its live note (`lines`)
//! 5  labels    the exclusion, or under `NAMED_ASP` the lists held of the window
//! 6  commit    all of it with the checkpoint, then the events; a read that stopped keeps its place alone
//! ```
//!
//! - **What is asked** is step 1's alone and says nothing of the notes: it ends before anything of the store's entries is used.
//! - **Coverage.** A record is tried under a version once, and again where anything the trial rested on has changed: its bytes, its
//!   leaf, its deposit's record, that deposit's step-1 credit and its auditor's key. From the first changed record on, all are.
//! - **A record that opens to nothing** leaves no trace: no event, no error, no log.
//! - **The import** is a scan with one opening more; refused, it is `OpeningRefused` to its caller alone.
//!
//! `pqz_anon_resend_opening` waits for a call of `ua-rs` that seals an own payment's opening again. PQZ ≠ Zether. UNAUDITED.
use super::asp::{lists, Lists};
use super::door::{set, Handle, Tier};
use super::kept::{Kept, Received, Seen};
use super::lines::{
    does_not_read, id_of, number, parsed, End, Found, Line, Note, Sealed, Who, Words, NO_DEPOSIT,
};
use super::pages::{node_fault, token_json, El, End as Stop, Facts, Reader, State, NAMED_ASP};
use super::records::{kept, Kind, Name, PqzShelf};
use super::request::Dedications;
use crate::confidential::pool_asp::{over_window, LabelState};
use crate::confidential::pool_shelf::{Scope, Shelf};
use crate::confidential::pqz_tax_sent::PqzTaxSentAmounts;
use crate::confidential::words::{PURPOSE, W};
use crate::events::PqzAnonNoteChange;
use crate::op::{addr20, evm, final_block, hex, unhex, KeyRef};
use crate::tax::invoice::{InvoiceReference, TaxSentReference};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz_pool::{
    PqzPoolHandles, PqzPoolIdentity as Id, PqzPoolRecordScope, PqzPoolTaxPaid, POOL_ENTRY_IMPORTED,
    POOL_ENTRY_REOPENABLE, POOL_RECOVER_BLOBS_MAX, POOL_SCAN_MAX,
};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The most bytes an opening's text may have: PQP-0115's resend is seven named hex fields of fixed length, under 4 KiB.
const OPENING_MAX: usize = 8 << 10;
/// The leaves of a full tree: every withdraw reverts, only a ragequit passes.
const CAPACITY: u64 = 1 << 32;
/// The key of the UA's one [`Kind::Dedications`] record.
pub(crate) const DEDICATIONS: &str = "list";

/// What a scan reads: the pool `token` of `chain`, for `ua` on the open seed `seed`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonScanRequest {
    pub seed: String,
    /// `0x` + 64 hex
    pub ua: String,
    pub chain: String,
    /// `0x` + 40 hex
    pub token: String,
    /// the UA's key, whose PQZ keys read the amount of an own hidden deposit; none: that amount and what depends on it is
    /// `unknown`
    pub signer: Option<KeyRef>,
    /// under `NAMED_ASP`: the posted roots' leaf lists this call hands
    pub asp: Option<PqzAnonAspLists>,
}

/// The posted ASP roots' leaf lists a caller hands a scan (`NAMED_ASP`; PQP-0038, PQP-0092): the SDK fetches none.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAspLists {
    /// the most bytes a list may have, checked before any is parsed
    pub limit: u64,
    /// each list whole, `0x` + hex of its records `u32be(position) ‖ label`, a label of 64 bytes
    pub lists: Vec<String>,
}

/// A pool amount (PQP-0117 "Display states"), the smallest unit, decimal: known; `unknown`, never to be counted; or
/// `unverified`, a hidden amount read on a line of unknown value.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonAmount {
    Value { amount: String },
    Unknown,
    Unverified { amount: String },
}

crate::text::variant_only!(PqzAnonNoteId {
    Deposit { .. },
    Leaf { .. },
});

/// A note's identity in its pool (PQP-0112): its deposit's number, or a change's leaf index.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonNoteId {
    Deposit { deposit_no: u64 },
    Leaf { index: u32 },
}

/// A note's state (PQP-0117), each shown under its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonNoteState {
    /// live, its label's exit open
    Spendable,
    /// under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not held;
    /// spend before newer posts push that root out
    SpendableOlderRoot,
    /// what a full view handle shows of a note the spend handle would show spendable
    Watched,
    /// what an incoming view handle shows of a received note: this handle does not report the spend status, so never a balance
    Received,
    /// its deposit is in the sink: no leaf yet
    Pending,
    /// its label excluded, or under `NAMED_ASP` in no list of the window, every one held
    Excluded,
    /// under `NAMED_ASP`, no held list has its label and some window root's list is not held
    NoVerifiedWitness,
    /// under `CREATOR`, received: revocable by the named depositor until it has left the pool
    Revocable,
    /// another owner's: an own deposit for them, or a change passed to them
    Outgoing,
    /// a word its line needs was not in this read, or does not read: no balance until it does
    Waiting,
    /// under `CREATOR`, a delivered note whose opening has `β = 0`
    Unpassed,
    /// a ragequit ended the line; a spend made before it still owes a step
    Ended,
}

/// Why a note is held apart, never swept with others and never counted (PQP-0093).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonApart {
    /// it pays no request this handle issued
    Unrequested,
    /// its nullifier is that of another note shown here: one spend ends both
    DuplicateNullifier,
}

/// The exit a note's state names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonExit {
    /// this wallet's ragequit, as the label's depositor
    Ragequit,
    /// the depositor's ragequit
    Depositor,
    /// under `LINEAGE`: the depositor's ragequit on the owner's handoff
    Cooperative,
}

/// What a spend still owes (PQP-0091): proved again from the kept words, with no deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonOwes {
    StepB,
    Link,
    /// the link, which step B waits for
    LinkThenStepB,
}

/// A spend on a note's line.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonSpend {
    /// the chain's, `0x` + 128 hex
    pub nullifier: String,
    pub amount: PqzAnonAmount,
    /// the payout is hidden
    pub hidden: bool,
    pub owes: Option<PqzAnonOwes>,
    /// a payment with tax: whom it paid and what
    pub tax: Option<PqzAnonTaxPaid>,
}

/// A payment with tax from the pool, as its payer reads it back from state alone (PPX-0013, PPX-0044): the stored ciphertexts are the
/// ones this wallet's seed encrypts.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonTaxPaid {
    /// `0x` + 64 hex each
    pub payee: String,
    pub tax_account: String,
    /// `None`: no hidden fee
    pub fee_payee: Option<String>,
    pub tax_class: u8,
    pub pay_id: String,
    /// decimal, in shielded units
    pub amounts: PqzTaxSentAmounts,
    pub reference: TaxSentReference,
}

impl PqzAnonTaxPaid {
    /// `carries`: the payout holds an envelope or the sealed reference.
    pub(super) fn of(p: PqzPoolTaxPaid, carries: bool) -> PqzAnonTaxPaid {
        PqzAnonTaxPaid {
            payee: hex(&p.payee),
            tax_account: hex(&p.tax_account),
            fee_payee: p.fee_payee.map(|f| hex(&f)),
            tax_class: p.class,
            pay_id: hex(&p.pay_id),
            amounts: PqzTaxSentAmounts {
                net: p.net.to_string(),
                tax: p.tax.to_string(),
                hidden_fee: p.hidden_fee.to_string(),
            },
            reference: match (p.reference, carries) {
                (Some(r), _) => TaxSentReference::Opened {
                    reference: InvoiceReference {
                        salt: hex(&r.salt),
                        pay_no: hex(&r.pay_no),
                    },
                },
                (None, true) => TaxSentReference::Unavailable,
                (None, false) => TaxSentReference::NoEnvelope,
            },
        }
    }
}

/// One line of the pool: its root, its live note (if any) and its state.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonNote {
    pub id: PqzAnonNoteId,
    /// the label's deposit and its depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it has left the pool
    pub deposit_no: u64,
    pub depositor: String,
    /// the live note's leaf index
    pub position: Option<u32>,
    /// the root's value and the live note's
    pub value: PqzAnonAmount,
    pub live_value: PqzAnonAmount,
    pub state: PqzAnonNoteState,
    pub apart: Option<PqzAnonApart>,
    pub exit: Option<PqzAnonExit>,
    /// the payment KEM version and the address number a received note was paid to
    pub kem_version: Option<u64>,
    pub k: Option<u32>,
    pub spends: Vec<PqzAnonSpend>,
}

crate::text::name_only!(PqzAnonAmount, PqzAnonSpend, PqzAnonTaxPaid, PqzAnonNote);

/// The pool's notes as of a final block.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonNotes {
    /// the final block of the last scan (none before the first)
    pub block: Option<u64>,
    pub notes: Vec<PqzAnonNote>,
    /// `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's limit, or of
    /// no root of the ASP's window)
    pub asp_refused: Vec<u32>,
}

/// A handle with the store of its items and the pool it reads.
pub(crate) struct On<'a> {
    pub who: Who<'a>,
    pub at: PqzShelf<'a>,
    pub chain: &'a str,
    pub token: [u8; 20],
    pub chain_uid: W,
    /// the UA's own scope: what the issuance history says; none on a view handle, which has none
    pub of_ua: Option<PqzShelf<'a>>,
}

pub(crate) fn word32(s: &str) -> Result<W, SdkError> {
    unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The spend handle of `r`'s UA. `Argument`: a signer that is another UA's.
pub(crate) fn spend_handle(sdk: &Sdk, r: &PqzAnonScanRequest) -> Result<Handle, SdkError> {
    let ua = word32(&r.ua)?;
    if let Some(k) = &r.signer {
        if crate::confidential::pqz::holder(sdk, k, 0)?.0 != ua {
            return Err(SdkError::Argument);
        }
    }
    Ok(Handle::Spend(
        sdk.open_seed(&r.seed)?.wallet.pqz_pool_spend(ua)?,
    ))
}

impl<'a> On<'a> {
    /// `h` as a scan's reader of `r`'s pool. `Argument`: a view handle given the wallet's key.
    pub(crate) fn of(
        sdk: &'a Sdk,
        r: &'a PqzAnonScanRequest,
        h: &'a Handle,
        tier: Tier,
    ) -> Result<On<'a>, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, &r.chain)?;
        let chain_uid = word32(&chain_profile.chain_uid)?;
        let (ua, token) = (word32(&r.ua)?, addr20(&r.token.to_ascii_lowercase())?);
        let set = sdk.open_seed(&r.seed)?;
        let view = |tier, version| Scope::View {
            chain_uid,
            ua,
            token,
            tier,
            version,
        };
        let scope = match tier {
            Tier::Spend => Scope::Pool {
                chain_uid,
                ua,
                token,
            },
            Tier::Full => view(2, None),
            Tier::Incoming => view(1, None),
            Tier::Version(v) => view(1, Some(v)),
        };
        if tier != Tier::Spend && r.signer.is_some() {
            return Err(SdkError::Argument);
        }
        let of_ua = match tier {
            Tier::Spend => Some(Shelf::of(sdk, &r.seed, &set, &Scope::Ua { ua })?),
            _ => None,
        };
        Ok(On {
            who: Who {
                sdk,
                h,
                tier,
                ua,
                signer: r.signer.as_ref(),
                chain_id,
            },
            at: Shelf::of(sdk, &r.seed, &set, &scope)?,
            chain: &r.chain,
            token,
            chain_uid,
            of_ua,
        })
    }
}

/// How a scan's read ended: what it holds, and the facts of the block it is whole at, or why it stopped.
pub(crate) struct Read {
    pub st: State,
    pub end: Result<Facts, SdkError>,
}

/// The kept read `was` on to the end of every list, at the chain profile's final block `fin`: at the next source of PKR-0005's round,
/// then through the list, at most [`super::pages::PINS`] pins in all.
///
/// To an `guarded` a token is refused whose key it has no read with ([`super::keys::KeySpace::exposed`]); the requests of any other
/// are the same for every reader.
pub(crate) async fn read(
    reader: &Reader<'_>,
    fin: BlockChoice,
    was: &State,
    guarded: bool,
) -> Result<Read, SdkError> {
    // a record it holds did not read: every list from position 0, at another source first
    let zero = was.pos.unread.then(|| afresh(was));
    let was = zero.as_ref().unwrap_or(was);
    let mut st = was.clone();
    st.keys.begin();
    // the deliveries and the spends this read did not take itself
    let taken = |s: &State| (s.held.deliveries.len(), s.held.spends.len());
    let mut base = taken(was);
    let mut tried: Vec<Vec<usize>> = vec![];
    let (mut pins, mut untrue, mut zero) = (0, false, false);
    // `st` holds what a source of this read answered before it failed
    let mut left = false;
    let mut end = node_fault();
    loop {
        // the round's sources, this read's own last
        let round = st.pos.asked.iter().filter(|s| !tried.contains(s));
        let used: Vec<Vec<usize>> = round.chain(&tried).cloned().collect();
        let mut src = reader.pool.next_source(&used, st.pos.silent, PURPOSE)?;
        if src.is_none() && !st.pos.asked.is_empty() {
            // every source of the round is asked: the next round, for what this read has not asked itself
            (st.pos.asked, st.pos.silent) = (vec![], None);
            src = reader.pool.next_source(&tried, None, PURPOSE)?;
        }
        let Some(src) = src else {
            // the kept state gives no source's trees: every list from position 0, once
            if untrue && !zero && was.pos.at.is_some() {
                (zero, st, base) = (true, afresh(&st), (0, 0));
                tried.clear();
                continue;
            }
            return Ok(Read { st, end: Err(end) });
        };
        st.pos.asked.push(src.clone());
        if !tried.is_empty() {
            st.unproved_since(base);
        }
        tried.push(src.clone());
        // where that and this source's answers do not hold together, this source is asked once more without it
        let mut again = std::mem::take(&mut left);
        loop {
            let mut stop = reader
                .at_source(fin, &src, &mut st, &mut pins, guarded)
                .await?;
            if again && matches!(stop, Stop::Whole(_)) && st.pos.lacks() {
                stop = Stop::Untrue;
            }
            match stop {
                Stop::Whole(f) => {
                    if st.pos.lacks() {
                        // a version without its key: the key's answer is false, or the blob that names it. Which one is not
                        // known, so the next scan reads both again, at another source first
                        (st.pos.unread, st.pos.asked) = (true, vec![src]);
                    } else if st.keys.lacks() {
                        st.pos.silent = st.keys.silent.or(st.pos.silent);
                    } else {
                        (st.pos.asked, st.pos.silent) = (vec![], None);
                    }
                    return Ok(Read { st, end: Ok(*f) });
                }
                Stop::Spent(e) => return Ok(Read { st, end: Err(e) }),
                Stop::Fresh => {
                    (st, base, again) = (afresh(&st), (0, 0), false);
                    continue;
                }
                Stop::Untrue => {
                    let (asked, silent) = (st.pos.asked.clone(), st.pos.silent);
                    st = if zero { State::default() } else { was.clone() };
                    base = taken(&st);
                    st.keys.begin();
                    (st.pos.asked, st.pos.silent) = (asked, silent);
                    if std::mem::take(&mut again) {
                        continue;
                    }
                    (untrue, end) = (true, node_fault());
                }
                Stop::Failed(e) => {
                    st.pos.silent = super::keys::silent(&e).or(st.pos.silent);
                    (left, end) = (true, e);
                }
            }
            break;
        }
        st.keys.other_source();
    }
}

/// Every list from position 0, the round going on.
fn afresh(st: &State) -> State {
    let mut new = State::default();
    new.keys.begin();
    (new.pos.asked, new.pos.silent) = (st.pos.asked.clone(), st.pos.silent);
    new
}

/// The accepted notes by identity, each with its sealed entry.
#[derive(Default)]
pub(super) struct Opened {
    notes: BTreeMap<Key, (Found, Sealed)>,
    unmatched: BTreeSet<Key>,
    /// the scanned entries of this handle, shown as waiting where `notes` has none for them
    scanned: BTreeSet<Key>,
    /// the entries whose item is not in the store
    lost: Vec<Name>,
}

/// An [`Id`] in the order the notes are shown.
type Key = (u8, u64);

fn key(id: &Id) -> Key {
    match id {
        Id::Deposit(n) => (0, *n),
        Id::Leaf(i) => (1, u64::from(*i)),
    }
}

fn id(k: Key) -> Id {
    match k {
        (0, n) => Id::Deposit(n),
        // a leaf index by `key`
        (_, i) => Id::Leaf(i as u32),
    }
}

/// The identity of the delivery record of `deposit_no` and `leaf`.
fn delivered(deposit_no: u64, leaf: u32) -> Id {
    match deposit_no {
        NO_DEPOSIT => Id::Leaf(leaf),
        n => Id::Deposit(n),
    }
}

/// The answer `a` over the records `c`; none where one of them does not read: they go back to `left` in halves, and the one record that
/// fails by itself is left out.
fn one_apart<'c, T>(
    a: Result<Value, SdkError>,
    c: &'c [T],
    left: &mut Vec<&'c [T]>,
) -> Result<Option<Value>, SdkError> {
    match a {
        Err(e) if does_not_read(&e) => {
            let (first, rest) = c.split_at(c.len() / 2);
            if !first.is_empty() {
                left.extend([rest, first]);
            }
            Ok(None)
        }
        a => a.map(Some),
    }
}

impl Words<'_> {
    /// A scan's body over the words of `ids`, and the step-1 credits of `ids` and `needs`.
    pub(super) async fn body(&self, ids: &[Id], needs: &BTreeSet<u64>) -> Result<Value, SdkError> {
        let mut b = self.base();
        let (mut leaves, mut deposits) = (BTreeSet::new(), needs.clone());
        for i in ids {
            match i {
                Id::Leaf(l) => _ = leaves.insert(*l),
                Id::Deposit(n) => _ = deposits.insert(*n),
            }
        }
        for n in &deposits {
            let landed = self
                .deposit(*n)
                .filter(|d| d.status == super::pages::LANDED);
            leaves.extend(landed.map(|d| d.leafIndex));
        }
        let versions: Vec<Value> = self
            .f
            .versions
            .iter()
            .map(|(v, h)| json!({"version": v.to_string(), "kemPkHash": hex(h)}))
            .collect();
        for (k, v) in [
            (
                "leaves",
                leaves
                    .iter()
                    .filter_map(|i| self.leaf_row(*i))
                    .collect::<Value>(),
            ),
            (
                "deposits",
                deposits
                    .iter()
                    .filter_map(|n| self.deposit_row(*n))
                    .collect(),
            ),
            (
                "sinkCredits",
                self.sink_rows(deposits.iter().copied()).await?.into(),
            ),
            ("versions", versions.into()),
            ("kept", json!([])),
        ] {
            set(&mut b, k, v)?;
        }
        Ok(b)
    }

    /// One call of `ua-rs`, `ask` its body's own fields; where it names deposits whose credit its check needs, the call again with
    /// those from the held pages (PQP-0112, A-2): nothing is asked of a node for them.
    async fn twice(
        &self,
        ids: &[Id],
        ask: impl Fn(Value) -> Result<Value, SdkError>,
    ) -> Result<Value, SdkError> {
        let a = ask(self.body(ids, &BTreeSet::new()).await?)?;
        let needs: Vec<String> = parsed(a.get("needs").cloned().unwrap_or_default())?;
        if needs.is_empty() {
            return Ok(a);
        }
        let needs = needs.iter().map(|n| number(n)).collect::<Result<_, _>>()?;
        ask(self.body(ids, &needs).await?)
    }

    /// A chunk's records or entries: a token with openings takes the credits of the chunk and those its second call needs.
    fn chunk(&self) -> usize {
        match self.f.opening {
            true => POOL_RECOVER_BLOBS_MAX / 2,
            false => POOL_SCAN_MAX,
        }
    }

    /// The kept entries `of` checked against this read's words: an entry past its counts is left as it is.
    async fn entries(&self, of: Vec<(Id, u8, String)>, out: &mut Opened) -> Result<(), SdkError> {
        let seen = |i: &Id| match i {
            Id::Leaf(l) => u64::from(*l) < self.f.leaves,
            Id::Deposit(n) => *n < self.f.deposits,
        };
        let of: Vec<_> = of.into_iter().filter(|(i, ..)| seen(i)).collect();
        let mut left: Vec<_> = of.chunks(self.chunk()).rev().collect();
        while let Some(c) = left.pop() {
            let ids: Vec<Id> = c.iter().map(|(i, ..)| *i).collect();
            let texts: Vec<&str> = c.iter().map(|(.., t)| t.as_str()).collect();
            let a = self
                .twice(&ids, |mut b| {
                    set(&mut b, "kept", json!(texts))?;
                    self.who.h.call("poolScan", &b, &PqzPoolHandles::default())
                })
                .await;
            let Some(a) = one_apart(a, c, &mut left)? else {
                continue;
            };
            let held = c.iter().map(|(i, mark, t)| (key(i), (*mark, t.clone())));
            self.opened(a, held.collect(), out)?;
        }
        Ok(())
    }

    /// A call's answer; `held` the entries it was handed: one that rebuilt and came back changed is replaced.
    fn opened(
        &self,
        mut a: Value,
        held: BTreeMap<Key, (u8, String)>,
        out: &mut Opened,
    ) -> Result<(), SdkError> {
        let mut take = |k: &str| a.get_mut(k).map(Value::take).unwrap_or_default();
        let (notes, sealed): (Vec<Found>, Vec<Sealed>) =
            (parsed(take("notes"))?, parsed(take("kept"))?);
        let mut new = BTreeMap::new();
        for s in sealed {
            new.insert(key(&id_of(&s.identity)?), s);
        }
        for n in notes {
            let k = key(&id_of(&n.identity)?);
            let was = held.get(&k).map(|(mark, entry)| Sealed {
                identity: n.identity.clone(),
                mark: *mark,
                entry: entry.clone(),
            });
            let entry = new.remove(&k).or(was).ok_or(SdkError::Internal)?;
            out.unmatched.remove(&k);
            out.notes.insert(k, (n, entry));
        }
        for i in take("unmatched").as_array().into_iter().flatten() {
            out.unmatched.insert(key(&id_of(i)?));
        }
        Ok(())
    }

    /// What the trial of each delivery record rests on, by position.
    fn evidence(&self) -> Vec<W> {
        let h = self.h;
        let of = |r: &super::pages::Delivery| {
            let d = &r.delivery;
            let mut b = [
                &r.leafIndex.to_be_bytes()[..],
                &r.depositNo.to_be_bytes(),
                &[d.kemScheme],
            ]
            .concat();
            b.extend_from_slice(&scaas_ua::keccak256(
                &[&d.kemCt[..], &d.sealedNote, &d.creatorMemo].concat(),
            ));
            let of = self.deposit(r.depositNo);
            // what this read's step 2 or exclusion moves is told by the leaf alone
            let leaf = match &of {
                Some(d) => (d.status == super::pages::LANDED).then_some(d.leafIndex),
                None => Some(r.leafIndex),
            };
            let leaf = leaf.and_then(|i| h.leaves.get(i as usize)).copied();
            b.extend_from_slice(leaf.unwrap_or_default().as_slice());
            if let Some(d) = of {
                b.extend_from_slice(super::pages::el(&d.commitment).as_slice());
                b.push(d.source);
            }
            if self.has_sink(r.depositNo) {
                let i = h.sinks.binary_search_by_key(&r.depositNo, |s| s.no);
                if let Some(s) = i.ok().and_then(|i| h.sinks.get(i)) {
                    b.extend_from_slice(&s.word);
                    b.extend_from_slice(&s.auditor);
                    b.extend_from_slice(
                        self.kept
                            .code_hash(h, &s.blob())
                            .unwrap_or_default()
                            .as_bytes(),
                    );
                }
            }
            scaas_ua::keccak256(&b)
        };
        h.deliveries.iter().map(of).collect()
    }

    /// The records `from..to` tried under the UA's versions that `of` takes, those whose note is held already left out.
    async fn tries(
        &self,
        (from, to): (usize, usize),
        of: impl Fn(&(u64, W)) -> bool,
        out: &mut Opened,
    ) -> Result<(), SdkError> {
        let versions: Vec<Value> = self
            .f
            .versions
            .iter()
            .filter(|v| of(v))
            .map(|(v, h)| json!({"version": v.to_string(), "kemPkHash": hex(h)}))
            .collect();
        if versions.is_empty() {
            return Ok(());
        }
        let records = (from..to).filter_map(|i| {
            let r = self.h.deliveries.get(i)?;
            let id = delivered(r.depositNo, r.leafIndex);
            (!out.notes.contains_key(&key(&id))).then_some((i, id))
        });
        let records: Vec<(usize, Id)> = records.collect();
        let mut left: Vec<_> = records.chunks(self.chunk()).rev().collect();
        while let Some(c) = left.pop() {
            #[cfg(test)]
            self.who
                .sdk
                .trials
                .fetch_add(c.len() as u32, std::sync::atomic::Ordering::SeqCst);
            let ids: Vec<Id> = c.iter().map(|(_, i)| *i).collect();
            let rows: Vec<Value> = c
                .iter()
                .filter_map(|(i, _)| self.delivery_row(*i))
                .collect();
            let a = self
                .twice(&ids, |mut b| {
                    set(&mut b, "deliveries", json!(rows))?;
                    set(&mut b, "versions", json!(versions))?;
                    self.who.h.call("poolScan", &b, &PqzPoolHandles::default())
                })
                .await;
            let Some(a) = one_apart(a, c, &mut left)? else {
                continue;
            };
            self.opened(a, BTreeMap::new(), out)?;
        }
        Ok(())
    }

    /// The opening `resend` over this read's words, beside the entry held at its place; `false`: refused.
    async fn import(&self, resend: &Value, out: &mut Opened) -> Result<Option<Key>, SdkError> {
        let none = PqzPoolHandles::default();
        let refused = |e| match e {
            SdkError::Argument | SdkError::Ua(Error::Argument) => Ok(None),
            e => Err(e),
        };
        let at = match super::door::free("poolResendRead", &json!({"resend": resend}), &none) {
            Ok(v) => v,
            Err(e) => return refused(e),
        };
        let leaf = at
            .get("leafIndex")
            .and_then(Value::as_u64)
            .and_then(|l| u32::try_from(l).ok());
        let no = at
            .get("depositNo")
            .and_then(Value::as_str)
            .ok_or(SdkError::Internal)?;
        let id = delivered(number(no)?, leaf.ok_or(SdkError::Internal)?);
        let held = out
            .notes
            .get(&key(&id))
            .map(|(_, s)| (s.mark, s.entry.clone()));
        let text: Vec<&str> = held.iter().map(|(_, t)| t.as_str()).collect();
        let a = self
            .twice(&[id], |mut pages| {
                set(&mut pages, "kept", json!(text))?;
                self.who.h.call(
                    "poolImport",
                    &json!({"resend": resend, "pages": pages}),
                    &none,
                )
            })
            .await;
        let a = match a {
            Ok(a) => a,
            Err(e) => return refused(e),
        };
        let k = key(&id);
        let mut got = Opened::default();
        self.opened(a, held.into_iter().map(|h| (k, h)).collect(), &mut got)?;
        Ok(got.notes.remove(&k).map(|n| {
            out.notes.insert(k, n);
            k
        }))
    }

    /// Every line of the read: the own deposits' whose delivery is no note of this handle's, and the received notes'.
    pub(super) async fn lines(&self, of: &Opened) -> Result<Vec<Line>, SdkError> {
        let mut out = vec![];
        if !matches!(self.who.tier, Tier::Incoming | Tier::Version(_)) {
            for (no, d) in (0..self.f.deposits).zip(&self.h.deposits) {
                if d.depositor.0 == self.who.ua && !of.notes.contains_key(&(0, no)) {
                    out.push(match self.own(no).await {
                        Err(e) if does_not_read(&e) => Line::waiting(no),
                        l => l?,
                    });
                }
            }
        }
        for (k, (f, s)) in &of.notes {
            out.push(self.received(id(*k), f, &s.entry).await?);
        }
        // a kept note whose words do not check in this read, or give no answer: its line's state
        let seen = self.kept.seen.as_ref().map(|s| &s.received);
        for k in of.scanned.iter().filter(|k| !of.notes.contains_key(k)) {
            let id = id(*k);
            let Some(at) = seen.and_then(|s| s.get(&id_text(&public(&id)))) else {
                continue;
            };
            // the UA's own deposit too, where its line says what it is; none where this read has no such deposit
            let own = |l: &Line| k.0 == 0 && l.deposit_no == at.1 && l.end != End::Dropped;
            if self.deposit(at.1).is_some() && !out.iter().any(own) {
                out.push(Line::kept(id, at));
            }
        }
        Ok(out)
    }
}

/// What the display adds to the lines.
struct Shown<'a> {
    w: &'a Words<'a>,
    lists: &'a Lists,
    /// the requests this handle issued, by version and `k`; none: its history is not whole, and none is told apart
    issued: Option<BTreeSet<(u64, u32)>>,
}

fn amount(v: Option<&String>) -> PqzAnonAmount {
    v.map_or(PqzAnonAmount::Unknown, |v| PqzAnonAmount::Value {
        amount: v.clone(),
    })
}

impl Shown<'_> {
    fn label(&self, l: &Line, excluded: bool) -> Result<LabelState, SdkError> {
        let f = self.w.f;
        if excluded {
            return Ok(LabelState::Excluded);
        }
        if f.association != NAMED_ASP {
            return Ok(LabelState::Open);
        }
        let label = super::asp::label(&self.w.token, l.deposit_no)?;
        Ok(over_window(&f.asp, |r| {
            Some(self.lists.held.get(r)?.labels.contains(&label))
        }))
    }

    fn spends(&self, l: &Line) -> Result<Vec<PqzAnonSpend>, SdkError> {
        let mut out = vec![];
        for s in l
            .notes
            .iter()
            .filter_map(|n| n.spent.as_ref())
            .filter(|s| s.kind != 2)
        {
            let r = self.w.spend(&s.nullifier)?.ok_or(SdkError::Internal)?;
            let link = super::pages::el(&r.link.linkCommit) != El::ZERO && !r.link.linked;
            let owes = match (link, s.kind == 3 && !r.stepA.consumed) {
                (true, true) => Some(PqzAnonOwes::LinkThenStepB),
                (true, false) => Some(PqzAnonOwes::Link),
                (false, true) => Some(PqzAnonOwes::StepB),
                (false, false) => None,
            };
            out.push(PqzAnonSpend {
                nullifier: s.nullifier.clone(),
                amount: match &s.w {
                    Some(w) if !s.w_verified => PqzAnonAmount::Unverified { amount: w.clone() },
                    w => amount(w.as_ref()),
                },
                hidden: s.kind == 3 || !r.nullifier.outBlob.is_zero(),
                owes,
                tax: s.tax.clone(),
            });
        }
        Ok(out)
    }

    /// `l` as this handle's tier shows it; none: nothing of it is left to show.
    fn note(&self, l: &Line) -> Result<Option<PqzAnonNote>, SdkError> {
        use PqzAnonNoteState as S;
        let (f, tier) = (self.w.f, self.w.who.tier);
        let d = self.w.deposit(l.deposit_no).ok_or(SdkError::Internal)?;
        let spends = self.spends(l)?;
        let owes = spends.iter().any(|s| s.owes.is_some());
        let own = d.depositor.0 == self.w.who.ua;
        let incoming = matches!(tier, Tier::Incoming | Tier::Version(_));
        let passed = l.notes.last().is_some_and(|n| n.passed);
        let label = self.label(l, d.excluded)?;
        // who takes the note out where its owner cannot
        let depositors = match (own, f.creator) {
            (true, _) => PqzAnonExit::Ragequit,
            (false, true) => PqzAnonExit::Depositor,
            (false, false) => PqzAnonExit::Cooperative,
        };
        let (state, exit) = match l.end {
            End::Dropped => return Ok(None),
            End::Ragequit if !owes => return Ok(None),
            End::Ragequit => (S::Ended, None),
            End::Waiting => (S::Waiting, None),
            End::Outgoing => (S::Outgoing, f.creator.then_some(PqzAnonExit::Ragequit)),
            _ if passed => (S::Outgoing, own.then_some(PqzAnonExit::Ragequit)),
            _ if label == LabelState::Excluded => (S::Excluded, Some(depositors)),
            End::Pending => (S::Pending, None),
            _ if f.creator && !own && l.received.as_ref().is_some_and(|(_, n)| !n.beta) => {
                (S::Unpassed, None)
            }
            _ if label == LabelState::NoWitness => (S::NoVerifiedWitness, Some(depositors)),
            _ if incoming => (S::Received, None),
            _ if f.creator && !own => (S::Revocable, None),
            End::Live => {
                let full = (f.leaves >= CAPACITY).then_some(depositors);
                let state = match tier {
                    Tier::Spend if label == LabelState::OlderRoot => S::SpendableOlderRoot,
                    Tier::Spend => S::Spendable,
                    _ => S::Watched,
                };
                (state, full)
            }
        };
        let received = l.received.as_ref().map(|(_, n)| n);
        let version = received.map(|n| number(&n.kem_version)).transpose()?;
        let k = received.map(|n| n.k);
        let requested = match (&self.issued, version.zip(k)) {
            (Some(of), Some(at)) => of.contains(&at),
            _ => true,
        };
        let (first, last) = (l.notes.first(), l.notes.last());
        let value = |n: Option<&super::lines::Note>| amount(n.and_then(|n| n.v.as_ref()));
        Ok(Some(PqzAnonNote {
            id: match l.received.as_ref().map(|(i, _)| i) {
                Some(Id::Leaf(index)) => PqzAnonNoteId::Leaf { index: *index },
                _ => PqzAnonNoteId::Deposit {
                    deposit_no: l.deposit_no,
                },
            },
            deposit_no: l.deposit_no,
            depositor: hex(d.depositor.as_slice()),
            position: last
                .and_then(|n| n.position)
                .filter(|_| l.end == End::Live && !incoming),
            value: value(first),
            live_value: match incoming || matches!(l.end, End::Ragequit | End::Waiting) {
                true => PqzAnonAmount::Unknown,
                false => value(last),
            },
            state,
            apart: (!requested).then_some(PqzAnonApart::Unrequested),
            exit,
            kem_version: version,
            k,
            spends,
        }))
    }

    /// Every line as shown, in the order of [`Words::lines`]. Of two that share a nullifier the later is held apart; a note passed
    /// on is its new owner's line's to answer for.
    fn notes(&self, lines: &[Line]) -> Result<Vec<PqzAnonNote>, SdkError> {
        let (mut out, mut seen) = (vec![], BTreeSet::new());
        for l in lines {
            let spent = l.notes.iter().filter(|n| !n.passed);
            let mut nfs: Vec<&String> = spent
                .filter_map(|n| Some(&n.spent.as_ref()?.nullifier))
                .collect();
            nfs.extend(
                l.nullifier
                    .as_ref()
                    .filter(|_| l.notes.last().is_some_and(|n| !n.passed)),
            );
            let twice = nfs.iter().any(|n| seen.contains(*n));
            seen.extend(nfs);
            if let Some(mut n) = self.note(l)? {
                if twice {
                    n.apart = Some(PqzAnonApart::DuplicateNullifier);
                }
                out.push(n);
            }
        }
        Ok(out)
    }
}

/// The requests this handle issued for its pool. None: a wallet restored from its seed and an imported handle have no whole
/// history, so every delivery they accept counts as asked for (PQP-0117 "The issuance history after a restore").
async fn issued(on: &On<'_>, kept_: &Kept<'_>) -> Result<Option<BTreeSet<(u64, u32)>>, SdkError> {
    let Some(of_ua) = &on.of_ua else {
        return Ok(None);
    };
    let at = (Kind::Dedications, DEDICATIONS);
    let list = kept::<Dedications>(of_ua, on.who.h, &PqzPoolRecordScope::Ua, at);
    let whole = match list.await {
        Ok(l) => l.is_some_and(|l| l.made_here),
        // what a refused index named is lost, the history with it
        Err(SdkError::PoolIndexRefused) => false,
        Err(e) => return Err(e),
    };
    let of = kept_.names.iter().filter_map(super::receive::issued);
    Ok(whole.then(|| of.collect()))
}

/// The kept entries of mark `mark`, but those of an identity whose note `o` has.
async fn entries(
    kept: &Kept<'_>,
    mark: u8,
    o: &mut Opened,
) -> Result<Vec<(Id, u8, String)>, SdkError> {
    let mut out = vec![];
    for n in &kept.names {
        if let Name::Entry { of, mark: m } = n {
            if *m == mark && !o.notes.contains_key(&key(of)) {
                match kept.get(n).await? {
                    Some(t) => out.push((*of, mark, t)),
                    None => o.lost.push(n.clone()),
                }
            }
        }
    }
    Ok(out)
}

/// The kept entries over `w`'s words: a scanned one first, an imported one where none answers for its note.
pub(super) async fn held(w: &Words<'_>) -> Result<Opened, SdkError> {
    let mut o = Opened::default();
    for mark in [POOL_ENTRY_REOPENABLE, POOL_ENTRY_IMPORTED] {
        let of = entries(w.kept, mark, &mut o).await?;
        if mark == POOL_ENTRY_REOPENABLE {
            o.scanned.extend(of.iter().map(|(i, ..)| key(i)));
        }
        w.entries(of, &mut o).await?;
    }
    Ok(o)
}

/// The line whose live note `id` names over `w`'s words. `Argument`: none, or its note is spent, in the sink, or another owner's.
pub(crate) async fn live(w: &Words<'_>, id: &PqzAnonNoteId) -> Result<Line, SdkError> {
    let mine = |l: &Line| l.end == End::Live && l.notes.last().is_some_and(|n| !n.passed);
    let l = Some(line_of(w, id).await?).filter(mine);
    l.ok_or(SdkError::Argument)
}

/// The line `id` names, wherever it ends. `Argument`: none.
pub(crate) async fn line_of(w: &Words<'_>, id: &PqzAnonNoteId) -> Result<Line, SdkError> {
    let lines = w.lines(&held(w).await?).await?;
    let own = |l: &Line| PqzAnonNoteId::Deposit {
        deposit_no: l.deposit_no,
    };
    let of = |l: &Line| {
        let r = l.received.as_ref();
        r.map_or_else(|| own(l), |(i, _)| public(i)) == *id
    };
    lines.into_iter().find(of).ok_or(SdkError::Argument)
}

/// The deposit of the line one of whose notes `nf` spent, over `w`'s words. `Argument`: no note of this wallet's.
pub(crate) async fn spent(w: &Words<'_>, nf: &str) -> Result<u64, SdkError> {
    let by = |n: &Note| {
        let s = n.spent.as_ref();
        s.is_some_and(|s| s.kind != 2 && s.nullifier.eq_ignore_ascii_case(nf))
    };
    let lines = w.lines(&held(w).await?).await?;
    let l = lines.iter().find(|l| l.notes.iter().any(by));
    l.map(|l| l.deposit_no).ok_or(SdkError::Argument)
}

/// One scan on `on` ([module doc](self)), with an opening to take: its notes and, of the opening, the identity it was taken at. A kept
/// item of the pool's that is lost or altered is found before the first request, and every list is then read from position 0
/// ([`Kept::load`]); nothing found after the last request asks again.
pub(crate) async fn scan(
    on: &On<'_>,
    r: &PqzAnonScanRequest,
    opening: Option<&Value>,
) -> Result<(PqzAnonNotes, Option<Key>), SdkError> {
    once(on, r, opening, false).await
}

/// [`scan`]; `reread`: every list from position 0 by the user's own call, and what an earlier source made up goes.
async fn once(
    on: &On<'_>,
    r: &PqzAnonScanRequest,
    opening: Option<&Value>,
    reread: bool,
) -> Result<(PqzAnonNotes, Option<Key>), SdkError> {
    let sdk = on.who.sdk;
    let (chain_profile, _, pool) = evm(sdk, on.chain)?;
    let (kept, mut was) = Kept::load(&on.at, &pool, true).await?;
    if reread {
        was = State::default();
    }
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = addr20(&factory.to_ascii_lowercase())?;
    let reader = Reader {
        pool: &pool,
        factory: Address::from(factory),
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let Read { mut st, end } = read(&reader, final_block(&chain_profile), &was, false).await?;
    let f = match end {
        Ok(f) => f,
        Err(e) => {
            // what it found excluded is no word of the last whole scan's block
            let shown = |no: u64| {
                let d = was.held.deposits.get(no as usize);
                d.is_some_and(|d| d.excluded) && !was.held.since.contains(&no)
            };
            let now = (0..).zip(&st.held.deposits).filter(|(_, d)| d.excluded);
            st.held.since = now.map(|(no, _)| no).filter(|no| !shown(*no)).collect();
            // the read stopped: its place is kept, nothing else of it (PKR-0006); a store fault would hide why it stopped
            kept.commit(&on.at, &st, None, vec![], BTreeSet::new())
                .await?;
            return Err(e);
        }
    };
    st.held.since.clear();
    // the window a proof is made against, asked for by every scan of such a pool whatever lists were handed
    let head = match f.association {
        NAMED_ASP => reader.head().await?.asp,
        _ => vec![],
    };
    // --- no request from here on ---
    let token = token_json(&reader, &f);
    let block = st.pos.at.ok_or(SdkError::Internal)?;
    let w = Words::new(&on.who, (&kept, &st.held, &f), token.clone());
    let mut o = held(&w).await?;
    let (was_so, now) = (&st.held.evidence, w.evidence());
    let same = was_so.iter().zip(&now).take_while(|(a, b)| a == b).count();
    // the record of a lost entry was tried already: all are again, over the words held here
    let same = if o.lost.is_empty() { same } else { 0 };
    let tried: BTreeSet<&(u64, W)> = st.pos.tried.iter().collect();
    w.tries((0, same), |v| !tried.contains(v), &mut o).await?;
    w.tries((same, now.len()), |_| true, &mut o).await?;
    let taken = match opening {
        Some(v) => w.import(v, &mut o).await?,
        None => None,
    };
    let stale: Vec<Key> = match reread {
        true => o.unmatched.iter().copied().collect(),
        false => vec![],
    };
    o.scanned.retain(|k| !stale.contains(k));
    let lines = w.lines(&o).await?;
    let asp = lists(&kept, &token, (&f.asp, &head), r.asp.as_ref()).await?;
    let shown = Shown {
        w: &w,
        lists: &asp,
        issued: issued(on, &kept).await?,
    };
    let notes = shown.notes(&lines)?;
    // an opening whose note a ragequit has ended: refused, nothing of it kept
    let shows = |k: &Key| notes.iter().any(|n| shown_id(&n.id) == *k);
    let taken = taken.filter(shows);
    let refused = opening.is_some() && taken.is_none();

    // --- what is kept ---
    let (mut staged, mut removed) = (asp.staged.clone(), asp.removed.clone());
    for (k, (_, s)) in &o.notes {
        let name = Name::Entry {
            of: id(*k),
            mark: s.mark,
        };
        let new = kept.get(&name).await?.as_ref() != Some(&s.entry);
        let import = s.mark == POOL_ENTRY_IMPORTED && !kept.names.contains(&name);
        if new && !(refused && import) {
            staged.push((name, s.entry.clone()));
        }
    }
    // proven unmatched: a scanned entry waits, and goes by the user's own reread alone, which tried its record again; an imported opening
    // stays, shown by no scan it does not rebuild in (owner 2026-12-22: never deleted)
    for k in stale.into_iter().filter(|k| !o.notes.contains_key(k)) {
        removed.insert(Name::Entry {
            of: id(k),
            mark: POOL_ENTRY_REOPENABLE,
        });
    }
    removed.extend(std::mem::take(&mut o.lost));
    removed.retain(|n| kept.names.contains(n));
    let mut top: BTreeMap<u64, u32> = BTreeMap::new();
    let kept_k = kept.names.iter().filter_map(|n| match n {
        Name::Used { version, k } => Some((*version, *k)),
        _ => None,
    });
    let seen_k = o
        .notes
        .values()
        .map(|(n, _)| Ok((number(&n.kem_version)?, n.k)));
    for (v, k) in seen_k
        .collect::<Result<Vec<_>, SdkError>>()?
        .into_iter()
        .chain(kept_k)
    {
        let t = top.entry(v).or_default();
        *t = k.max(*t);
    }
    for n in kept.names.iter() {
        if matches!(n, Name::Used { version, k } if top.get(version) != Some(k)) {
            removed.insert(n.clone());
        }
    }
    staged.extend(
        top.into_iter()
            .map(|(version, k)| (Name::Used { version, k }, String::new())),
    );
    let before = kept
        .seen
        .as_ref()
        .map(|s| s.received.clone())
        .unwrap_or_default();
    let received: BTreeMap<String, Received> = notes
        .iter()
        .filter_map(|n| {
            let t = id_text(&n.id);
            let excluded = match n.state {
                // what it was before it waited: no change, so no event
                PqzAnonNoteState::Waiting => before.get(&t).is_some_and(|b| b.0),
                s => s == PqzAnonNoteState::Excluded,
            };
            let at = Received(excluded, n.deposit_no, n.kem_version?, n.k?);
            Some((t, at))
        })
        .collect();
    let ids: BTreeMap<String, PqzAnonNoteId> =
        notes.iter().map(|n| (id_text(&n.id), n.id)).collect();
    let revoked: Vec<PqzAnonNoteId> = lines
        .iter()
        .filter(|l| l.end == End::Ragequit)
        .filter_map(|l| l.received.as_ref())
        .map(|(i, _)| public(i))
        .filter(|i| before.contains_key(&id_text(i)))
        .collect();
    let seen = Seen {
        facts: f.clone(),
        block,
        received: received.clone(),
    };
    let refused_lists = asp.refused.clone();
    st.held.evidence = now;
    st.pos.tried.clone_from(&f.versions);
    kept.commit(&on.at, &st, Some(seen), staged, removed)
        .await?;
    if !on.at.hidden() {
        let mut changes: Vec<_> = revoked
            .into_iter()
            .map(|i| (i, PqzAnonNoteChange::Revoked))
            .collect();
        for (t, Received(excluded, ..)) in &received {
            let Some(i) = ids.get(t) else { continue };
            let was = before.get(t).map(|b| b.0);
            if was.is_none() {
                changes.push((*i, PqzAnonNoteChange::Received));
            }
            if *excluded && was != Some(true) {
                changes.push((*i, PqzAnonNoteChange::Excluded));
            }
        }
        for (note, change) in changes {
            sdk.emit(crate::Event::PqzAnonNoteChanged {
                account: hex(&on.who.ua),
                chain: on.chain.to_owned(),
                token: hex(&on.token),
                note,
                change,
            });
        }
    }
    let notes = PqzAnonNotes {
        block: Some(block.number),
        notes,
        asp_refused: refused_lists,
    };
    Ok((notes, taken))
}

fn public(i: &Id) -> PqzAnonNoteId {
    match i {
        Id::Deposit(n) => PqzAnonNoteId::Deposit { deposit_no: *n },
        Id::Leaf(i) => PqzAnonNoteId::Leaf { index: *i },
    }
}

fn shown_id(i: &PqzAnonNoteId) -> Key {
    match i {
        PqzAnonNoteId::Deposit { deposit_no } => (0, *deposit_no),
        PqzAnonNoteId::Leaf { index } => (1, u64::from(*index)),
    }
}

fn id_text(i: &PqzAnonNoteId) -> String {
    match i {
        PqzAnonNoteId::Deposit { deposit_no } => format!("d{deposit_no}"),
        PqzAnonNoteId::Leaf { index } => format!("l{index}"),
    }
}

/// An opening's text as its form; `OpeningRefused` before any read: its caller's, never the chain's, to tell.
pub(crate) fn opening_of(text: &str) -> Result<Value, SdkError> {
    let v = Some(text).filter(|t| t.len() <= OPENING_MAX);
    v.and_then(|t| serde_json::from_str(t).ok())
        .ok_or(SdkError::OpeningRefused)
}

/// [`scan`] with the replacement opening `opening` (PQP-0092 "Importing a replacement opening"): the note it gives.
pub(crate) async fn import(
    on: &On<'_>,
    r: &PqzAnonScanRequest,
    opening: &str,
) -> Result<PqzAnonNote, SdkError> {
    let v = opening_of(opening)?;
    let (notes, at) = scan(on, r, Some(&v)).await?;
    let mut notes = notes.notes.into_iter();
    let at = at.ok_or(SdkError::OpeningRefused)?;
    notes
        .find(|n| shown_id(&n.id) == at)
        .ok_or(SdkError::Internal)
}

/// The notes as the last whole scan left them, from the kept pages and entries alone.
pub(crate) async fn notes(on: &On<'_>) -> Result<PqzAnonNotes, SdkError> {
    let (_, _, pool) = evm(on.who.sdk, on.chain)?;
    let (kept, st) = Kept::load(&on.at, &pool, false).await?;
    let none = PqzAnonNotes {
        block: None,
        notes: vec![],
        asp_refused: vec![],
    };
    let Some(seen) = kept.seen.clone() else {
        return Ok(none);
    };
    let reader = Reader {
        pool: &pool,
        factory: Address::ZERO,
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let f = &seen.facts;
    let token = token_json(&reader, f);
    let w = Words::new(&on.who, (&kept, &st.held, f), token.clone());
    let lines = w.lines(&held(&w).await?).await?;
    let asp = lists(&kept, &token, (&f.asp, &[]), None).await?;
    let shown = Shown {
        w: &w,
        lists: &asp,
        issued: issued(on, &kept).await?,
    };
    let notes = shown.notes(&lines)?;
    Ok(PqzAnonNotes {
        block: Some(seen.block.number),
        notes,
        ..none
    })
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl crate::confidential::Confidential {
    /// Scans the PQZ pool of `req.token` for `req.ua` on its spend handle at the chain profile's final block (PQP-0116's scanning
    /// row, PQP-0092): the notes and their states (PQP-0117). `WalletLocked`, `ChainUnknown`, `ChainProfileMismatch`,
    /// `TokenUncatalogued`, `Argument` (no pool, or a UA with more than 2,048 payment KEM versions), `AbiMismatch` (a registry
    /// without the rotation lists), a read's failure: the scan then keeps how far it came, and the next goes on from there. A
    /// refused index of the kept records (`PoolIndexRefused` to every other call) is written again here from the chain.
    ///
    /// Under the default failover an answer is one node's alone, and one that lies consistently (false leaves under its own false
    /// root) can hide a note; under `strict_majority` a lying minority cannot (ARCH-POS-0015).
    pub async fn pqz_anon_scan(&self, req: PqzAnonScanRequest) -> Result<PqzAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                let on = On::of(&sdk, &req, &h, Tier::Spend)?;
                Ok(scan(&on, &req, None).await?.0)
            })
            .await
    }

    /// [`Self::pqz_anon_scan`] of the whole pool from position 0, whatever the store holds: the requests of a fresh wallet, from
    /// the source any scan would take. For an auditor's UA the audit's next scan goes on from it. The user's own call alone: the
    /// SDK never starts, schedules or offers it, and an app must not offer it from a line's state, least of all from `Waiting`.
    /// Its source learns that this UA read everything again; one that served a false word learns that it did not read, one answer
    /// a call, and answers the same again. The remedy for a line that waits is `strict_majority` or another list of nodes
    /// (PQP-0117, ARCH-POS-0013). A received note kept by an earlier scan that this whole read proves to be none of the pool's is
    /// dropped, by this call alone; a replacement opening taken earlier is kept. An imported view handle has no such call. The same
    /// errors.
    pub async fn pqz_anon_replay(&self, req: PqzAnonScanRequest) -> Result<PqzAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                let on = On::of(&sdk, &req, &h, Tier::Spend)?;
                Ok(once(&on, &req, None, true).await?.0)
            })
            .await
    }

    /// The notes and their states as the last scan kept them; asks no node. `req.asp` is not taken here. `PoolIndexRefused`: scan
    /// again.
    pub async fn pqz_anon_notes(&self, req: PqzAnonScanRequest) -> Result<PqzAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                notes(&On::of(&sdk, &req, &h, Tier::Spend)?).await
            })
            .await
    }

    /// Takes a replacement opening the payer sent again off chain (PQP-0039; `opening`: PQP-0115's resend form as JSON text) on
    /// the spend handle, held to the canonical words of its place in a scan of `req`: the note merged with what the scans hold.
    /// `OpeningRefused`: nothing of it kept, and no node told; else [`Self::pqz_anon_scan`]'s errors.
    pub async fn pqz_anon_import_opening(
        &self,
        req: PqzAnonScanRequest,
        opening: String,
    ) -> Result<PqzAnonNote, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                import(&On::of(&sdk, &req, &h, Tier::Spend)?, &req, &opening).await
            })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "scan_tests.rs"]
mod tests;
