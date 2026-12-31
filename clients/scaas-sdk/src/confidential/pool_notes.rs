// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zether_anon_scan` and `zether_anon_notes` (Zether anonymity L4 Task 7; ZAP-0056, ZAP-0077's scanning row, ZAP-0078's
//! note states): a spend handle's scan of the pool's final pages from its last checkpoint, recovered by `ua-rs`
//! (`poolRecover`, L3 Task 22) run page by page over the box, each line kept as a sealed record of the scope, the box
//! and the checkpoint with its delivery coverage committed together (Task 6's order), and the notes' states. The SDK
//! derives, opens and rebuilds nothing itself; a state is read off the line `ua-rs` returned and the pages' public
//! records. Zether ≠ PQZ. UNAUDITED.
//!
//! - **Lines** (ZAP-0078's Change of 2026-12-22). Kept under ZAP-0074's record form, type 8 (`ua-rs`'s public outputs of
//!   the line, the live note's position and its nullifier, which is secret-derived: in no log, event or request), keyed
//!   `line-<root position>`; its spends, each with its ordinal, in records of a fixed count beside it
//!   (`spends-<root position>-<i>`), so no line grows to a command's bound; the live opening's sealed entry. A scan merges by the
//!   root position, so a scan and an import of one note are one (ZAP-0056 "merge by `(pool, leafIndex)`").
//! - **Matching.** One pass over the spend records in their order: a nullifier is compared with every record from its
//!   line's floor, a match hands `ua-rs` that line's entry alone, and the nullifier it gains is compared from the next
//!   record on. One record moves one line at most once, so the pass ends. A line returned as it was stays waiting at that
//!   record's ordinal, shown waiting and never live. A line a ragequit ended has no live note: it goes.
//! - **Reads.** Every request of a pass before any matching (**Time**); what lies below the checkpoint comes from the kept pages. So
//!   the requests are a function of the call, the checkpoint, the public state and the UA's versions, never of the lines.
//! - **Rereads from position 0.** A checkpoint whose block is no longer canonical, one made by reads the current node list
//!   and policy would not take (ARCH-POS-0031), a store whose lines, entries or kept
//!   pages are not its checkpoint's (`linesDigest`), a head the read contradicts. Only what the reread writes again is
//!   dropped; an imported or outgoing entry never is: proven stale it is marked unused.
//! - **Coverage.** Per verified payment KEM version, the delivery prefix processed, and one chain of digests over the records
//!   tried (ARCH-POS-0031): records read again are compared with it before any trial is skipped, and from the first that
//!   differs no version counts as covered. Committed with the lines after the whole range succeeded; a failed run commits
//!   nothing.
//! - **Time.** Every request of a pass leaves before any line, entry or page is read from the store and before anything is
//!   tried or matched: the runs, under `NAMED_ASP` the window at the head, and the head's read of a call that proves. Their
//!   moments say nothing of what the wallet holds. The runs are held in memory until then. One exception: a resend
//!   ([`resend_opening`]) opens the payment kept under the note its caller named, and the lines and pages that find it, first:
//!   it is the call's input, and nothing asked depends on what it holds.

use super::pool::{open_record, open_set, seal_record, spend, Door};
use super::pool_asp::{classify, parse, AspList, LabelState};
use super::pool_read::{
    accepts, asp_window_at_head, change_index, field, head_read, is_taxed, node_fault, version_key,
    CreditWords, Cursor, HeadRoots, Pages, Reader, Sources, SpendRow, TaxedWords, TransferWords,
    HIDDEN, Y_LEN,
};
use super::pool_scan::{
    advance, credits as credits_of, fld, import, position, received, resend, roots, Ctx, Moved,
    Roots, Span,
};
use super::pool_store::{
    commit, get, kept_pages, labels, labels_item, lines_digest, replace, stored, stored_for_scan,
    Checkpoint, Commit, Kept, Name, Scope, Shelf, Stored,
};
use super::words::be;
use super::zether_second_read::ZetherSecondAuditorOf;
use super::ZetherTaxReceiver;
use crate::tax::invoice::InvoiceReference;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether::{ZetherKey, USE_CONF};
use scaas_ua::facade::zether_pool::tree::PAGE_MAX;
use scaas_ua::wallet::{
    ZetherPoolSpend, ZetherPoolViewHandle, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN,
    POOL_MARK_IMPORTED, POOL_MARK_REOPENABLE,
};
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::sync::Arc;
use zether_prover::pool::DepositSource;

type W = [u8; 32];

/// The tier of the handle a scan runs on (ZAP-0078 "Scans by tier"; ZAP-0087).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    Spend,
    /// an imported full view key: the lines followed as the spend handle does, never a spendable state
    Full,
    /// an imported incoming view key: the received notes alone, with nothing of their spending
    Incoming,
}

impl Tier {
    /// The name its checkpoint is kept under.
    fn name(self) -> &'static str {
        match self {
            Tier::Spend => "spend",
            Tier::Full => "full",
            Tier::Incoming => "incoming",
        }
    }

    /// The record a line is kept in: an incoming handle keeps no line record (ZAP-0078), its received notes' public data
    /// rest as a deposit's do.
    fn kind(self) -> u8 {
        match self {
            Tier::Incoming => DEPOSIT_RECORD,
            _ => LINE_RECORD,
        }
    }
}

/// ZAP-0074's record type of a paid request.
const PAID_RECORD: u8 = 2;

/// What a payer keeps of a payment to another owner (ZAP-0078 "Kept": each paid payment request with the payee's `kemPk`),
/// sealed at the prepare under the deposit's label (`paid-<label>`: one entry a build, the one that landed is the one whose
/// opening is the leaf's) or, an in-pool transfer's, under its leaf (`paid-<leaf>`): the request as paid, the hash of
/// its key kept with the payment, and where `ua-rs` takes the opening from (`poolResend`'s `from`: the deposit's or the
/// change's public inputs; no `ρ`, no key).
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Paid {
    pub request: Value,
    pub kem_pk_hash: String,
    pub from: Value,
    /// under `CREATOR`: the leaf's creator memo, public in the delivery record: with it the depositor revokes the note
    #[serde(default)]
    pub creator_memo: Option<String>,
}

/// `of`: a label's hex digits or a position.
fn paid_name(of: &str) -> Name {
    Name::Record {
        kind: PAID_RECORD,
        key: format!("paid-{of}"),
    }
}

/// What a scan's read is asked for beside the scan: a replacement opening taken, or a payment's opening sealed again.
#[derive(Clone, Copy)]
enum Ask<'a> {
    Import(&'a Value),
    Resend {
        at: u64,
        paid: &'a [Paid],
    },
    /// the roots at the head, for a proof over the notes the scan leaves
    Head,
    /// every list from position 0, as a fresh wallet's scan
    Replay,
}

/// What came of it.
enum Got {
    Nothing,
    Imported(u64),
    Resent(Value),
    Head(Box<HeadRoots>),
}

/// A handle and what it reads: its pool, its tier, its items' scope, the UA's Zether key on a spend handle.
struct On<'a, H> {
    h: &'a H,
    tier: Tier,
    at: Shelf<'a>,
    chain_uid: W,
    ua: W,
    token: [u8; 20],
    key: Option<ZetherKey>,
    /// the UA's public Zether key: the key's, or on a full view handle the caller's
    y: Option<Vec<u8>>,
    /// the open set whose payment KEM keys open the envelopes sealed to the UA; none on a view handle
    set: Option<Arc<OpenSeed>>,
}

/// ZAP-0074's record type of a scan's checkpoint (the type encoding is the plan's).
const CKPT_RECORD: u8 = 9;
/// ZAP-0074's record type of a deposit's public data.
pub(super) const DEPOSIT_RECORD: u8 = 1;
/// ZAP-0074's record type of a line's public outputs (its Change of 2026-12-22 (6)); a received credit is kept under it
/// too: both are what a scan finds and a reread from 0 writes again.
pub(super) const LINE_RECORD: u8 = 8;
/// A deposit record's `source` of a public deposit (ZAP-0010).
const PUBLIC: u8 = 2;
/// `associationMode` (ZAP-0044).
const NAMED_ASP: u64 = 2;
/// The spends of a line one record holds (about 160 bytes each, under the facade's bound of a command).
const SPENDS_MAX: usize = 1_024;

// CLI-SDK-0002: a log line never holds a hidden amount, a paid request or a reference
crate::text::variant_only!(ZetherAnonAmount {
    Value { .. },
    Unknown,
    AboveBound,
    Unverified { .. },
});
crate::text::variant_only!(ZetherAnonTaxReference {
    NoEnvelope,
    Unavailable,
    Opened { .. },
});
crate::text::name_only!(Paid);

/// A pool amount as `ua-rs` recovered it (ZAP-0078 "Display states"): known, `unknown` (the handle lacks it), `above
/// bound` (a discrete log above the device's bound) or `unverified` (a `wMemo` amount on a line of unknown value, or a part of a taxed
/// payment's total, [`ZetherAnonTaxDetail`]).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonAmount {
    Value { amount: String },
    Unknown,
    AboveBound,
    Unverified { amount: String },
}

/// A note's state (ZAP-0078 "Note states", the scanning row of ZAP-0077), each shown under its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonNoteState {
    /// live, its label's exit open
    Spendable,
    /// under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not
    /// held; spend before newer posts push that root out (ZAP-0026)
    SpendableOlderRoot,
    /// what a full view handle shows of a note the spend handle would show spendable
    Watched,
    /// what an incoming view handle shows of a received note: it does not report the spend status, so never a balance
    Received,
    /// its label excluded (`CHAIN_DERIVED`), or in no list of the window, every one held (`NAMED_ASP`): the exit is the ragequit (ZAP-0026)
    Excluded,
    /// under `NAMED_ASP`, no held list rebuilds a root of the ring for its label (ZAP-0026; Task 8's lists)
    NoVerifiedWitness,
    /// under `CREATOR`, received: revocable by the label's depositor until withdrawn (ZAP-0033)
    Revocable,
    /// received under `LINEAGE`, its label excluded (ZAP-0046) or the tree full (ZAP-0069): the ragequit pays the
    /// depositor's line, the cooperative exit
    LockedForAnotherOwner,
    /// a deposit for another owner (ZAP-0053 "An outgoing deposit")
    Outgoing,
    /// a group UA's deposit this seed neither rebuilds nor holds a record of: never counted (ZAP-0053)
    Unattributed,
    /// own or outgoing, undetermined: the handle lacks the value for the leaf comparison (ZAP-0053)
    Undetermined,
    /// under `CREATOR`, the successor of a spend whose change took another seed's `ρ′_free` (ZAP-0053 (2))
    NotFollowed,
    /// its nullifier not yet compared with every spend record from its floor, or the change of the line's last spend not
    /// yet settled (ZAP-0078's Change of 2026-12-22; L3 Task 22's `waiting`), or the record of its spend does not read (the
    /// Change of 2026-12-27: one name for each); no live value is shown
    Waiting,
    /// under `CREATOR`, a delivered note whose leaf carries `passed = 0` (ZAP-0033)
    Unpassed,
}

/// The exit a note's state names (ZAP-0078).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonExit {
    Ragequit,
    Cooperative,
}

/// One line of the pool: its root, its live note (if any) and its state.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonNote {
    /// the line's root position, the note's identity in the pool (ZAP-0056's merge key)
    pub root: u64,
    /// the live note's position (none when the line ended or is not followed)
    pub position: Option<u64>,
    /// the root deposit's label
    pub label: String,
    /// that label's depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it is withdrawn, the token
    /// paused or not (ZAP-0059), and who signs the cooperative exit (none: no deposit read has the label)
    pub depositor: Option<String>,
    /// the root's value and the live note's
    pub value: ZetherAnonAmount,
    pub live_value: ZetherAnonAmount,
    pub state: ZetherAnonNoteState,
    pub exit: Option<ZetherAnonExit>,
    /// the payment KEM version a received note was delivered under
    pub kem_version: Option<u64>,
}

/// The pool's notes as of a final block.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonNotes {
    /// the final block of the last scan (none before the first)
    pub block: Option<u64>,
    /// the end of the token's pause as of that block (unix seconds), past or not (none: not paused): while it lasts no note
    /// can be withdrawn, and the depositor of a received `CREATOR` note can still revoke it (ZAP-0059)
    pub paused_until: Option<u64>,
    pub notes: Vec<ZetherAnonNote>,
    /// the received hidden credits (ZAP-0053 (3)), by nullifier, read with the Zether account's key
    pub credits: Vec<ZetherAnonCredit>,
    /// the taxed payments that credit the UA's Zether account (ZPX-0012), read with that account's key as the hidden credits
    pub taxed: Vec<ZetherAnonTaxCredit>,
    /// the taxed payments made from these notes, by line
    pub paid: Vec<ZetherAnonTaxPayment>,
    /// `AspListRefused`: the lists of this call, by their place in it, that were dropped (malformed, over the caller's
    /// limit, or of no root of the ASP's window); their evidence is taken as not held
    pub asp_refused: Vec<u32>,
}

/// The posted ASP roots' leaf lists a caller hands a scan (`NAMED_ASP`; ZAP-0056): the SDK fetches none.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAspLists {
    /// the most bytes a list may have (ZAP-0026 "the size limit the wallet sets"), checked before any is parsed
    pub limit: u64,
    /// each list whole, `0x` + hex of its records `u32be(position) ‖ Fr32be(label)`
    pub lists: Vec<String>,
}

/// A received hidden credit (ZAP-0053 (3)): the kind-3 spend's nullifier and the amount recovered from the slots of
/// `poolCredits[nf]` with the Zether account's key.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCredit {
    /// `0x` + 64 hex
    pub nf: String,
    pub amount: ZetherAnonAmount,
    /// the second auditor the payment names; `None`: none
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditorOf>,
}

// CLI-SDK-0002: a log line never holds a taxed payment's amounts or its reference, nor what tells which records are the wallet's
crate::text::name_only!(
    ZetherAnonNote,
    ZetherAnonCredit,
    ZetherAnonTaxCredit,
    ZetherAnonTaxPayment,
    ZetherAnonTaxDetail
);

/// A taxed payment's credit to the UA: its own leg alone (ZPX-0012).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonTaxCredit {
    /// the payment's nullifier, `0x` + 64 hex
    pub nf: String,
    pub receiver: ZetherTaxReceiver,
    /// `unknown` without the Zether account's key
    pub amount: ZetherAnonAmount,
    pub payee: String,
    pub tax_account: String,
    /// the class of the payment's record, which the payer named
    pub tax_class: u8,
    pub pay_id: String,
    /// out of the envelope sealed to this account; `None` without one it can open
    pub reference: Option<InvoiceReference>,
    /// the second auditor the payment names; `None`: none
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditorOf>,
}

/// A taxed payment made from a note of these lines.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonTaxPayment {
    /// the line it was paid from
    pub root: u64,
    pub nf: String,
    /// the net, the tax and the hidden fee together
    pub total: ZetherAnonAmount,
    /// the public fee
    pub fee: String,
    /// `None`: a note found after its spend was read (ZPX-0012); [`super::Confidential::zether_anon_replay`] recovers it
    pub detail: Option<ZetherAnonTaxDetail>,
}

/// What its payer recovers of a taxed payment from the pool's pages and its seed.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonTaxDetail {
    pub nf: String,
    pub payee: String,
    pub tax_account: String,
    pub fee_payee: Option<String>,
    pub tax_class: u8,
    pub pay_id: String,
    /// the parts of the payment's `total` as the payer's own memo states them, so `unverified`: their sum alone is checked
    pub net: ZetherAnonAmount,
    pub tax: ZetherAnonAmount,
    pub hidden_fee: ZetherAnonAmount,
    /// what the envelopes to the payee and to the tax account hold
    pub payee_reference: ZetherAnonTaxReference,
    pub tax_reference: ZetherAnonTaxReference,
    /// the second auditor the payment names; `None`: none
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditorOf>,
}

/// A sent envelope, opened again by its payer.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonTaxReference {
    /// the payment has none
    NoEnvelope,
    /// it does not open again: its recipient's key of that version was not read, or is another
    Unavailable,
    Opened {
        reference: InvoiceReference,
    },
}

/// A scan or a notes read of one pool on a spend handle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonScanRequest {
    /// the open set (a seed's main set or a hidden set of this session)
    pub seed: String,
    /// the UA whose pool notes these are, `0x` + 64 hex
    pub ua: String,
    pub chain: String,
    /// the Zether token, `0x` + 40 hex
    pub token: String,
    /// the wallet's Zether account whose UA is `ua` (ZAP-0053 (1), (3)): its key reads the own hidden deposits' values
    /// and the received hidden credits; none: no own transfer to the sink is matched (no own hidden deposit is found) and
    /// no credit is read
    #[serde(default)]
    pub account: Option<u32>,
    /// the device's discrete-log table and bound for those amounts, as `zether_balance`'s (none: the prover's); a device
    /// with no memory for the table refuses the scan (`InternalFault`): give a smaller one
    #[serde(default)]
    pub table_bits: Option<u32>,
    #[serde(default)]
    pub bound_bits: Option<u32>,
    /// under `NAMED_ASP`: posted roots' lists; those of a window root are kept for the next scans, so each is handed once
    #[serde(default)]
    pub asp: Option<ZetherAnonAspLists>,
}

/// A line as kept: `poolRecover`'s line (each spend with its ordinal in `poolSpends`) and its label's state as
/// last read.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Line {
    line: Value,
    /// the live note's position and its entry's mark (none: the line ended or is not followed)
    entry: Option<(u64, u8)>,
    /// a waiting line: the ordinal of the spend record its nullifier is compared from
    at: Option<u64>,
    label: LabelState,
    /// the pool's `ragequitMode` is `CREATOR` (constant per pool)
    creator: bool,
    /// the label's depositor in the deposit records
    depositor: Option<String>,
}

crate::text::name_only!(Line);

impl Line {
    fn nullifier(&self) -> Option<W> {
        hex_of(fld(&self.line, "nullifier").as_str()?).ok()
    }

    /// The name of the live note's entry, of the line rooted at `root`.
    fn entry_name(&self, root: u64) -> Option<Name> {
        self.entry.map(|(position, mark)| Name::Entry {
            root,
            position,
            mark,
        })
    }
}

/// A received credit as kept, keyed `credit-<nf>` beside the lines; a taxed payment's, received and made.
const CREDIT: &str = "credit-";
const TAX_IN: &str = "taxin-";
const TAX_OUT: &str = "taxout-";

fn nf_name(of: &str, nf: &str) -> Name {
    Name::Record {
        kind: LINE_RECORD,
        key: format!("{of}{nf}"),
    }
}

fn line_name(tier: Tier, root: u64) -> Name {
    Name::Record {
        kind: tier.kind(),
        key: format!("line-{root}"),
    }
}

/// The record of the spends of the line rooted at `root` from the `i`-th [`SPENDS_MAX`] of them on.
fn spends_name(tier: Tier, root: u64, i: usize) -> Name {
    Name::Record {
        kind: tier.kind(),
        key: format!("spends-{root}-{i}"),
    }
}

/// The spends a line holds; none: a line of a handle that follows none.
fn spends(l: &Line) -> &[Value] {
    fld(&l.line, "spends").as_array().map_or(&[], Vec::as_slice)
}

/// What a line's own record holds of its spends, whose records are beside it: their count and the hash of them all, so that
/// `linesDigest` answers for them too.
fn spends_mark(all: &[Value]) -> Result<Value, SdkError> {
    let b = super::pool::json_bytes(&all)?;
    Ok(json!([
        all.len(),
        crate::text::hex(&scaas_ua::keccak256(&b))
    ]))
}

/// The records of the line `l`, sealed: its own, with [`spends_mark`] in its spends' place, and the spends' whose content
/// is not the stored line's, `was`.
fn seal_line<H: Door>(
    h: &H,
    tier: Tier,
    root: u64,
    l: &Line,
    was: Option<&Line>,
) -> Result<Vec<(Name, String)>, SdkError> {
    let (now, was) = (spends(l), was.map_or(&[][..], spends));
    let mut out = vec![];
    for (i, c) in now.chunks(SPENDS_MAX).enumerate() {
        if was.chunks(SPENDS_MAX).nth(i) != Some(c) {
            out.push((spends_name(tier, root, i), seal(h, tier.kind(), &c)?));
        }
    }
    let mut own = l.clone();
    if fld(&l.line, "spends").is_array() {
        super::set(&mut own.line, "spends", spends_mark(now)?)?;
    }
    out.push((line_name(tier, root), seal(h, tier.kind(), &own)?));
    Ok(out)
}

pub(super) fn seal<H: Door, T: serde::Serialize>(
    h: &H,
    kind: u8,
    l: &T,
) -> Result<String, SdkError> {
    seal_record(h, kind, false, l)
}

pub(super) fn open<H: Door, T: serde::de::DeserializeOwned>(
    h: &H,
    kind: u8,
    sealed: &str,
) -> Result<T, SdkError> {
    open_record(h, kind, false, sealed)
}

/// A sealed text that does not open or is no such record: what the store holds is not what was kept.
fn store_fault(e: &SdkError) -> bool {
    matches!(e.code(), "Aead" | "Argument" | "VaultFormat")
}

/// The checkpoint of `on`'s tier in `of`, if it opens and the names kept in clear are those it was kept with; else a
/// discarded one (ZAP-0078: a store fault rereads from position 0).
fn checkpoint<H: Door>(on: &On<'_, H>, of: &Stored<'_>) -> Result<Option<Checkpoint>, SdkError> {
    let Some(sealed) = of.checkpoint(on.tier.name()) else {
        return Ok(None);
    };
    let c: Checkpoint = match open(on.h, CKPT_RECORD, sealed) {
        Ok(c) => c,
        Err(e) if store_fault(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let names = of.digest([].iter(), [].iter())?;
    Ok(Some(c).filter(|c| c.names_digest == names))
}

/// A known amount of a line.
fn value_of(v: &Value) -> Option<u64> {
    v.get("value")?.as_u64()
}

fn amount(v: &Value) -> ZetherAnonAmount {
    let n = |x: &Value| x.as_u64().map(|a| a.to_string()).unwrap_or_default();
    match v {
        Value::String(s) if s == "aboveBound" => ZetherAnonAmount::AboveBound,
        Value::Object(o) if o.contains_key("value") => ZetherAnonAmount::Value {
            amount: n(o.get("value").unwrap_or(&Value::Null)),
        },
        Value::Object(o) if o.contains_key("unverified") => ZetherAnonAmount::Unverified {
            amount: n(o.get("unverified").unwrap_or(&Value::Null)),
        },
        _ => ZetherAnonAmount::Unknown,
    }
}

/// The leaves of a full tree (ZAP-0069): every withdraw reverts, only a ragequit passes.
const CAPACITY: u64 = 1 << 32;

/// A kept line's note under its pool's modes (ZAP-0078's states) in a tree of `leaves` leaves, as `tier` shows it.
/// Whether the line's root is a note received as this account's.
fn received_line(l: &Line) -> bool {
    fld(&l.line, "outcome").get("received").is_some()
        && (!l.creator || *fld(&l.line, "passed") != json!(false))
}

/// The changes of the received notes from the lines `before` a scan to those after it (ZAP-0078's events).
fn changes(
    before: &BTreeMap<u64, Line>,
    after: &State,
) -> Vec<(u64, crate::events::ZetherAnonNoteChange)> {
    use crate::events::ZetherAnonNoteChange as C;
    let known = after.revoked.iter().filter(|r| before.contains_key(r));
    let mut out: Vec<_> = known.map(|r| (*r, C::Revoked)).collect();
    for (root, l) in after.lines.iter().filter(|(_, l)| received_line(l)) {
        let was = before.get(root);
        if was.is_none() {
            out.push((*root, C::Received));
        }
        let live = fld(&l.line, "end").get("live").is_some();
        let excluded = |l: &Line| l.label == LabelState::Excluded;
        if live && excluded(l) && !was.is_some_and(excluded) {
            out.push((*root, C::Excluded));
        }
    }
    out
}

fn note(tier: Tier, l: &Line, leaves: u64) -> ZetherAnonNote {
    use ZetherAnonNoteState as S;
    let creator = l.creator;
    let line = &l.line;
    let received = fld(line, "outcome").get("received").and_then(Value::as_u64);
    // a note of a payment address whose version the list read leaves out is received too, its version unknown
    let paid = received.is_some()
        || (*fld(line, "outcome") == json!("continued") && *fld(line, "k") != json!(0));
    let live = fld(line, "end").get("live").and_then(Value::as_u64);
    let (state, exit) = match (&fld(line, "outcome"), &fld(line, "end")) {
        (Value::String(o), _) if o == "outgoing" => (S::Outgoing, None),
        (Value::String(o), _) if o == "unattributed" => (S::Unattributed, None),
        (Value::String(o), _) if o == "undetermined" => (S::Undetermined, None),
        (_, Value::String(e)) if e == "notFollowed" => (S::NotFollowed, None),
        (_, e) if l.at.is_some() || e.get("waiting").is_some() => (S::Waiting, None),
        _ if creator && paid && *fld(line, "passed") == json!(false) => (S::Unpassed, None),
        _ if matches!(l.label, LabelState::Excluded | LabelState::NoWitness) => {
            // ZAP-0046: a received `LINEAGE` note's ragequit pays the depositor's line
            let locked = paid && !creator;
            let exit = if locked {
                ZetherAnonExit::Cooperative
            } else {
                ZetherAnonExit::Ragequit
            };
            let state = match l.label {
                LabelState::NoWitness => S::NoVerifiedWitness,
                _ if locked => S::LockedForAnotherOwner,
                _ => S::Excluded,
            };
            (state, Some(exit))
        }
        _ if creator && paid => (S::Revocable, None),
        _ => {
            let full = leaves >= CAPACITY;
            let exit = full.then_some(match paid {
                true => ZetherAnonExit::Cooperative,
                false => ZetherAnonExit::Ragequit,
            });
            let state = match tier {
                Tier::Incoming => S::Received,
                _ if full && paid => S::LockedForAnotherOwner,
                Tier::Spend if l.label == LabelState::OlderRoot => S::SpendableOlderRoot,
                Tier::Spend => S::Spendable,
                Tier::Full => S::Watched,
            };
            (state, exit)
        }
    };
    ZetherAnonNote {
        root: fld(line, "root").as_u64().unwrap_or_default(),
        position: live,
        label: fld(line, "label").as_str().unwrap_or_default().to_owned(),
        depositor: l.depositor.clone(),
        value: amount(fld(line, "v")),
        // no balance while it waits: what spends the note, or its change, is not read
        live_value: match state {
            S::Waiting => ZetherAnonAmount::Unknown,
            _ => amount(fld(line, "liveV")),
        },
        state,
        exit,
        kem_version: received,
    }
}

fn hex_of<const N: usize>(s: &str) -> Result<[u8; N], SdkError> {
    crate::text::unhex(s)?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The scope, the chain profile's `chainUid` and the token of a request.
fn scope_of(sdk: &Sdk, r: &ZetherAnonScanRequest) -> Result<(Scope, W, [u8; 20]), SdkError> {
    let (chain_profile, _, _) = crate::op::evm(sdk, &r.chain)?;
    let chain_uid: W = hex_of(&chain_profile.chain_uid)?;
    let token = crate::op::addr20(&r.token.to_ascii_lowercase())?;
    let ua: W = hex_of(&r.ua)?;
    Ok((
        Scope::Pool {
            chain_uid,
            ua,
            token,
        },
        ua,
        token,
    ))
}

/// Whether the key published as `version` under `hash` is one `h` holds (ZAP-0053's same-seed check).
fn holds<H: Door>(h: &H, version: u64, hash: &W) -> Result<bool, SdkError> {
    match h.kem_pk_hash(version) {
        Ok(own) => Ok(own == *hash),
        // a version out of a per-version handle's reach
        Err(scaas_ua::wallet::Error::Argument) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Holds the delivery records of `runs`, every run of a read, to the evidence `ev` of the records tried, before any of them is
/// skipped, and goes on with it to their end (ARCH-POS-0031): a chain, one keccak256 a record, of the evidence before it, its
/// ordinal, its leaf index and its pointed-to bytes' hash. It names no block, so the same records give it whenever and in however
/// many runs they are read. At the first value that differs, no version in `coverage`, listed or not, is covered past the last
/// one that agreed, which may be runs before it: a record another source gave differently then may hold a note its trial missed.
fn verify<'a>(
    ev: &mut BTreeMap<u64, String>,
    coverage: &mut BTreeMap<String, u64>,
    runs: impl Iterator<Item = &'a Pages>,
) -> Result<(), SdkError> {
    let mut runs = runs.peekable();
    let mut at = runs.peek().map_or(0, |p| p.from.delivery);
    let mut e = match at {
        0 => String::new(),
        n => ev.get(&n).cloned().ok_or(SdkError::Internal)?,
    };
    let mut agreed = at;
    for (leaf, code) in runs.flat_map(|p| &p.deliveries) {
        let mut b = e.into_bytes();
        b.extend_from_slice(&at.to_be_bytes());
        b.extend_from_slice(&leaf.to_be_bytes());
        b.extend_from_slice(&scaas_ua::keccak256(code));
        e = crate::text::hex(&scaas_ua::keccak256(&b));
        at += 1;
        match ev.get(&at) {
            Some(was) if *was != e => {
                ev.retain(|n, _| *n <= agreed);
                coverage.values_mut().for_each(|n| *n = agreed.min(*n));
            }
            Some(_) => agreed = at,
            None => {}
        }
    }
    if at > 0 {
        ev.insert(at, e);
    }
    Ok(())
}

/// Every record of `of` kept under the prefix `at` ([`CREDIT`], [`TAX_IN`], [`TAX_OUT`]), by its nullifier.
async fn credits<H: Door, T: serde::de::DeserializeOwned>(
    of: &Stored<'_>,
    h: &H,
    at: &str,
) -> Result<BTreeMap<String, T>, SdkError> {
    let mut out = BTreeMap::new();
    for n in of.names()? {
        let Name::Record {
            kind: LINE_RECORD,
            key,
        } = &n
        else {
            continue;
        };
        if let Some(nf) = key.strip_prefix(at) {
            if let Some(sealed) = of.get(&n).await? {
                out.insert(nf.to_owned(), open(h, LINE_RECORD, &sealed)?);
            }
        }
    }
    Ok(out)
}

/// Whether the line's spend `s` is a taxed payment, with a second auditor or without.
fn taxed_kind(s: &Value) -> bool {
    let kind = fld(s, "kind").as_u64().and_then(|k| u8::try_from(k).ok());
    kind.is_some_and(|k| is_taxed(&be(k.into())))
}

/// The taxed payments of `lines`, each with what is kept of it in `made`.
fn payments(
    lines: &BTreeMap<u64, Line>,
    made: &BTreeMap<String, ZetherAnonTaxDetail>,
) -> Vec<ZetherAnonTaxPayment> {
    let mut out = vec![];
    for (root, l) in lines {
        for s in spends(l).iter().filter(|s| taxed_kind(s)) {
            let nf = fld(s, "nf").as_str().unwrap_or_default().to_owned();
            out.push(ZetherAnonTaxPayment {
                root: *root,
                detail: made.get(&nf).cloned(),
                nf,
                total: amount(fld(s, "w")),
                fee: fld(s, "fee").as_u64().unwrap_or_default().to_string(),
            });
        }
    }
    out
}

fn text_of(v: &Value, k: &str) -> Result<String, SdkError> {
    let t = fld(v, k).as_str().ok_or(SdkError::Internal)?;
    Ok(t.to_owned())
}

fn class_of(v: &Value) -> Result<u8, SdkError> {
    let c = fld(v, "taxClass").as_u64();
    c.and_then(|c| u8::try_from(c).ok())
        .ok_or(SdkError::Internal)
}

fn reference_of(v: &Value) -> Result<InvoiceReference, SdkError> {
    Ok(InvoiceReference {
        salt: text_of(v, "salt")?,
        pay_no: text_of(v, "payNo")?,
    })
}

/// The second auditor of one of `poolRecover`'s credits or payments.
fn second_of(v: &Value) -> Result<Option<ZetherSecondAuditorOf>, SdkError> {
    let s = fld(v, "secondAuditor");
    if s.is_null() {
        return Ok(None);
    }
    Ok(Some(ZetherSecondAuditorOf {
        ua: text_of(s, "ua")?,
        state_copy: fld(s, "stateCopy").as_bool().ok_or(SdkError::Internal)?,
        pay_id: text_of(s, "payId")?,
    }))
}

/// `poolRecover`'s `paid` as shown.
fn detail(v: &Value) -> Result<ZetherAnonTaxDetail, SdkError> {
    let sent = |i: usize| {
        let r = fld(v, "references").get(i).ok_or(SdkError::Internal)?;
        Ok::<_, SdkError>(match r.as_str() {
            Some("none") => ZetherAnonTaxReference::NoEnvelope,
            Some(_) => ZetherAnonTaxReference::Unavailable,
            None => ZetherAnonTaxReference::Opened {
                reference: reference_of(r)?,
            },
        })
    };
    let part = |i: usize| amount(fld(v, "split").get(i).unwrap_or(&Value::Null));
    Ok(ZetherAnonTaxDetail {
        nf: text_of(v, "nf")?,
        payee: text_of(v, "payee")?,
        tax_account: text_of(v, "taxAccount")?,
        fee_payee: fld(v, "feePayee").as_str().map(str::to_owned),
        tax_class: class_of(v)?,
        pay_id: text_of(v, "payId")?,
        net: part(0),
        tax: part(1),
        hidden_fee: part(2),
        payee_reference: sent(0)?,
        tax_reference: sent(1)?,
        second_auditor: second_of(v)?,
    })
}

/// `poolRecover`'s `taxed` as shown.
fn leg(v: &Value) -> Result<ZetherAnonTaxCredit, SdkError> {
    let reference = fld(v, "reference");
    Ok(ZetherAnonTaxCredit {
        nf: text_of(v, "nf")?,
        receiver: match fld(v, "leg").as_u64() {
            Some(0) => ZetherTaxReceiver::Payee,
            Some(1) => ZetherTaxReceiver::TaxAccount,
            Some(2) => ZetherTaxReceiver::FeePayee,
            _ => return Err(SdkError::Internal),
        },
        amount: amount(fld(v, "amount")),
        payee: text_of(v, "payee")?,
        tax_account: text_of(v, "taxAccount")?,
        tax_class: class_of(v)?,
        pay_id: text_of(v, "payId")?,
        reference: match reference.is_null() {
            true => None,
            false => Some(reference_of(reference)?),
        },
        second_auditor: second_of(v)?,
    })
}

/// The leaf an opening's text names.
fn opening_leaf(o: &Value) -> Option<u64> {
    let s = fld(o, "leafIndex").as_str()?;
    hex_of::<8>(s).ok().map(u64::from_be_bytes)
}

pub(super) fn words_json<'a>(w: impl IntoIterator<Item = &'a (W, W)>) -> Value {
    let x = crate::text::hex;
    w.into_iter()
        .map(|(s, v)| json!({"slot": x(s), "word": x(v)}))
        .collect()
}

/// A words request's location (zether-prover `state`) for the reader `ua` of the pages `p`, with the device's `(tableBits,
/// boundBits)`.
pub(super) fn location(
    chain_id: u64,
    chain_uid: &W,
    token: &[u8; 20],
    ua: &W,
    p: &Pages,
    (table, bound): (Option<u32>, Option<u32>),
) -> Result<Value, SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    let mut v = json!({"family": "evm", "chainId": chain_id, "chainUid": x(chain_uid), "token": x(token),
        "block": p.block, "psid": x(&p.psid), "ua": x(ua)});
    for (k, b) in [("tableBits", table), ("boundBits", bound)] {
        if let Some(b) = b {
            super::set(&mut v, k, json!(b))?;
        }
    }
    Ok(v)
}

/// A hidden deposit's transfer in the words request `v`, on a token whose modes word is `modes`.
pub(super) fn transfer_words(v: &mut Value, t: &TransferWords, modes: &W) -> Result<(), SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    for (k, f) in [
        ("entryWords", words_json(&t.entry)),
        ("entryPtr", json!(x(&t.ptr))),
        ("modes", json!(x(modes))),
        ("entryAuditorMeta", json!(x(&t.auditor_meta))),
        ("entryAuditorUA", json!(x(&t.auditor_ua))),
        ("auditorKeyWords", words_json(&t.key)),
    ] {
        super::set(v, k, f)?;
    }
    if let Some((code, memo)) = &t.blob {
        let blob = json!({"address": x(&t.ptr[12..]), "code": x(code)});
        super::set(v, "blob", blob)?;
        super::set(v, "memoWords", words_json(memo))?;
    }
    super::zether_tax_sent::set_second(v, &t.second)
}

/// A spend's credit in the words request `v`.
pub(super) fn credit_words(v: &mut Value, c: &CreditWords) -> Result<(), SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    let words = std::iter::once(&c.head).chain(&c.record);
    super::set(v, "creditWords", words_json(words))?;
    if let Some(code) = &c.blob {
        let blob = json!({"address": x(&c.head.1[12..]), "code": x(code)});
        super::set(v, "blob", blob)?;
    }
    Ok(())
}

/// The records of the taxed payment `s` in the words request `v` (`poolTaxed`, `poolTaxedCopies`).
pub(super) fn taxed_words(v: &mut Value, s: &SpendRow, t: &TaxedWords) -> Result<(), SdkError> {
    super::set(v, "nf", json!(crate::text::hex(&s.nf)))?;
    s.set_second(v)?;
    taxed_records(v, t)
}

/// A taxed payment's records in `v`.
pub(super) fn taxed_records(v: &mut Value, t: &TaxedWords) -> Result<(), SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    let blob = |w: &[u8], code: &[u8]| json!({"address": x(w), "code": x(code)});
    super::set(v, "creditWords", words_json([&t.credit]))?;
    super::set(v, "blob", blob(&t.credit.1[12..], &t.record))?;
    super::set(v, "taxWords", words_json(&t.tax))?;
    if let Some(code) = &t.envelopes {
        super::set(v, "envelopeBlob", blob(&t.tax[0].1[10..30], code))?;
    }
    Ok(())
}

/// Credits' words requests, each with its spend's position in the pages.
type Credits = Vec<(usize, Value)>;

/// The taxed payments of the pages with a leg of `ua`'s, as [`Credits`], by the payment KEM version of the envelope sealed to it
/// (none: without one). Of the same words as a hidden credit's: `ua`'s own key alone reads the amount.
fn taxed_to(
    ua: &W,
    p: &Pages,
    location: impl Fn() -> Result<Value, SdkError>,
) -> Result<BTreeMap<Option<u64>, Credits>, SdkError> {
    let mut out = BTreeMap::<_, Credits>::new();
    for (i, s) in p.spends.iter().enumerate() {
        let Some(t) = &s.taxed else {
            continue;
        };
        if !t.tax.iter().skip(1).take(3).any(|(_, w)| w == ua) {
            continue;
        }
        let version = t.sealed().into_iter().flatten().find(|(to, _)| to == ua);
        let mut v = location()?;
        taxed_words(&mut v, s, t)?;
        out.entry(version.map(|(_, v)| v)).or_default().push((i, v));
    }
    Ok(out)
}

/// The words request of the payer's own taxed payment `s`, with the public key it names as its reader. The payer is no party of the
/// record, and may have no Zether account: the reader is the payee, whose leg the line's walk gives to nobody.
fn paid_words(
    s: &SpendRow,
    location: impl Fn(&W) -> Result<Value, SdkError>,
) -> Result<Option<(String, Value)>, SdkError> {
    let Some(t) = &s.taxed else {
        return Ok(None);
    };
    let mut v = location(&t.tax[1].1)?;
    taxed_words(&mut v, s, t)?;
    for (k, key) in ["kemPkPayee", "kemPkTax"].iter().zip(&t.kems) {
        if let Some(key) = key {
            super::set(&mut v, k, json!(crate::text::hex(key)))?;
        }
    }
    let y = t.record.get(1..1 + Y_LEN);
    Ok(Some((crate::text::hex(y.ok_or(SdkError::Internal)?), v)))
}

/// The words requests (zether-prover `state`) of `ua`'s own transfers to the sink, one per own hidden deposit of the
/// pages with its leaf index (ZAP-0053 (1)), and of the credits whose public receiver key is `y`, with their spend's
/// position in the pages (ZAP-0053 (3)). A deposit record naming `ua` under a label that is not its `sendCounter`'s (ZAP-0010)
/// is the node's fault.
fn account_words(
    r: &ZetherAnonScanRequest,
    chain_id: u64,
    chain_uid: &W,
    token: &[u8; 20],
    ua: &W,
    y: &[u8],
    p: &Pages,
) -> Result<(Vec<(u64, Value)>, Credits), SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    let bits = (r.table_bits, r.bound_bits);
    let location = || location(chain_id, chain_uid, token, ua, p, bits);
    let mut transfers = vec![];
    // the deposits read again behind the cursor (another `assocEpoch`) have their lines
    let own = p
        .deposits
        .iter()
        .filter(|d| d.source == HIDDEN && d.depositor == *ua && d.leaf_index >= p.from.tree.next);
    for d in own {
        let Some(t) = d.transfer.as_ref() else {
            continue;
        };
        let n = field(&d.word, "deposits[V].sendCounter")?;
        let hidden = DepositSource::Hidden;
        if zether_prover::pool::label(chain_uid, token, ua, hidden, n) != d.label {
            return Err(node_fault());
        }
        let mut v = location()?;
        super::set(&mut v, "fromUA", json!(x(ua)))?;
        super::set(&mut v, "sendCounter", json!(n))?;
        transfer_words(&mut v, t, &p.zether_modes)?;
        transfers.push((d.leaf_index, v));
    }
    let mut credits = vec![];
    for (i, s) in p.spends.iter().enumerate() {
        let Some(c) = s.credit.as_ref().filter(|c| c.leads_with(y)) else {
            continue;
        };
        let mut v = location()?;
        super::set(&mut v, "nf", json!(x(&s.nf)))?;
        credit_words(&mut v, c)?;
        if let Some(w) = &c.pay_id {
            super::set(&mut v, "payIdWords", words_json([w]))?;
        }
        s.set_second(&mut v)?;
        credits.push((i, v));
    }
    Ok((transfers, credits))
}

/// `ua`'s own public deposits among the new pages: each nonce with its deposit's leaf index, rising (its label is the
/// nonce's, ZAP-0024). A record naming `ua` under a label of no nonce below `poolNonce(ua)` is the node's fault, and so is
/// (by the reader) a `poolNonce` above the pool's deposit count.
fn public_nonces(
    chain_uid: &W,
    token: &[u8; 20],
    ua: &W,
    p: &Pages,
) -> Result<Vec<(u64, u64)>, SdkError> {
    let mut own: BTreeMap<W, u64> = p
        .deposits
        .iter()
        .filter(|d| d.source == PUBLIC && d.depositor == *ua && d.leaf_index >= p.from.tree.next)
        .map(|d| (d.label, d.leaf_index))
        .collect();
    let mut out = vec![];
    // ponytail: a search from 0 (one keccak each) up to the UA's own count; the nonce of its first new deposit is that count
    // less its new ones, if a UA of millions of public deposits needs it
    for n in 0..p.pool_nonce.unwrap_or(0) {
        if own.is_empty() {
            break;
        }
        let label = zether_prover::pool::label(chain_uid, token, ua, DepositSource::Public, n);
        out.extend(own.remove(&label).map(|leaf| (n, leaf)));
    }
    if !own.is_empty() {
        return Err(node_fault());
    }
    Ok(out)
}

fn is_head(n: &Name) -> bool {
    matches!(n, Name::Entry { mark, .. } if matches!(*mark, POOL_MARK_HEAD | POOL_MARK_HEAD_UNKNOWN))
}

/// The mark beside the entry `n` (ZAP-0078 "marked unused").
fn unused(n: &Name) -> Option<Name> {
    match n {
        Name::Entry {
            root,
            position,
            mark,
        } => Some(Name::Unused {
            root: *root,
            position: *position,
            mark: *mark,
        }),
        _ => None,
    }
}

/// The scope's lines and items as one scan holds them.
struct State {
    tier: Tier,
    lines: BTreeMap<u64, Line>,
    /// the texts loaded or written, by name
    texts: BTreeMap<Name, String>,
    written: BTreeSet<Name>,
    gone: BTreeSet<Name>,
    /// each live nullifier not yet compared up to the read's spend count: its line, and the ordinal it is compared from
    open: BTreeMap<W, (u64, u64)>,
    /// the received lines a ragequit ended in this scan
    revoked: Vec<u64>,
    /// the highest `k` a received note used, per version ([`Checkpoint::used`])
    used: BTreeMap<u64, u32>,
}

impl State {
    fn new(tier: Tier) -> State {
        State {
            tier,
            lines: BTreeMap::new(),
            texts: BTreeMap::new(),
            written: BTreeSet::new(),
            gone: BTreeSet::new(),
            open: BTreeMap::new(),
            revoked: vec![],
            used: BTreeMap::new(),
        }
    }

    /// The lines `all` names, with their records' and entries' texts. `None`: a record or an entry is missing or does not
    /// open, a store fault.
    async fn load<H: Door>(
        on: &On<'_, H>,
        of: &Stored<'_>,
        all: &BTreeSet<Name>,
    ) -> Result<Option<State>, SdkError> {
        let kind = on.tier.kind();
        let mut out = State::new(on.tier);
        for n in all {
            let root = match n {
                Name::Record { kind: k, key } if *k == kind => {
                    key.strip_prefix("line-").and_then(|r| r.parse().ok())
                }
                _ => None,
            };
            let Some(root) = root else {
                continue;
            };
            let Some(sealed) = of.get(n).await? else {
                return Ok(None);
            };
            let mut l: Line = match open(on.h, kind, &sealed) {
                Ok(l) => l,
                Err(e) if store_fault(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            out.texts.insert(n.clone(), sealed);
            let mark = fld(&l.line, "spends").clone();
            if let Some(count) = mark.get(0).and_then(Value::as_u64) {
                let mut all: Vec<Value> = vec![];
                while (all.len() as u64) < count {
                    let n = spends_name(on.tier, root, all.len() / SPENDS_MAX);
                    let Some(sealed) = of.get(&n).await? else {
                        return Ok(None);
                    };
                    let more: Vec<Value> = match open(on.h, kind, &sealed) {
                        Ok(more) => more,
                        Err(e) if store_fault(&e) => return Ok(None),
                        Err(e) => return Err(e),
                    };
                    let left = count - all.len() as u64;
                    if more.len() as u64 != left.min(SPENDS_MAX as u64) {
                        return Ok(None);
                    }
                    all.extend(more);
                    out.texts.insert(n, sealed);
                }
                if spends_mark(&all)? != mark {
                    return Ok(None);
                }
                super::set(&mut l.line, "spends", json!(all))?;
            }
            if let Some(e) = l.entry_name(root) {
                let Some(t) = of.get(&e).await? else {
                    return Ok(None);
                };
                out.texts.insert(e, t);
            }
            out.lines.insert(root, l);
        }
        Ok(Some(out))
    }

    /// ZAP-0078's `linesDigest` of the live and waiting lines as held.
    fn digest(&self) -> Result<String, SdkError> {
        let text = |n: &Name| {
            self.texts
                .get(n)
                .map(String::as_str)
                .ok_or(SdkError::Internal)
        };
        let pairs = self
            .lines
            .iter()
            .filter_map(|(root, l)| Some((line_name(self.tier, *root), l.entry_name(*root)?)))
            .map(|(r, e)| Ok((text(&r)?, text(&e)?)))
            .collect::<Result<Vec<_>, SdkError>>()?;
        Ok(lines_digest(pairs.into_iter()))
    }

    fn write(&mut self, n: Name, text: String) {
        if self.texts.get(&n) != Some(&text) || self.gone.contains(&n) {
            self.gone.remove(&n);
            self.written.insert(n.clone());
            self.texts.insert(n, text);
        }
    }

    fn remove(&mut self, n: Name) {
        self.written.remove(&n);
        self.texts.remove(&n);
        self.gone.insert(n);
    }

    /// The line at `root` is compared from the record `floor` on by `nf`.
    fn watch(&mut self, root: u64, nf: W, floor: u64) {
        self.open.retain(|_, (r, _)| *r != root);
        self.open.insert(nf, (root, floor));
    }

    /// The live note's entry of the line at `root` is now `to`: the head it replaces is dropped, a root entry stays.
    fn move_to(&mut self, root: u64, to: Option<(u64, u8, String)>) {
        let was = self.lines.get(&root).and_then(|l| l.entry_name(root));
        if let Some(l) = self.lines.get_mut(&root) {
            l.entry = to.as_ref().map(|(p, m, _)| (*p, *m));
        }
        let now = self.lines.get(&root).and_then(|l| l.entry_name(root));
        if let Some(w) = was.filter(|w| is_head(w) && Some(w) != now.as_ref()) {
            self.remove(w);
        }
        if let (Some(n), Some((_, _, t))) = (now, to) {
            self.write(n, t);
        }
    }

    /// The line at `root` waits at the spend record `ordinal`, its entry as it was: a later scan compares it from there, in the
    /// kept pages, and asks for nothing on its account.
    fn waits(&mut self, root: u64, ordinal: u64) {
        if let Some(l) = self.lines.get_mut(&root) {
            l.at = Some(ordinal);
        }
    }

    fn end_line(&mut self, root: u64) {
        self.move_to(root, None);
        self.open.retain(|_, (r, _)| *r != root);
        if let Some(l) = self.lines.remove(&root) {
            self.remove(line_name(self.tier, root));
            for i in 0..spends(&l).len().div_ceil(SPENDS_MAX) {
                self.remove(spends_name(self.tier, root, i));
            }
        }
    }

    /// The root entry `n` is proven stale (ZAP-0078): below the read's leaf count, its position holds another leaf. A
    /// reopenable entry is dropped (its delivery record gives it again), an imported one is kept and marked unused.
    fn stale(&mut self, n: &Name) {
        if let Some(at) = position(n) {
            self.end_line(at);
        }
        if matches!(n, Name::Entry { mark, .. } if *mark == POOL_MARK_REOPENABLE) {
            self.remove(n.clone());
        } else if let Some(u) = unused(n) {
            self.write(u, "unused".into());
        }
    }

    /// The lines a page run found at their roots, each compared from `floor` on, and the box's entries there.
    fn found(
        &mut self,
        lines: BTreeMap<u64, Value>,
        kept: BTreeMap<Name, String>,
        floor: u64,
        p: &Pages,
    ) -> Result<(), SdkError> {
        for (root, line) in lines {
            self.end_line(root);
            let of = |v: &Value| v.as_u64();
            let k = of(fld(&line, "k")).and_then(|k| u32::try_from(k).ok());
            if let (Some(v), Some(k)) = (fld(&line, "outcome").get("received").and_then(of), k) {
                let top = self.used.entry(v).or_default();
                *top = k.max(*top);
            }
            let l = Line {
                line,
                entry: None,
                at: None,
                label: LabelState::Open,
                creator: p.creator,
                depositor: None,
            };
            let nf = l.nullifier();
            self.lines.insert(root, l);
            match kept.iter().find(|(n, _)| position(n) == Some(root)) {
                Some((Name::Entry { mark, .. }, t)) => {
                    self.move_to(root, Some((root, *mark, t.clone())));
                    if let Some(nf) = nf {
                        self.watch(root, nf, floor);
                    }
                }
                None if nf.is_none() => {}
                _ => return Err(SdkError::Internal),
            }
        }
        for (n, t) in kept {
            self.write(n, t);
        }
        Ok(())
    }

    /// The opening `resend` taken against the read's leaves (`leaf_page`: the page of a position), its line compared from
    /// ordinal 0 below the starting checkpoint `(first, passed)`, else from that checkpoint's spend count; a note a scan
    /// or an import already found stays as it is (ZAP-0056 "merge by `(pool, leafIndex)`"). Its root position; `None`:
    /// refused, nothing changed.
    fn import<H: Door>(
        &mut self,
        h: &H,
        resend: &Value,
        p: &Pages,
        kept: &Kept,
        passed: u64,
        marked: impl Fn(&Name) -> bool,
    ) -> Result<Option<u64>, SdkError> {
        let Some((at, page)) =
            opening_leaf(resend).and_then(|at| Some((at, leaf_page(kept, p, at)?)))
        else {
            return Ok(None);
        };
        let first = p.from.tree.next;
        let entry = self
            .texts
            .iter()
            .find(|(n, _)| {
                matches!(n, Name::Entry { mark, .. } if matches!(*mark, POOL_MARK_REOPENABLE | POOL_MARK_IMPORTED))
                    && position(n) == Some(at)
            })
            .map(|(n, t)| (n.clone(), t.clone()));
        let held = entry.as_ref().map(|(_, t)| t.as_str());
        let Some(got) = import(h, resend, p.creator, p.next_index, page, held)? else {
            return Ok(None);
        };
        if let Some((n, _)) = entry.filter(|_| got.stale) {
            self.stale(&n);
        }
        // a line followed there is the note's own
        let followed = |l: &Line| l.entry.is_some() || !spends(l).is_empty();
        if self.lines.get(&at).is_some_and(followed) {
            return Ok(Some(at));
        }
        if let Some(t) = got.entry {
            let n = Name::Entry {
                root: at,
                position: at,
                mark: POOL_MARK_IMPORTED,
            };
            // ponytail: an imported entry marked unused, before this scan or by it, keeps its place (ZAP-0078: never
            // deleted), so another opening of its position is refused until a reread from 0 finds the first one's leaf; a
            // second name if that ever happens
            if marked(&n) || unused(&n).is_some_and(|u| self.written.contains(&u)) {
                return Ok(None);
            }
            let floor = if at < first { 0 } else { passed };
            self.found([(at, got.line)].into(), [(n, t)].into(), floor, p)?;
        }
        Ok(Some(at))
    }

    /// The line at `root` as `ua-rs` returned it on the spend record `ordinal`, which matched the nullifier `nf`.
    fn moved(&mut self, root: u64, nf: &W, ordinal: u64, m: Moved) -> Result<(), SdkError> {
        if fld(&m.line, "end") == "ragequit" {
            // no live note is left: nothing of the line is shown, and its delivery record gives the entry again
            // ponytail: an imported root entry stays (never deleted), so each later scan finds the line and ends it anew
            if self.lines.get(&root).is_some_and(received_line) {
                self.revoked.push(root);
            }
            self.end_line(root);
            self.remove(Name::Entry {
                root,
                position: root,
                mark: POOL_MARK_REOPENABLE,
            });
            return Ok(());
        }
        self.move_to(root, m.entry);
        let l = self.lines.get_mut(&root).ok_or(SdkError::Internal)?;
        let mut more = fld(&m.line, "spends")
            .as_array()
            .cloned()
            .unwrap_or_default();
        for s in &mut more {
            super::set(s, "ordinal", json!(ordinal))?;
        }
        if let Some(s) = l.line.get_mut("spends").and_then(Value::as_array_mut) {
            s.extend(more);
        }
        for k in ["end", "liveV", "nullifier"] {
            super::set(&mut l.line, k, fld(&m.line, k).clone())?;
        }
        // a deposit of undetermined owner whose own nullifier is spent is this wallet's (ZAP-0053, D-5)
        if fld(&l.line, "outcome") == "undetermined" {
            super::set(&mut l.line, "outcome", fld(&m.line, "outcome").clone())?;
        }
        let now = l.nullifier();
        // the same nullifier: returned waiting or as it was, not compared again in this scan
        l.at = (now.as_ref() == Some(nf)).then_some(ordinal);
        if let Some(now) = now.filter(|n| n != nf) {
            self.watch(root, now, ordinal + 1);
        }
        Ok(())
    }
}

/// The scan of `r` with every payment KEM version its UA's registry lists and this handle's seed holds (ZAP-0056, ZAP-0078's
/// Change of 2026-12-22): the final pages from the checkpoint, the new roots found page by page, each line's nullifier compared with every spend
/// record from its floor and the line continued on a match, all committed with the next checkpoint; the notes as of
/// that block.
pub(crate) async fn scan(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<ZetherAnonNotes, SdkError> {
    let (set, h, key) = own(sdk, r)?;
    scan_on(sdk, r, &spending(sdk, r, &set, &h, key)?).await
}

/// ZAP-0077's `zether_anon_import_opening` on the spend handle: [`import_on`].
pub(crate) async fn import_opening(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    opening: &str,
) -> Result<ZetherAnonNote, SdkError> {
    let (set, h, key) = own(sdk, r)?;
    import_on(sdk, r, &spending(sdk, r, &set, &h, key)?, opening).await
}

/// Keeps the payment `paid` of a build of the deposit `label` for its resend, beside those of the label's other builds.
pub(super) async fn keep_paid(
    h: &ZetherPoolSpend,
    shelf: &Shelf<'_>,
    label: &str,
    paid: Paid,
) -> Result<(), SdkError> {
    let name = paid_name(label.trim_start_matches("0x"));
    replace(shelf, &name, |was| {
        let mut all: Vec<Paid> = match was {
            Some(s) => open(h, PAID_RECORD, s)?,
            None => vec![],
        };
        if !all.contains(&paid) {
            all.push(paid.clone());
        }
        Ok((seal(h, PAID_RECORD, &all)?, ()))
    })
    .await
}

/// ZAP-0077's `zether_anon_resend_opening` on the spend handle: the payment at the leaf `at`, by the requests kept with it
/// (its label's or its leaf's, as the last scan has them) and never one read again, its opening rebuilt and matched to the
/// canonical leaf in a scan's read; the resend's text.
/// `Argument`: no payment kept there, or one whose opening is not that leaf's (an attempt that did not land).
pub(crate) async fn resend_opening(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    at: u64,
) -> Result<String, SdkError> {
    let (set, h, key) = own(sdk, r)?;
    let on = spending(sdk, r, &set, &h, key)?;
    let of = notes_on(sdk, r, &on).await?.notes;
    let label = of.iter().find(|n| n.root == at).map(|n| n.label.as_str());
    let mut paid: Vec<Paid> = vec![];
    // a change paid in the pool is kept under its leaf: its position is the chain's to say
    let leaf = {
        let items = stored(&on.at).await?;
        // none before the first scan: a payment kept by its position is found without it
        let pages = match checkpoint(&on, &items)? {
            Some(c) => kept_pages(&items, &items.names()?, [c.next, c.spend, c.deposit]).await?,
            None => None,
        };
        let i = usize::try_from(at).map_err(|_| SdkError::Argument)?;
        pages.and_then(|p| p.leaves.get(i).map(|w| crate::text::hex(w)))
    };
    let position = at.to_string();
    for key in [Some(position.as_str()), label, leaf.as_deref()]
        .into_iter()
        .flatten()
    {
        let name = paid_name(key.trim_start_matches("0x"));
        if let Some(sealed) = get(&on.at, &name).await? {
            paid.extend(open::<_, Vec<Paid>>(&h, PAID_RECORD, &sealed)?);
        }
    }
    if paid.is_empty() {
        return Err(SdkError::Argument);
    }
    let ask = Ask::Resend { at, paid: &paid };
    match read(sdk, r, &on, Some(ask)).await?.1 {
        Got::Resent(v) => Ok(v.to_string()),
        _ => Err(SdkError::Internal),
    }
}

crate::text::variant_only!(ZetherAnonNoteRef {
    Root { .. },
    Label { .. },
});

/// Which live note a call means, or a note an event tells of.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonNoteRef {
    /// [`ZetherAnonNote::root`]
    Root { root: u64 },
    /// the only live note of a label, `0x` + 64 hex
    Label { label: String },
}

/// The pool as a scan just left it in the store: what a call that proves or signs over it takes, with nothing asked of a
/// node from here on (ZAP-0056 "Building an entry reads nothing keyed").
pub(super) struct Now {
    /// the scan's checkpoint's cursor, for the head's read
    pub cursor: Cursor,
    /// under `NAMED_ASP`: the lists held, by root
    pub asp: BTreeMap<W, AspList>,
    pub kept: Kept,
    /// the roots at the head, for a proof ([`scanned_with_head`])
    pub head: Option<HeadRoots>,
    st: State,
    paid: BTreeMap<u64, Vec<Paid>>,
}

/// A live note for a proof: its position, its label and the forms `ua-rs` may open it from (one of them is the leaf's),
/// each with the value it gives.
pub(super) struct Live {
    pub position: u64,
    pub label: W,
    /// secret-derived until it is spent: in no log, event or request
    pub nf: Option<W>,
    pub openings: Vec<(Value, u64)>,
}

/// [`scan`], then the store's own state after it. `VaultFormat`: the store was changed meanwhile by another scan of it.
pub(super) async fn scanned(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<(ZetherPoolSpend, Now), SdkError> {
    scanned_for(sdk, r, None).await
}

/// [`scanned`] with the roots at the head, asked for before the scan matched anything: a proof's reads end here.
pub(super) async fn scanned_with_head(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<(ZetherPoolSpend, Now), SdkError> {
    scanned_for(sdk, r, Some(Ask::Head)).await
}

async fn scanned_for(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    ask: Option<Ask<'_>>,
) -> Result<(ZetherPoolSpend, Now), SdkError> {
    let (set, h, key) = own(sdk, r)?;
    let now = {
        let on = spending(sdk, r, &set, &h, key)?;
        let head = match read(sdk, r, &on, ask).await?.1 {
            Got::Head(roots) => Some(*roots),
            _ => None,
        };
        let of = stored(&on.at).await?;
        let c = checkpoint(&on, &of)?.ok_or(SdkError::VaultFormat)?;
        let all: BTreeSet<Name> = of.names()?.into_iter().collect();
        let st = State::load(&on, &of, &all).await?;
        let st = st.ok_or(SdkError::VaultFormat)?;
        if st.digest()? != c.lines_digest {
            return Err(SdkError::VaultFormat);
        }
        let names: Vec<Name> = all.into_iter().collect();
        let kept = kept_pages(&of, &names, [c.next, c.spend, c.deposit]).await?;
        let mut asp = BTreeMap::new();
        for n in &names {
            if let Some(l) = kept_asp(&of, n).await? {
                asp.insert(l.root, l);
            }
        }
        let mut paid = BTreeMap::new();
        for (root, l) in st.lines.iter().filter(|(_, l)| l.creator) {
            let label = fld(&l.line, "label").as_str().unwrap_or_default();
            let name = paid_name(label.trim_start_matches("0x"));
            if let Some(sealed) = of.get(&name).await? {
                paid.insert(*root, open::<_, Vec<Paid>>(&h, PAID_RECORD, &sealed)?);
            }
        }
        Now {
            cursor: c.mark()?.cursor,
            asp,
            kept: kept.ok_or(SdkError::VaultFormat)?,
            head,
            st,
            paid,
        }
    };
    Ok((h, now))
}

impl Now {
    /// The live note `at` names: its position the line's own, never the deposit record's. `Argument`: none, one this
    /// handle has no opening of, or a label with several.
    pub(crate) fn live(&self, at: &ZetherAnonNoteRef) -> Result<Live, SdkError> {
        let named: Option<W> = match at {
            ZetherAnonNoteRef::Root { .. } => None,
            ZetherAnonNoteRef::Label { label } => Some(hex_of(&label.to_ascii_lowercase())?),
        };
        let mut found = None;
        for (root, l) in &self.st.lines {
            let Some(label) = fld(&l.line, "label").as_str() else {
                continue;
            };
            let label: W = hex_of(label)?;
            let asked = match (at, named) {
                (ZetherAnonNoteRef::Root { root: r }, _) => r == root,
                (_, named) => named == Some(label),
            };
            let live = asked.then(|| self.openings(*root, l, label)).flatten();
            if live.is_some() && found.is_some() {
                return Err(SdkError::Argument);
            }
            found = live.or(found);
        }
        found.ok_or(SdkError::Argument)
    }

    fn openings(&self, root: u64, l: &Line, label: W) -> Option<Live> {
        let (position, openings) = match l.entry {
            Some((position, mark)) if l.at.is_none() => {
                let entry = self.st.texts.get(&l.entry_name(root)?)?;
                // a change is the wallet's own address, a root note the version's it was received under
                let received = fld(&l.line, "outcome").get("received");
                let version = received
                    .and_then(Value::as_u64)
                    .filter(|_| mark != POOL_MARK_HEAD);
                let v = json!({"kept": {"version": version.unwrap_or(0), "entry": entry}});
                (position, vec![(v, value_of(fld(&l.line, "liveV"))?)])
            }
            // a `CREATOR` note this wallet deposited for another owner
            None if *fld(&l.line, "outcome") == json!("outgoing") => {
                let of = self.paid.get(&root)?.iter().filter_map(|p| {
                    let mut d = p.from.get("deposit")?.clone();
                    let v = d.get("v")?.as_u64()?;
                    let o = d.as_object_mut()?;
                    o.insert("label".into(), json!(crate::text::hex(&label)));
                    o.insert("creatorMemo".into(), json!(p.creator_memo.as_ref()?));
                    Some((json!({"created": d}), v))
                });
                (root, of.collect())
            }
            _ => return None,
        };
        Some(Live {
            position,
            label,
            nf: l.nullifier(),
            openings,
        })
    }

    /// The depositor a label's record names (the scanned pages'); `None`: no deposit has the label.
    pub(crate) fn depositor(&self, label: &W) -> Option<W> {
        let d = self.kept.deposits.iter().find(|d| d[0] == *label)?;
        Some(d[1])
    }

    /// The source and the nonce that make `label` for its depositor (ZAP-0024): a hidden deposit's `sendCounter`, which its
    /// record keeps; a public one's place among its depositor's own, since each took the next `poolNonce`. `None`: no
    /// such label, or a record that did not make it.
    pub(crate) fn label_source(
        &self,
        chain_uid: &W,
        token: &[u8; 20],
        label: &W,
    ) -> Option<(u8, u64)> {
        let deposits = &self.kept.deposits;
        let at = deposits.iter().position(|d| d[0] == *label)?;
        let [_, depositor, word, _] = deposits.get(at)?;
        let source = |w: &W| field(w, "deposits[V].source").ok();
        let (of, n, by) = match source(word)? {
            s if s == u64::from(HIDDEN) => {
                let n = field(word, "deposits[V].sendCounter").ok()?;
                (HIDDEN, n, DepositSource::Hidden)
            }
            public => {
                let own = deposits.iter().take(at);
                let own = own.filter(|d| d[1] == *depositor && source(&d[2]) == Some(public));
                (PUBLIC, own.count() as u64, DepositSource::Public)
            }
        };
        let made = zether_prover::pool::label(chain_uid, token, depositor, by, n);
        (made == *label).then_some((of, n))
    }

    /// The leaf at `at`, the state before the page that holds it (its frontier unread: only a path needs it) and that
    /// page, as `poolRagequit` takes them.
    pub(crate) fn page(&self, at: u64) -> Option<(W, Value, Value)> {
        let i = usize::try_from(at).ok()?;
        let start = i - i % PAGE_MAX;
        let page = self.kept.leaves.get(start..)?;
        let page = page.get(..PAGE_MAX.min(page.len()))?;
        Some((
            *page.get(i - start)?,
            json!({"next": start, "frontier": vec![crate::text::hex(&[0; 32]); 32]}),
            json!([page.iter().map(|w| crate::text::hex(w)).collect::<Vec<_>>()]),
        ))
    }

    pub(crate) fn spent(&self, nf: &W) -> bool {
        self.kept.spends.iter().any(|s| s[0] == *nf)
    }
}

/// The open set, the spend handle and the Zether key `r` names. `Argument`: an account whose UA is not `r`'s.
fn own(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<(Arc<OpenSeed>, ZetherPoolSpend, Option<ZetherKey>), SdkError> {
    let (scope, ua, token) = scope_of(sdk, r)?;
    let Scope::Pool { chain_uid, .. } = scope else {
        return Err(SdkError::Internal);
    };
    let (set, h) = spend(sdk, &r.seed, ua, chain_uid, token)?;
    let key = r
        .account
        .map(|a| set.wallet.zether_key(super::COIN_EVM, a, USE_CONF))
        .transpose()?;
    if key.as_ref().is_some_and(|k| k.ua() != ua) {
        return Err(SdkError::Argument);
    }
    Ok((set, h, key))
}

/// The spend handle `h` of the open set `set` as a scan's reader of `r`'s pool.
fn spending<'a>(
    sdk: &'a Sdk,
    r: &ZetherAnonScanRequest,
    set: &Arc<OpenSeed>,
    h: &'a ZetherPoolSpend,
    key: Option<ZetherKey>,
) -> Result<On<'a, ZetherPoolSpend>, SdkError> {
    let (scope, ua, token) = scope_of(sdk, r)?;
    Ok(On {
        h,
        tier: Tier::Spend,
        at: Shelf::of(sdk, &r.seed, set, &scope)?,
        chain_uid: h.chain_uid(),
        ua,
        token,
        y: key.as_ref().map(ZetherKey::y),
        key,
        set: Some(set.clone()),
    })
}

/// The view handle `h` as a scan's reader of `r`'s pool: `Argument` for a request of another pool or UA than the handle's,
/// or one that names a Zether account (no view handle has its key). `y`: the UA's public Zether key, by which a full
/// handle finds the own hidden deposits and the received credits, their amounts `unknown`; none: neither is shown.
/// `ua-rs` refuses a `y` that is not the UA's.
fn view<'a>(
    sdk: &'a Sdk,
    r: &ZetherAnonScanRequest,
    h: &'a ZetherPoolViewHandle,
    y: Option<Vec<u8>>,
) -> Result<On<'a, ZetherPoolViewHandle>, SdkError> {
    let (scope, ua, token) = scope_of(sdk, r)?;
    let Scope::Pool { chain_uid, .. } = scope else {
        return Err(SdkError::Internal);
    };
    let (of, tier, version) = match h {
        ZetherPoolViewHandle::Full(v) => ((v.ua(), v.chain_uid(), v.token()), Tier::Full, None),
        ZetherPoolViewHandle::Incoming(v) => (
            (v.ua(), v.chain_uid(), v.token()),
            Tier::Incoming,
            v.version(),
        ),
    };
    if of != (ua, chain_uid, token) || r.account.is_some() {
        return Err(SdkError::Argument);
    }
    let scope = Scope::View {
        chain_uid,
        ua,
        token,
        tier: if tier == Tier::Full { 2 } else { 1 },
        version,
    };
    Ok(On {
        h,
        tier,
        y: y.filter(|_| tier == Tier::Full),
        at: Shelf::of(sdk, &r.seed, &open_set(sdk, &r.seed)?, &scope)?,
        chain_uid,
        ua,
        token,
        key: None,
        set: None,
    })
}

/// Where the view handle `h` keeps `r`'s items, and the record type of its lines.
pub(super) fn view_shelf<'a>(
    sdk: &'a Sdk,
    r: &ZetherAnonScanRequest,
    h: &'a ZetherPoolViewHandle,
) -> Result<(Shelf<'a>, u8), SdkError> {
    let on = view(sdk, r, h, None)?;
    Ok((on.at, on.tier.kind()))
}

/// [`scan`] on an imported view handle (ZAP-0078 "Scans by tier"), its items kept in the store of `r.seed`: the same reads,
/// the full tier's lines shown as watched, the incoming tier's notes as received.
pub(crate) async fn scan_view(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    h: &ZetherPoolViewHandle,
    y: Option<Vec<u8>>,
) -> Result<ZetherAnonNotes, SdkError> {
    scan_on(sdk, r, &view(sdk, r, h, y)?).await
}

/// [`import_opening`] on an imported view handle, which keeps the import as its scan keeps its notes.
pub(crate) async fn import_view(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    h: &ZetherPoolViewHandle,
    y: Option<Vec<u8>>,
    opening: &str,
) -> Result<ZetherAnonNote, SdkError> {
    import_on(sdk, r, &view(sdk, r, h, y)?, opening).await
}

/// [`notes`] on an imported view handle.
pub(crate) async fn notes_view(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    h: &ZetherPoolViewHandle,
) -> Result<ZetherAnonNotes, SdkError> {
    notes_on(sdk, r, &view(sdk, r, h, None)?).await
}

async fn scan_on<H: Door>(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    on: &On<'_, H>,
) -> Result<ZetherAnonNotes, SdkError> {
    Ok(read(sdk, r, on, None).await?.0)
}

/// A scan's reads and what `ask` asks of them, in one pass: the notes, and what came of it ([`Got::Nothing`]: an opening
/// refused, or none given).
async fn read<H: Door>(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    on: &On<'_, H>,
    ask: Option<Ask<'_>>,
) -> Result<(ZetherAnonNotes, Got), SdkError> {
    let (mut src, mut fresh) = (Sources::default(), matches!(ask, Some(Ask::Replay)));
    loop {
        // on the heap: every caller's future holds it, moved by value on the stack
        let one = Box::pin(attempt(sdk, r, on, ask, fresh || src.zero, &mut src));
        match one.await? {
            Pass::Done(got) => return Ok(*got),
            Pass::Again => {}
            // a pass from position 0 takes nothing of the store that could be distrusted
            Pass::Fresh if fresh => return Err(node_fault()),
            Pass::Fresh => fresh = true,
        }
    }
}

/// How one pass of a scan ended.
enum Pass {
    Done(Box<(ZetherAnonNotes, Got)>),
    /// its reads do not stand together: the next pass starts as [`Sources`] says, with nothing of this one
    Again,
    /// the store's own condition (its digest, its kept pages' counts, ZAP-0078 (a)), never a word of the read held to a line:
    /// every list from position 0
    Fresh,
}

/// The most bytes an opening's text may have: ZAP-0076's resend is six named hex fields of fixed length, under 4 KiB.
const OPENING_MAX: usize = 8 << 10;

/// ZAP-0077's replacement opening on the handle of `on` (ZAP-0054, ZAP-0078 "An import reads what a scan reads"): one scan,
/// whose requests are the same for an opening accepted and one refused; the note merged with it. `OpeningRefused`: local,
/// nothing that depends on the opening kept.
async fn import_on<H: Door>(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    on: &On<'_, H>,
    opening: &str,
) -> Result<ZetherAnonNote, SdkError> {
    // an opening of no such text is refused before any read: its caller's, never the chain's, to tell
    let opening: Value = Some(opening)
        .filter(|t| t.len() <= OPENING_MAX)
        .and_then(|t| serde_json::from_str(t).ok())
        .ok_or(SdkError::OpeningRefused)?;
    let (notes, got) = read(sdk, r, on, Some(Ask::Import(&opening))).await?;
    let Got::Imported(at) = got else {
        return Err(SdkError::OpeningRefused);
    };
    notes
        .notes
        .into_iter()
        .find(|n| n.root == at)
        .ok_or(SdkError::Internal)
}

/// The roots in `span` on the handle's tier ([`roots`], [`received`]).
fn roots_on<H: Door>(
    on: &On<'_, H>,
    p: &Pages,
    span: &Span<'_>,
    ctx: &Ctx<'_>,
    entries: &[(Name, String)],
) -> Result<Roots, SdkError> {
    match on.tier {
        Tier::Incoming => received(on.h, p, span, entries),
        _ => roots(on.h, on.key.as_ref(), p, span, ctx, entries),
    }
}

/// One read and its matching ([`scan`]); with `fresh`, every list from position 0 whatever the store holds.
/// Nothing after the first trial returns but the notes or a fault of the device or the store (ZAP-0078's Change of 2026-12-27):
/// what does not read is its line's own state, `waiting`, and the checkpoint advances as for any reader.
async fn attempt<H: Door>(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    on: &On<'_, H>,
    ask: Option<Ask<'_>>,
    fresh: bool,
    src: &mut Sources,
) -> Result<Pass, SdkError> {
    let On {
        h,
        tier,
        at,
        chain_uid,
        ua,
        token,
        key,
        y,
        set,
    } = on;
    let of = stored_for_scan(at).await?;
    let ckpt = checkpoint(on, &of)?;
    let stored: BTreeSet<Name> = of.names()?.into_iter().collect();
    let all: Vec<Name> = stored.iter().cloned().collect();
    // one whose inputs the current list and policy would not take is discarded, with its pages (ARCH-POS-0031)
    let taken = match &ckpt {
        Some(c) => held_to_policy(sdk, r, c)?,
        None => false,
    };
    let from = ckpt.filter(|c| !fresh && taken && (c.account || y.is_none()));
    let mark = from.as_ref().map(Checkpoint::mark).transpose()?;
    // the versions with nothing left to try below the checkpoint; any other one listed: the delivery pages from position 0
    let known = from.iter().flat_map(|c| {
        let covered = c.coverage.iter().filter(|(_, n)| **n == c.delivery);
        covered.map(|(k, _)| k).chain(&c.skipped).cloned()
    });
    let known = known.collect();
    let mut reader = Reader::scan(sdk, &r.chain, &r.token, Some(ua), mark.as_ref(), known, src);
    // --- every request of the pass, before the store gives any line, entry or page and before any trial: the moment of none
    // tells the node anything of them (ZAP-0078) ---
    // ponytail: the runs since the checkpoint are held in memory at once (about 2 KB a delivery record); kept in the store
    // run by run, if a first scan of a pool of millions of records must fit a small device
    let mut runs = vec![];
    let mut from_here = Cursor::default();
    let mode = loop {
        let Some(p) = reader.next(&from_here).await? else {
            return Ok(Pass::Again);
        };
        from_here = p.cursor();
        let (more, mode) = (p.more, p.mode);
        runs.push(p);
        if !more {
            break mode;
        }
    };
    // the window a proof is made against, for the lists kept for proving alone: read by every scan of such a pool, so the
    // requests say nothing of the lists handed
    let head_window = match mode {
        NAMED_ASP => asp_window_at_head(sdk, &r.chain, &r.token).await?,
        _ => vec![],
    };
    // every deposit from 0, whichever the proof is of
    let mut outcome = match ask {
        Some(Ask::Head) => {
            let from = from_here.deposits_from_0();
            Got::Head(Box::new(head_read(sdk, &r.chain, &r.token, &from).await?))
        }
        _ => Got::Nothing,
    };
    #[cfg(test)]
    sdk.trials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut runs = runs.into_iter();
    let mut p = runs.next().ok_or(SdkError::Internal)?;
    // the checkpoint with the lines and the kept pages it covers, or every list from position 0
    let start = from.filter(|_| p.resumed);
    let (mut st, mut kept, was_excluded) = match &start {
        Some(c) => {
            let Some(st) = State::load(on, &of, &stored).await? else {
                return Ok(Pass::Fresh);
            };
            let kept = kept_pages(&of, &all, [c.next, c.spend, c.deposit]).await?;
            let kept = kept.filter(|_| st.digest().is_ok_and(|d| d == c.lines_digest));
            let (Some(k), Some(x)) = (kept, labels(&of, c.excluded.as_ref()).await?) else {
                return Ok(Pass::Fresh);
            };
            (st, k, x)
        }
        None => (State::new(*tier), Kept::default(), BTreeSet::new()),
    };
    let before = st.lines.clone();
    let mut paid = BTreeMap::new();
    let (mut taxed, mut made) = (BTreeMap::new(), BTreeMap::new());
    match &start {
        Some(_) => {
            paid = credits(&of, *h, CREDIT).await?;
            taxed = credits(&of, *h, TAX_IN).await?;
            made = credits(&of, *h, TAX_OUT).await?;
        }
        // read from 0: what the reread writes again goes, every other item stays
        None => st.gone.extend(
            stored
                .iter()
                .filter(|n| match n {
                    Name::Record { kind, .. } => *kind == tier.kind(),
                    Name::Pages { .. } => true,
                    n => is_head(n),
                })
                .cloned(),
        ),
    }
    let mut last = start.as_ref().and_then(|c| c.last_delivery);
    // each version's delivery records tried: a prefix, never below the read's own start
    let (mut coverage, mut ev, mut skipped) = start
        .as_ref()
        .map(|c| (c.coverage.clone(), c.evidence.clone(), c.skipped.clone()))
        .unwrap_or_default();
    // every run before any trial is skipped: a changed record is told where a version's prefix ends, which may be runs later
    let every = std::iter::once(&p).chain(runs.as_slice());
    verify(&mut ev, &mut coverage, every)?;
    // the listed versions whose key is this handle's, by their coverage key
    let mut own: BTreeMap<u64, String> = BTreeMap::new();
    let mut reads = start.as_ref().map(|c| c.reads.clone()).unwrap_or_default();
    let mut excluded = was_excluded;
    let kept_before = kept.counts();
    let mut group = false;
    if let Some(c) = &start {
        st.used.clone_from(&c.used);
    }
    let mut asked = ask;
    // ZAP-0056's Change of 2026-12-23: the runs of one read, each taken as a scan from where the one before it ended; its
    // delivery records and its deposits' and credits' words go with it. What it finds is held here alone until the last run
    // has held them all to the roots: nothing is kept or shown before.
    let mut run = 0;
    loop {
        let passed = p.from.spend;
        if let Some(r) = &p.registered {
            group = r.group;
        }
        for (v, hash) in p.registered.iter().flat_map(|r| &r.versions) {
            let k = version_key(*v, hash);
            if skipped.contains(&k) {
                continue;
            }
            if coverage.contains_key(&k) || holds(*h, *v, hash)? {
                own.insert(*v, k);
            } else {
                skipped.insert(k);
            }
        }
        let versions: Vec<u64> = own.keys().copied().collect();
        let tried = |c: &BTreeMap<String, u64>, k: &String| c.get(k).copied().unwrap_or(0);

        // --- the lines whose live note these leaves make visible ---
        // a live line is compared with the new records, a waiting one from its ordinal. An entry at or above the read's leaf
        // count is not yet visible: handed to no call, neither it nor its line changed
        let first = p.from.tree.next;
        let seen = if run == 0 { 0 } else { first };
        if let Some(c) = &start {
            let lines: Vec<(u64, W, u64)> = before
                .iter()
                .filter(|(root, l)| st.lines.get(root) == Some(l))
                .filter(|(_, l)| {
                    l.entry
                        .is_some_and(|(at, _)| (seen..p.next_index).contains(&at))
                })
                .filter_map(|(root, l)| Some((*root, l.nullifier()?, l.at.unwrap_or(c.spend))))
                .collect();
            for (root, nf, floor) in lines {
                st.watch(root, nf, floor);
            }
        }

        // --- the roots in the new pages ---
        // the box's root entries below the leaf count. One marked unused is handed to a reread from 0 alone, which rechecks it
        // against its own pages before anything is derived from it
        let mut boxed = vec![];
        for n in &stored {
            let root = matches!(n, Name::Entry { mark, .. }
            if matches!(*mark, POOL_MARK_REOPENABLE | POOL_MARK_IMPORTED));
            let marked = unused(n).is_some_and(|u| stored.contains(&u));
            let there = |at: u64| {
                (seen..p.next_index).contains(&at) && (at >= first || !st.lines.contains_key(&at))
            };
            if !root || (marked && start.is_some()) || !position(n).is_some_and(there) {
                continue;
            }
            if let Some(t) = of.get(n).await? {
                st.texts.insert(n.clone(), t.clone());
                boxed.push((n.clone(), t));
            }
        }
        // a group's deposit names no builder: the records of those this seed built, by their leaf (ZAP-0053)
        let mut outgoing = vec![];
        for d in p.deposits.iter().filter(|d| group && d.depositor == *ua) {
            let at = d.leaf_index.checked_sub(first).map(|i| i as usize);
            let Some(leaf) = at.and_then(|i| p.leaves.get(i)) else {
                continue;
            };
            let n = Name::Outgoing(crate::text::hex(leaf).trim_start_matches("0x").to_owned());
            if stored.contains(&n) {
                outgoing.extend(of.get(&n).await?.map(|t| (d.leaf_index, t)));
            }
        }
        // the own transfers to the sink: found by the UA's Zether key, by a full handle with their values unknown
        let (_, chain_id, _) = crate::op::evm(sdk, &r.chain)?;
        let bits = (r.table_bits, r.bound_bits);
        let location = |ua: &W| location(chain_id, chain_uid, token, ua, &p, bits);
        let (transfers, credited, legs) = match y {
            Some(y) => {
                let (t, c) = account_words(r, chain_id, chain_uid, token, ua, y, &p)?;
                (t, c, taxed_to(ua, &p, || location(ua))?)
            }
            None => (vec![], vec![], BTreeMap::new()),
        };
        let public = public_nonces(chain_uid, token, ua, &p)?;
        let ctx = Ctx {
            group,
            public: &public,
            transfers: &transfers,
            y: y.as_deref(),
            outgoing: &outgoing,
        };
        let old = p.deliveries.partition_point(|(at, _)| *at < first);
        let got = roots_on(
            on,
            &p,
            &Span {
                first,
                leaves: &p.leaves,
                deliveries: p.deliveries.get(old..).ok_or(SdkError::Internal)?,
                delivery_first: p.from.delivery + old as u64,
                versions: &versions,
            },
            &ctx,
            &boxed,
        )?;
        if start.is_none() {
            for (n, _) in boxed.iter().filter(|(n, _)| !got.stale.contains(n)) {
                if let Some(u) = unused(n).filter(|u| stored.contains(u)) {
                    st.remove(u);
                }
            }
        }
        for n in &got.stale {
            st.stale(n);
        }
        st.found(got.lines, got.kept, passed, &p)?;

        // --- the older delivery records, each under the versions not yet tried on it: their notes' leaves are kept ones, their
        // floor 0 ---
        let mut due: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (v, k) in &own {
            due.entry(tried(&coverage, k)).or_default().push(*v);
        }
        for (from, versions) in &due {
            let skip = usize::try_from(from.saturating_sub(p.from.delivery)).unwrap_or(old);
            let skip = skip.min(old);
            let older = p.deliveries.get(skip..old).ok_or(SdkError::Internal)?;
            for (i, page) in kept.leaves.chunks(PAGE_MAX).enumerate() {
                let at = (i * PAGE_MAX) as u64;
                let lo = older.partition_point(|(l, _)| *l < at);
                let hi = older.partition_point(|(l, _)| *l < at + page.len() as u64);
                if lo == hi {
                    continue;
                }
                let got = roots_on(
                    on,
                    &p,
                    &Span {
                        first: at,
                        leaves: page,
                        deliveries: older.get(lo..hi).ok_or(SdkError::Internal)?,
                        delivery_first: p.from.delivery + (skip + lo) as u64,
                        versions,
                    },
                    &Ctx::default(),
                    &[],
                )?;
                st.found(got.lines, got.kept, 0, &p)?;
            }
        }
        if start.is_some() {
            // --- the entries to check with no record of a spend: the root entries of no line ---
            let check: Vec<(Name, String)> = boxed
                .iter()
                .filter(|(n, _)| {
                    position(n).is_some_and(|at| at < first && !st.lines.contains_key(&at))
                })
                .cloned()
                .collect();
            for (n, t) in check {
                let at = position(&n).ok_or(SdkError::Internal)?;
                if *tier == Tier::Incoming {
                    // an entry of no note below the checkpoint: rebuilt over its kept page
                    let start = at - at % PAGE_MAX as u64;
                    let page = kept.leaves.chunks(PAGE_MAX).nth(at as usize / PAGE_MAX);
                    let span = Span {
                        first: start,
                        leaves: page.ok_or(SdkError::Internal)?,
                        deliveries: &[],
                        delivery_first: 0,
                        versions: &versions,
                    };
                    let got = received(*h, &p, &span, &[(n, t)])?;
                    got.stale.iter().for_each(|n| st.stale(n));
                    st.found(got.lines, got.kept, 0, &p)?;
                    continue;
                }
                let word = leaf(&kept, &p, at).ok_or(SdkError::Internal)?;
                match advance(*h, &p, &versions, last, &[(at, word)], None, &t)? {
                    None => st.stale(&n),
                    Some(mut m) => {
                        let v = fld(&m.line, "liveV").clone();
                        super::set(&mut m.line, "root", json!(at))?;
                        super::set(&mut m.line, "v", v)?;
                        st.found([(at, m.line)].into(), [(n, t)].into(), 0, &p)?;
                    }
                }
            }
        }

        // --- a replacement opening, before the match: its note is compared in this pass ---
        // in the run that holds its leaf
        let at = match asked {
            Some(Ask::Import(o)) => opening_leaf(o),
            Some(Ask::Resend { at, .. }) => Some(at),
            Some(Ask::Head | Ask::Replay) | None => None,
        };
        let here = at.is_some_and(|at| (seen..p.next_index).contains(&at));
        match asked.take_if(|_| here) {
            Some(Ask::Import(o)) => {
                let marked = |n: &Name| unused(n).is_some_and(|u| stored.contains(&u));
                outcome = st
                    .import(*h, o, &p, &kept, passed, marked)?
                    .map_or(Got::Nothing, Got::Imported);
            }
            Some(Ask::Resend { at, paid }) => {
                let page = leaf_page(&kept, &p, at).ok_or(SdkError::Internal)?;
                let one = |p1: &Paid| {
                    let kept = (&p1.request, p1.kem_pk_hash.as_str(), &p1.from);
                    resend(*h, kept, at, p.creator, p.next_index, page)
                };
                // the build that landed; none: the last one's refusal
                let mut out = Err(SdkError::Argument);
                for p1 in paid {
                    out = one(p1);
                    if out.is_ok() {
                        break;
                    }
                }
                outcome = Got::Resent(out?);
            }
            Some(Ask::Head | Ask::Replay) | None => {}
        }

        // --- the lines through the spend records ---
        let lowest = st.open.values().map(|(_, f)| *f).min();
        for i in lowest.unwrap_or(p.spend_count)..p.spend_count {
            let rec = if i < passed {
                kept.spends.get(i as usize).copied()
            } else {
                p.spends.get((i - passed) as usize).map(SpendRow::words)
            }
            .ok_or(SdkError::Internal)?;
            let Some((root, _)) = st.open.get(&rec[0]).copied().filter(|(_, f)| *f <= i) else {
                continue;
            };
            st.open.remove(&rec[0]);
            let n = st
                .lines
                .get(&root)
                .and_then(|l| l.entry_name(root))
                .ok_or(SdkError::Internal)?;
            let text = st.texts.get(&n).cloned().ok_or(SdkError::Internal)?;
            // the leaf words at the entry's position and at the record's change (a ragequit, kind 2, has none)
            let change = (rec[1][31] != 2).then(|| change_index(&rec[1]));
            let words: Vec<(u64, W)> = [position(&n), change]
                .into_iter()
                .flatten()
                .filter_map(|at| Some((at, leaf(&kept, &p, at)?)))
                .collect();
            // a taxed payment's records are the pages' alone: below the checkpoint only its three words are kept, and none is read
            // for a note found late (ZPX-0012)
            let row = i.checked_sub(passed).and_then(|i| p.spends.get(i as usize));
            let of = row.map(|s| paid_words(s, location)).transpose();
            let moved = of.map(Option::flatten).and_then(|of| {
                let spend = Some((&rec, row, of.as_ref()));
                advance(*h, &p, &versions, last, &words, spend, &text)
            });
            match moved {
                Ok(Some(m)) => {
                    if let Some(d) = m.paid.as_ref().map(detail).transpose()? {
                        st.write(nf_name(TAX_OUT, &d.nf), seal(*h, LINE_RECORD, &d)?);
                        made.insert(d.nf.clone(), d);
                    }
                    st.moved(root, &rec[0], i, m)?
                }
                // the record's words refused, or a kept head another leaf than the read's stands at: the line's own state, and
                // the scan goes on (a scan that ended here, or began again, would tell the node whose spend it is)
                Err(SdkError::Ua(scaas_ua::wallet::Error::Argument)) => st.waits(root, i),
                Ok(None) if is_head(&n) => st.waits(root, i),
                Ok(None) => st.stale(&n),
                Err(e) => return Err(e),
            }
        }
        // compared with every record so far
        for (_, floor) in st.open.values_mut() {
            *floor = p.spend_count;
        }

        for (version, of) in &legs {
            let kem = match (set, version) {
                (Some(s), Some(v)) => Some(s.wallet.payment_kem_key(*ua, 1, *v)?),
                _ => None,
            };
            let (_, got) = credits_of(*h, (key.as_ref(), kem.as_ref()), &p, &ctx, of)?;
            for c in &got {
                let c = leg(c)?;
                st.write(nf_name(TAX_IN, &c.nf), seal(*h, LINE_RECORD, &c)?);
                taxed.insert(c.nf.clone(), c);
            }
        }
        for c in credits_of(*h, (key.as_ref(), None), &p, &ctx, &credited)?.0 {
            let c = ZetherAnonCredit {
                nf: fld(&c, "nf").as_str().ok_or(SdkError::Internal)?.to_owned(),
                amount: amount(fld(&c, "w")),
                second_auditor: second_of(&c)?,
            };
            st.write(nf_name(CREDIT, &c.nf), seal(*h, LINE_RECORD, &c)?);
            paid.insert(c.nf.clone(), c);
        }
        // the labels excluded as of this read (ZAP-0056 "Before showing"): the deposit records it holds, over the checkpoint's
        // unless it reads them all again (another `assocEpoch`: an exclusion behind the cursor)
        if let Some(a) = &p.assoc {
            if a.start == 0 {
                excluded.clear();
            }
            let out = a.deposits.iter().filter(|d| d.excluded);
            excluded.extend(out.map(|d| crate::text::hex(&d.label)));
        }
        for k in own.values() {
            let done = tried(&coverage, k);
            coverage.insert(k.clone(), done.max(p.delivery_count));
        }
        reads.insert(p.by.clone());
        last = p
            .deliveries
            .last()
            .map(|(at, _)| *at)
            .filter(|at| *at >= first)
            .or(last);
        kept.leaves.extend_from_slice(&p.leaves);
        kept.spends.extend(p.spends.iter().map(SpendRow::words));
        // those read again behind the cursor (another `assocEpoch`) are kept already
        let behind = (kept.deposits.len() as u64).saturating_sub(p.deposit_from) as usize;
        let new = p.deposits.iter().skip(behind);
        for d in new {
            // as written once: `excluded` is the scan's to say
            kept.deposits
                .push([d.label, d.depositor, not_excluded(&d.word)?, d.reference]);
        }
        let Some(next) = runs.next() else {
            break;
        };
        p = next;
        run += 1;
    }
    if matches!(asked, Some(Ask::Resend { .. })) {
        return Err(SdkError::Argument);
    }
    // compared with every record of the read: live. A head this read did not write, held waiting or past the checkpoint, only
    // where the leaf at its position is its own; else it waits, and nothing is read for it
    let versions: Vec<u64> = own.keys().copied().collect();
    for (root, _) in std::mem::take(&mut st.open).into_values() {
        let held = before.get(&root).zip(start.as_ref()).filter(|(l, c)| {
            st.lines.get(&root).is_some_and(|now| now.entry == l.entry)
                && (l.at.is_some() || l.entry.is_some_and(|(at, _)| at >= c.next))
        });
        let head = held.and_then(|(l, c)| {
            let n = l.entry_name(root).filter(is_head)?;
            Some((n, l.at.unwrap_or(c.spend)))
        });
        if let Some((n, floor)) = head {
            let at = position(&n).ok_or(SdkError::Internal)?;
            let word = leaf(&kept, &p, at).ok_or(SdkError::Internal)?;
            let text = st.texts.get(&n).cloned().ok_or(SdkError::Internal)?;
            if advance(*h, &p, &versions, last, &[(at, word)], None, &text)?.is_none() {
                st.waits(root, floor);
                continue;
            }
        }
        if let Some(l) = st.lines.get_mut(&root) {
            l.at = None;
        }
    }
    // an opening whose note a ragequit has ended: refused, nothing of it kept
    if let Got::Imported(root) = outcome {
        if !st.lines.contains_key(&root) {
            outcome = Got::Nothing;
            let n = Name::Entry {
                root,
                position: root,
                mark: POOL_MARK_IMPORTED,
            };
            if !stored.contains(&n) {
                st.remove(n);
            }
        }
    }
    // --- what is kept, and the checkpoint it is kept with ---
    // under `NAMED_ASP` the label's state over the lists held of the final block's window (ZAP-0026)
    let (held, asp_refused) = asp_lists(r, &of, &p, &head_window, &all, &mut st).await?;
    let depositors: BTreeMap<String, &W> = kept
        .deposits
        .iter()
        .map(|[l, d, ..]| (crate::text::hex(l), d))
        .collect();
    for l in st.lines.values_mut() {
        let label = fld(&l.line, "label").as_str().unwrap_or_default();
        l.depositor = depositors.get(label).map(|d| crate::text::hex(*d));
        l.label = match p.mode {
            NAMED_ASP => match hex_of(label) {
                Ok(w) => classify(&w, &p.asp, &held),
                // a line of unknown value continued without its label: nothing shown of it
                Err(_) => LabelState::NoWitness,
            },
            _ if excluded.contains(label) => LabelState::Excluded,
            _ => LabelState::Open,
        };
    }
    // a line found again as it was lost its record when it was replaced
    let again = |root: &u64| st.gone.contains(&line_name(*tier, *root));
    let mut changed: Vec<(Name, String)> = vec![];
    for (root, l) in &st.lines {
        let was = before.get(root).filter(|_| !again(root));
        if was != Some(l) {
            changed.extend(seal_line(*h, *tier, *root, l, was)?);
        }
    }
    let (pages, replaced) = kept.staged(kept_before, if start.is_some() { &all } else { &[] });
    for n in replaced {
        st.remove(n);
    }
    for (n, t) in changed.into_iter().chain(pages) {
        st.write(n, t);
    }
    let mark = super::pool_read::Mark {
        number: p.block,
        hash: p.hash,
        cursor: p.cursor(),
    };
    // the labels beside the checkpoint, which names them by their hash: their count has no bound a record has
    let label_item = (!excluded.is_empty()).then(|| labels_item(&excluded));
    for n in &stored {
        let current = label_item.as_ref().is_some_and(|(l, ..)| l == n);
        if matches!(n, Name::Labels(_)) && !current {
            st.remove(n.clone());
        }
    }
    let excluded = label_item.map(|(n, text, hash)| {
        if !stored.contains(&n) {
            st.write(n, text);
        }
        hash
    });
    // the chain's values a later read compares: where each version's prefix ends, however long the pool
    ev.retain(|n, _| *n == p.delivery_count || coverage.values().any(|c| c == n));
    let next = Checkpoint {
        account: y.is_some(),
        paused_until: p.paused_until,
        reads,
        skipped,
        last_delivery: last,
        excluded,
        lines_digest: st.digest()?,
        names_digest: of.digest(st.written.iter(), st.gone.iter())?,
        used: st.used.clone(),
        ..Checkpoint::of(&mark, coverage, ev)
    };
    let staged: Vec<(Name, String)> = st
        .written
        .iter()
        .filter_map(|n| Some((n.clone(), st.texts.get(n)?.clone())))
        .collect();
    let removed: Vec<Name> = st.gone.intersection(&stored).cloned().collect();
    commit(
        at,
        Commit {
            tier: tier.name(),
            base: of.base,
            staged: &staged,
            removed: &removed,
            next: &seal(*h, CKPT_RECORD, &next)?,
        },
    )
    .await?;
    if !at.hidden() {
        for (root, change) in changes(&before, &st) {
            sdk.emit(crate::Event::ZetherAnonNoteChanged {
                account: crate::text::hex(ua),
                chain: r.chain.clone(),
                token: crate::text::hex(token),
                note: ZetherAnonNoteRef::Root { root },
                change,
            });
        }
    }
    let notes = ZetherAnonNotes {
        block: Some(p.block),
        paused_until: p.paused_until,
        notes: st
            .lines
            .values()
            .map(|l| note(*tier, l, p.next_index))
            .collect(),
        credits: paid.into_values().collect(),
        taxed: taxed.into_values().collect(),
        paid: payments(&st.lines, &made),
        asp_refused,
    };
    Ok(Pass::Done(Box::new((notes, outcome))))
}

/// The list the store holds under `n`; none: another name, or bytes that are not the list it names.
async fn kept_asp(of: &Stored<'_>, n: &Name) -> Result<Option<AspList>, SdkError> {
    use base64::engine::{general_purpose::STANDARD_NO_PAD, Engine};
    let Name::AspList { root, hash } = n else {
        return Ok(None);
    };
    Ok(of
        .get(n)
        .await?
        .and_then(|t| STANDARD_NO_PAD.decode(t).ok())
        .filter(|b| scaas_ua::keccak256(b) == *hash)
        .and_then(|b| parse(&b, u64::MAX))
        .filter(|l| l.root == *root))
}

/// The ASP lists held after a scan: the kept ones and those `r` hands, each of a root of the final block's window or of the
/// head's (the latter for proving alone: [`classify`] reads the final window only, so at most a window of them beside it);
/// a kept one of neither goes. With the places of the handed ones refused.
async fn asp_lists(
    r: &ZetherAnonScanRequest,
    of: &Stored<'_>,
    p: &Pages,
    head: &[W],
    all: &[Name],
    st: &mut State,
) -> Result<(BTreeMap<W, AspList>, Vec<u32>), SdkError> {
    use base64::engine::{general_purpose::STANDARD_NO_PAD, Engine};
    let current = |root: &W| p.asp.contains(root) || head.contains(root);
    let (mut held, mut refused) = (BTreeMap::new(), vec![]);
    for n in all {
        let Name::AspList { root, .. } = n else {
            continue;
        };
        let list = match current(root) {
            true => kept_asp(of, n).await?,
            false => None,
        };
        match list {
            Some(l) => {
                held.insert(*root, l);
            }
            None => st.remove(n.clone()),
        }
    }
    let Some(handed) = &r.asp else {
        return Ok((held, refused));
    };
    for (i, t) in handed.lists.iter().enumerate() {
        let list = Some(t)
            .filter(|t| t.len() as u64 / 2 <= handed.limit.saturating_add(1))
            .and_then(|t| crate::text::unhex(t).ok())
            .and_then(|b| Some((parse(&b, handed.limit)?, b)))
            .filter(|(l, _)| current(&l.root));
        let Some((l, b)) = list else {
            refused.push(u32::try_from(i).map_err(|_| SdkError::Argument)?);
            continue;
        };
        if let Entry::Vacant(e) = held.entry(l.root) {
            let n = Name::AspList {
                root: l.root,
                hash: scaas_ua::keccak256(&b),
            };
            st.write(n, STANDARD_NO_PAD.encode(&b));
            e.insert(l);
        }
    }
    Ok((held, refused))
}

/// The highest `k` a scanned note of the version `version` used, 0 for none (ZAP-0053's gap rule; ZAP-0077): what the last
/// scan of `r` kept, whatever its checkpoint's age: of every note it found, one a ragequit ended since included.
pub(super) async fn scanned_k<H: Door>(
    h: &H,
    at: &Shelf<'_>,
    tier: u8,
    version: u64,
) -> Result<u32, SdkError> {
    let mut top = 0;
    let of = stored(at).await?;
    for of_tier in [Tier::Spend, Tier::Full, Tier::Incoming] {
        let sealed = of.checkpoint(of_tier.name());
        let c = sealed.and_then(|s| open::<_, Checkpoint>(h, CKPT_RECORD, s).ok());
        top = top.max(c.and_then(|c| c.used.get(&version).copied()).unwrap_or(0));
    }
    for n in of.names()? {
        if !matches!(&n, Name::Record { kind, key } if *kind == tier && key.starts_with("line-")) {
            continue;
        }
        let l: Line = open(h, tier, &of.get(&n).await?.ok_or(SdkError::VaultFormat)?)?;
        if fld(&l.line, "outcome")
            .get("received")
            .and_then(Value::as_u64)
            == Some(version)
        {
            let k = fld(&l.line, "k")
                .as_u64()
                .and_then(|k| u32::try_from(k).ok());
            top = top.max(k.unwrap_or(0));
        }
    }
    Ok(top)
}

/// A deposit record's third word with `excluded` cleared: the fields written once.
fn not_excluded(word: &W) -> Result<W, SdkError> {
    super::pool_read::without(word, "deposits[V].excluded")
}

/// The page of the read's leaves that holds `at` (a kept one below the checkpoint), with its first position.
fn leaf_page<'a>(kept: &'a Kept, p: &'a Pages, at: u64) -> Option<(u64, &'a [W])> {
    let first = p.from.tree.next;
    let (start, leaves) = match at < first {
        true => (0, &kept.leaves),
        false => (first, &p.leaves),
    };
    let i = usize::try_from(at - start).ok()? / PAGE_MAX;
    let page = leaves.chunks(PAGE_MAX).nth(i)?;
    (at < p.next_index).then_some((start + (i * PAGE_MAX) as u64, page))
}

/// The leaf word at `at`: a kept page's, else the read's own.
fn leaf(kept: &Kept, p: &Pages, at: u64) -> Option<W> {
    let i = |from: u64| usize::try_from(at.checked_sub(from)?).ok();
    if at < p.from.tree.next {
        kept.leaves.get(i(0)?).copied()
    } else {
        p.leaves.get(i(p.from.tree.next)?).copied()
    }
}

/// Whether every read behind the checkpoint `c` is one the chain's current list and policy would take
/// ([ARCH-POS-0031](../../../../docs/decisions/ARCH-POS-0031.md#delivery-replay-policy)): the setting's doing and no
/// line's, so a reread for it tells a node nothing of the notes.
fn held_to_policy(sdk: &Sdk, r: &ZetherAnonScanRequest, c: &Checkpoint) -> Result<bool, SdkError> {
    Ok(!c.reads.is_empty() && accepts(sdk, &r.chain, &c.reads)?)
}

/// The notes of `r` as its last scan kept them (ZAP-0078: nothing read, nothing sent). None are shown from a store whose
/// lines are not its checkpoint's, or whose reads the current policy would not take: the next scan reads again from
/// position 0.
pub(crate) async fn notes(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<ZetherAnonNotes, SdkError> {
    let (set, h, _) = own(sdk, r)?;
    notes_on(sdk, r, &spending(sdk, r, &set, &h, None)?).await
}

async fn notes_on<H: Door>(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    on: &On<'_, H>,
) -> Result<ZetherAnonNotes, SdkError> {
    let of = stored(&on.at).await?;
    let ckpt = checkpoint(on, &of)?;
    let all: BTreeSet<Name> = of.names()?.into_iter().collect();
    let st = State::load(on, &of, &all).await?;
    let held = match (ckpt, st) {
        (Some(c), Some(st)) if st.digest()? == c.lines_digest && held_to_policy(sdk, r, &c)? => {
            Some((c, st))
        }
        _ => None,
    };
    let Some((c, st)) = held else {
        return Ok(ZetherAnonNotes {
            block: None,
            paused_until: None,
            notes: vec![],
            credits: vec![],
            taxed: vec![],
            paid: vec![],
            asp_refused: vec![],
        });
    };
    Ok(ZetherAnonNotes {
        block: Some(c.number),
        paused_until: c.paused_until,
        notes: st
            .lines
            .values()
            .map(|l| note(on.tier, l, c.next))
            .collect(),
        credits: credits(&of, on.h, CREDIT).await?.into_values().collect(),
        taxed: credits(&of, on.h, TAX_IN).await?.into_values().collect(),
        paid: payments(&st.lines, &credits(&of, on.h, TAX_OUT).await?),
        asp_refused: vec![],
    })
}

impl super::Confidential {
    /// Scans the pool of `req.token` for `req.ua` on its spend handle at the chain profile's final block (ZAP-0077's
    /// scanning row, ZAP-0056): the notes and their states (ZAP-0078). `WalletLocked`, `ChainUnknown`,
    /// `ChainProfileMismatch`, `TokenUncatalogued`, a read's failure; the store's errors by name, nothing committed. A refused
    /// index of the kept records (`PoolIndexRefused` to every other call) is written again here, from the chain: what the
    /// chain does not give (the payments' requests, the indices issued) is lost with it.
    pub async fn zether_anon_scan(
        &self,
        req: ZetherAnonScanRequest,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { scan(&sdk, &req).await }).await
    }

    /// [`Self::zether_anon_scan`] of the whole pool from position 0, whatever the store holds: the read of a fresh wallet. It
    /// recovers what a scan from a checkpoint leaves out, the details of a taxed payment whose note was found after its spend
    /// was read ([`ZetherAnonTaxPayment::detail`], ZPX-0012). The same errors.
    pub async fn zether_anon_replay(
        &self,
        req: ZetherAnonScanRequest,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (set, h, key) = own(&sdk, &req)?;
                let on = spending(&sdk, &req, &set, &h, key)?;
                Ok(read(&sdk, &req, &on, Some(Ask::Replay)).await?.0)
            })
            .await
    }

    /// Takes a replacement opening the payer resent off chain (ZAP-0054, ZAP-0077; `opening`: ZAP-0076's resend form as JSON
    /// text) on the spend handle, checked against the canonical leaf at its position in a scan of `req`: the note merged
    /// with what the scans hold, its label and its spends followed as a scanned one's. `OpeningRefused`: nothing kept that
    /// depends on it; else [`Self::zether_anon_scan`]'s errors.
    pub async fn zether_anon_import_opening(
        &self,
        req: ZetherAnonScanRequest,
        opening: String,
    ) -> Result<ZetherAnonNote, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { import_opening(&sdk, &req, &opening).await })
            .await
    }

    /// The payer's resend of the opening of its payment at the leaf index `position` (ZAP-0054, ZAP-0077): ZAP-0076's
    /// resend form as JSON text, for any off-chain channel; the SDK sends it nowhere. `Argument`: no payment of this
    /// wallet kept there; else [`Self::zether_anon_scan`]'s errors.
    pub async fn zether_anon_resend_opening(
        &self,
        req: ZetherAnonScanRequest,
        position: u64,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { resend_opening(&sdk, &req, position).await })
            .await
    }

    /// The notes and their states as the last scan kept them (ZAP-0078); reads nothing. `PoolIndexRefused`: scan again.
    pub async fn zether_anon_notes(
        &self,
        req: ZetherAnonScanRequest,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { notes(&sdk, &req).await }).await
    }
}

#[cfg(test)]
#[path = "pool_notes_tests.rs"]
mod tests;
