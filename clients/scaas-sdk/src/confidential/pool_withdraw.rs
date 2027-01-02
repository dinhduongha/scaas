// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's withdraws and their operation (Zether anonymity L4 Tasks 22, 23, 25 and 28; ZAP-0052, ZAP-0059, ZAP-0060,
//! ZAP-0065, ZAP-0077).
//!
//! No key signs a withdraw: its proof is the authority and binds one relayer with its fee, so a prepare proves for one gateway
//! and the person confirms by `submit`. Everything a node is asked comes first and is the same whatever the note is: the
//! token's own words, the gateways' announces, the scan's pages, the head's roots with every deposit under `CHAIN_DERIVED`.
//! Then the refusals that depend on the note, then the proof, and nothing asked after it (CLI-SDK-0010, BCF-0003).
//!
//! A withdraw's attempts are rows of one group (OPL-0001). What the next one needs, the note, the payout, the payee's request
//! and the change the person chose, is sealed at each `submit` beside the attempt it was confirmed with ([`keep`]); the latest
//! attempt's is the operation's. No row holds the chosen change, a hidden payout or the wallet's UA. UNAUDITED.
use super::pool::{free, json_bytes, open_set, spend, Door as _};
use super::pool_deposit::{confirmed, strip, text, units, At, ZetherAnonRelayer, NAMED_ASP};
use super::pool_gas::PoolEntry;
use super::pool_notes::{
    keep_paid, open, scanned_with_head, seal, Now, Paid, ZetherAnonNoteRef, ZetherAnonScanRequest,
};
use super::pool_read::{audited, terms, Audited, HeadRoots, HIDDEN};
use super::pool_store::{get, put, Name, Scope, Shelf};
use super::receive::{AnonPayee, AnonPayeeTerms};
use super::second_shared::{unsupported, Named};
use super::words::W;
use super::zether::{auditor_on, ZetherAuditorChoice};
use super::zether_second::{Form, Second, ZetherSecondAuditor, ZetherSecondReview};
use super::zether_tax_read::Building;
use super::ZETHER_KIND;
use crate::events::OpState;
use crate::line::{receiver_accepted, Receiver};
use crate::op::follow;
use crate::op::pool_door::{intent_id, linked, own, relayers, reviewed, status, Job, Priced, Way};
use crate::op::row::{Ends, PoolAttempt, PoolRow};
use crate::op::state::{self, Row};
use crate::op::{
    evm, field, final_block, hex, unhex, ConfirmPayerLink, Draft, KeyRef, Op, Prepared,
    ReviewField, Source,
};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::typed::{withdraw_hidden_second_auditor, PoolDomain};
use scaas_ua::wallet::ZetherPoolSpend;
use serde_json::{json, Value};
use std::sync::{Arc, PoisonError};

/// ZAP-0074's record type of what a payer keeps of a payment, its choice too.
const CHOICE_RECORD: u8 = 2;
/// `associationMode` `CHAIN_DERIVED` (ZAP-0044).
pub(super) const CHAIN_DERIVED: u8 = 1;

// CLI-SDK-0002: a log line never holds a hidden payout nor the change
crate::text::name_only!(ZetherAnonWithdraw, ZetherAnonWithdrawHidden, Choice);

/// Where a public-amount withdraw pays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonLeg {
    /// public units to the recipient's public balance
    Public,
    /// a credit of the recipient's Zether account
    Zether,
}

/// `zether_anon_withdraw`: a public amount of a note to a recipient, the rest its change.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonWithdraw {
    /// the pool, the UA whose note it is and how it is scanned
    pub scan: ZetherAnonScanRequest,
    pub note: ZetherAnonNoteRef,
    /// the live note's position as the note list showed it: once a spend moved the note on, the same request is `Argument`, never
    /// a second payment from its change (ZAP-0060)
    pub position: u64,
    pub leg: ZetherAnonLeg,
    /// `0x` + 64 hex
    pub recipient: String,
    pub amount: String,
    /// the gateways the person confirmed, each with its payee and its fee: the first is the one this build is for, a later
    /// attempt for another of them at that fee needs no new confirmation (ZAP-0059)
    #[serde(default)]
    pub relayers: Vec<ZetherAnonRelayer>,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
    /// and no fee, no gateway asked. Never a default; `Argument` beside a relayer
    #[serde(default)]
    pub own_account: Option<String>,
    /// that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
    /// under `CREATOR`: whom the change pays; none: the wallet itself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// the amount that payee receives, when the person chose it (ZAP-0059's chosen change)
    #[serde(default)]
    pub change: Option<String>,
    /// one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
    pub valid_blocks: u64,
    /// always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
    /// anything is read (SAU-0070)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// `zether_anon_withdraw_hidden`: a hidden amount of a note to a recipient's Zether account.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonWithdrawHidden {
    pub scan: ZetherAnonScanRequest,
    pub note: ZetherAnonNoteRef,
    /// as [`ZetherAnonWithdraw::position`]
    pub position: u64,
    /// the recipient's Zether UA and its key, both from the recipient (ZAP-0056): neither is looked up
    pub recipient: String,
    /// `Y_rcpt`, `0x` + 256 hex
    pub y_rcpt: String,
    pub amount: String,
    #[serde(default)]
    pub relayers: Vec<ZetherAnonRelayer>,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
    /// and no fee, no gateway asked. Never a default; `Argument` beside a relayer
    #[serde(default)]
    pub own_account: Option<String>,
    /// that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
    /// the auditor's copy; absent, the token's mode decides
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    #[serde(default)]
    pub change: Option<String>,
    pub valid_blocks: u64,
    /// a second auditor for this payment alone ([`ZetherSecondAuditor`]; `None`: none, and the SDK never proposes one), reviewed first
    /// by [`super::Confidential::zether_anon_withdraw_hidden_second_auditor_review`]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditor>,
}

/// One attempt of a withdraw as [`super::Confidential::zether_anon_withdraw_state`] shows it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonAttempt {
    /// the operation id its `submit` answered
    pub op: String,
    /// by a chain fact alone: whatever its relayer answers, it may land until its last block
    pub state: OpState,
    pub relayer: String,
    pub fee: String,
    pub valid_until_block: u64,
    /// what its gateway reports of the job, its words: a hint that ends nothing
    pub job: Option<String>,
    pub job_reason: Option<String>,
    /// the payout and the change it was confirmed with; none while the wallet that keeps them is not open
    pub amount: Option<String>,
    pub change: Option<String>,
}

/// All but the hidden payout and the change (CLI-SDK-0002): a log of a withdraw that does not land needs the rest.
impl core::fmt::Debug for ZetherAnonAttempt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZetherAnonAttempt")
            .field("op", &self.op)
            .field("state", &self.state)
            .field("relayer", &self.relayer)
            .field("fee", &self.fee)
            .field("valid_until_block", &self.valid_until_block)
            .field("job", &self.job)
            .field("job_reason", &self.job_reason)
            .finish_non_exhaustive()
    }
}

/// A withdraw over all its attempts (ZAP-0077 "When an operation ends").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonWithdrawState {
    pub group: String,
    pub state: OpState,
    /// in the order they were made
    pub attempts: Vec<ZetherAnonAttempt>,
    /// the attempts the landed record matches in every public field; more than one: the state does not say which relayer was
    /// paid
    pub landed: Vec<String>,
    /// the record names who was paid: a hidden payout's alone does
    pub payout_proven: bool,
    /// the landed record's delivery is this change payee's
    pub change_proven: bool,
    /// a job of it read `dead`: nothing more is built for it, a new withdraw is a new call (ZAP-0060)
    pub dead: bool,
}

/// How a withdraw pays, as kept.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Payout {
    Public(ZetherAnonLeg),
    Hidden {
        y_rcpt: String,
        auditor: Option<ZetherAuditorChoice>,
        /// the second auditor's UA and the reference it reads (`payId`), `0x` hex: a later attempt keeps both
        #[serde(default)]
        second: Option<(String, String)>,
    },
    /// a taxed payment (`pool_tax`), whose next attempt is that module's own call under the payment's record
    Taxed,
}

/// What the person confirmed of one attempt, sealed: the next build takes all of it and asks its caller nothing again.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Choice {
    /// the attempt's row: a choice under another's name is not its own
    pub op: String,
    pub scan: ZetherAnonScanRequest,
    pub note: ZetherAnonNoteRef,
    /// the leaf the first build spent
    pub position: Option<u64>,
    pub payout: Payout,
    pub recipient: String,
    pub amount: u64,
    /// every relayer confirmed so far, each at its fee
    pub relayers: Vec<ZetherAnonRelayer>,
    /// the change payee's request as confirmed
    pub request: Option<Value>,
    pub confirmed: Option<AnonPayeeTerms>,
    /// the chosen change
    pub change: Option<u64>,
    pub valid_blocks: u64,
    /// the change this build leaves
    pub rest: u64,
}

/// What a withdraw seals at its `submit`.
pub(crate) struct Kept {
    pub(super) choice: Choice,
    pub(super) ua: W,
    /// the change paid to another owner, by its leaf
    pub(super) paid: Option<(String, Paid)>,
    /// a taxed payment's record with this build in it
    pub(super) tax: Option<Building>,
}

fn choice_name(op: &str) -> Name {
    Name::Record {
        kind: CHOICE_RECORD,
        key: format!("op-{op}"),
    }
}

/// Seals the choice of `p`, sent as the row `op`, before that row is written; nothing for any other operation.
pub(crate) async fn keep(sdk: &Arc<Sdk>, p: &Prepared, op: &str) -> Result<(), SdkError> {
    let Some(k) = p.t.choice.get() else {
        return Ok(());
    };
    let scan = &k.choice.scan;
    let at = At::of(sdk, &scan.chain, &scan.token)?;
    let (set, h) = spend(sdk, &scan.seed, k.ua, at.chain_uid, at.token)?;
    let shelf = at.shelf(&scan.seed, &set, k.ua)?;
    if let Some(b) = &k.tax {
        b.keep(&shelf, &h).await?;
    }
    if let Some((leaf, paid)) = &k.paid {
        keep_paid(&h, &shelf, leaf, paid.clone()).await?;
    }
    let choice = Choice {
        op: op.to_owned(),
        ..k.choice.clone()
    };
    put(&shelf, &choice_name(op), &seal(&h, CHOICE_RECORD, &choice)?).await
}

/// The hidden set whose note `p` spends, whose row the session alone keeps (ZAP-0078); none for a main set's and for any
/// other operation (a signed one is a main set's: `Sdk::open_seed`). `WalletLocked`: the set is no longer open.
pub(crate) fn hidden_set(sdk: &Sdk, p: &Prepared) -> Result<Option<String>, SdkError> {
    match p.t.choice.get() {
        Some(k) => super::pool::hidden_id(sdk, &k.choice.scan.seed),
        None => Ok(None),
    }
}

/// The choice kept with the row `row`, in the wallet of this session that made it; none: no open one did.
async fn kept(sdk: &Arc<Sdk>, row: &Row) -> Result<Option<Choice>, SdkError> {
    let at = At::of(sdk, &row.chain, &row.contract)?;
    let opened: Vec<_> = {
        let all = sdk.pool_opened.lock();
        let all = all.unwrap_or_else(PoisonError::into_inner);
        all.iter().cloned().collect()
    };
    for (seed, scope) in opened {
        let Scope::Pool {
            chain_uid,
            ua,
            token,
        } = scope
        else {
            continue;
        };
        if (chain_uid, token) != (at.chain_uid, at.token) || open_set(sdk, &seed).is_err() {
            continue;
        }
        let (set, h) = spend(sdk, &seed, ua, chain_uid, token)?;
        let shelf = Shelf::of(sdk, &seed, &set, &scope)?;
        if let Some(s) = get(&shelf, &choice_name(&row.op)).await? {
            let c: Choice = open(&h, CHOICE_RECORD, &s)?;
            return match c.op == row.op {
                true => Ok(Some(c)),
                false => Err(SdkError::VaultFormat),
            };
        }
    }
    Ok(None)
}

pub(super) fn attempt(row: &Row) -> Option<&PoolAttempt> {
    row.pool.as_ref()?.attempt.as_ref()
}

/// The rows of `group`, in the order of their attempts.
async fn rows_of(sdk: &Sdk, group: &str) -> Result<Vec<Row>, SdkError> {
    let mut rows = state::rows(sdk).await?;
    rows.retain(|r| attempt(r).is_some_and(|a| a.group == group));
    rows.sort_by_key(|r| attempt(r).map(|a| a.n));
    Ok(rows)
}

/// A group as it stands now: its rows after a look at the chain, with what each live one's gateway reports.
pub(super) struct Group {
    pub id: String,
    pub rows: Vec<(Row, OpState, Job)>,
    /// the operations of `rows` no transaction of an own account may land any more ([`Row::own_sends_over`])
    settled: Vec<String>,
}

impl Group {
    pub(super) async fn read(sdk: &Arc<Sdk>, id: &str, write: bool) -> Result<Group, SdkError> {
        let all = rows_of(sdk, id).await?;
        // before the rows' states, never after them
        let nonces = follow::nonces(sdk, &all).await;
        let states = follow::attempts(sdk, &all, write).await?;
        let (mut rows, mut settled) = (vec![], vec![]);
        for (r, st, at) in states {
            let mut row = state::row(sdk, &r.op).await?;
            if row.own_sends_over(nonces.as_ref(), at) {
                settled.push(row.op.clone());
            }
            let job = match st.is_terminal() || row.state == "imported" {
                true => Job::Unasked,
                // a gateway that left the list is not asked
                false => match status(sdk, &row).await {
                    Ok(mut all) => all.pop().map_or(Job::Unasked, |(_, j)| j),
                    Err(_) => Job::Unasked,
                },
            };
            let dead = matches!(&job, Job::Is(s) if s.state == "dead");
            if let Some(a) = row.pool.as_mut().and_then(|p| p.attempt.as_mut()) {
                // kept: a gateway may forget the job, the operation stays closed to a further build
                if dead && !a.dead {
                    a.dead = true;
                    if write {
                        state::put(sdk, &row).await?;
                    }
                }
            }
            rows.push((row, st, job));
        }
        Ok(Group {
            id: id.to_owned(),
            rows,
            settled,
        })
    }

    fn dead(&self) -> bool {
        let of = |r: &Row| attempt(r).is_some_and(|a| a.dead);
        self.rows.iter().any(|(r, ..)| of(r))
    }

    pub(super) fn live(&self) -> impl Iterator<Item = &(Row, OpState, Job)> {
        self.rows.iter().filter(|(r, s, _)| lives(r, s))
    }

    /// `Argument`: a job read `dead`, an attempt that landed or lost its note, none left that can still land.
    pub(super) fn open(&self) -> Result<(), SdkError> {
        let over = |r: &Row, s: &OpState| !lives(r, s) && !matches!(s, OpState::Expired { .. });
        let ended = self.rows.iter().any(|(r, s, _)| over(r, s)) || self.live().next().is_none();
        match self.dead() || ended {
            true => Err(SdkError::Argument),
            false => Ok(()),
        }
    }

    /// Whether a gateway may be given another attempt: none of its live ones holds a job there (ZAP-0060). One it refused at
    /// its intake left no job; the same gateway takes another only when that proof's root has left the head's window, since
    /// any other refusal is the relayer's own (ZAP-0059). One an own account sent holds it until no transaction of any such
    /// account may land, whatever the row says of the last.
    pub(super) fn free(&self, source: &str, head: &HeadRoots) -> bool {
        self.live()
            .filter(|(r, ..)| r.door.as_deref() == Some(source))
            .all(|(r, _, job)| {
                let none = *job == Job::Unknown || *job == Job::Unasked;
                let refused = none && r.detail == "GivenUpByEveryNode";
                // an own account's: its gateway never got it or has no such job
                let without = r.posted.is_empty() || *job == Job::Unknown;
                let moved = r.path == "self" && without;
                let gone = || refused && attempt(r).is_some_and(|a| !holds(head, &a.roots));
                self.settled.contains(&r.op) && (moved || gone())
            })
    }
}

/// Whether the chain may still take `r`, whose state is `s`: a taxed payment's may after a revert too (OPL-0010).
fn lives(r: &Row, s: &OpState) -> bool {
    !s.is_terminal() || (r.payment.is_some() && matches!(s, OpState::Reverted { .. }))
}

/// Whether the head's windows still hold both roots of a proof.
fn holds(head: &HeadRoots, (note, asp): &(String, String)) -> bool {
    let has = |all: &[W], r: &str| all.iter().any(|w| hex(w) == *r);
    let none = *asp == hex(&[0; 32]);
    has(&head.roots, note)
        && (none || has(&head.assoc_roots, asp) || has(&head.asp_window().unwrap_or_default(), asp))
}

/// `submit`'s look at a withdraw: its group is as its prepare left it. `Argument`: a job of it read `dead` since, or it ended;
/// `PreparedStale`: another attempt was added, or the head is past the last block.
pub(crate) async fn fresh(sdk: &Arc<Sdk>, p: &Prepared) -> Result<(), SdkError> {
    let Some(row) = p.t.pool.get() else {
        return Ok(());
    };
    let Some(a) = &row.attempt else {
        return Ok(());
    };
    let (_, _, pool) = evm(sdk, &p.chain())?;
    if crate::op::head(&pool).await?.0 > row.until {
        return Err(SdkError::PreparedStale);
    }
    if a.n > 0 {
        Group::read(sdk, &a.group, true).await?.open()?;
    }
    match rows_of(sdk, &a.group).await?.len() == a.n as usize {
        true => Ok(()),
        false => Err(SdkError::PreparedStale),
    }
}

pub(super) fn line(n: &str, v: &str) -> ReviewField {
    field(n, v, v, Source::Derived)
}

pub(super) fn word(h: &str) -> Result<W, SdkError> {
    unhex(&h.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The set a withdraw's `valid_blocks` is one of: the chain profile's, else the SDK's `Limits`.
pub(super) fn offsets(sdk: &Sdk, chain: &str) -> Result<Vec<u64>, SdkError> {
    let c = sdk.chain(chain)?;
    let own = c.chain_profile.zether_pool.as_ref();
    let own = own.and_then(|p| p.valid_blocks.clone());
    Ok(own.unwrap_or_else(|| sdk.limits.pool_valid_blocks.clone()))
}

/// The label's place in the association tree at the head (`Argument`: no witness there), none without association.
pub(super) fn association(
    now: &Now,
    head: &HeadRoots,
    mode: u8,
    label: &W,
    at: Option<u64>,
) -> Result<Value, SdkError> {
    let path = |position: Value, s: &[W]| json!({"position": position, "siblings": s.iter().map(|w| hex(w)).collect::<Vec<_>>()});
    match mode {
        CHAIN_DERIVED => {
            let (at, tree) = at.zip(head.assoc.as_ref()).ok_or(SdkError::Argument)?;
            let i = usize::try_from(at).map_err(|_| SdkError::Argument)?;
            let own = tree.positions.get(i).filter(|p| p.label == *label);
            // an excluded label has no path the circuit takes
            own.filter(|p| !p.excluded).ok_or(SdkError::Argument)?;
            Ok(path(json!(at), &tree.path.ok_or(SdkError::Internal)?))
        }
        NAMED_ASP => {
            let roots = head.asp_window()?;
            let p = roots
                .iter()
                .find_map(|r| now.asp.get(r)?.path(label))
                .ok_or(SdkError::Argument)?;
            Ok(path(json!(p.position), &p.siblings))
        }
        _ => Ok(Value::Null),
    }
}

/// The hash of the credit record `R_w` the contract keeps (ZAP-0063): `Y_rcpt` and the four ciphertext points.
fn credit_hash(y_rcpt: &str, credit: &Value) -> Result<String, SdkError> {
    let mut b = unhex(y_rcpt)?;
    for k in ["cW", "dW", "cWa", "dWa"] {
        b.extend(unhex(text(credit, k)?)?);
    }
    // SAU-0039: the second auditor's copy is the record's last point
    if credit.get("cWa2").is_some() {
        b.extend(unhex(text(credit, "cWa2")?)?);
    }
    Ok(hex(&scaas_ua::keccak256(&b)))
}

/// The hash of a delivery record's bytes: `scheme ‖ kemCt ‖ sealedNote ‖ creatorMemo`.
pub(super) fn delivery_hash(d: &Value) -> Result<String, SdkError> {
    let scheme = d.get("kemScheme").ok_or(SdkError::Internal)?;
    let scheme = u8::try_from(crate::op::dec(scheme)?).map_err(|_| SdkError::Internal)?;
    let mut b = vec![scheme];
    for k in ["kemCt", "sealedNote", "creatorMemo"] {
        b.extend(unhex(text(d, k)?)?);
    }
    Ok(hex(&scaas_ua::keccak256(&b)))
}

/// What the note alone decides, once every read is made.
struct Spend {
    position: u64,
    label: W,
    opening: Value,
    /// the note's value
    v: u64,
    association: Value,
}

/// Builds one attempt of the withdraw `c`: the first (`group` none), or the next of its group; for the user's `own` account where the
/// person chose it, then no gateway is asked. `named`: the second auditor as the first build's caller names it, held to its review; one
/// with no word is a review itself, and `Ok(Err(…))` is its answer, nothing proved.
async fn build(
    sdk: &Arc<Sdk>,
    mut c: Choice,
    group: Option<String>,
    own: Option<Address>,
    named: Option<Named>,
) -> Result<Result<Arc<Prepared>, ZetherSecondReview>, SdkError> {
    super::pool_srs::ready()?;
    if !offsets(sdk, &c.scan.chain)?.contains(&c.valid_blocks) {
        return Err(SdkError::Argument);
    }
    let scan = c.scan.clone();
    let at = At::of(sdk, &scan.chain, &scan.token)?;
    let ua = word(&scan.ua)?;
    // the request that reaches the proof is the confirmed one (ZAP-0075)
    if let Some(r) = &c.request {
        if Some(&at.terms_of(r)?) != c.confirmed.as_ref() {
            return Err(SdkError::Argument);
        }
    }
    // --- every read first (CLI-SDK-0010, BCF-0003): the same ones whatever the note, its value or the proof ---
    // a public payout's recipient by its registry record (ZAP-0077); a hidden one's is not looked up (ZAP-0056)
    if let Payout::Public(leg) = &c.payout {
        let of = match leg {
            ZetherAnonLeg::Public => Receiver::Payee,
            ZetherAnonLeg::Zether => Receiver::ZetherAccount,
        };
        receiver_accepted(sdk, at.chain, at.token, &word(&c.recipient)?, of).await?;
    }
    let (chain_profile, _, _) = evm(sdk, at.chain)?;
    let t = terms(
        sdk,
        at.chain,
        at.token,
        &[0; 32],
        final_block(&chain_profile),
    )
    .await?;
    let second_ua = match &c.payout {
        Payout::Hidden {
            second: Some((ua, _)),
            ..
        } => Some(word(ua)?),
        _ => None,
    };
    let (aud, second) = audited(sdk, at.chain, at.token, second_ua).await?;
    let copy = auditor_copy(&c, &aud)?;
    let told = match &second {
        Some(s) => told(&at, &c, s, &aud, copy)?,
        None => vec![],
    };
    let shown = named
        .as_ref()
        .map(|n| super::zether_second::reviewed(n, &told))
        .transpose()?;
    let priced = match c.payout {
        Payout::Public(_) => Priced::Withdraw,
        Payout::Hidden {
            second: Some(_), ..
        } => Priced::WithdrawHiddenSecond,
        Payout::Hidden { .. } => Priced::WithdrawHidden,
        Payout::Taxed => return Err(SdkError::Argument),
    };
    let group = match group {
        Some(id) => {
            let g = Group::read(sdk, &id, true).await?;
            g.open()?;
            Some(g)
        }
        None => None,
    };
    let doors = match own {
        Some(_) => vec![],
        None => relayers(sdk, at.chain, &at.token, priced).await?,
    };
    let signer = KeyRef::Signed {
        signer: c.recipient.clone(),
    };
    let reads = Op::reads(sdk, at.chain, "zether", &signer, None)
        .await?
        .with_quote(sdk, at.chain, &signer, at.token)
        .await?;
    // CLI-SDK-0042: an entry no block takes is refused before the scan opens anything
    let (delivery, link) = (c.request.is_some(), aud.link);
    let (name, entry) = match &c.payout {
        Payout::Hidden { .. } => {
            let entry = PoolEntry::WithdrawHidden {
                delivery,
                link,
                second: second.is_some(),
            };
            (hidden_name(second.is_some()), entry)
        }
        Payout::Public(leg) => {
            let zether = *leg == ZetherAnonLeg::Zether;
            let entry = PoolEntry::Withdraw {
                zether,
                delivery,
                link,
            };
            ("ZetherPoolWithdrawCtx", entry)
        }
        Payout::Taxed => return Err(SdkError::Argument),
    };
    let variants = entry.variants(&t.facts())?;
    let op = (name, "zether");
    let priced = reads.fits(sdk, at.chain, op, &signer, &Value::Null, &variants)?;
    // SAU-0070: no figure is guessed for a form this chain was not measured with
    if second.is_some() && !priced {
        return Err(SdkError::GasUnquoted);
    }
    let (h, mut now) = scanned_with_head(sdk, &scan).await?;
    // --- and nothing asked from here: the head was read before the scan matched anything, whatever the note ---
    let mut head = now.head.take().ok_or(SdkError::Internal)?;
    let live = now.live(&c.note);
    let position = live.as_ref().ok().map(|l| l.position);
    let label_at = live.as_ref().ok().and_then(|l| {
        let i = now.kept.deposits.iter().position(|d| d[0] == l.label)?;
        u64::try_from(i).ok()
    });
    let deposit = label_at.filter(|_| t.association == CHAIN_DERIVED);
    // a store another scan moved on since: the head's read does not start where these pages end
    let follow = head.follow(&now.kept.leaves, position, deposit);
    follow.map_err(|_| SdkError::VaultFormat)?;
    let way = match (own, &group) {
        (Some(a), _) => Way::Own(a),
        (None, None) => {
            let first = c.relayers.first().ok_or(SdkError::Argument)?;
            Way::Gateway(confirmed(doors, first)?)
        }
        (None, Some(g)) => Way::Gateway(
            doors
                .into_iter()
                .find(|d| g.free(&d.source, &head))
                .ok_or(SdkError::NoFreeRelayer(None))?,
        ),
    };
    let live = live?;
    if c.position.is_some_and(|p| p != live.position) {
        return Err(SdkError::Argument);
    }
    // the depositor's own opening of a note it gave away only revokes it (ZAP-0022)
    let mut own = live
        .openings
        .into_iter()
        .filter(|(o, _)| o.get("kept").is_some());
    let ((opening, v), None) = (own.next().ok_or(SdkError::Argument)?, own.next()) else {
        return Err(SdkError::Argument);
    };
    let rest = c.amount.checked_add(way.fee());
    let rest = rest
        .and_then(|s| v.checked_sub(s))
        .ok_or(SdkError::Argument)?;
    // a chosen change is handed as chosen, never the residual of a fee
    if c.change.is_some_and(|q| q != rest) || (c.request.is_some() && !t.creator) {
        return Err(SdkError::Argument);
    }
    let s = Spend {
        position: live.position,
        label: live.label,
        opening,
        v,
        association: association(&now, &head, t.association, &live.label, label_at)?,
    };
    c.position = Some(s.position);
    c.rest = rest;
    if let Some(s) = shown.filter(|_| named.is_some_and(|n| n.confirm.is_none())) {
        return Ok(Err(s));
    }
    let until = head.block.checked_add(c.valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    super::pool::room(sdk, &c.scan.seed).await?;
    let out = prove(
        &at,
        h,
        (&now, &head, &aud, copy, second.as_ref()),
        (&c, &s, &way),
        t.creator,
        until,
    )
    .await?;
    // another operation's attempts over the same note, still able to land (ZAP-0059)
    let nf = text(out.pointer("/out").ok_or(SdkError::Internal)?, "nf")?.to_owned();
    let mut others = state::rows(sdk).await?;
    others.retain(|r| {
        let same = matches!(r.pool.as_ref().map(|p| &p.ends), Some(Ends::Withdraw { nf: n, .. }) if *n == nf);
        let own = |g: &Group| attempt(r).is_some_and(|a| a.group == g.id);
        same && r.holds_nonce() && !group.as_ref().is_some_and(own)
    });
    finish(Built {
        at: &at,
        ua,
        c,
        s,
        now,
        out,
        until,
        way,
        reads,
        signer,
        link: aud.link,
        copy,
        told,
        others,
        variants,
        group,
    })
    .map(Ok)
}

/// The context struct of a hidden payout, with a second auditor or without.
fn hidden_name(second: bool) -> &'static str {
    match second {
        true => "ZetherPoolWithdrawHiddenSecondAuditorCtx",
        false => "ZetherPoolWithdrawHiddenCtx",
    }
}

/// What a hidden payout to `c`'s recipient tells of its second auditor `s`, the payment itself first. `SecondAuditorAsParty`: the
/// recipient, or the token's auditor where it has its copy; the payer is not among them, for the chain shows none (SAU-0004).
fn told(
    at: &At<'_>,
    c: &Choice,
    s: &Second,
    aud: &Audited,
    copy: Option<bool>,
) -> Result<Vec<ReviewField>, SdkError> {
    let Payout::Hidden {
        second: Some((_, pay_id)),
        ..
    } = &c.payout
    else {
        return Err(SdkError::Internal);
    };
    let mut parties = vec![word(&c.recipient)?];
    if let (Some(true), Some((key, _))) = (copy, &aud.key) {
        let ua = scaas_ua::derive_ua(ZETHER_KIND, key, false);
        parties.push(ua.map_err(|_| SdkError::LegKeyMismatch)?);
    }
    s.apart(&parties)?;
    let mut out = vec![
        line("payment.chain", at.chain),
        line("payment.token", &hex(&at.token)),
        line("payment.recipient", &c.recipient),
        line("payment.amount", &c.amount.to_string()),
        line(
            "payment.auditor",
            if copy == Some(true) {
                "include"
            } else {
                "omit"
            },
        ),
    ];
    out.extend(s.told(Form::PoolHidden, Some(word(pay_id)?)));
    Ok(out)
}

/// Whether a hidden payout carries the auditor's copy (ZAP-0077's `auditorCopy`); none of a public one, whose amount all read.
fn auditor_copy(c: &Choice, aud: &Audited) -> Result<Option<bool>, SdkError> {
    let Payout::Hidden { auditor, .. } = &c.payout else {
        return Ok(None);
    };
    let mode = match (&aud.key, aud.full) {
        (None, _) => 0,
        (_, true) => 1,
        _ => 2,
    };
    let key = aud.key.as_ref().map(|(k, _)| k.as_slice());
    auditor_on(mode, key, *auditor).map(Some)
}

/// The proof, off the runtime's own threads: `ua-rs` holds the payee's terms and its amount to what it builds.
async fn prove(
    at: &At<'_>,
    h: ZetherPoolSpend,
    (now, head, aud, copy, second): (&Now, &HeadRoots, &Audited, Option<bool>, Option<&Second>),
    (c, s, way): (&Choice, &Spend, &Way),
    creator: bool,
    until: u64,
) -> Result<Value, SdkError> {
    let (_, from, pages) = now.page(s.position).ok_or(SdkError::Internal)?;
    let path = head.path.ok_or(SdkError::Internal)?;
    let auditor = aud
        .key
        .as_ref()
        .map(|(key, epoch)| json!({"key": hex(key), "epoch": epoch, "full": aud.full}));
    #[cfg(test)]
    if let Ok(mut proved) = at.sdk.proved_auditor.lock() {
        *proved = json!(auditor);
    }
    let payout = match &c.payout {
        Payout::Public(leg) => {
            json!({"public": {"leg": match leg { ZetherAnonLeg::Public => 1, ZetherAnonLeg::Zether => 2 }}})
        }
        Payout::Hidden {
            y_rcpt,
            second: named,
            ..
        } => {
            let copy = copy.ok_or(SdkError::Internal)?;
            let mut h = json!({"yRcpt": y_rcpt, "auditorCopy": copy});
            match (named, second) {
                (None, None) => {}
                (Some((ua, pay_id)), Some(s)) => {
                    let of = json!({"ua": ua, "key": hex(s.key().y), "payId": pay_id});
                    super::set(&mut h, "secondAuditor", of)?;
                }
                _ => return Err(SdkError::Internal),
            }
            json!({ "hidden": h })
        }
        Payout::Taxed => return Err(SdkError::Internal),
    };
    let shown = c
        .confirmed
        .as_ref()
        .map(|p| json!({"payee": p, "amount": c.rest}));
    let body = strip(json!({
        "args": {"domain": at.domain(), "creator": creator, "auditorLink": aud.link, "auditor": auditor,
            "index": s.position, "from": from, "pages": pages, "path": path.iter().map(|w| hex(w)).collect::<Vec<_>>(),
            "opening": s.opening, "association": s.association, "payout": payout, "recipient": c.recipient,
            "amount": c.amount, "relayer": hex(&way.relayer()), "fee": way.fee(), "validUntilBlock": until,
            "payee": c.request},
        "shown": shown,
    }));
    #[cfg(test)]
    at.sdk
        .proofs
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let run = at.sdk.heavy(move || {
        let body = json_bytes(&body)?;
        Ok(h.door("poolWithdraw", &body, &PoolHandles::default()))
    });
    serde_json::from_str(&run.await??).map_err(|_| SdkError::Internal)
}

struct Built<'a> {
    at: &'a At<'a>,
    ua: W,
    c: Choice,
    s: Spend,
    now: Now,
    out: Value,
    until: u64,
    way: Way,
    reads: crate::op::Reads,
    signer: KeyRef,
    link: bool,
    /// a hidden payout's: whether the auditor reads its amount
    copy: Option<bool>,
    /// what the payment tells of its second auditor
    told: Vec<ReviewField>,
    /// the rows of other operations over this note that may still land
    others: Vec<Row>,
    variants: Vec<String>,
    group: Option<Group>,
}

/// The prepared operation over the proof, offline.
fn finish(b: Built<'_>) -> Result<Arc<Prepared>, SdkError> {
    let hidden = matches!(b.c.payout, Payout::Hidden { .. });
    let second = matches!(
        b.c.payout,
        Payout::Hidden {
            second: Some(_),
            ..
        }
    );
    let v = |p: &str| b.out.pointer(p).ok_or(SdkError::Internal);
    let args = v("/entry")?.clone();
    let mut fields = args.clone();
    let f = fields.as_object_mut().ok_or(SdkError::Internal)?;
    f.remove("proof");
    f.remove("sigma");
    f.insert("linkOn".into(), json!(b.link));
    let w = f.get_mut("w").and_then(Value::as_object_mut);
    w.ok_or(SdkError::Internal)?.remove("chainUid");
    let (cmd, name) = match hidden {
        true => ("poolTypedWithdrawHidden", hidden_name(second)),
        false => ("poolTypedWithdraw", "ZetherPoolWithdrawCtx"),
    };
    let (message, id) = if second {
        let domain = PoolDomain {
            contract: b.at.token,
            chain_id: b.at.chain_id,
            chain_uid: b.at.chain_uid,
        };
        let typed = withdraw_hidden_second_auditor(&domain, &fields)?.statement;
        let typed = typed.ok_or(SdkError::Internal)?;
        let message = typed.to_value().get("message").cloned();
        (message, text(v("/out")?, "digest")?.to_owned())
    } else {
        let typed = free(cmd, &json!({"domain": b.at.domain(), "fields": fields}))?;
        let message = typed.pointer("/statement/message").cloned();
        (message, intent_id(&typed)?)
    };
    let delivery = b.c.request.is_some();
    let d = Draft {
        chain: b.at.chain.to_owned(),
        name,
        kind: "zether",
        contract: b.at.token,
        message: message.ok_or(SdkError::Internal)?,
        extra: args.clone(),
        signer: b.signer.clone(),
        expect: None,
        review: review(&b, hidden)?,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    let paid = (hex(&b.way.relayer()), b.way.fee());
    let relayer = match &b.way {
        Way::Gateway(d) => Some(ZetherAnonRelayer {
            gateway: d.gateway,
            relayer: paid.0.clone(),
            fee: paid.1.to_string(),
        }),
        Way::Own(_) => None,
    };
    let none = Some((Value::Null, crate::op::NATIVE_EVM));
    let p = Op::build(b.at.sdk, d, none, b.reads.by(b.way), None)?;
    if p.id() != id || text(v("/out")?, "digest")? != id {
        return Err(SdkError::Internal);
    }
    let of = |k: &str| Ok::<_, SdkError>(text(v("/out")?, k)?.to_owned());
    let (nf, leaf) = (of("nf")?, of("changeLeaf")?);
    let credit = match &b.c.payout {
        Payout::Hidden { y_rcpt, .. } => {
            Some((of("wMemo")?, credit_hash(y_rcpt, v("/out/credit")?)?))
        }
        _ => None,
    };
    let (group, n) = match &b.group {
        Some(g) => (g.id.clone(), g.rows.len()),
        None => (crate::vault::uuid4()?, 0),
    };
    let row = PoolRow {
        paid: Some(paid.clone()),
        ends: Ends::Withdraw {
            nf: nf.clone(),
            leaf: leaf.clone(),
            fee: paid.1,
            amount: (!hidden).then_some(b.c.amount),
            credit,
            delivery: match delivery {
                true => Some(delivery_hash(v("/entry/delivery")?)?),
                false => None,
            },
            taxed: None,
        },
        from: (
            b.now.kept.deposits.len() as u64,
            b.now.kept.spends.len() as u64,
        ),
        until: b.until,
        attempt: Some(PoolAttempt {
            group,
            n: u32::try_from(n).map_err(|_| SdkError::Internal)?,
            deliveries: b.now.cursor.delivery,
            roots: (of("root")?, of("aspRoot")?),
            variants: b.variants.clone(),
            dead: false,
        }),
        signer: None,
        variants: vec![],
    };
    let paid = match &b.c.request {
        Some(request) => Some((
            leaf,
            Paid {
                request: request.clone(),
                kem_pk_hash: text(request, "kemPkHash")?.to_owned(),
                from: json!({"change": {"v": b.c.rest, "label": hex(&b.s.label), "nf": nf}}),
                creator_memo: None,
            },
        )),
        None => None,
    };
    let mut choice = b.c;
    if let Some(r) = relayer.filter(|r| !choice.relayers.contains(r)) {
        choice.relayers.push(r);
    }
    choice.scan.asp = None;
    let kept = Kept {
        choice,
        ua: b.ua,
        paid,
        tax: None,
    };
    let set = p.t.gas_variants.set(b.variants).is_ok()
        && p.t.pool.set(row).is_ok()
        && p.t.choice.set(kept).is_ok();
    set.then_some(p).ok_or(SdkError::Internal)
}

/// The review's lines beside the statement's own fields: ZAP-0059's fee and links, ZAP-0052's warnings, ZAP-0075's payee.
fn review(b: &Built<'_>, hidden: bool) -> Result<Vec<ReviewField>, SdkError> {
    let c = &b.c;
    let mut out = vec![line("fee", &b.way.fee().to_string())];
    match &b.way {
        Way::Gateway(d) => {
            let covered = c.relayers.iter().any(|r| {
                r.relayer.eq_ignore_ascii_case(&hex(&d.relayer))
                    && units(&r.fee).ok() == Some(d.fee)
            });
            out.push(line(
                "relayer.confirmation",
                match covered {
                    true => "this relayer at this fee was confirmed",
                    false => {
                        "another relayer or another fee than the confirmed ones: confirm it again"
                    }
                },
            ));
        }
        own => out.extend(own.lines(OWN_LINK)),
    }
    out.extend([
        field(
            "request.amount",
            &c.amount.to_string(),
            &c.amount.to_string(),
            Source::Request,
        ),
        line("change", &c.rest.to_string()),
        line(
            "reveals",
            match hidden {
                true => "the recipient, the relayer, the fee and the time",
                false => "the recipient, the amount, the relayer, the fee and the time",
            },
        ),
    ]);
    if matches!(b.way, Way::Gateway(_)) {
        out.push(line(
            "self-relay",
            "an own account that sends it is public: the chain ties that account to this withdrawal",
        ));
    }
    if let Some(copy) = b.copy {
        out.push(line("auditor", if copy { "include" } else { "omit" }));
    }
    match &c.confirmed {
        None => out.push(line("payee", "self")),
        Some(p) => {
            let named = |n: &str, v: &str| field(n, v, v, Source::Request);
            out.extend([
                named("payee.recipient", &p.recipient),
                named("payee.kemVersion", &p.kem_version.to_string()),
                named("payee.kemPkHash", &p.kem_pk_hash),
                named("payee.k", &p.k.to_string()),
                named("payee.aK", &p.a_k),
                line("payee.amount", &c.rest.to_string()),
                line(
                    "payee.rest",
                    "the rest of the note leaves the pool in the same transaction",
                ),
            ]);
        }
    }
    out.extend(b.told.iter().cloned());
    let depositor = b.now.depositor(&b.s.label);
    let recipient = word(&c.recipient)?;
    if depositor == Some(recipient) {
        out.push(line(
            "warning.recipient",
            "the recipient made this note's deposit: the withdrawal ties the two",
        ));
    }
    let whole = !hidden && c.amount.checked_add(b.way.fee()) == Some(b.s.v);
    let source = match (whole, depositor) {
        (true, Some(_)) => b.now.label_source(&b.at.chain_uid, &b.at.token, &b.s.label),
        _ => None,
    };
    if source.is_some_and(|(s, _)| s == HIDDEN) {
        out.push(line(
            "warning.amount",
            "the whole note in public shows what its hidden deposit hid: its amount",
        ));
    }
    let live = b.group.iter().flat_map(Group::live);
    let live = live.map(|(r, ..)| (format!("live.{}", attempt(r).map_or(0, |a| a.n)), r));
    let others = b.others.iter().enumerate();
    // one note, one nullifier: at most one of them and this one lands
    let others = others.map(|(i, r)| (format!("live.other.{i}"), r));
    for (name, r) in live.chain(others) {
        out.push(line(&name, &able(r)?));
    }
    Ok(out)
}

/// What an own account's withdraw ties to it.
const OWN_LINK: &str =
    "this account sends it: the chain shows it beside this withdrawal, its nullifier and its payout, for good";

/// The line of an attempt that may still land: whom it pays and how much, or the own account that sent it. One nullifier: a gateway
/// given another attempt sees that account beside its client's.
pub(super) fn able(r: &Row) -> Result<String, SdkError> {
    let paid = r.pool.as_ref().and_then(|p| p.paid.as_ref());
    let (relayer, fee) = paid.ok_or(SdkError::Internal)?;
    let paid = format!("still able to land: relayer {relayer}, fee {fee}");
    let Some(who) = r.payer.as_deref().filter(|_| r.path == "self") else {
        return Ok(paid);
    };
    let ties = "a gateway given another attempt can tie its client to that account";
    Ok(match r.door {
        Some(_) => format!("{paid}, sent by the own account {who}: {ties}"),
        None => format!("still able to land: sent by the own account {who}, fee {fee}: {ties}"),
    })
}

/// Adds to the review of a later attempt what each earlier live one pays and leaves, as sealed with it.
async fn earlier(sdk: &Arc<Sdk>, group: &str, p: &Prepared) -> Result<(), SdkError> {
    for r in rows_of(sdk, group)
        .await?
        .iter()
        .filter(|r| r.holds_nonce())
    {
        let (Some(c), Some(a)) = (kept(sdk, r).await?, attempt(r)) else {
            continue;
        };
        p.add_review(line(&format!("live.{}.amount", a.n), &c.amount.to_string()));
        p.add_review(line(&format!("live.{}.change", a.n), &c.rest.to_string()));
    }
    Ok(())
}

/// The next attempt of the withdraw `op` is one of, from its latest choice, `revise`d by the person: its change, its payout.
pub(crate) async fn again(
    sdk: &Arc<Sdk>,
    op: &str,
    revise: Option<(Option<String>, Option<String>)>,
    own: Option<Address>,
) -> Result<Arc<Prepared>, SdkError> {
    let row = state::row(sdk, op).await?;
    let group = attempt(&row).ok_or(SdkError::Argument)?.group.clone();
    let rows = rows_of(sdk, &group).await?;
    let last = rows.last().ok_or(SdkError::Internal)?;
    let locked = SdkError::Ua(scaas_ua::wallet::Error::WalletLocked);
    let mut c = kept(sdk, last).await?.ok_or(locked)?;
    if c.payout == Payout::Taxed {
        return Err(SdkError::Argument);
    }
    if let Some((change, payout)) = revise {
        if c.change.is_none() || (change.is_none() && payout.is_none()) {
            return Err(SdkError::Argument);
        }
        if let Some(q) = change {
            c.change = Some(units(&q)?);
        }
        if let Some(w) = payout {
            c.amount = units(&w)?;
        }
    }
    let p = Box::pin(build(sdk, c, Some(group.clone()), own, None)).await?;
    let p = p.map_err(|_| SdkError::Internal)?;
    earlier(sdk, &group, &p).await?;
    reviewed(sdk, p).await
}

/// The operation `op` is an attempt of, over every attempt.
async fn operation(sdk: &Arc<Sdk>, op: &str) -> Result<ZetherAnonWithdrawState, SdkError> {
    let row = state::row(sdk, op).await?;
    let group = attempt(&row).ok_or(SdkError::Argument)?.group.clone();
    let g = Group::read(sdk, &group, true).await?;
    let landed: Vec<&(Row, OpState, Job)> = g
        .rows
        .iter()
        .filter(|(_, s, _)| matches!(s, OpState::Landed { .. }))
        .collect();
    // landed; else what can still land; else what the note's record did; else the last expiry
    let state = landed.first().copied().or_else(|| g.live().last());
    let state = state.or_else(|| {
        let mut all = g.rows.iter().rev();
        all.find(|(_, s, _)| matches!(s, OpState::Consumed { .. }))
    });
    let state = state.or(g.rows.last()).ok_or(SdkError::Internal)?.1.clone();
    let ends = landed
        .first()
        .and_then(|(r, ..)| r.pool.as_ref())
        .map(|p| &p.ends);
    let (payout_proven, change_proven) = match ends {
        Some(Ends::Withdraw {
            credit, delivery, ..
        }) => (credit.is_some(), delivery.is_some()),
        _ => (false, false),
    };
    let landed = landed.iter().map(|(r, ..)| r.op.clone()).collect();
    let dead = g.dead();
    let mut attempts = vec![];
    for (r, st, job) in g.rows {
        let p = r.pool.as_ref().ok_or(SdkError::Internal)?;
        let (relayer, fee) = p.paid.clone().ok_or(SdkError::Internal)?;
        let c = kept(sdk, &r).await?;
        let (job, job_reason) = match job {
            Job::Is(s) => (Some(s.state), s.reason),
            _ => (None, None),
        };
        attempts.push(ZetherAnonAttempt {
            op: r.op.clone(),
            state: st,
            relayer,
            fee: fee.to_string(),
            valid_until_block: p.until,
            job,
            job_reason,
            amount: c.as_ref().map(|c| c.amount.to_string()),
            change: c.as_ref().map(|c| c.rest.to_string()),
        });
    }
    Ok(ZetherAnonWithdrawState {
        group,
        state,
        attempts,
        landed,
        payout_proven,
        change_proven,
        dead,
    })
}

/// The first build of a withdraw.
struct First {
    scan: ZetherAnonScanRequest,
    note: ZetherAnonNoteRef,
    position: u64,
    payout: Payout,
    recipient: String,
    amount: String,
    relayers: Vec<ZetherAnonRelayer>,
    own_account: Option<String>,
    own_link: Option<ConfirmPayerLink>,
    payee: Option<AnonPayee>,
    confirmed: Option<AnonPayeeTerms>,
    change: Option<String>,
    valid_blocks: u64,
}

async fn first(
    sdk: &Arc<Sdk>,
    r: First,
    named: Option<Named>,
) -> Result<Result<Arc<Prepared>, ZetherSecondReview>, SdkError> {
    let own = own(r.own_account.as_ref(), !r.relayers.is_empty())?;
    // a review proves nothing and sends nothing from that account
    let review = named.as_ref().is_some_and(|n| n.confirm.is_none());
    if !review || r.own_link.is_some() {
        linked(own, r.own_link.as_ref())?;
    }
    let recipient = hex(&word(&r.recipient)?);
    let change = r.change.as_deref().map(units).transpose()?;
    if change.is_some() && r.payee.is_none() {
        return Err(SdkError::Argument);
    }
    let amount = units(&r.amount)?;
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), false)
        .await?;
    let c = Choice {
        op: String::new(),
        note: r.note,
        position: Some(r.position),
        payout: r.payout,
        recipient,
        amount,
        relayers: r.relayers,
        request,
        confirmed: r.confirmed,
        change,
        valid_blocks: r.valid_blocks,
        rest: 0,
        scan: r.scan,
    };
    Box::pin(build(sdk, c, None, own, named)).await
}

/// The first build of a hidden payout, or its review.
async fn hidden(
    sdk: &Arc<Sdk>,
    req: ZetherAnonWithdrawHidden,
    review: bool,
) -> Result<Result<Arc<Prepared>, ZetherSecondReview>, SdkError> {
    let y = unhex(&req.y_rcpt.to_ascii_lowercase())?;
    let of = scaas_ua::derive_ua(ZETHER_KIND, &y, false).ok();
    if of != Some(word(&req.recipient)?) {
        return Err(SdkError::AnonRecipientKeyMismatch);
    }
    let second = req.second_auditor.as_ref();
    let named = second.map(|s| s.named(review)).transpose()?;
    let r = First {
        scan: req.scan,
        note: req.note,
        position: req.position,
        payout: Payout::Hidden {
            y_rcpt: hex(&y),
            auditor: req.auditor,
            second: named.as_ref().map(|n| (hex(&n.ua), hex(&n.pay_id))),
        },
        recipient: req.recipient,
        amount: req.amount,
        relayers: req.relayers,
        own_account: req.own_account,
        own_link: req.own_link,
        payee: req.payee,
        confirmed: req.confirmed,
        change: req.change,
        valid_blocks: req.valid_blocks,
    };
    first(sdk, r, named).await
}

impl super::Confidential {
    /// The gateways a withdraw from `token`'s pool may go through, each with its payee and its own least fee for the entry
    /// (`hidden`: the hidden-amount one), for the person to confirm (ZAP-0059, ZAP-0089). `SubmitPathNone`: none.
    pub async fn zether_anon_withdraw_relayers(
        &self,
        chain: String,
        token: String,
        hidden: bool,
    ) -> Result<Vec<ZetherAnonRelayer>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                let e = match hidden {
                    true => Priced::WithdrawHidden,
                    false => Priced::Withdraw,
                };
                let all = relayers(&sdk, &chain, &at.token, e).await?;
                Ok(all
                    .into_iter()
                    .map(|d| ZetherAnonRelayer {
                        gateway: d.gateway,
                        relayer: hex(&d.relayer),
                        fee: d.fee.to_string(),
                    })
                    .collect())
            })
            .await
    }

    /// Prepares a withdraw (ZAP-0077), proved here for the first of the confirmed relayers once every read is made; the
    /// reference string must be loaded (`PoolTranscript`). The amount is the caller's, neither rounded nor split: the review
    /// warns (ZAP-0052). `submit` sends it to that gateway; `Op::submit_linked` from the user's own account, on the
    /// confirmation that names it, the fee still that gateway's. With `own_account` it is built for that account, at no relayer and no
    /// fee, once `own_link` names it (`ConfirmationMissing`: nothing read of the pool or proved), and `submit` sends it from there
    /// alone. `Argument`: no such live note, one with no witness at the head (its state is the scan's), a
    /// `valid_blocks` that is none of the chain's offsets, another relayer or fee than the gateway's, an amount the note does
    /// not cover, a change payee without `CREATOR`, a chosen change that is not what the amount and the fee leave; the
    /// payee's refusals ([`Self::zether_anon_payee_terms`]); an own account beside a relayer; `SubmitPathNone`: no gateway takes it and
    /// no own account was chosen, the two ways it has.
    pub async fn zether_anon_withdraw(
        &self,
        req: ZetherAnonWithdraw,
    ) -> Result<Arc<Prepared>, SdkError> {
        unsupported(req.second_auditor.as_ref())?;
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        let r = First {
            scan: req.scan,
            note: req.note,
            position: req.position,
            payout: Payout::Public(req.leg),
            recipient: req.recipient,
            amount: req.amount,
            relayers: req.relayers,
            own_account: req.own_account,
            own_link: req.own_link,
            payee: req.payee,
            confirmed: req.confirmed,
            change: req.change,
            valid_blocks: req.valid_blocks,
        };
        self.sdk
            .spawn(async move {
                let p = first(&sdk, r, None).await?;
                reviewed(&sdk, p.map_err(|_| SdkError::Internal)?).await
            })
            .await
    }

    /// [`Self::zether_anon_withdraw`] of a hidden amount to a Zether account (ZAP-0077). `AnonRecipientKeyMismatch`: the key
    /// is not the recipient UA's, told here with nothing read; `Argument` also for an auditor choice the token's mode refuses.
    pub async fn zether_anon_withdraw_hidden(
        &self,
        req: ZetherAnonWithdrawHidden,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let p = hidden(&sdk, req, false).await?;
                reviewed(&sdk, p.map_err(|_| SdkError::Internal)?).await
            })
            .await
    }

    /// Everything [`Self::zether_anon_withdraw_hidden`] with a second auditor will say of that auditor, before anything is proved: who
    /// it is, where the token has its key, that it is public beside the payee and what that costs the payer, what it reads, the reference,
    /// and the private way in its place. The payment takes the word of it in [`ZetherSecondAuditor::confirm`]. `Argument`: no second
    /// auditor. That call's refusals, and `SecondAuditorRequired`, `SecondAuditorKeyMissing`, `SecondAuditorAsParty` as the token names
    /// them; `GasUnquoted` on a chain without a measured row of this form.
    pub async fn zether_anon_withdraw_hidden_second_auditor_review(
        &self,
        req: ZetherAnonWithdrawHidden,
    ) -> Result<ZetherSecondReview, SdkError> {
        if req.second_auditor.is_none() {
            return Err(SdkError::Argument);
        }
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                match hidden(&sdk, req, true).await? {
                    Err(shown) => Ok(shown),
                    Ok(_) => Err(SdkError::Internal),
                }
            })
            .await
    }

    /// Prepares the next attempt of the withdraw `op` is an attempt of (ZAP-0059, ZAP-0060): the choice kept with it proved
    /// again at the head for the first gateway of the list that holds no job of it, its relayer and fee in the review beside
    /// every earlier attempt that can still land; sent by `submit` like the first. With `own_account`, confirmed by `own_link`, for that
    /// account in place of a gateway, at no fee, also where every gateway holds one. `NoFreeRelayer`: every gateway does;
    /// `Argument`: a job of it read `dead`, or it ended (a new withdraw is a new call), a chosen change the new fee does not
    /// leave ([`Op::revise`]), a taxed payment, whose next attempt is [`Self::zether_anon_tax_pay`]'s, no witness at the head; `WalletLocked`: the wallet's pool was not opened in this session. In each
    /// of them nothing is proved or posted and the sent attempts are followed on.
    pub async fn zether_anon_withdraw_next(
        &self,
        op: String,
        own_account: Option<String>,
        own_link: Option<ConfirmPayerLink>,
    ) -> Result<Arc<Prepared>, SdkError> {
        let own = own(own_account.as_ref(), false)?;
        linked(own, own_link.as_ref())?;
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { again(&sdk, &op, None, own).await })
            .await
    }

    /// The withdraw `op` is an attempt of, over all its attempts (ZAP-0077): told from the pool's records at the final block,
    /// each compared in every public field; what a gateway reports stands beside it and ends nothing. `Argument`: no withdraw.
    pub async fn zether_anon_withdraw_state(
        &self,
        op: String,
    ) -> Result<ZetherAnonWithdrawState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { operation(&sdk, &op).await })
            .await
    }
}

#[cfg(test)]
#[path = "pool_withdraw_tests.rs"]
pub(crate) mod tests;
