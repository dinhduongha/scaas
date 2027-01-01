// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wallet's door of a Zether pool entry (Zether anonymity L4 Task 18; ZAP-0059, ZAP-0077, ZAP-0089 to ZAP-0091): which
//! gateways take it, what each is paid, the id it is posted under and what a gateway reports of it. The announce is read of
//! the gateways that announce the chain profile's own chain, bounded; nothing authenticates it further, so nothing here
//! rests on it but where a post goes: the relayer and the fee it names are bound by the proof or the signature after the
//! user confirmed them, and a wrong one costs a refused job.
//!
//! A relayer-bound entry (either withdraw, a hidden deposit) goes to the one gateway it was built for, on every send of its
//! row, never to another, at a zero fee too. A fee-0 entry (a public deposit, a ragequit, an ASP root) goes to every gateway
//! that lists it for the token; none: `SubmitPathNone`. The user's own account is the other path of each, on the user's choice
//! alone (ZAP-0059 "The own account"): it asks no gateway and nothing here ever takes it instead of one. Zether ≠ PQZ: the other
//! design's entries are not read here. UNAUDITED.
// only the pool's own calls build for a gateway; without them the generic rows still pass by
#![cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
use super::prepared::Prepared;
use super::row::{Counted, Ends, PoolRow};
use super::state::Row;
use super::{unhex, ReviewField, Source, SubmitPath};
use crate::wallet::families::announces;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::node::{
    pqz_pool_token, zether_pool_token, IntentStatus, NodeClient, SubmitOutcome, ZetherPoolToken,
};
use serde_json::Value;
use std::sync::Arc;

/// A pool entry door A takes, by what its post is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolEntry {
    /// either withdraw and the taxed payment: `w.relayer` (`p.relayer`) is bound by the proof
    Withdraw,
    /// the hidden deposit: `t.beneficiaryUA` is bound by the depositor's signature
    DepositHidden,
    /// an entry that pays no relayer: a signed one, or the PQZ pool's step 2
    Fee0,
    /// a spend of the PQZ pool or what it owes: its proof binds its relayer, and the row says which ([`bound_to`])
    Bound,
}

/// The pool entry of a row or a prepared operation by its domain kind and contract function; `None`: any other operation.
pub(crate) fn pool_entry(kind: &str, entry: &str) -> Option<PoolEntry> {
    match (kind, entry) {
        (
            "zether",
            "mtxPoolWithdraw"
            | "mtxPoolWithdrawHidden"
            | "mtxPoolPayWithTax"
            | "mtxPoolWithdrawHiddenSecondAuditor"
            | "mtxPoolPayWithTaxSecondAuditor",
        ) => Some(PoolEntry::Withdraw),
        ("zether", "mtxPoolDepositHidden") => Some(PoolEntry::DepositHidden),
        ("zether", "mtxPoolDepositPublic" | "mtxPoolRagequit" | "mtxPoolSetAspRoot") => {
            Some(PoolEntry::Fee0)
        }
        // PQP-0124, PQP-0169; the step 2 of a hidden deposit nobody signs (PQP-0091)
        (
            "pqz",
            "mtxPoolDepositPublic"
            | "mtxPoolDepositComplete"
            | "mtxPoolRagequit"
            | "mtxPoolPostAspRoot",
        ) => Some(PoolEntry::Fee0),
        // PQP-0093, PQP-0116
        (
            "pqz",
            "mtxPoolWithdraw"
            | "mtxPoolWithdrawHidden"
            | "mtxPoolWithdrawStepA"
            | "mtxPoolWithdrawStepB"
            | "mtxPoolPayWithTax"
            | "mtxPoolWithdrawHiddenSecondAuditor"
            | "mtxPoolWithdrawStepASecondAuditor"
            | "mtxPoolWithdrawStepBSecondAuditor"
            | "mtxPoolPayWithTaxSecondAuditor"
            | "mtxPoolLink",
        ) => Some(PoolEntry::Bound),
        _ => None,
    }
}

/// Step 1 of a hidden deposit into the PQZ pool: a pool entry for the own account's rule (PQP-0093), and to a gateway a signed operation
/// like any other, so [`pool_entry`] does not name it.
fn step_one(kind: &str, entry: &str) -> bool {
    kind == "pqz" && entry == "mtxPoolDepositHidden"
}

/// Whether the own account sends the entry only by the user's choice, never by `Auto`.
pub(super) fn chosen_alone(kind: &str, entry: &str) -> bool {
    pool_entry(kind, entry).is_some() || step_one(kind, entry)
}

/// The one gateway the PQZ pool row `r` of `entry` on `token` goes to, once it still names the row's relayer among its lanes and asks
/// no more than the row's fee. `SubmitPathNone`: it does not, it left the list, or the row was built for none.
#[cfg(feature = "pqz")]
async fn bound_to(
    sdk: &Sdk,
    chain: &str,
    (token, entry): (&[u8; 20], &str),
    r: Option<&crate::confidential::pqz_pool::ops::PoolRow>,
) -> Result<u32, SdkError> {
    use crate::confidential::pqz_pool::relay::Priced;
    let r = r.ok_or(SdkError::SubmitPathNone)?;
    let i = position(
        sdk,
        chain,
        r.door.as_deref().ok_or(SdkError::SubmitPathNone)?,
    )?;
    let said = announces(sdk, chain, Some(i)).await?;
    let mut said = said.iter();
    let t = said.find_map(|(_, c)| pqz_pool_token(c, token).ok().flatten());
    let t = t.ok_or(SdkError::SubmitPathNone)?;
    let lane = r.relayer.is_some_and(|a| t.relayers.contains(&a));
    let least = Priced::of(entry).and_then(|e| e.least(&t.fee_min));
    match lane && least.is_some_and(|m| m <= r.fee) {
        true => Ok(i),
        false => Err(SdkError::SubmitPathNone),
    }
}

/// [`has_path`] of a spend of the PQZ pool or what it owes: a gateway's goes there alone, one built for the own account from that account
/// alone, one that names no sender from the account the submit confirms.
#[cfg(feature = "pqz")]
fn bound_path(sdk: &Sdk, p: &Prepared, path: &SubmitPath) -> Result<(), SdkError> {
    let r = p.t.pqz_pool.get().ok_or(SdkError::Argument)?;
    let ok = match path {
        SubmitPath::SelfRelay { payer } => {
            let from = super::quote::payer_address(sdk, payer)?;
            r.door.is_none() && r.relayer.is_none_or(|a| a == from)
        }
        _ => r.door.is_some(),
    };
    ok.then_some(()).ok_or(SdkError::Argument)
}

/// [`admit`] of a spend of the PQZ pool or what it owes, on a path [`bound_path`] took. From an account of the user's own: the one its
/// proof names, which the display showed at its prepare, or, for a continuation that names none, the one `link` names.
#[cfg(feature = "pqz")]
async fn admit_bound(
    sdk: &Sdk,
    p: &Prepared,
    path: &SubmitPath,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<String>, SdkError> {
    let row = p.t.pqz_pool.get();
    if let SubmitPath::SelfRelay { payer } = path {
        if row.is_none_or(|r| r.relayer.is_none()) || link.is_some() {
            linked(Some(super::quote::payer_address(sdk, payer)?), link)?;
        }
        return Ok(None);
    }
    let of = (&p.t.entry_contract(), &*p.entry());
    bound_to(sdk, &p.chain(), of, row).await?;
    Ok(row.and_then(|r| r.door.clone()))
}

#[cfg(not(feature = "pqz"))]
async fn admit_bound(
    _: &Sdk,
    _: &Prepared,
    _: &SubmitPath,
    _: Option<&ConfirmPayerLink>,
) -> Result<Option<String>, SdkError> {
    Err(SdkError::FeatureMissing)
}

/// A priced entry, before it is built for a relayer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Priced {
    Withdraw,
    WithdrawHidden,
    /// the same with a second auditor: no gateway announces a minimum of this entry yet, so none takes it
    WithdrawHiddenSecond,
    /// with the token's `confidentialFee()` as the chain gave it: the inner fee is the token's, never a gateway's
    DepositHidden {
        confidential_fee: u64,
    },
}

/// One gateway a relayer-bound entry may be built for: its index in the chain profile's list, its source id, the payee the
/// proof or the signature binds, the fee that payee is paid there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Door {
    pub gateway: u32,
    pub source: String,
    pub relayer: [u8; 32],
    pub fee: u64,
}

/// The path an entry is built for: one gateway, or the user's own account (ZAP-0059 "The own account"), whose build pays nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Way {
    Gateway(Door),
    Own(Address),
}

/// What every own-account review says, in both pools (PQP-0093, ZAP-0059 "The own account").
const STANDS: &str = "the account's other transactions stand beside this one for good: an account that sends both a deposit and the \
     withdrawal of its note ties the two through itself, and the pool then hides nothing for that note";

/// The account a prepared pool entry goes from.
enum Sender {
    Gateway,
    Own(Address),
    /// none is named before the submit: the path alone is the choice, or the entry names no sender
    Any,
}

fn sender(p: &Prepared) -> Sender {
    if let Some(a) = p.t.own {
        return Sender::Own(a);
    }
    #[cfg(feature = "pqz")]
    if let Some(r) = p.t.pqz_pool.get().filter(|r| r.door.is_none()) {
        if pool_entry(p.t.kind, &p.entry()) == Some(PoolEntry::Bound) {
            return r
                .relayer
                .map_or(Sender::Any, |a| Sender::Own(Address::from(a)));
        }
    }
    match chosen_alone(p.t.kind, &p.entry()) && by_path(&p.entry()) {
        true => Sender::Any,
        false => Sender::Gateway,
    }
}

/// Whether `entry` puts a note into its pool; `None`: neither that nor a withdrawal of one.
fn deposits(entry: &str) -> Option<bool> {
    match entry {
        "mtxPoolDepositPublic" | "mtxPoolDepositHidden" | "mtxPoolDepositComplete" => Some(true),
        "mtxPoolPostAspRoot" | "mtxPoolSetAspRoot" => None,
        _ => Some(false),
    }
}

/// What this wallet's own rows hold on the other side of the pool `(kind, chain, token)` than `entry`, sent by the account `who`, or by any
/// of its own: a deposit for a withdrawal, a withdrawal for a deposit. No node is asked, so a restored wallet has none; a hidden set's
/// row is never named.
pub(crate) async fn tied(
    sdk: &Sdk,
    (kind, chain, token, entry): (&str, &str, &[u8; 20], &str),
    who: Option<Address>,
) -> Result<Vec<ReviewField>, SdkError> {
    let (own, token) = (deposits(entry) == Some(true), super::hex(token));
    let who = who.map(|a| format!("{a:#x}"));
    let mut out = vec![];
    for r in super::state::rows(sdk).await? {
        let here = r.kind == kind && r.chain == chain && r.contract.eq_ignore_ascii_case(&token);
        let of = here && r.hidden.is_none() && r.path == "self" && chosen_alone(&r.kind, &r.entry);
        let Some(payer) = r.payer.filter(|_| of && deposits(&r.entry) == Some(!own)) else {
            continue;
        };
        if who.as_ref().is_none_or(|w| payer.eq_ignore_ascii_case(w)) {
            let name = match own {
                true => "own-account.withdrawal",
                false => "own-account.deposit",
            };
            let v = format!("{}, sent by {payer}", r.op);
            out.push(super::field(name, &v, &v, Source::Derived));
        }
    }
    Ok(out)
}

/// An attempt at a first spend as its row holds it: its operation, its number there, the last block it may land in.
fn attempt(row: &Row) -> Option<(&str, u32, Option<u64>)> {
    #[cfg(feature = "pqz")]
    if let Some(p) = &row.pqz_pool {
        let first = p.class == super::row::pqz::Class::FirstSpend;
        return first.then_some((p.group.as_str(), p.n, p.until));
    }
    let p = row.pool.as_ref()?;
    let a = p.attempt.as_ref()?;
    Some((&a.group, a.n, Some(p.until)))
}

/// The prepared pool entry `p` with what its review says of the user's own account, one set of lines for both pools: beside
/// [`Way::lines`] the rows [`tied`] finds, each earlier attempt that may still land first, and what a gateway given any attempt knows.
pub(crate) async fn reviewed(sdk: &Sdk, p: Arc<Prepared>) -> Result<Arc<Prepared>, SdkError> {
    let (from, entry) = (sender(&p), p.entry());
    let say = |n: &str, v: &str| p.add_review(super::field(n, v, v, Source::Derived));
    let who = match from {
        Sender::Gateway => None,
        Sender::Own(a) => Some(Some(a)),
        Sender::Any => {
            say(
                "self-relay",
                &format!("an own account that sends it is public beside it: {STANDS}"),
            );
            Some(None)
        }
    };
    if let Some(who) = who {
        let of = (p.t.kind, &*p.chain(), &p.t.entry_contract(), &*entry);
        for f in tied(sdk, of, who).await? {
            p.add_review(f);
        }
    }
    let group = p.t.pool.get().and_then(|r| r.attempt.as_ref());
    let group = group.map(|a| a.group.clone());
    #[cfg(feature = "pqz")]
    let group = group.or(p.t.pqz_pool.get().map(|r| r.group.clone()));
    let Some(group) = group else { return Ok(p) };
    let first = p.t.pool.get().is_some();
    #[cfg(feature = "pqz")]
    let first = {
        let spend = super::row::pqz::Class::FirstSpend;
        first || p.t.pqz_pool.get().is_some_and(|r| r.class == spend)
    };
    let rows = super::state::rows(sdk).await?;
    let tried = rows.iter().filter_map(|r| Some((r, attempt(r)?)));
    let (mut gateway, mut own) = (false, None);
    for (r, (_, n, until)) in tried.filter(|(_, a)| a.0 == group) {
        gateway |= !r.posted.is_empty() || r.path == "gateway";
        own = own.or(r.payer.as_ref().filter(|_| r.path == "self"));
        if !(first && matches!(from, Sender::Own(_)) && r.may_land()) {
            continue;
        }
        if r.path != "self" {
            say(
                &format!("live.{n}.first"),
                "that attempt's relayer can land it first and take its fee: this account's transaction then fails, costs its gas and \
                 still shows the account beside the nullifier and the recipient",
            );
        }
        if let Some(b) = until {
            let v = format!(
                "{b} is its last block: once that has passed at a final block, neither can happen"
            );
            say(&format!("live.{n}.until"), &v);
        }
    }
    match (from, own) {
        (Sender::Own(_), _) if gateway => say(
            "own-account.gateway",
            "a gateway given any attempt of this operation knows its nullifier, and so ties its client to this account",
        ),
        (Sender::Gateway, Some(who)) => say(
            "own-account.gateway",
            &format!("this gateway sees the nullifier that the own account {who} sent, and so ties its client to that account"),
        ),
        _ => {}
    }
    Ok(p)
}

/// `r` on the path of the PQZ pool's entry `entry`, which pays nobody, before a note or a credit is opened and before a proof
/// (ARCH-POS-0013): the user's own account `own`, for which no announce is read, else the gateways that list it. `SubmitPathNone`: neither.
#[cfg(feature = "pqz")]
pub(crate) async fn routed(
    sdk: &Sdk,
    r: super::prepared::Reads,
    (chain, token, entry): (&str, &[u8; 20], &str),
    own: Option<Address>,
) -> Result<super::prepared::Reads, SdkError> {
    Ok(match own {
        Some(a) => r.by(Way::Own(a)),
        None => r.with_listing(fee0_gateways(sdk, chain, token, "pqz", entry).await?),
    })
}

/// The own account a request names, on the confirmation beside it, before anything is read: [`own`] and [`linked`].
#[cfg(feature = "pqz")]
pub(crate) fn chosen(
    account: Option<&String>,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<Address>, SdkError> {
    let own = own(account, false)?;
    linked(own, link)?;
    Ok(own)
}

impl Way {
    pub(crate) fn relayer(&self) -> [u8; 32] {
        match self {
            Way::Gateway(d) => d.relayer,
            Way::Own(_) => [0; 32],
        }
    }

    pub(crate) fn fee(&self) -> u64 {
        match self {
            Way::Gateway(d) => d.fee,
            Way::Own(_) => 0,
        }
    }

    /// The review's lines of the own account: which one, and `ties`, what the chain shows beside it.
    pub(crate) fn lines(&self, ties: &str) -> Vec<ReviewField> {
        let Way::Own(a) = self else { return vec![] };
        let line = |n: &str, v: &str| super::field(n, v, v, Source::Request);
        vec![
            line("own-account", &a.to_string()),
            line("own-account.link", ties),
            super::field("own-account.stands", STANDS, STANDS, Source::Derived),
        ]
    }
}

/// One gateway a taxed payment may be built for (ZPX-0015): [`Door`] before its fee is known, which the token's terms and the
/// payment's hidden fee decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaxDoor {
    pub gateway: u32,
    pub source: String,
    pub relayer: [u8; 32],
    /// what the gateway takes at the least, over both fees, in token base units
    pub least: u128,
    /// whom a hidden fee must pay to count there
    pub hidden: Option<[u8; 32]>,
}

impl TaxDoor {
    /// The door at its least public fee, in shielded units, for a payment whose hidden fee counts `floor` base units there (0:
    /// none, or paid to nobody this gateway names). `None`: no fee of this payment is enough.
    pub(crate) fn at(&self, floor: u128, scale: u128) -> Option<Door> {
        let left = self.least.saturating_sub(floor);
        let fee = u64::try_from(
            left.checked_add(scale.checked_sub(1)?)?
                .checked_div(scale)?,
        )
        .ok()?;
        // with no fee recipient a public fee is paid to nobody (`FeeWithoutRelayer`)
        (fee == 0 || self.relayer != [0; 32]).then(|| Door {
            gateway: self.gateway,
            source: self.source.clone(),
            relayer: self.relayer,
            fee,
        })
    }
}

impl Counted {
    fn meets(&self, t: &ZetherPoolToken) -> bool {
        let of = |s: &str| s.parse::<u128>().ok();
        let hidden = match (&self.hidden, t.hidden_fee_ua) {
            (Some((ua, floor)), Some(named)) if *ua == super::hex(&named) => of(floor),
            _ => Some(0),
        };
        let paid = of(&self.public)
            .zip(hidden)
            .and_then(|(a, b)| a.checked_add(b));
        paid.zip(t.fee_min.pay_with_tax)
            .is_some_and(|(p, m)| p >= m)
    }
}

/// The confirmation a pool entry's self-relay asks (ZAP-0059): the account that will send it, as the display showed it beside
/// the entry. The account is public, so the chain ties it to the entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ConfirmPayerLink {
    /// the payer's address
    pub payer: String,
}

/// The account of the user's own a call names in place of a gateway (ZAP-0059 "The own account"). `Argument`: no address, or one
/// `beside` a relayer.
pub(crate) fn own(account: Option<&String>, beside: bool) -> Result<Option<Address>, SdkError> {
    let Some(a) = account else { return Ok(None) };
    match beside {
        true => Err(SdkError::Argument),
        false => a.parse().map(Some).map_err(|_| SdkError::Argument),
    }
}

/// The confirmation of the account `own` that sends. `ConfirmationMissing`: none, or one that names another; `Argument`: one of no
/// account.
pub(crate) fn linked(
    own: Option<Address>,
    link: Option<&ConfirmPayerLink>,
) -> Result<(), SdkError> {
    match (own, link) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(SdkError::Argument),
        (Some(a), l) if l.and_then(|l| l.payer.parse().ok()) == Some(a) => Ok(()),
        _ => Err(SdkError::ConfirmationMissing),
    }
}

/// Whether the path alone is the choice of the own account: nothing of the entry is read, proved or built for a path.
fn by_path(entry: &str) -> bool {
    matches!(entry, "mtxPoolDepositPublic" | "mtxPoolPostAspRoot")
}

/// Whether `path` is one the pool entry `p` has, for the quote and the submit alike; `Ok` for any other operation. The own account
/// is never a default: `Argument` for another path than the one `p` was built for; `SubmitPathNone`: no gateway, and none was chosen.
/// The ways left then are a gateway that lists the entry, and the own account, chosen for this operation.
pub(super) fn has_path(sdk: &Sdk, p: &Prepared, path: &SubmitPath) -> Result<(), SdkError> {
    let entry = p.entry();
    if !chosen_alone(p.t.kind, &entry) {
        return Ok(());
    }
    let e = pool_entry(p.t.kind, &entry);
    #[cfg(feature = "pqz")]
    if e == Some(PoolEntry::Bound) {
        return bound_path(sdk, p, path);
    }
    let SubmitPath::SelfRelay { payer } = path else {
        let gateways = sdk.chain(&p.chain())?.gateways.is_some();
        return match (p.t.own, gateways) {
            (Some(_), _) => Err(SdkError::Argument),
            (None, false) => Err(SdkError::SubmitPathNone),
            (None, true) => Ok(()),
        };
    };
    let from = super::quote::payer_address(sdk, payer)?;
    match p.t.own {
        Some(a) if a == from => Ok(()),
        // a withdraw built for a gateway keeps its bytes, which still pay that relayer
        None if e == Some(PoolEntry::Withdraw) || by_path(&entry) => Ok(()),
        _ => Err(SdkError::Argument),
    }
}

/// Whether the entry of `row` itself names the account `who`, as its signer: the chain ties nothing more to it.
fn names(row: Option<&PoolRow>, who: Address) -> bool {
    let signer = row.and_then(|r| r.signer.as_deref());
    signer.is_some_and(|s| s.eq_ignore_ascii_case(&super::hex(who.into_word().as_slice())))
}

/// A `resend` of the pool row `row` by the own account `payer`: whether the row's transaction is that account's already, else a new one
/// of the same call; `None`: no pool entry, for which this rule says nothing. `Argument`: bytes no confirmation makes go from that
/// account, a hidden deposit built for a gateway or a spend that names another relayer, whose way is its operation's next attempt on
/// the own account; `ConfirmationMissing`: `link` does not name it.
pub(super) fn resent_by(
    sdk: &Sdk,
    row: &Row,
    payer: &super::KeyRef,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<bool>, SdkError> {
    if !chosen_alone(&row.kind, &row.entry) {
        return Ok(None);
    }
    let from = super::quote::payer_address(sdk, payer)?;
    let own = |p: &String| p.eq_ignore_ascii_case(&format!("{from:#x}"));
    let same = row.path == "self" && row.payer.as_ref().is_some_and(own);
    // whether it goes from that account at all, and whether the account was confirmed when it first sent it or the entry names it
    let (chosen, told) = match pool_entry(&row.kind, &row.entry) {
        #[cfg(feature = "pqz")]
        Some(PoolEntry::Bound) => {
            let r = row.pqz_pool.as_ref().ok_or(SdkError::Argument)?;
            let ours = r.door.is_none() && r.relayer == Some(from.into_array());
            (ours || r.relayer.is_none(), ours || same)
        }
        // a deposit, an exit, a root, a step 2: nothing in it names a sender but an envelope's relayer
        _ if row.kind == "pqz" => (same || !row.relayer_bound, same),
        e => {
            // a withdraw that pays its gateway was confirmed for this account when it first sent it
            let told = same && row.door.is_some() || names(row.pool.as_ref(), from);
            let built = e == Some(PoolEntry::DepositHidden) && row.door.is_some();
            (!built, told)
        }
    };
    if !chosen {
        return Err(SdkError::Argument);
    }
    if !told || link.is_some() {
        linked(Some(from), link)?;
    }
    Ok(Some(same))
}

/// The posts the ASP ring holds (ZAP-0026).
pub(crate) const ASP_RING: u64 = 30;

/// The fee `e` pays at a gateway that announces `t`; `None`: this gateway is no path for it. A withdraw pays its own entry's
/// minimum, and with no fee recipient there only a zero one is taken (ZAP-0089). A hidden deposit pays the token's
/// `confidentialFee`, or nothing to a zero beneficiary (CTR-ZTH-0005), and that fee meets the minimum.
fn fee_at(e: Priced, t: &ZetherPoolToken) -> Option<u64> {
    let unset = t.relayer == [0; 32];
    match e {
        Priced::Withdraw => t.fee_min.withdraw.filter(|m| !unset || *m == 0),
        Priced::WithdrawHidden => t.fee_min.withdraw_hidden.filter(|m| !unset || *m == 0),
        Priced::WithdrawHiddenSecond => None,
        Priced::DepositHidden { confidential_fee } => {
            let fee = if unset { 0 } else { confidential_fee };
            t.fee_min.deposit_hidden.filter(|m| *m <= fee).map(|_| fee)
        }
    }
}

/// What each gateway of `chain` announces of the pool token `token`; one whose object is malformed, or that
/// lists no such token, is passed over.
async fn listed(
    sdk: &Sdk,
    chain: &str,
    token: &[u8; 20],
) -> Result<Vec<(u32, ZetherPoolToken)>, SdkError> {
    Ok(announces(sdk, chain, None)
        .await?
        .into_iter()
        .filter_map(|(i, c)| Some((i, zether_pool_token(&c, token).ok()??)))
        .collect())
}

/// The gateways `e` on `token` may be built for, in the list's order, each with its relayer and its fee; read before anything
/// is proved or signed. `SubmitPathNone`: none.
pub(crate) async fn relayers(
    sdk: &Sdk,
    chain: &str,
    token: &[u8; 20],
    e: Priced,
) -> Result<Vec<Door>, SdkError> {
    let list = sdk.chain(chain)?.gateways.clone();
    let list = list.ok_or(SdkError::SubmitPathNone)?;
    let out: Vec<Door> = listed(sdk, chain, token)
        .await?
        .into_iter()
        .filter_map(|(gateway, t)| {
            Some(Door {
                gateway,
                source: list.endpoints().get(gateway as usize)?.source_id(),
                relayer: t.relayer,
                fee: fee_at(e, &t)?,
            })
        })
        .collect();
    if out.is_empty() {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(out)
}

/// The gateways a taxed payment on `token` may be built for, in the list's order (ZPX-0015); read before anything is proved. One
/// that announces no minimum of this entry is passed over, whatever it takes of another. `SubmitPathNone`: none.
#[cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
pub(crate) async fn tax_doors(
    sdk: &Sdk,
    chain: &str,
    token: &[u8; 20],
) -> Result<Vec<TaxDoor>, SdkError> {
    let list = sdk.chain(chain)?.gateways.clone();
    let list = list.ok_or(SdkError::SubmitPathNone)?;
    let out: Vec<TaxDoor> = listed(sdk, chain, token)
        .await?
        .into_iter()
        .filter_map(|(gateway, t)| {
            Some(TaxDoor {
                gateway,
                source: list.endpoints().get(gateway as usize)?.source_id(),
                relayer: t.relayer,
                least: t.fee_min.pay_with_tax?,
                hidden: t.hidden_fee_ua,
            })
        })
        .collect();
    match out.is_empty() {
        true => Err(SdkError::SubmitPathNone),
        false => Ok(out),
    }
}

/// The gateways that list the fee-0 entry `entry` of `kind`'s pool for `token` (ZAP-0077, PQP-0128). `SubmitPathNone`: none.
pub(crate) async fn fee0_gateways(
    sdk: &Sdk,
    chain: &str,
    token: &[u8; 20],
    kind: &str,
    entry: &str,
) -> Result<Vec<u32>, SdkError> {
    let lists = |c: &Value| {
        let all = match kind {
            "pqz" => pqz_pool_token(c, token).ok()??.fee0_entries,
            _ => zether_pool_token(c, token).ok()??.fee0_entries,
        };
        Some(all.iter().any(|x| x == entry))
    };
    let said = announces(sdk, chain, None).await?.into_iter();
    let out: Vec<u32> = said
        .filter(|(_, c)| lists(c) == Some(true))
        .map(|(i, _)| i)
        .collect();
    if out.is_empty() {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(out)
}

/// The payee the entry `m` binds, a signed (or proved) message or a posted job, and the fee where the entry names it: a
/// hidden deposit names none, it pays the token's `confidentialFee` to a payee and nothing to a zero one (CTR-ZTH-0005).
fn bound(e: PoolEntry, m: &Value) -> Option<([u8; 32], Option<u64>)> {
    let m = m.get("args").unwrap_or(m);
    let (payee, fee) = match e {
        PoolEntry::Withdraw => {
            let w = m.get("w").or_else(|| m.get("p"))?;
            (w.get("relayer")?, Some(super::dec(w.get("fee")?).ok()?))
        }
        PoolEntry::DepositHidden => (m.pointer("/statement/transfer/beneficiaryUA")?, None),
        PoolEntry::Fee0 | PoolEntry::Bound => return None,
    };
    let payee: [u8; 32] = unhex(payee.as_str()?).ok()?.try_into().ok()?;
    let fee = match fee {
        Some(f) => Some(u64::try_from(f).ok()?),
        None => (payee == [0; 32]).then_some(0),
    };
    Some((payee, fee))
}

/// Whether what `m` binds is the payee and the fee the person confirmed (`#door-fee-and-relayer`).
fn as_confirmed(e: PoolEntry, m: &Value, relayer: [u8; 32], fee: u64) -> bool {
    bound(e, m).is_some_and(|(r, f)| r == relayer && f.is_none_or(|f| f == fee))
}

/// Whether a gateway that announces `t` still takes `entry` at the public fee `fee`; a taxed payment counts its hidden fee too.
fn taken(entry: &str, t: &ZetherPoolToken, fee: u64, row: Option<&PoolRow>) -> bool {
    if entry == "mtxPoolPayWithTax" {
        return match row.map(|r| &r.ends) {
            Some(Ends::Withdraw { taxed: Some(c), .. }) => c.meets(t),
            _ => false,
        };
    }
    minimum(entry, t).is_some_and(|m| m <= fee)
}

/// The least the entry `entry` pays at a gateway that announces `t`.
fn minimum(entry: &str, t: &ZetherPoolToken) -> Option<u64> {
    match entry {
        "mtxPoolDepositHidden" => t.fee_min.deposit_hidden,
        "mtxPoolWithdrawHidden" => t.fee_min.withdraw_hidden,
        // announced by none yet
        "mtxPoolWithdrawHiddenSecondAuditor" | "mtxPoolPayWithTaxSecondAuditor" => None,
        _ => t.fee_min.withdraw,
    }
}

/// The rule of a pool entry's gateway path, read from the signed (or proved) message `m` alone: the gateway a relayer-bound entry was
/// built for, `None` for a fee-0 one. The errors are [`admit`]'s.
pub(super) fn path_of<'a>(
    e: PoolEntry,
    m: &Value,
    door: Option<&'a Door>,
) -> Result<Option<&'a Door>, SdkError> {
    if e == PoolEntry::Fee0 {
        return Ok(None);
    }
    let door = door.ok_or(SdkError::Argument)?;
    if !as_confirmed(e, m, door.relayer, door.fee) {
        return Err(SdkError::Argument);
    }
    Ok(Some(door))
}

/// `submit`'s check of a pool entry's path, before anything is signed or written: the source id its row keeps (a
/// relayer-bound entry), or `None` (a fee-0 entry some gateway lists, an own account's, any other operation). `SubmitPathNone`: no
/// gateway takes it; `ConfirmationMissing`: an own account sends it without the confirmation that names the link (ZAP-0059);
/// `Argument`: a path the entry was not built for ([`has_path`]), or another payee.
pub(crate) async fn admit(
    sdk: &Sdk,
    p: &Prepared,
    path: &SubmitPath,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<String>, SdkError> {
    let (chain, entry) = (p.chain(), p.entry());
    has_path(sdk, p, path)?;
    let e = pool_entry(p.t.kind, &entry);
    if e == Some(PoolEntry::Bound) {
        return admit_bound(sdk, p, path, link).await;
    }
    if !chosen_alone(p.t.kind, &entry) {
        return Ok(None);
    }
    if let SubmitPath::SelfRelay { payer } = path {
        let from = super::quote::payer_address(sdk, payer)?;
        // an entry built for that account was confirmed before it was proved
        let built = p.t.own.is_some() && (p.t.kind == "pqz" || e != Some(PoolEntry::Fee0));
        let told = built || names(p.t.pool.get(), from);
        if !told || link.is_some() {
            linked(Some(from), link)?;
        }
        // the bytes pay the gateway they were built for: a later post goes there alone
        return Ok(p.t.door.as_ref().map(|d| d.source.clone()));
    }
    // step 1 goes to a gateway as any signed operation
    let Some(e) = e else { return Ok(None) };
    match path_of(e, &p.t.message, p.t.door.as_ref())? {
        Some(door) => {
            let (token, paid) = (p.t.entry_contract(), (door.relayer, door.fee));
            let row = p.t.pool.get();
            gateway_of(sdk, &chain, &door.source, &token, (&entry, row), paid).await?;
            Ok(Some(door.source.clone()))
        }
        None => {
            fee0_gateways(sdk, &chain, &p.t.entry_contract(), p.t.kind, &entry).await?;
            Ok(None)
        }
    }
}

/// Where the post of the pool operation `p` will go, for its quote (`submit` decides again by its own read): a relayer-bound
/// entry's one gateway, no request made; a fee-0 entry's, those that list it now. `None`: no pool entry. The errors are
/// [`admit`]'s.
pub(super) async fn quoted(sdk: &Sdk, p: &Prepared) -> Result<Option<Vec<u32>>, SdkError> {
    let (chain, entry) = (p.chain(), p.entry());
    let Some(e) = pool_entry(p.t.kind, &entry) else {
        return Ok(None);
    };
    #[cfg(feature = "pqz")]
    if e == PoolEntry::Bound {
        let door = p.t.pqz_pool.get().and_then(|r| r.door.as_deref());
        let door = door.ok_or(SdkError::SubmitPathNone)?;
        return Ok(Some(vec![position(sdk, &chain, door)?]));
    }
    let at = path_of(e, &p.t.message, p.t.door.as_ref())?;
    Ok(Some(match at {
        Some(door) => vec![position(sdk, &chain, &door.source)?],
        None => match &p.t.listing {
            Some(l) if l.is_empty() => return Err(SdkError::SubmitPathNone),
            Some(l) => l.clone(),
            None => fee0_gateways(sdk, &chain, &p.t.entry_contract(), p.t.kind, &entry).await?,
        },
    }))
}

/// The index in `chain`'s list of the gateway `source`. `SubmitPathNone`: it left the list.
fn position(sdk: &Sdk, chain: &str, source: &str) -> Result<u32, SdkError> {
    let list = sdk.chain(chain)?.gateways.clone();
    list.as_ref()
        .and_then(|l| l.endpoints().iter().position(|e| e.source_id() == source))
        .and_then(|i| u32::try_from(i).ok())
        .ok_or(SdkError::SubmitPathNone)
}

/// [`position`] of a gateway that announces the chain profile's chain now and still takes `entry` on `token` at what it
/// commits to: `SubmitPathNone` when its relayer there is another or its minimum is above the committed fee. A minimum at
/// or below that fee, lowered or raised, stops nothing: the same bytes go.
async fn gateway_of(
    sdk: &Sdk,
    chain: &str,
    source: &str,
    token: &[u8; 20],
    (entry, row): (&str, Option<&PoolRow>),
    (relayer, fee): ([u8; 32], u64),
) -> Result<u32, SdkError> {
    let i = position(sdk, chain, source)?;
    let said = announces(sdk, chain, Some(i)).await?;
    let t = said
        .iter()
        .find_map(|(_, c)| zether_pool_token(c, token).ok().flatten())
        .ok_or(SdkError::SubmitPathNone)?;
    if t.relayer != relayer || !taken(entry, &t, fee, row) {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(i)
}

/// The gateways `row` goes to now, by their index in the chain profile's list.
async fn gateways_of(sdk: &Sdk, row: &Row, e: PoolEntry) -> Result<Vec<u32>, SdkError> {
    match e {
        PoolEntry::Fee0 => {
            let token = super::addr20(&row.contract)?;
            fee0_gateways(sdk, &row.chain, &token, &row.kind, &row.entry).await
        }
        #[cfg(feature = "pqz")]
        PoolEntry::Bound => {
            let token = super::addr20(&row.contract)?;
            let of = (&token, row.entry.as_str());
            let i = bound_to(sdk, &row.chain, of, row.pqz_pool.as_ref()).await?;
            Ok(vec![i])
        }
        _ => {
            // built for an own account: no gateway is ever given it
            let source = row.door.as_deref().ok_or(SdkError::Argument)?;
            let (relayer, fee) = confirmed(row, e)?;
            let token = super::addr20(&row.contract)?;
            let of = (row.entry.as_str(), row.pool.as_ref());
            let i = gateway_of(sdk, &row.chain, source, &token, of, (relayer, fee)).await?;
            Ok(vec![i])
        }
    }
}

/// The payee and the fee the row `row` was confirmed at, once the job it posts binds them. `Argument`: it binds others.
fn confirmed(row: &Row, e: PoolEntry) -> Result<([u8; 32], u64), SdkError> {
    let paid = row.pool.as_ref().and_then(|p| p.paid.as_ref());
    let (relayer, fee) = paid.ok_or(SdkError::Internal)?;
    let relayer = unhex(relayer)?.try_into().map_err(|_| SdkError::Internal)?;
    if !as_confirmed(e, &row.op_json, relayer, *fee) {
        return Err(SdkError::Argument);
    }
    Ok((relayer, *fee))
}

/// Whether the entry of `row`, which names nobody it pays, was built for the user's own account: that account sent it first, by a choice
/// the path alone does not carry. No gateway is ever given it (ZAP-0059, PQP-0093 "The own account").
fn own_built(row: &Row) -> bool {
    if !chosen_alone(&row.kind, &row.entry) || by_path(&row.entry) {
        return false;
    }
    #[cfg(feature = "pqz")]
    if let Some(r) = &row.pqz_pool {
        // the path of its first send: a later one leaves it
        return r.path == super::row::pqz::Path::SelfRelay;
    }
    let free = pool_entry(&row.kind, &row.entry) == Some(PoolEntry::Fee0);
    free && row.path == "self" && row.posted.is_empty()
}

/// A `resend`'s question before the row is touched: its gateways take it now. The errors are the post's own, so the person is
/// told why the bytes stay here.
pub(super) async fn resendable(sdk: &Sdk, row: &Row) -> Result<(), SdkError> {
    if own_built(row) {
        return Err(SdkError::Argument);
    }
    match pool_entry(&row.kind, &row.entry) {
        Some(e) => gateways_of(sdk, row, e).await.map(drop),
        None => Ok(()),
    }
}

fn client(sdk: &Sdk, chain: &str) -> Result<NodeClient, SdkError> {
    let list = sdk.chain(chain)?.gateways.clone();
    Ok(NodeClient::new(list.ok_or(SdkError::SubmitPathNone)?)?)
}

/// One send of the pool row `row`: the same body to the gateways it goes to, under the id the SDK computed (`row.digest`). The
/// row names them before the post, so one that stops after it is still asked. An error of that write posts nothing.
pub(crate) async fn post(
    sdk: &Sdk,
    row: &mut Row,
    e: PoolEntry,
    chain_id: u64,
) -> Result<SubmitOutcome, SdkError> {
    let to: Vec<usize> = gateways_of(sdk, row, e)
        .await?
        .into_iter()
        .map(|i| i as usize)
        .collect();
    let list = sdk.chain(&row.chain)?.gateways.clone();
    let at = list.as_ref().map_or(&[][..], |l| l.endpoints());
    let named = to.iter().filter_map(|i| Some(at.get(*i)?.source_id()));
    let new: Vec<String> = named.filter(|s| !row.posted.contains(s)).collect();
    if !new.is_empty() {
        row.posted.extend(new);
        if !super::state::put(sdk, row).await? {
            return Err(SdkError::Argument); // it ended meanwhile
        }
    }
    Ok(client(sdk, &row.chain)?
        .submit_pool_op(chain_id, &row.op_json, &row.digest, &to)
        .await?)
}

/// The gateway `source` of `chain`'s list and its place there, once it announces that chain. `SubmitPathNone`: it left the list.
#[cfg(feature = "pqz")]
pub(crate) async fn door(
    sdk: &Sdk,
    chain: &str,
    source: &str,
) -> Result<(usize, NodeClient), SdkError> {
    let i = position(sdk, chain, source)?;
    announces(sdk, chain, Some(i)).await?;
    Ok((i as usize, client(sdk, chain)?))
}

/// What a gateway answers of a pool row's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Job {
    /// it could not be asked, or its announce is unread or of another chain: nothing is known
    Unasked,
    /// it does not know the id
    Unknown,
    Is(IntentStatus),
}

/// What each gateway the pool row `row` was posted to reports of its job (ZAP-0091): a hint to show beside the operation's state.
/// It writes no row and ends nothing, `dead` and `POOL_REPROVE` included. No other gateway is asked: the id would tell it which
/// operation is this wallet's (ZPX §6.1). A self-relayed row that was never posted has none, and one that left the list is passed
/// over.
#[cfg_attr(not(any(test, feature = "zether-anon")), allow(dead_code))]
pub(crate) async fn status(sdk: &Sdk, row: &Row) -> Result<Vec<(u32, Job)>, SdkError> {
    pool_entry(&row.kind, &row.entry).ok_or(SdkError::Argument)?;
    let mut out = vec![];
    for source in &row.posted {
        let Ok(i) = position(sdk, &row.chain, source) else {
            continue;
        };
        // whatever it announces for the entry now: the job is there already
        let s = match announces(sdk, &row.chain, Some(i)).await {
            Ok(_) => client(sdk, &row.chain)?
                .intent_at(i as usize, &row.digest)
                .await
                .map(|s| s.map_or(Job::Unknown, Job::Is))
                .unwrap_or(Job::Unasked),
            Err(_) => Job::Unasked,
        };
        out.push((i, s));
    }
    Ok(out)
}

/// The id a pool entry is posted under (ZAP-0090), from the digests `scaas-ua` answers for its struct (`poolTyped…`): the
/// typed digest its signature covers, or, for an unsigned withdraw, the digest of its context struct, all 32 bytes, before
/// the reduction that makes `ctx`. A prepared signed entry's own id is that digest already.
#[cfg(feature = "zether-anon")]
pub(crate) fn intent_id(digests: &Value) -> Result<String, SdkError> {
    let of = |k: &str| digests.get(k).and_then(Value::as_str);
    let id = of("signedDigest").or_else(|| of("statementDigest"));
    Ok(id.ok_or(SdkError::Internal)?.to_owned())
}

/// A standalone write of a registered UA (`setPaymentKemKey`, `setPaymentRequest`; ZAP-0077, NODE-GW-0003): no gateway route
/// takes it, so its native payer sends it to the UA's holder; without one it has no path, `SubmitPathNone`, nothing read or
/// sent, whatever a gateway announces.
#[cfg(feature = "account")]
#[cfg_attr(not(test), allow(dead_code))] // the publishing calls take it (zether-pool L4 Tasks 11, 14)
pub(crate) async fn standalone_write(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: [u8; 32],
    args: &Value,
    payer: Option<&super::KeyRef>,
    landed: crate::account::Landed,
) -> Result<std::sync::Arc<crate::account::RegistryWrite>, SdkError> {
    let payer = payer.ok_or(SdkError::SubmitPathNone)?;
    crate::account::keep(sdk, chain, entry, ua, args, payer, landed).await
}

impl super::Op {
    /// The person's revision of a pool withdraw that carries a chosen change (ZAP-0059, PQP-0093): its next attempt with another
    /// `change`, another `payout` or both, prepared as `zether_anon_withdraw_next` or `pqz_anon_withdraw_next` prepares one. Only its
    /// `submit` replaces what the operation keeps. `own_account` and `own_link` as on `zether_anon_withdraw_next`, `Argument` for a PQZ
    /// operation. That call's refusals; `Argument` also for an operation without a chosen change
    /// and for a revision the note, the fees and the two amounts do not add up for.
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub async fn revise(
        &self,
        op: String,
        change: Option<String>,
        payout: Option<String>,
        own_account: Option<String>,
        own_link: Option<ConfirmPayerLink>,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let revise = Some((change, payout));
                #[cfg(feature = "pqz")]
                if super::state::row(&sdk, &op).await?.pqz_pool.is_some() {
                    // the PQZ pool's own account is its carrier's, named on its own calls
                    if own_account.is_some() || own_link.is_some() {
                        return Err(SdkError::Argument);
                    }
                    return crate::confidential::pqz_pool::spend::again(&sdk, &op, None, revise)
                        .await;
                }
                let own = own(own_account.as_ref(), false)?;
                linked(own, own_link.as_ref())?;
                #[cfg(feature = "zether-anon")]
                return crate::confidential::pool_withdraw::again(&sdk, &op, revise, own).await;
                #[cfg(not(feature = "zether-anon"))]
                Err(SdkError::Argument)
            })
            .await
    }
}
