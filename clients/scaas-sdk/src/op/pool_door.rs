// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wallet's door of a Zether pool entry (Zether anonymity L4 Task 18; ZAP-0059, ZAP-0077, ZAP-0089 to ZAP-0091): which
//! gateways take it, what each is paid, the id it is posted under and what a gateway reports of it. The announce is read of
//! the gateways that announce the chain profile's own chain, bounded; nothing authenticates it further, so nothing here
//! rests on it but where a post goes: the relayer and the fee it names are bound by the proof or the signature after the
//! user confirmed them, and a wrong one costs a refused job.
//!
//! A relayer-bound entry (either withdraw, a hidden deposit) goes to the one gateway it was built for, on every send of its
//! row, never to another, at a zero fee too. A fee-0 entry (a public deposit, a ragequit, an ASP root) goes to every gateway
//! that lists it for the token; none: `SubmitPathNone`. Zether ≠ PQZ: the other design's entries are not read here. UNAUDITED.
// only the pool's own calls build for a gateway; without them the generic rows still pass by
#![cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
use super::prepared::Prepared;
use super::state::Row;
use super::{unhex, SubmitPath};
use crate::wallet::families::announces;
use crate::{Sdk, SdkError};
use scaas_rpc::node::{
    pqz_pool_token, zether_pool_token, IntentStatus, NodeClient, SubmitOutcome, ZetherPoolToken,
};
use serde_json::Value;

/// A pool entry door A takes, by what its post is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolEntry {
    /// either withdraw and the taxed payment: `w.relayer` (`p.relayer`) is bound by the proof
    Withdraw,
    /// the hidden deposit: `t.beneficiaryUA` is bound by the depositor's signature
    DepositHidden,
    /// a signed entry that pays no relayer
    Fee0,
    /// a spend of the PQZ pool or what it owes: its proof binds its relayer, and the row says which ([`bound_to`])
    Bound,
}

/// The pool entry of a row or a prepared operation by its domain kind and contract function; `None`: any other operation.
pub(crate) fn pool_entry(kind: &str, entry: &str) -> Option<PoolEntry> {
    match (kind, entry) {
        ("zether", "mtxPoolWithdraw" | "mtxPoolWithdrawHidden" | "mtxPoolPayWithTax") => {
            Some(PoolEntry::Withdraw)
        }
        ("zether", "mtxPoolDepositHidden") => Some(PoolEntry::DepositHidden),
        ("zether", "mtxPoolDepositPublic" | "mtxPoolRagequit" | "mtxPoolSetAspRoot") => {
            Some(PoolEntry::Fee0)
        }
        // PQP-0124, PQP-0169
        ("pqz", "mtxPoolDepositPublic" | "mtxPoolRagequit" | "mtxPoolPostAspRoot") => {
            Some(PoolEntry::Fee0)
        }
        // PQP-0093, PQP-0116
        (
            "pqz",
            "mtxPoolWithdraw"
            | "mtxPoolWithdrawHidden"
            | "mtxPoolWithdrawStepA"
            | "mtxPoolWithdrawStepB"
            | "mtxPoolLink",
        ) => Some(PoolEntry::Bound),
        _ => None,
    }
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

/// [`admit`] of a spend of the PQZ pool or what it owes (PQP-0093). From an account of the user's own: the one its proof names, which
/// the display showed at its prepare, or, for a continuation that names none, the one `link` names. `Argument`: another account, or an
/// entry built for a gateway: the token takes it from that relayer alone.
#[cfg(feature = "pqz")]
async fn admit_bound(
    sdk: &Sdk,
    p: &Prepared,
    path: &SubmitPath,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<String>, SdkError> {
    let row = p.t.pqz_pool.get();
    if let SubmitPath::SelfRelay { payer } = path {
        let r = row.ok_or(SdkError::Argument)?;
        let from = super::quote::payer_address(sdk, payer)?;
        return match (r.relayer, r.door.is_some()) {
            (Some(a), false) if from == a => Ok(None),
            (None, false) => ConfirmPayerLink::check(link, sdk, payer).map(|()| None),
            _ => Err(SdkError::Argument),
        };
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

/// Whether a payer of the user's own may send the fee-0 entry of `kind`: a signed direct entry of the PQZ pool (PQP-0116 "The
/// paths of the signed direct entries"), none of the Zether pool's (ZAP-0059).
pub(super) fn self_relays(kind: &str) -> bool {
    kind == "pqz"
}

/// A priced entry, before it is built for a relayer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Priced {
    Withdraw,
    WithdrawHidden,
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

/// What a taxed payment's fees count at a gateway that announces its relayer and its hidden-fee account, in token base units,
/// decimal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Counted {
    pub public: String,
    /// the hidden fee's payee and the least its leg can hold
    pub hidden: Option<(String, String)>,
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

/// What the row of a pool entry keeps beside its bytes: the payee and the fee the person confirmed (`None`: a fee-0 entry),
/// and what ends it on the chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
    pub attempt: Option<Attempt>,
}

/// One attempt of a withdraw (OPL-0001's Change of 2026-12-09: a row each, one group). Public: the group is random, the rest
/// the call bytes show.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attempt {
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

/// The confirmation a withdraw's self-relay asks (ZAP-0059): the account that will send it, as the display showed it beside
/// the withdrawal. The account is public, so the chain ties it to the withdrawal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "wasm", serde(deny_unknown_fields))]
pub struct ConfirmPayerLink {
    /// the payer's address
    pub payer: String,
}

impl ConfirmPayerLink {
    /// `ConfirmationMissing`: none, or one that names another account than `payer`.
    pub(super) fn check(
        link: Option<&ConfirmPayerLink>,
        sdk: &Sdk,
        payer: &super::KeyRef,
    ) -> Result<(), SdkError> {
        let from = super::quote::payer_address(sdk, payer)?;
        let named = link.and_then(|l| l.payer.parse().ok());
        match named == Some(from) {
            true => Ok(()),
            false => Err(SdkError::ConfirmationMissing),
        }
    }
}

/// What the chain's state says of an entry (ZAP-0077 "When an operation ends").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
        _ => t.fee_min.withdraw,
    }
}

/// The rule of a pool entry's path, read from the signed (or proved) message `m` alone: the gateway a relayer-bound entry was
/// built for, `None` for a fee-0 one. The errors are [`admit`]'s.
pub(super) fn path_of<'a>(
    e: PoolEntry,
    m: &Value,
    door: Option<&'a Door>,
    path: &SubmitPath,
) -> Result<Option<&'a Door>, SdkError> {
    if *path != SubmitPath::Gateway {
        // a withdraw's asks its confirmation in `admit`
        return Err(match e {
            PoolEntry::Withdraw => SdkError::ConfirmationMissing,
            _ => SdkError::SubmitPathNone,
        });
    }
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
/// relayer-bound entry), or `None` (a fee-0 entry some gateway lists, any other operation). `SubmitPathNone`: no gateway
/// takes it, or a self-relay of an entry that has none; `ConfirmationMissing`: a withdraw self-relayed without the
/// confirmation that names the link (ZAP-0059); `Argument`: an entry built for no gateway, or for another payee.
pub(crate) async fn admit(
    sdk: &Sdk,
    p: &Prepared,
    path: &SubmitPath,
    link: Option<&ConfirmPayerLink>,
) -> Result<Option<String>, SdkError> {
    let (chain, entry) = (p.chain(), p.entry());
    let Some(e) = pool_entry(p.t.kind, &entry) else {
        return Ok(None);
    };
    if e == PoolEntry::Bound {
        return admit_bound(sdk, p, path, link).await;
    }
    if matches!(path, SubmitPath::SelfRelay { .. }) && e == PoolEntry::Fee0 && self_relays(p.t.kind)
    {
        return Ok(None);
    }
    if let (PoolEntry::Withdraw, SubmitPath::SelfRelay { payer }) = (e, path) {
        ConfirmPayerLink::check(link, sdk, payer)?;
        // the bytes pay the gateway they were built for: a later post goes there alone
        return Ok(p.t.door.as_ref().map(|d| d.source.clone()));
    }
    match path_of(e, &p.t.message, p.t.door.as_ref(), path)? {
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
    let at = path_of(e, &p.t.message, p.t.door.as_ref(), &SubmitPath::Gateway)?;
    Ok(Some(match at {
        Some(door) => vec![position(sdk, &chain, &door.source)?],
        None if p.t.listing.is_some() => p.t.listing.clone().unwrap_or_default(),
        None => fee0_gateways(sdk, &chain, &p.t.entry_contract(), p.t.kind, &entry).await?,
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
            let source = row.door.as_deref().ok_or(SdkError::Internal)?;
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

/// A `resend`'s question before the row is touched: its gateways take it now. The errors are the post's own, so the person is
/// told why the bytes stay here.
pub(super) async fn resendable(sdk: &Sdk, row: &Row) -> Result<(), SdkError> {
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
    /// `submit` replaces what the operation keeps. That call's refusals; `Argument` also for an operation without a chosen change
    /// and for a revision the note, the fees and the two amounts do not add up for.
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    pub async fn revise(
        &self,
        op: String,
        change: Option<String>,
        payout: Option<String>,
    ) -> Result<std::sync::Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let revise = Some((change, payout));
                #[cfg(feature = "pqz")]
                if super::state::row(&sdk, &op).await?.pqz_pool.is_some() {
                    return crate::confidential::pqz_pool::spend::again(&sdk, &op, None, revise)
                        .await;
                }
                #[cfg(feature = "zether-anon")]
                return crate::confidential::pool_withdraw::again(&sdk, &op, revise).await;
                #[cfg(not(feature = "zether-anon"))]
                Err(SdkError::Argument)
            })
            .await
    }
}
