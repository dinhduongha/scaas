// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Vaults (spec §6.1, §6.5, §6.7, §6.9, §7): reading a vault's state from the contract's views alone (CTR-PQV-0010), verifying
//! its signature chain before anything is trusted (VC15), unlocking it into epoch keys (handles), and building every record
//! a user signs. Reading never depends on what opened: a vault's state, its removals and the user's wraps are all read
//! before any key is tried, and an item page is read whole, so nothing a node sees follows from a decryption (ARCH-POS-0013).
//! One write follows an open on purpose: `resolve` merges against the latest version only when it opened, then quotes the
//! edit (a node read), as the edit after a merge always was; the open is AEAD-authenticated, so a member learns nothing
//! of its own ciphertext from it (review B-4). UNAUDITED.
use crate::item::{self, Field, Item, Merge};
use crate::keys::{self, ItemAt};
use crate::records::*;
use crate::{Error, PqVault, Result};
use scaas_sdk::app_core::{
    msig_versions_up, AppCall, AppKey, AppKeyUsage, AppPath, AppQuote, AppSigned, MsigVersion,
    SecretBytes,
};
use scaas_sdk::op::KeyRef;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

// ------------------------------------------------------------------ the contract's entries (IPqVault.sol)

const MEMBER: &str = "(bytes32 ua,uint64 keyId,bytes32 via)";
const WRAP: &str = "(bytes32 member,uint64 keyId,bytes mlkemCt,bytes32 x25519Eph,bytes sealedKey)";
const UASIG: &str = "(bytes keyData,bytes signature,(uint16 index,(uint16 index,bytes sig)[] members,bytes sig)[] members)";
const ITEM: &str = "(bytes32 vaultId,bytes32 epochId,bytes32 author,uint64 nonce,bytes ciphertext)";
const LEAVE: &str = "(bytes32 vaultId,bytes32 epochId,bytes32 member,uint64 nonce)";
const REMOVE: &str = "(bytes32 vaultId,bytes32 epochId,uint64 nextEpoch,bytes32[] members,bytes32 admin,uint64 nonce)";
const EDIT: &str =
    "(bytes32 itemId,bytes32 epochId,bytes32 author,uint64 nonce,uint32 version,bytes ciphertext)";

fn create_t() -> String {
    format!(
        "(bytes32 creator,uint64 nonce,uint8 mode,bytes32 homeChain,address homeVaultContract,bytes32[] admins,\
         {MEMBER}[] members,bytes32[] wrapHashes,uint16 passKdf,bytes32 passSalt,bytes sealedInfo,uint8 groupMode)"
    )
}
fn epoch_t() -> String {
    format!(
        "(bytes32 vaultId,bytes32 author,uint64 nonce,uint64 epoch,bytes32 parentEpochId,bytes32[] admins,\
         {MEMBER}[] members,bytes32[] wrapHashes,uint16 passKdf,bytes32 passSalt,bytes sealedInfo)"
    )
}
fn batch_t() -> String {
    format!("(bytes32 vaultId,bytes32 epochId,bytes32 author,uint64 nonce,{ITEM}[] items)")
}

/// The contract's range caps (`VAULTS_RANGE_MAX`, `EPOCHS_RANGE_MAX`, `LATEST_RANGE_MAX`).
const RANGE: u64 = 128;
const LATEST: u64 = 16;
/// The most epochs a leave or removal names below the head it is applied at (C9, CTR-PQV-0006, Change 2026-11-24).
pub const EXIT_LAG_MAX: u64 = 16;
/// The removals read per epoch at most (each a `REMOVE_MAX` list): past it the state is not trusted.
const REMOVALS_MAX: u64 = 64;
/// The epochs of a vault read at most (ponytail: one cap; a longer history needs paging by the caller).
const EPOCHS_MAX: u64 = 1024;
/// A batch's typed JSON stays under this. The SDK takes a call's arguments up to 128 KiB (`quote_app_call`, `prepare_app_call`):
/// the batch, whose JSON is no longer there than here, leaves half of it to its signature.
const TYPED_MAX: usize = 64 * 1024;
/// The recovery scan's gap limit (spec §6.1): 20 empty per-vault indexes end it.
pub const GAP: u32 = 20;

// ------------------------------------------------------------------ public types

/// A PqVault instance on an SDK chain profile: the chain profile's key, its chain id (the domain of mode 1) and the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub chain: String,
    pub chain_id: u64,
    pub contract: Addr,
}

/// A vault's mode (spec §5.15): `Portable` (mode 0, the default, VC23) or `ChainBound` (mode 1, this instance its home).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Portable,
    ChainBound,
}

impl Mode {
    fn byte(self) -> u8 {
        match self {
            Mode::Portable => 0,
            Mode::ChainBound => 1,
        }
    }
}

/// The vault passphrase as typed (never stored): `Off`, `On` (a user-chosen one, at least 16 characters at creation and at a
/// change), or `Given` (a passphrase the client generated, or one typed to unlock: no length rule).
#[derive(Clone)]
pub enum Passphrase {
    Off,
    On(Arc<SecretBytes>),
    Given(Arc<SecretBytes>),
}

impl Passphrase {
    fn secret(&self) -> Option<&Arc<SecretBytes>> {
        match self {
            Passphrase::Off => None,
            Passphrase::On(s) | Passphrase::Given(s) => Some(s),
        }
    }
    /// VC19: a user-chosen passphrase of at least 16 characters (Unicode scalars of its UTF-8).
    fn check_new(&self) -> Result<()> {
        if let Passphrase::On(s) = self {
            let n = s.with(|b| std::str::from_utf8(b).map(|t| t.chars().count()));
            if n.map_err(|_| Error::PassphraseInvalid)? < 16 {
                return Err(Error::PassphraseTooShort);
            }
        }
        Ok(())
    }
}

/// Whether a rekey writes `prev` (spec §6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Prev,
    None,
}

/// What `sealedInfo` holds besides `prev` (spec §6.4): the name, whether the vault is shared (fixed at creation), an icon and
/// settings.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultInfo {
    pub name: String,
    pub shared: bool,
    pub icon: Option<String>,
    pub settings: Option<Value>,
}

/// One epoch as read and checked (epoch 0 is the vault's create record).
#[derive(Debug, Clone, PartialEq)]
pub struct EpochState {
    pub id: B32,
    pub number: u64,
    pub parent: B32,
    pub author: B32,
    pub admins: Vec<B32>,
    pub members: Vec<MemberKey>,
    pub wrap_hashes: Vec<B32>,
    pub pass_kdf: u16,
    pub pass_salt: B32,
    pub sealed_info: Vec<u8>,
    pub nonce: u64,
    pub sig: UaSig,
    /// the members `removeVaultMembers` records of this epoch name, with their records (verified with the rest)
    pub removals: Vec<Signed<VaultRemove>>,
    /// the user's own wraps in this epoch by member index, one per `(ua, keyId)` entry of the user (owner (M) 2026-11-23: a
    /// member may hold several KEM keys; one by default), empty when the user is no member
    pub own_wraps: Vec<(usize, Wrap)>,
}

impl EpochState {
    pub fn removed(&self) -> BTreeSet<B32> {
        self.removals
            .iter()
            .flat_map(|r| r.record.members.iter().copied())
            .collect()
    }
    pub(crate) fn member_at(&self, ua: B32) -> Option<usize> {
        self.members.iter().position(|m| m.ua == ua)
    }
}

/// VC17's compare of one epoch at a replica with the home's (`a` the replica's): its id, sealed info, members and admins, and its
/// signature with the `msig` version tags stripped (A-1, CTR-UA-0074: a copy carries the tag of the replica registry's current
/// version, every other byte the home's).
pub fn epoch_agrees(a: &EpochState, b: &EpochState) -> bool {
    a.id == b.id
        && a.sig.without_tags() == b.sig.without_tags()
        && a.sealed_info == b.sealed_info
        && a.members == b.members
        && a.admins == b.admins
}

/// A vault's state read from one instance: locked until [`PqVault::unlock`]; `verified` once [`PqVault::verify`] passed.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultState {
    pub at: Instance,
    /// the instance's `chain_uid` (`factoryInfo`)
    pub chain_uid: B32,
    pub vault_id: B32,
    pub create: VaultCreate,
    pub epochs: Vec<EpochState>,
    /// the UA this state was read for (its wraps)
    pub me: B32,
    pub verified: bool,
    /// a vault the user did not create and has not accepted (VC18)
    pub pending: bool,
}

impl VaultState {
    pub fn mode(&self) -> Mode {
        if self.create.mode.0 == 1 {
            Mode::ChainBound
        } else {
            Mode::Portable
        }
    }
    pub fn newest(&self) -> Option<&EpochState> {
        self.epochs.last()
    }
    /// Whether the vault was read at its home, the instance its create record names: the home alone flags who left or was
    /// removed and holds one child per epoch (VC17), so every write starts from what it says. `NotHome` at a copy.
    pub fn at_home(&self) -> Result<()> {
        let c = &self.create;
        if self.chain_uid == c.home_chain && self.at.contract == c.home_vault_contract {
            return Ok(());
        }
        Err(Error::NotHome {
            home_chain: c.home_chain,
            home: c.home_vault_contract,
        })
    }
    fn domain(&self) -> Domain {
        domain_of(self.mode(), &self.at, self.create.home_vault_contract)
    }
}

fn domain_of(mode: Mode, at: &Instance, home: Addr) -> Domain {
    match mode {
        Mode::Portable => Domain::Portable,
        Mode::ChainBound => Domain::ChainBound {
            chain_id: at.chain_id,
            instance: home,
        },
    }
}

fn path_of(mode: Mode, at: &Instance) -> AppPath {
    match mode {
        Mode::Portable => AppPath::Portable,
        Mode::ChainBound => AppPath::ChainBound {
            chain: at.chain.clone(),
            purpose: None,
        },
    }
}

/// A vault unlocked on this device: its verified state, the epoch keys it could open (handles, dropped at [`Self::lock`]) and
/// their `sealedInfo` contents.
pub struct Unlocked {
    pub state: VaultState,
    pub account: KeyRef,
    pub(crate) seed: String,
    pub(crate) keys: BTreeMap<B32, Arc<AppKey>>,
    /// `P_k` per `(passKdf, passSalt)` this unlock computed
    pass_keys: Vec<((u16, B32), Arc<AppKey>)>,
    pub infos: BTreeMap<B32, Value>,
    /// the newest epoch, when its keys did not open while an older one did: "epoch N by <author> cannot be opened"
    pub unopenable: Option<(u64, B32)>,
    /// an epoch whose `prev` key did not open the epoch it names: "epoch N by <author> carries a wrong history key"
    pub wrong_history: Option<(u64, B32)>,
    /// the items and their version counts seen by the last [`PqVault::open_latest`] (the exposure figures)
    seen_items: std::sync::Mutex<BTreeMap<B32, (u32, B32)>>,
}

impl Unlocked {
    /// The epochs whose keys this device holds.
    pub fn readable(&self) -> Vec<B32> {
        self.keys.keys().copied().collect()
    }
    /// The handle of epoch `epoch`'s `K_v` (no byte: a key of PqVault's scope, wiped at [`PqVault::lock`]).
    pub fn epoch_key(&self, epoch: B32) -> Option<Arc<AppKey>> {
        self.keys.get(&epoch).cloned()
    }
    pub fn info(&self) -> Option<&Value> {
        self.newest_open().and_then(|e| self.infos.get(&e.id))
    }
    fn newest_open(&self) -> Option<&EpochState> {
        self.state
            .epochs
            .iter()
            .rev()
            .find(|e| self.keys.contains_key(&e.id))
    }
    /// The epoch a write goes under: the newest at the home, if it opened. At a copy `NotHome`: its newest epoch may be one
    /// whose key a removed member holds.
    pub(crate) fn write_epoch(&self) -> Result<&EpochState> {
        self.state.at_home()?;
        let n = self.state.newest().ok_or(Error::ChainUnverified)?;
        if let Some((epoch, author)) = self.unopenable {
            return Err(Error::EpochUnopenable { epoch, author });
        }
        self.keys
            .contains_key(&n.id)
            .then_some(n)
            .ok_or(Error::Unreadable)
    }
    pub(crate) fn at(&self, epoch: B32, item: B32, version: u32, author: B32) -> ItemAt {
        ItemAt {
            vault: self.state.vault_id,
            epoch,
            item,
            version,
            author,
            home_chain: self.state.create.home_chain,
            home: self.state.create.home_vault_contract,
        }
    }
}

/// An item version read and opened (or not): `value` is the item, its fields typed by the table (CLI-PQV-0016 H1), else
/// `Unreadable`, shown on the device only.
#[derive(Debug)]
pub struct ItemVersion {
    pub item_id: B32,
    pub version: u32,
    pub version_count: u32,
    pub epoch_id: B32,
    pub author: B32,
    pub value: Result<Item>,
}

/// A write built for the user's review and not signed (CLI-SDK-0036): the record, the wraps of a create or a rekey (empty
/// otherwise), and the SDK's quote of its call before the signature (`AppCore::quote_app_call`: the review with the
/// signature empty, the payer's gas from the gas rows, `None` unquoted). [`PqVault::confirm`] signs it on the user's confirm;
/// dropped, it signed nothing. It holds no key: the record's ciphertexts, its typed data and the key references only. Its
/// fields are read-only (review B-2): what `confirm` signs and calls is what the review showed. It does not track the
/// vault: a front-end drops its open `Prepared`s when it locks the vault (a stale one is refused by the contract, after
/// its signature; review B-5).
#[derive(Debug)]
pub struct Prepared<R> {
    record: R,
    wraps: Vec<Wrap>,
    quote: AppQuote,
    signer: KeyRef,
    path: AppPath,
    at: Instance,
    typed: String,
    payer: KeyRef,
}

/// What a weaker rekey that links `prev` would expose (spec §6.5): the items and versions reachable through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Exposure {
    pub weaker: bool,
    pub items: u64,
    pub versions: u64,
}

/// The lists of a vault's next epoch, as [`PqVault::kept`] read them for its newest one: the only lists [`PqVault::rekey`] takes.
/// No caller builds one or writes into one; it may leave a UA, a key or an admin out.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// the instance they were read at
    at: Instance,
    /// the epoch they were read for; its id names its vault too ([`epoch_id`])
    epoch: B32,
    members: Vec<MemberKey>,
    admins: Vec<B32>,
    removed: BTreeSet<B32>,
    left: BTreeSet<B32>,
}

impl Kept {
    pub fn members(&self) -> &[MemberKey] {
        &self.members
    }
    pub fn admins(&self) -> &[B32] {
        &self.admins
    }
    /// The UAs that left the epoch: in neither list, unless an [`Add`] named them (a review says so).
    pub fn left(&self) -> &BTreeSet<B32> {
        &self.left
    }
    /// The members' keys `keep` holds for, the others left out (a removal by rekey, an old key after a rotation).
    pub fn retain_members(&mut self, keep: impl FnMut(&MemberKey) -> bool) {
        self.members.retain(keep);
    }
    /// The admins `keep` holds for, the others left out.
    pub fn retain_admins(&mut self, keep: impl FnMut(&B32) -> bool) {
        self.admins.retain(keep);
    }
}

/// What a rekey adds to the lists it keeps ([`PqVault::kept`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Add {
    /// a member at its newest KEM key
    Member(B32),
    /// a member's key by its id (one more device of a UA)
    Key(MemberKey),
    /// an admin, which needs no key (an msig holds none)
    Admin(B32),
}

/// An item whose latest version a removed member could read (V5): its secrets are to be changed at their services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedItem {
    pub item_id: B32,
    pub version: u32,
}

/// The chain's limits a batch is sized by (spec §7 "Batching"): the most gas one transaction may take (the block's share or
/// the EIP-7825 cap, whichever is lower), and the per-chain measured costs: a batch's fixed part (the author's verifier, the
/// header), each item, each ciphertext byte. Never a constant of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainLimits {
    pub max_gas: u64,
    pub base_gas: u64,
    pub item_gas: u64,
    pub byte_gas: u64,
}

/// The highest version per item and epoch number per vault seen this session (spec §7 "Recovery": a lower one later is a
/// rollback).
#[derive(Default)]
pub struct Seen {
    items: BTreeMap<B32, u32>,
    epochs: BTreeMap<B32, u64>,
}

/// A migration's plan (VC12): what moves, and what the user must be told before anything is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    pub items: Vec<(B32, B32)>,
    pub skipped_tombstones: u64,
    /// latest versions that do not open on this device: they cannot be copied (shown, not moved)
    pub unreadable: Vec<(B32, B32)>,
    pub warning: &'static str,
}

pub const MIGRATION_WARNING: &str =
    "The old ciphertexts stay on chain for ever, readable with the old seed (and the old \
     passphrase). Every secret listed must be changed at its service.";

/// A record's member list (owner (M) 2026-11-23, CTR-CHAT-0024): every `(ua, keyId)` the caller names, strictly ascending, a
/// repeated one once; more than [`KEYS_PER_UA_MAX`] keys of one UA is `Shape` (the contract's refusal, before any SDK call).
fn member_keys(given: &[MemberKey]) -> Result<Vec<MemberKey>> {
    let mut m = given.to_vec();
    m.sort_by_key(|k| (k.ua, k.key_id.0));
    m.dedup_by_key(|k| (k.ua, k.key_id.0));
    if m.windows(KEYS_PER_UA_MAX + 1)
        .any(|w| w.first().map(|k| k.ua) == w.last().map(|k| k.ua))
    {
        return Err(Error::Shape);
    }
    Ok(m)
}

/// The keys one member UA may hold in an epoch (CTR-CHAT-0024, the shared base's cap).
pub const KEYS_PER_UA_MAX: usize = 8;

fn nonce_of(b: &[u8]) -> u64 {
    // ponytail: 53 bits, so every JSON reader (clientkeys included) holds it exactly; a collision is a refused write
    let mut w = [0u8; 8];
    for (d, s) in w.iter_mut().zip(b) {
        *d = *s;
    }
    u64::from_be_bytes(w) & ((1 << 53) - 1)
}

fn sig_of_signed(s: AppSigned) -> UaSig {
    UaSig {
        key_data: s.key_data,
        signature: s.signature,
        members: s.members,
    }
}

fn get<T: serde::de::DeserializeOwned>(v: &Value, k: &str) -> Result<T> {
    serde_json::from_value(v.get(k).cloned().ok_or(Error::ChainUnverified)?)
        .map_err(|_| Error::ChainUnverified)
}

fn u16_of(n: Num) -> Result<u16> {
    u16::try_from(n.0).map_err(|_| Error::ChainUnverified)
}

/// A write signed on the user's confirm ([`PqVault::confirm`]): the signed record and its wraps, the call of it, prepared
/// and simulated (`Err`: not sent; the record can be called again with [`PqVault::prepare_signed`]), and the quote the user
/// reviewed. A `Confirmed` the front-end abandons is a valid signed record still: it drops it (re-check R-8).
#[derive(Debug)]
pub struct Confirmed<R> {
    pub signed: Signed<R>,
    pub wraps: Vec<Wrap>,
    pub call: Result<AppCall>,
    pub reviewed: AppQuote,
}

impl<R> Confirmed<R> {
    /// CLI-PQV-0018 (owner 2026-11-27): whether the call may be sent on the confirm already given: the fresh quote's payer is
    /// the reviewed one and its `max_cost` at most the reviewed `max_cost`. `false` when the call failed, when the review was
    /// unquoted or when a figure does not parse: the front-end then shows the fresh quote and sends only on a second
    /// confirm.
    pub fn within_review(&self) -> bool {
        let (Ok(call), Some(r)) = (&self.call, &self.reviewed.quote) else {
            return false;
        };
        let fresh = &call.quote.quote;
        let cost = |q: &scaas_sdk::op::SubmitQuote| q.max_cost.parse::<u128>().ok();
        fresh.payer.is_some()
            && fresh.payer == r.payer
            && matches!((cost(fresh), cost(r)), (Some(f), Some(r)) if f <= r)
    }
}

impl<R: Clone> Prepared<R> {
    /// The same prepared record again, for a confirm that may be retried (`confirm_file`, review E-4); never public, so a
    /// front-end holds one `Prepared` per review.
    pub(crate) fn again(&self) -> Prepared<R> {
        Prepared {
            record: self.record.clone(),
            wraps: self.wraps.clone(),
            quote: self.quote.clone(),
            signer: self.signer.clone(),
            path: self.path.clone(),
            at: self.at.clone(),
            typed: self.typed.clone(),
            payer: self.payer.clone(),
        }
    }
}

impl<R> Prepared<R> {
    /// The unsigned record.
    pub fn record(&self) -> &R {
        &self.record
    }
    /// The wraps of a create or a rekey (empty otherwise).
    pub fn wraps(&self) -> &[Wrap] {
        &self.wraps
    }
    /// The SDK's quote of the call before the signature, for the review.
    pub fn quote(&self) -> &AppQuote {
        &self.quote
    }
}

// ------------------------------------------------------------------ reading and verifying (spec §5.9, §6.9)

impl PqVault {
    async fn read(&self, at: &Instance, sig: &str, args: Value) -> Result<Value> {
        Ok(self.net.read(&at.chain, at.contract, sig, args).await?)
    }

    /// The instance's `chain_uid` (`factoryInfo`), the home a record of mode 0 names when it is created here.
    pub async fn chain_uid(&self, at: &Instance) -> Result<B32> {
        let v = self
            .read(
                at,
                "function factoryInfo() view returns ((address factory,bytes32 chainUid,uint16 contractClass,\
                 uint16 kind,uint64 version,bool initialized) info)",
                json!({}),
            )
            .await?;
        get(v.get("info").ok_or(Error::ChainUnverified)?, "chainUid")
    }

    /// `ua`'s member entry at its newest KEM key (`kemKeyOf` of the instance's registry, `chainEnv`): a read that chooses the
    /// key a wrap goes to, so one that feeds a decryption. A UA without a KEM key: `NotMember`.
    pub async fn member_key(&self, at: &Instance, ua: B32) -> Result<MemberKey> {
        let env = self
            .read(
                at,
                "function chainEnv() view returns ((bytes32 chainUid,address registry,address govRouter,\
                 address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params) env)",
                json!({}),
            )
            .await?;
        let registry: Addr = get(env.get("env").ok_or(Error::ChainUnverified)?, "registry")?;
        let k = self
            .net
            .read(
                &at.chain,
                registry,
                "function kemKeyOf(bytes32 ua) view returns (uint64 version,(uint8 scheme,bytes mlkemEk,\
                 bytes32 x25519) kem,bytes sig)",
                json!({"ua": ua}),
            )
            .await?;
        let scheme: Num = get(k.get("kem").ok_or(Error::ChainUnverified)?, "scheme")?;
        if scheme.0 != 1 {
            return Err(Error::NotMember);
        }
        Ok(MemberKey {
            ua,
            key_id: get(&k, "version")?,
            via: B32::default(),
        })
    }

    /// A generated vault passphrase (owner 2026-11-22): 6 BIP-39 English words drawn in `scaas-ua` (about 66 bits), as the
    /// secret buffer the SDK gives; shown once for the user to keep, never stored here.
    pub fn generate_passphrase(&self, seed: &str) -> Result<Passphrase> {
        Ok(Passphrase::Given(self.core.generate_passphrase(seed)?))
    }

    /// The share box for `recipients` (spec §6.7, controller call 2026-11-21): among the user's unlocked vaults, the shared
    /// one the user created whose newest epoch's members are exactly the user and `recipients`, the user its one admin;
    /// `None` when the first share makes one.
    pub fn share_box(vaults: &[&Unlocked], recipients: &[B32]) -> Option<B32> {
        vaults.iter().find_map(|v| {
            let e = v.state.newest()?;
            let mut want: Vec<B32> = recipients.iter().copied().chain([v.state.me]).collect();
            want.sort();
            want.dedup();
            let mut have: Vec<B32> = e.members.iter().map(|m| m.ua).collect();
            have.dedup(); // a member's several keys are one member (owner (M))
            let shared = v.info()?.get("shared").and_then(Value::as_bool) == Some(true);
            (shared
                && v.state.create.creator == v.state.me
                && have == want
                && e.admins == [v.state.me])
            .then_some(v.state.vault_id)
        })
    }

    /// The vaults that list `ua` (`vaultsOf`, every page).
    pub async fn vaults_of(&self, at: &Instance, ua: B32) -> Result<Vec<B32>> {
        let mut out = Vec::new();
        loop {
            let v = self
                .read(
                    at,
                    "function vaultsOf(bytes32 ua,uint256 offset,uint256 limit) view returns (bytes32[] ids)",
                    json!({"ua": ua, "offset": out.len().to_string(), "limit": RANGE.to_string()}),
                )
                .await?;
            let page: Vec<B32> = get(&v, "ids")?;
            let n = page.len() as u64;
            out.extend(page);
            if n < RANGE || out.len() as u64 >= EPOCHS_MAX {
                return Ok(out);
            }
        }
    }

    /// A vault's whole state at `at` for the user `me`: its record, every epoch (`epochsOf`, `epochOf`), every removal record
    /// (`removalAt`) and the user's wrap of each epoch it is a member of (`wrapAt`). Every read is fixed by the state, none by
    /// a decryption.
    pub async fn fetch(&self, at: &Instance, vault_id: B32, me: B32) -> Result<VaultState> {
        let chain_uid = self.chain_uid(at).await?;
        let sig_t = format!(
            "function vaultOf(bytes32 vaultId) view returns ({} v, {UASIG} sig)",
            create_t()
        );
        let v = self.read(at, &sig_t, json!({"vaultId": vault_id})).await?;
        let create: VaultCreate = get(&v, "v")?;
        let sig =
            sig_of(v.get("sig").ok_or(Error::ChainUnverified)?).ok_or(Error::ChainUnverified)?;
        let mut ids: Vec<B32> = Vec::new();
        loop {
            let p = self
                .read(
                    at,
                    "function epochsOf(bytes32 vaultId,uint256 offset,uint256 limit) view returns (bytes32[] ids)",
                    json!({"vaultId": vault_id, "offset": ids.len().to_string(), "limit": RANGE.to_string()}),
                )
                .await?;
            let page: Vec<B32> = get(&p, "ids")?;
            let n = page.len() as u64;
            ids.extend(page);
            if n < RANGE {
                break;
            }
            if ids.len() as u64 >= EPOCHS_MAX {
                return Err(Error::ChainUnverified);
            }
        }
        let mut epochs = vec![EpochState {
            id: vault_id,
            number: 0,
            parent: B32::default(),
            author: create.creator,
            admins: create.admins.clone(),
            members: create.members.clone(),
            wrap_hashes: create.wrap_hashes.clone(),
            pass_kdf: u16_of(create.pass_kdf)?,
            pass_salt: create.pass_salt,
            sealed_info: create.sealed_info.0.clone(),
            nonce: create.nonce.0,
            sig,
            removals: vec![],
            own_wraps: vec![],
        }];
        let ep_t = format!(
            "function epochOf(bytes32 epochId) view returns ({} e, {UASIG} sig)",
            epoch_t()
        );
        for id in ids.iter().skip(1) {
            let r = self.read(at, &ep_t, json!({"epochId": id})).await?;
            let e: VaultEpoch = get(&r, "e")?;
            let sig = sig_of(r.get("sig").ok_or(Error::ChainUnverified)?)
                .ok_or(Error::ChainUnverified)?;
            if e.vault_id != vault_id {
                return Err(Error::ChainUnverified);
            }
            epochs.push(EpochState {
                id: *id,
                number: e.epoch.0,
                parent: e.parent_epoch_id,
                author: e.author,
                admins: e.admins,
                members: e.members,
                wrap_hashes: e.wrap_hashes,
                pass_kdf: u16_of(e.pass_kdf)?,
                pass_salt: e.pass_salt,
                sealed_info: e.sealed_info.0,
                nonce: e.nonce.0,
                sig,
                removals: vec![],
                own_wraps: vec![],
            });
        }
        let rm_t = format!(
            "function removalAt(bytes32 epochId,uint256 index) view returns ({REMOVE} r, {UASIG} sig)"
        );
        for e in epochs.iter_mut() {
            let c = self
                .read(
                    at,
                    "function removalCount(bytes32 epochId) view returns (uint256 n)",
                    json!({"epochId": e.id}),
                )
                .await?;
            let n: Num = get(&c, "n")?;
            if n.0 > REMOVALS_MAX {
                return Err(Error::ChainUnverified);
            }
            for i in 0..n.0 {
                let r = self
                    .read(at, &rm_t, json!({"epochId": e.id, "index": i.to_string()}))
                    .await?;
                e.removals.push(Signed {
                    record: get(&r, "r")?,
                    sig: sig_of(r.get("sig").ok_or(Error::ChainUnverified)?)
                        .ok_or(Error::ChainUnverified)?,
                });
            }
            let mine: Vec<usize> = e
                .members
                .iter()
                .enumerate()
                .filter_map(|(i, m)| (m.ua == me).then_some(i))
                .collect();
            for i in mine {
                let w = self
                    .read(
                        at,
                        &format!(
                            "function wrapAt(bytes32 epochId,uint256 i) view returns ({WRAP} w)"
                        ),
                        json!({"epochId": e.id, "i": i.to_string()}),
                    )
                    .await?;
                e.own_wraps.push((i, get(&w, "w")?));
            }
        }
        Ok(VaultState {
            at: at.clone(),
            chain_uid,
            vault_id,
            create,
            epochs,
            me,
            verified: false,
            pending: false,
        })
    }

    async fn verify_sig<R: Record>(
        &self,
        s: &VaultState,
        ua: B32,
        r: &R,
        sig: &UaSig,
    ) -> Result<Option<Vec<MsigVersion>>> {
        let typed = typed_json(r, s.domain()).map_err(|_| Error::ChainUnverified)?;
        Ok(self
            .net
            .verify(
                &s.at.chain,
                ua,
                path_of(s.mode(), &s.at),
                typed,
                sig.clone(),
            )
            .await
            .unwrap_or(None))
    }

    /// Spec §6.9 on a fetched state: the creator's signature in the domain its mode names and `vaultId` recomputed; in mode 1
    /// the instance read is the home and chain the record names; each epoch from 1 to the newest signed by an admin of its
    /// verified parent not removed from it by a verified removal, its parent and number chained, its id recomputed; each
    /// removal signed by an admin of its epoch; the user's wraps against the signed `wrapHashes`. Every signature through the
    /// SDK's `verify_pqvault_record_versions` (the registry's records read as a read that feeds a decryption). CTR-UA-0074 step 6
    /// (C-3, R-2): along the vault, oldest first, no `msig` names a version below the highest one an earlier record named (the
    /// create record, each epoch, then the removals kept under it, judged order-free against the versions after it).
    /// `ChainUnverified` else.
    pub async fn verify(&self, mut s: VaultState) -> Result<VaultState> {
        let c = &s.create;
        let mode = u8::try_from(c.mode.0).map_err(|_| Error::ChainUnverified)?;
        if mode > 1
            || c.group_mode.0 != 0
            || vault_id(
                c.creator,
                c.nonce.0,
                mode,
                c.home_chain,
                c.home_vault_contract,
            ) != s.vault_id
            || !c.admins.contains(&c.creator)
            || (mode == 1
                && (c.home_vault_contract != s.at.contract || c.home_chain != s.chain_uid))
            || ((c.pass_kdf.0 == 0) != (c.pass_salt == B32::default()))
        {
            return Err(Error::ChainUnverified);
        }
        // CTR-UA-0074 step 6: the highest version per `msig` the records named so far
        let mut seen = BTreeMap::new();
        let up = |seen: &mut BTreeMap<String, u64>, v: Option<Vec<MsigVersion>>| match v {
            Some(v) if msig_versions_up(seen, &v) => Ok(()),
            _ => Err(Error::ChainUnverified),
        };
        let v = self
            .verify_sig(
                &s,
                c.creator,
                c,
                &s.epochs.first().ok_or(Error::ChainUnverified)?.sig,
            )
            .await?;
        up(&mut seen, v)?;
        for i in 0..s.epochs.len() {
            let e = s.epochs.get(i).ok_or(Error::ChainUnverified)?;
            if i > 0 {
                let p = s.epochs.get(i - 1).ok_or(Error::ChainUnverified)?;
                let rec = VaultEpoch {
                    vault_id: s.vault_id,
                    author: e.author,
                    nonce: Num(e.nonce),
                    epoch: Num(e.number),
                    parent_epoch_id: e.parent,
                    admins: e.admins.clone(),
                    members: e.members.clone(),
                    wrap_hashes: e.wrap_hashes.clone(),
                    pass_kdf: Num(u64::from(e.pass_kdf)),
                    pass_salt: e.pass_salt,
                    sealed_info: Bytes(e.sealed_info.clone()),
                };
                if e.parent != p.id
                    || e.number != p.number + 1
                    || epoch_id(s.vault_id, e.author, e.nonce) != e.id
                    || !p.admins.contains(&e.author)
                    || p.removed().contains(&e.author)
                    || (e.pass_kdf == 0) != (e.pass_salt == B32::default())
                {
                    return Err(Error::ChainUnverified);
                }
                let v = self.verify_sig(&s, e.author, &rec, &e.sig).await?;
                up(&mut seen, v)?;
            }
            let floor = seen.clone();
            for r in &e.removals {
                let x = &r.record;
                // kept under the head it was applied at, naming it or an ancestor within EXIT_LAG_MAX (C9, CTR-PQV-0006)
                let named = s
                    .epochs
                    .get(i.saturating_sub(EXIT_LAG_MAX as usize)..=i)
                    .and_then(|w| w.iter().find(|a| a.id == x.epoch_id));
                if x.vault_id != s.vault_id
                    || named.is_none_or(|a| x.next_epoch.0 != a.number + 1)
                    || !e.admins.contains(&x.admin)
                {
                    return Err(Error::ChainUnverified);
                }
                // the removals kept under one epoch: each against the versions after it, order-free
                let mut f = floor.clone();
                up(&mut f, self.verify_sig(&s, x.admin, x, &r.sig).await?)?;
                for (m, n) in f {
                    let e = seen.entry(m).or_insert(0);
                    *e = (*e).max(n);
                }
            }
            for (j, w) in &e.own_wraps {
                let m = e.members.get(*j).ok_or(Error::ChainUnverified)?;
                if e.wrap_hashes.get(*j) != Some(&wrap_hash(w))
                    || w.member != s.me
                    || m.ua != s.me
                    || w.key_id != m.key_id
                {
                    return Err(Error::ChainUnverified);
                }
            }
        }
        s.verified = true;
        Ok(s)
    }

    /// A vault read at `at` and verified: [`Self::fetch`] then [`Self::verify`].
    pub async fn load(&self, at: &Instance, vault_id: B32, me: B32) -> Result<VaultState> {
        let s = self.fetch(at, vault_id, me).await?;
        let s = self.verify(s).await?;
        self.check_epochs(&s)?;
        Ok(s)
    }

    fn check_epochs(&self, s: &VaultState) -> Result<()> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = s.newest().map_or(0, |e| e.number);
        let prev = seen.epochs.entry(s.vault_id).or_insert(n);
        if n < *prev {
            return Err(Error::Rollback);
        }
        *prev = n;
        Ok(())
    }

    // ------------------------------------------------------------------ unlocking (spec §6.5)

    /// Unlocks a verified, accepted vault for `account` (P1 first): the newest epoch's own wrap, `P_k` of the passphrase,
    /// `K_v`, then its `sealedInfo`'s tag. If that tag fails, the parent epoch is tried with the same passphrase: if it opens,
    /// the newest epoch is reported unopenable (with its author) and older items stay readable; if neither opens,
    /// `PassphraseWrong`. Then the history: each `prev` key against the `sealedInfo` of the epoch it names, and the user's own
    /// wraps of the other epochs. No network call: the state was read whole before.
    pub async fn unlock(
        &self,
        account: &KeyRef,
        s: VaultState,
        pass: &Passphrase,
    ) -> Result<Unlocked> {
        let seed = self.p1(account).await?;
        if !s.verified {
            return Err(Error::ChainUnverified);
        }
        if s.pending {
            return Err(Error::Pending);
        }
        if s.me != self.ua(account)? {
            return Err(Error::NotMember);
        }
        let mut u = Unlocked {
            state: s,
            account: account.clone(),
            seed,
            keys: BTreeMap::new(),
            pass_keys: vec![],
            infos: BTreeMap::new(),
            unopenable: None,
            wrong_history: None,
            seen_items: Default::default(),
        };
        let n = u.state.epochs.len();
        let newest = n.checked_sub(1).ok_or(Error::ChainUnverified)?;
        let mut opened = None;
        let mut any_unwrapped = false;
        for (k, i) in [newest, newest.wrapping_sub(1)].into_iter().enumerate() {
            if i >= n {
                break;
            }
            match self.open_epoch(&mut u, i, pass).await? {
                Some(true) => {
                    opened = Some(i);
                    if k == 1 {
                        let e = u.state.epochs.get(newest).ok_or(Error::ChainUnverified)?;
                        u.unopenable = Some((e.number, e.author));
                    }
                    break;
                }
                Some(false) => any_unwrapped = true,
                None => {}
            }
        }
        let Some(top) = opened else {
            let e = u.state.epochs.get(newest).ok_or(Error::ChainUnverified)?;
            return Err(if any_unwrapped && e.pass_kdf != 0 {
                Error::PassphraseWrong
            } else {
                Error::EpochUnopenable {
                    epoch: e.number,
                    author: e.author,
                }
            });
        };
        // the history: prev links down from the opened epoch, then the user's own wraps of what is left
        let mut i = top;
        loop {
            let (id, number, author) = {
                let e = u.state.epochs.get(i).ok_or(Error::ChainUnverified)?;
                (e.id, e.number, e.author)
            };
            let info = u.infos.get(&id).cloned().unwrap_or(Value::Null);
            let Some(prev) = info.get("prev") else { break };
            let (Some(pid), Some(wire)) = (
                prev.get("epochId")
                    .and_then(Value::as_str)
                    .and_then(|h| unhex(h, 32)),
                prev.get("keyWrap")
                    .and_then(Value::as_str)
                    .and_then(|h| unhex(h, 60)),
            ) else {
                u.wrong_history = Some((number, author));
                break;
            };
            let pid = B32(pid.try_into().map_err(|_| Error::ChainUnverified)?);
            let Some(j) = u
                .state
                .epochs
                .iter()
                .position(|e| e.id == pid)
                .filter(|j| *j < i)
            else {
                u.wrong_history = Some((number, author));
                break;
            };
            let kv = u.keys.get(&id).cloned().ok_or(Error::ChainUnverified)?;
            let pe = u.state.epochs.get(j).ok_or(Error::ChainUnverified)?;
            let back = keys::open_prev(&self.core, &kv, u.state.vault_id, id, pid, &wire);
            let pinfo = back.as_ref().and_then(|k| {
                keys::open_info(&self.core, k, u.state.vault_id, pid, &pe.sealed_info)
            });
            match (back, pinfo) {
                (Some(k), Some(pi)) => {
                    u.keys.insert(pid, k);
                    u.infos.insert(pid, pi);
                    i = j;
                }
                _ => {
                    u.wrong_history = Some((number, author));
                    break;
                }
            }
        }
        for i in (0..n).rev() {
            let has = u
                .state
                .epochs
                .get(i)
                .is_some_and(|e| u.keys.contains_key(&e.id));
            if !has {
                // the user's own wrap of an older epoch, with the passphrase given (the same one, or none)
                let _ = self.open_epoch(&mut u, i, pass).await;
            }
        }
        // O1 (c): `shared` is fixed at creation; an opened epoch that changes it is not trusted
        let shared: BTreeSet<Option<bool>> = u
            .infos
            .values()
            .map(|v| v.get("shared").and_then(Value::as_bool))
            .collect();
        if shared.len() > 1 || shared.contains(&None) {
            return Err(Error::ChainUnverified);
        }
        Ok(u)
    }

    /// Epoch `i`'s keys into `u`: `None` when the user holds no wrap or it does not open, `Some(false)` when the wrap opened and
    /// the `sealedInfo` tag failed (a wrong passphrase), `Some(true)` when it opened.
    async fn open_epoch(
        &self,
        u: &mut Unlocked,
        i: usize,
        pass: &Passphrase,
    ) -> Result<Option<bool>> {
        let e = u.state.epochs.get(i).ok_or(Error::ChainUnverified)?.clone();
        // the first of the user's wraps this account opens (a device key it does not hold is skipped; owner (M))
        let Some(ke) = e.own_wraps.iter().find_map(|(_, w)| {
            keys::unwrap(&self.core, &u.account, w, u.state.vault_id, e.id).ok()
        }) else {
            return Ok(None);
        };
        let pk = match u
            .pass_keys
            .iter()
            .find(|(k, _)| *k == (e.pass_kdf, e.pass_salt))
        {
            Some((_, h)) => Some(h.clone()),
            None => {
                let h = keys::pass_key(&self.core, &u.seed, e.pass_kdf, pass.secret(), e.pass_salt)
                    .await?;
                if let Some(h) = &h {
                    u.pass_keys.push(((e.pass_kdf, e.pass_salt), h.clone()));
                }
                h
            }
        };
        let kv = keys::vault_key(&self.core, ke, pk, u.state.vault_id, e.id, e.pass_kdf)?;
        match keys::open_info(&self.core, &kv, u.state.vault_id, e.id, &e.sealed_info) {
            Some(info) => {
                u.keys.insert(e.id, kv);
                u.infos.insert(e.id, info);
                Ok(Some(true))
            }
            None => Ok(Some(false)),
        }
    }

    /// Locks `u` now (auto-lock, VC13): every key handle it holds wiped in `scaas-ua`.
    pub fn lock(&self, u: Unlocked) {
        for k in u
            .keys
            .into_values()
            .chain(u.pass_keys.into_iter().map(|(_, h)| h))
        {
            let _ = self.core.destroy(k);
        }
    }

    /// Spec §6.5: `pass` for a shared vault refused (`PassphraseReused`) when it equals the passphrase of `personal`, an
    /// unlocked personal vault of the user (one Argon2id under that vault's salt, the two keys compared in `scaas-ua`).
    pub async fn check_not_reused(&self, pass: &Passphrase, personal: &Unlocked) -> Result<()> {
        let Some(secret) = pass.secret() else {
            return Ok(());
        };
        for ((kdf, salt), h) in &personal.pass_keys {
            let k = keys::pass_key(&self.core, &personal.seed, *kdf, Some(secret), *salt).await?;
            if let Some(k) = k {
                if self.core.same_key(k, h.clone())? {
                    return Err(Error::PassphraseReused);
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ vaults and epochs (spec §5.5, §6.7)

    /// `r` (and its `wraps`) built for the review by `signer`, paid by `payer`: its typed data in the domain `mode` names and
    /// its call quoted before the signature (CLI-SDK-0036). No signing call.
    #[allow(clippy::too_many_arguments)]
    async fn prepare<R: Record>(
        &self,
        signer: &KeyRef,
        mode: Mode,
        at: &Instance,
        home: Addr,
        r: R,
        wraps: Vec<Wrap>,
        payer: KeyRef,
    ) -> Result<Prepared<R>> {
        let typed = typed_json(&r, domain_of(mode, at, home)).map_err(|_| Error::Shape)?;
        let (entry, args) = call_args(&r, &wraps, &UaSig::default())?;
        let quote = self
            .net
            .quote(
                &at.chain,
                at.contract,
                &entry,
                args,
                payer.clone(),
                signer.clone(),
            )
            .await?;
        Ok(Prepared {
            record: r,
            wraps,
            quote,
            signer: signer.clone(),
            path: path_of(mode, at),
            at: at.clone(),
            typed,
            payer,
        })
    }

    /// [`Self::prepare`] of a record of `v` signed by the unlocking account.
    pub(crate) async fn prepare_in<R: Record>(
        &self,
        v: &Unlocked,
        r: R,
        payer: KeyRef,
    ) -> Result<Prepared<R>> {
        let home = v.state.create.home_vault_contract;
        self.prepare(
            &v.account,
            v.state.mode(),
            &v.state.at,
            home,
            r,
            vec![],
            payer,
        )
        .await
    }

    /// Signs `p` on the user's confirm of its review (CLI-SDK-0036): the one signing call (`AppCore::prepare_pqvault_record`,
    /// `AppPrepared::sign`), then the signed record's call prepared and simulated (`AppCore::prepare_app_call`) for
    /// `Wallet::submit_native_send`. `Err` only when nothing was signed; once signed, the record is returned whatever the
    /// call did (review D-5): `call` is `Err` for a refused simulation (another device's newer version, `PqVaultVersion`:
    /// then `resolve`) or a node that did not answer (then `prepare_signed` of the same record again, no second signature).
    pub async fn confirm<R: Record>(&self, p: Prepared<R>) -> Result<Confirmed<R>> {
        let s = self
            .net
            .sign(&p.at.chain, &p.signer, p.path, p.typed)
            .await?;
        let sig = sig_of_signed(s);
        let call = match call_args(&p.record, &p.wraps, &sig) {
            Ok((entry, args)) => self
                .net
                .call(
                    &p.at.chain,
                    p.at.contract,
                    &entry,
                    args,
                    p.payer,
                    Some(p.signer.clone()),
                )
                .await
                .map_err(Error::from),
            Err(e) => Err(e),
        };
        Ok(Confirmed {
            signed: Signed {
                record: p.record,
                sig,
            },
            wraps: p.wraps,
            call,
            reviewed: p.quote,
        })
    }

    fn info_json(info: &VaultInfo) -> Value {
        let mut o = serde_json::Map::new();
        o.insert("name".into(), json!(info.name));
        o.insert("shared".into(), json!(info.shared));
        if let Some(i) = &info.icon {
            o.insert("icon".into(), json!(i));
        }
        if let Some(s) = &info.settings {
            o.insert("settings".into(), s.clone());
        }
        Value::Object(o)
    }

    async fn pass_parts(
        &self,
        seed: &str,
        pass: &Passphrase,
    ) -> Result<(u16, B32, Option<Arc<AppKey>>)> {
        match pass.secret() {
            None => Ok((0, B32::default(), None)),
            Some(_) => {
                let mut salt = [0u8; 32];
                salt.copy_from_slice(&self.core.random_bytes(seed, 32)?);
                let salt = B32(salt);
                let pk = keys::pass_key(&self.core, seed, 1, pass.secret(), salt).await?;
                Ok((1, salt, pk))
            }
        }
    }

    /// Epoch 0 of a new vault by `account` at `at` (its home): P1 first; `members` (the creator included, each at the KEM key
    /// version it names), the creator its one admin, a fresh random `K_e` wrapped to each member, the passphrase (VC19) into
    /// `P_k` with a fresh salt, `sealedInfo`; prepared for the review in the domain `mode` names, paid by `payer`, signed by
    /// the SDK's PqVault call at [`Self::confirm`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_vault(
        &self,
        account: &KeyRef,
        info: &VaultInfo,
        members: &[MemberKey],
        at: &Instance,
        mode: Mode,
        pass: &Passphrase,
        payer: KeyRef,
    ) -> Result<Prepared<VaultCreate>> {
        let seed = self.p1(account).await?;
        pass.check_new()?;
        let me = self.ua(account)?;
        let members = member_keys(members)?;
        if !members.iter().any(|m| m.ua == me) {
            return Err(Error::NotMember);
        }
        let home_chain = self.chain_uid(at).await?;
        let nonce = nonce_of(&self.core.random_bytes(&seed, 8)?);
        let vid = vault_id(me, nonce, mode.byte(), home_chain, at.contract);
        let ke = self.core.random_key(&seed, AppKeyUsage::Derive)?;
        let mut wraps = Vec::with_capacity(members.len());
        for m in &members {
            wraps.push(
                keys::wrap_to(
                    &*self.net,
                    &at.chain,
                    ke.clone(),
                    vid,
                    vid,
                    m.ua,
                    m.key_id.0,
                )
                .await?,
            );
        }
        let (pass_kdf, pass_salt, pk) = self.pass_parts(&seed, pass).await?;
        let kv = keys::vault_key(&self.core, ke, pk, vid, vid, pass_kdf)?;
        let sealed = keys::seal_info(&self.core, &kv, vid, vid, &Self::info_json(info))?;
        let rec = VaultCreate {
            creator: me,
            nonce: Num(nonce),
            mode: Num(u64::from(mode.byte())),
            home_chain,
            home_vault_contract: at.contract,
            group_mode: Num(0),
            admins: vec![me],
            members,
            wrap_hashes: wraps.iter().map(wrap_hash).collect(),
            pass_kdf: Num(u64::from(pass_kdf)),
            pass_salt,
            sealed_info: Bytes(sealed),
        };
        self.prepare(account, mode, at, at.contract, rec, wraps, payer)
            .await
    }

    /// The lists the next epoch of `v` keeps: the newest one's members and admins less every UA that left it or was removed
    /// from it, by its removal records and by the contract's flags read now at the home (trusted reads: `v` may be older than
    /// the exit, and a leave has no record; a read that fails fails the call, never "nobody left"), and `add` beside them. A UA
    /// of `add` removed from this epoch: `MemberRemoved`; one that left may be added again (CTR-PQV-0013: the contract refuses a
    /// removed UA only) and is in [`Kept::left`]. A vault read at another instance than its home: `NotHome`, nothing read.
    pub async fn kept(&self, v: &Unlocked, add: &[Add]) -> Result<Kept> {
        v.state.at_home()?;
        let e = v.state.newest().ok_or(Error::ChainUnverified)?;
        let (mut removed, mut left) = (e.removed(), BTreeSet::new());
        let all = e.members.iter().map(|m| m.ua).chain(e.admins.clone());
        for ua in all.collect::<BTreeSet<B32>>() {
            for (view, out) in [("removedIn", &mut removed), ("leftIn", &mut left)] {
                let sig = format!(
                    "function {view}(bytes32 epochId,bytes32 member) view returns (bool flagged)"
                );
                let r = self
                    .read(&v.state.at, &sig, json!({"epochId": e.id, "member": ua}))
                    .await?;
                if get(&r, "flagged")? {
                    out.insert(ua);
                }
            }
        }
        let stays = |ua: &B32| !removed.contains(ua) && !left.contains(ua);
        let mut members = e.members.clone();
        members.retain(|m| stays(&m.ua));
        let mut admins = e.admins.clone();
        admins.retain(stays);
        for a in add {
            let (Add::Member(ua) | Add::Key(MemberKey { ua, .. }) | Add::Admin(ua)) = a;
            if removed.contains(ua) {
                return Err(Error::MemberRemoved);
            }
            match a {
                Add::Member(ua) => members.push(self.member_key(&v.state.at, *ua).await?),
                Add::Key(k) => members.push(k.clone()),
                Add::Admin(ua) => admins.push(*ua),
            }
        }
        Ok(Kept {
            at: v.state.at.clone(),
            epoch: e.id,
            members,
            admins,
            removed,
            left,
        })
    }

    /// A new epoch of `v` by its admin (spec §6.7, VC16): the members and admins of `kept` (sorted here), a fresh `K_e` wrapped to
    /// each member; `pass` `None` keeps the parent's passphrase (its `passKdf` and salt), `Some` changes it (a fresh salt) or turns
    /// it off; `link` writes `prev` (the parent's `K_v` sealed under this epoch's `kPrev`). The exposure: whether the new epoch
    /// is weaker (the passphrase off after on, a member added) and, if it links `prev`, the items and versions it exposes.
    /// Refused before a random byte is drawn or a wrap made: a vault read at another instance than its home (`NotHome`);
    /// `kept` of another vault, of another epoch than the newest or read at another instance (`OtherEpoch`); no admin left in it
    /// (`Shape`: nobody could rekey the vault again); an author whom `kept` saw leave or removed (`NotAdmin`); a UA whose
    /// removal `v` holds (`MemberRemoved`). An exit after `kept` is not seen here unless `v` was loaded again: the contract
    /// refuses a removed UA then, after the signature, and takes one that left, up to the moment the epoch lands.
    pub async fn rekey(
        &self,
        v: &Unlocked,
        kept: &Kept,
        pass: Option<&Passphrase>,
        link: Link,
        payer: KeyRef,
    ) -> Result<(Prepared<VaultEpoch>, Exposure)> {
        let (signer, me) = (v.account.clone(), v.state.me);
        self.rekey_by(v, &signer, me, kept, pass, link, payer).await
    }

    /// [`Self::rekey`] authored by another admin of the newest epoch, `author`, signing by `signer` (an `msig` admin by its
    /// member slots, `KeyRef::Msig`); the keys are the unlocking user's (`v`), the author's admin right checked as the
    /// contract checks it.
    #[allow(clippy::too_many_arguments)]
    pub async fn rekey_by(
        &self,
        v: &Unlocked,
        signer: &KeyRef,
        author: B32,
        kept: &Kept,
        pass: Option<&Passphrase>,
        link: Link,
        payer: KeyRef,
    ) -> Result<(Prepared<VaultEpoch>, Exposure)> {
        self.p1(&v.account).await?;
        let me = author;
        let parent = v.write_epoch()?;
        let removed = parent.removed();
        if !parent.admins.contains(&me) || removed.contains(&me) {
            return Err(Error::NotAdmin);
        }
        if kept.epoch != parent.id || kept.at != v.state.at {
            return Err(Error::OtherEpoch);
        }
        // gone when `kept` read the home: no admin of the parent any more for the contract, added again or not
        if kept.removed.contains(&me) || kept.left.contains(&me) {
            return Err(Error::NotAdmin);
        }
        if kept.admins.is_empty() {
            return Err(Error::Shape);
        }
        let (members, admins) = (&kept.members, &kept.admins);
        // refused, never dropped: a share with it would look done; before a random byte is drawn or a wrap made
        if members.iter().any(|m| removed.contains(&m.ua))
            || admins.iter().any(|a| removed.contains(a))
        {
            return Err(Error::MemberRemoved);
        }
        if let Some(p) = pass {
            p.check_new()?;
        }
        let members = member_keys(members)?;
        let mut admins = admins.clone();
        admins.sort();
        admins.dedup();
        let vid = v.state.vault_id;
        let nonce = nonce_of(&self.core.random_bytes(&v.seed, 8)?);
        let eid = epoch_id(vid, me, nonce);
        let ke = self.core.random_key(&v.seed, AppKeyUsage::Derive)?;
        let at = &v.state.at;
        let mut wraps = Vec::with_capacity(members.len());
        for m in &members {
            wraps.push(
                keys::wrap_to(
                    &*self.net,
                    &at.chain,
                    ke.clone(),
                    vid,
                    eid,
                    m.ua,
                    m.key_id.0,
                )
                .await?,
            );
        }
        let (pass_kdf, pass_salt, pk) = match pass {
            None => {
                let pk = v
                    .pass_keys
                    .iter()
                    .find(|(k, _)| *k == (parent.pass_kdf, parent.pass_salt))
                    .map(|(_, h)| h.clone());
                if parent.pass_kdf != 0 && pk.is_none() {
                    return Err(Error::PassphraseRequired);
                }
                (parent.pass_kdf, parent.pass_salt, pk)
            }
            Some(p) => self.pass_parts(&v.seed, p).await?,
        };
        let kv = keys::vault_key(&self.core, ke, pk, vid, eid, pass_kdf)?;
        let mut info = v.infos.get(&parent.id).cloned().ok_or(Error::Unreadable)?;
        let o = info.as_object_mut().ok_or(Error::Unreadable)?;
        o.remove("prev");
        if link == Link::Prev {
            let kv_prev = v.keys.get(&parent.id).cloned().ok_or(Error::Unreadable)?;
            let wire = keys::seal_prev(&self.core, &kv, vid, eid, parent.id, kv_prev)?;
            o.insert(
                "prev".into(),
                json!({"epochId": parent.id, "keyWrap": hex(&wire)}),
            );
        }
        let sealed = keys::seal_info(&self.core, &kv, vid, eid, &info)?;
        let added = members.iter().any(|m| parent.member_at(m.ua).is_none());
        let weaker = (parent.pass_kdf != 0 && pass_kdf == 0) || added;
        let mut exposure = Exposure {
            weaker,
            ..Exposure::default()
        };
        if weaker && link == Link::Prev {
            let seen = v
                .seen_items
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            exposure.items = seen.len() as u64;
            exposure.versions = seen.values().map(|(n, _)| u64::from(*n)).sum();
        }
        let rec = VaultEpoch {
            vault_id: vid,
            author: me,
            nonce: Num(nonce),
            epoch: Num(parent.number + 1),
            parent_epoch_id: parent.id,
            admins,
            members,
            wrap_hashes: wraps.iter().map(wrap_hash).collect(),
            pass_kdf: Num(u64::from(pass_kdf)),
            pass_salt,
            sealed_info: Bytes(sealed),
        };
        let home = v.state.create.home_vault_contract;
        Ok((
            self.prepare(signer, v.state.mode(), at, home, rec, wraps, payer)
                .await?,
            exposure,
        ))
    }

    /// The user leaves the newest epoch of `v` (O3 (b)).
    pub async fn leave(&self, v: &Unlocked, payer: KeyRef) -> Result<Prepared<VaultLeave>> {
        self.p1(&v.account).await?;
        v.state.at_home()?;
        let e = v.state.newest().ok_or(Error::ChainUnverified)?;
        // a member a removal already took out is the contract's PqVaultNotMember (A-4)
        if e.removed().contains(&v.state.me) {
            return Err(Error::NotMember);
        }
        let nonce = nonce_of(&self.core.random_bytes(&v.seed, 8)?);
        let rec = VaultLeave {
            vault_id: v.state.vault_id,
            epoch_id: e.id,
            member: v.state.me,
            nonce: Num(nonce),
        };
        self.prepare_in(v, rec, payer).await
    }

    /// An admin removes `members` from the newest epoch (V5), and the items whose latest version they could read (through
    /// the epochs they were in and every epoch those link back to with `prev`), from the last [`Self::open_latest`].
    pub async fn remove(
        &self,
        v: &Unlocked,
        members: &[B32],
        payer: KeyRef,
    ) -> Result<(Prepared<VaultRemove>, Vec<AffectedItem>)> {
        self.p1(&v.account).await?;
        v.state.at_home()?;
        let e = v.state.newest().ok_or(Error::ChainUnverified)?;
        if !e.admins.contains(&v.state.me) || members.is_empty() || members.len() > 16 {
            return Err(Error::NotAdmin);
        }
        let mut list = members.to_vec();
        list.sort();
        list.dedup();
        // a member already removed at the head is the contract's PqVaultNotMember (A-4: a repeat newly flags nobody)
        if list.iter().any(|m| e.removed().contains(m)) {
            return Err(Error::NotMember);
        }
        let nonce = nonce_of(&self.core.random_bytes(&v.seed, 8)?);
        let rec = VaultRemove {
            vault_id: v.state.vault_id,
            epoch_id: e.id,
            next_epoch: Num(e.number + 1),
            members: list.clone(),
            admin: v.state.me,
            nonce: Num(nonce),
        };
        let readable = readable_by(v, &list);
        let affected = v
            .seen_items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, (_, epoch))| readable.contains(epoch))
            .map(|(id, (n, _))| AffectedItem {
                item_id: *id,
                version: *n,
            })
            .collect();
        Ok((self.prepare_in(v, rec, payer).await?, affected))
    }

    // ------------------------------------------------------------------ items (spec §6.4, §6.8)

    fn ciphertext(
        &self,
        v: &Unlocked,
        epoch: B32,
        item: B32,
        version: u32,
        value: &Item,
    ) -> Result<Bytes> {
        let kv = v.keys.get(&epoch).ok_or(Error::Unreadable)?;
        let pt = value.plaintext()?;
        let x = v.at(epoch, item, version, v.state.me);
        Ok(Bytes(keys::encrypt_item(&self.core, &v.seed, kv, &x, pt)?))
    }

    fn item_record(&self, v: &Unlocked, value: &Item) -> Result<ItemRecord> {
        // a `file` item is written by `prepare_file` only, after its object was read back (C14; review E-1, F-3)
        if value.ty == "file" {
            return Err(Error::Shape);
        }
        // refused before the nonce is drawn
        v.write_epoch()?;
        let nonce = self.item_nonce(v)?;
        self.item_record_at(v, value, nonce)
    }

    /// A fresh item nonce of `v` (53 bits).
    pub(crate) fn item_nonce(&self, v: &Unlocked) -> Result<u64> {
        Ok(nonce_of(&self.core.random_bytes(&v.seed, 8)?))
    }

    /// The record of a new item of `v` at `nonce` (its id `itemId(vaultId, me, nonce)`), version 1 under the newest epoch.
    pub(crate) fn item_record_at(
        &self,
        v: &Unlocked,
        value: &Item,
        nonce: u64,
    ) -> Result<ItemRecord> {
        let e = v.write_epoch()?;
        if e.member_at(v.state.me).is_none() || e.removed().contains(&v.state.me) {
            return Err(Error::NotMember);
        }
        let iid = item_id(v.state.vault_id, v.state.me, nonce);
        Ok(ItemRecord {
            vault_id: v.state.vault_id,
            epoch_id: e.id,
            author: v.state.me,
            nonce: Num(nonce),
            ciphertext: self.ciphertext(v, e.id, iid, 1, value)?,
        })
    }

    /// A new item (version 1) under the newest epoch, prepared for the review; its id `itemId(vaultId, author, nonce)` known
    /// before it is signed.
    pub async fn create_item(
        &self,
        v: &Unlocked,
        value: &Item,
        payer: KeyRef,
    ) -> Result<Prepared<ItemRecord>> {
        self.p1(&v.account).await?;
        let rec = self.item_record(v, value)?;
        self.prepare_in(v, rec, payer).await
    }

    /// The next version of `base`'s item (its `version_count + 1`) holding `value` (a tombstone: [`Item::deleted`]), under the
    /// newest epoch, prepared for the review.
    pub async fn edit_item(
        &self,
        v: &Unlocked,
        base: &ItemVersion,
        value: &Item,
        payer: KeyRef,
    ) -> Result<Prepared<EditRecord>> {
        self.edit_from(v, base, base, value, payer).await
    }

    /// [`Self::edit_item`] whose `file` key is re-sealed from `src`'s version (`base` itself, or for a merge the version
    /// whose `keyWrap` the merged item kept).
    async fn edit_from(
        &self,
        v: &Unlocked,
        base: &ItemVersion,
        src: &ItemVersion,
        value: &Item,
        payer: KeyRef,
    ) -> Result<Prepared<EditRecord>> {
        self.p1(&v.account).await?;
        let e = v.write_epoch()?;
        if e.member_at(v.state.me).is_none() || e.removed().contains(&v.state.me) {
            return Err(Error::NotMember);
        }
        let version = base.version_count.checked_add(1).ok_or(Error::Shape)?;
        // a `file` item's key re-sealed under the new version's `kFile` (spec §6.8: bound to the epoch and the version)
        let value = &self.rewrap_file(v, src, e.id, version, value)?;
        let nonce = nonce_of(&self.core.random_bytes(&v.seed, 8)?);
        let rec = EditRecord {
            item_id: base.item_id,
            epoch_id: e.id,
            author: v.state.me,
            nonce: Num(nonce),
            version: Num(u64::from(version)),
            ciphertext: self.ciphertext(v, e.id, base.item_id, version, value)?,
        };
        self.prepare_in(v, rec, payer).await
    }

    /// An edit whose base is no longer the latest (another device wrote it first, `PqVaultVersion`): the three-way merge of
    /// `ours` against the latest (read again, whole), and the edit of the merged item on top of it; `Conflict` carries the merge
    /// when fields clashed, for the UI to ask (the edit is built either way).
    pub async fn resolve(
        &self,
        v: &Unlocked,
        base: &Item,
        ours: &Item,
        item_id: B32,
        payer: KeyRef,
    ) -> Result<(Prepared<EditRecord>, Merge)> {
        // refused before the history is read
        v.write_epoch()?;
        let history = self.history(v, item_id).await?;
        let latest = history.last().ok_or(Error::Unreadable)?;
        let theirs = latest.value.as_ref().map_err(|_| Error::Unreadable)?;
        let m = item::merge(base, ours, theirs);
        let merged = match &m {
            Merge::Clean(x) | Merge::Conflict(x, _) => x,
        };
        // a merged `file` item keeps one version's `keyWrap`: the latest's, or (an edit kept against a tombstone) the newest
        // version carrying the same wrap (review E-3)
        let wrap = |i: &Item| i.plain("keyWrap").cloned();
        let src = history
            .iter()
            .rev()
            .find(|h| {
                h.value
                    .as_ref()
                    .is_ok_and(|i| merged.ty == "file" && i.ty == "file" && wrap(i) == wrap(merged))
            })
            .unwrap_or(latest);
        Ok((self.edit_from(v, latest, src, merged, payer).await?, m))
    }

    /// `items` as batches sized by `limits` (each under the gas bound and 64 KiB of typed data), each one record
    /// prepared for its review.
    pub async fn create_items(
        &self,
        v: &Unlocked,
        items: &[Item],
        limits: &ChainLimits,
        payer: KeyRef,
    ) -> Result<Vec<Prepared<BatchRecord>>> {
        self.p1(&v.account).await?;
        let e = v.write_epoch()?.id;
        let mut groups: Vec<Vec<ItemRecord>> = vec![];
        let mut cur: Vec<ItemRecord> = vec![];
        for value in items {
            let it = self.item_record(v, value)?;
            let mut next = cur.clone();
            next.push(it.clone());
            if !cur.is_empty() && !fits(&self.batch(v, e, next.clone(), false)?, v, limits) {
                groups.push(std::mem::take(&mut cur));
                cur.push(it);
            } else {
                cur = next;
            }
            if !fits(&self.batch(v, e, cur.clone(), false)?, v, limits) {
                return Err(Error::Shape);
            }
        }
        if !cur.is_empty() {
            groups.push(cur);
        }
        let mut out = vec![];
        for g in groups {
            let b = self.batch(v, e, g, true)?;
            out.push(self.prepare_in(v, b, payer.clone()).await?);
        }
        Ok(out)
    }

    /// A batch of `items`; `nonce` `None` the largest (for sizing), else drawn fresh.
    fn batch(
        &self,
        v: &Unlocked,
        epoch: B32,
        items: Vec<ItemRecord>,
        fresh: bool,
    ) -> Result<BatchRecord> {
        let nonce = if fresh {
            nonce_of(&self.core.random_bytes(&v.seed, 8)?)
        } else {
            (1 << 53) - 1
        };
        Ok(BatchRecord {
            vault_id: v.state.vault_id,
            epoch_id: epoch,
            author: v.state.me,
            nonce: Num(nonce),
            items,
        })
    }

    fn open_version(
        &self,
        v: &Unlocked,
        item: B32,
        version: u32,
        epoch: B32,
        author: B32,
        ct: &[u8],
    ) -> Result<Item> {
        let kv = v.keys.get(&epoch).ok_or(Error::Unreadable)?;
        keys::decrypt_item(&self.core, kv, &v.at(epoch, item, version, author), ct)
    }

    fn seen_item(&self, id: B32, n: u32) -> Result<()> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = seen.items.entry(id).or_insert(n);
        if n < *prev {
            return Err(Error::Rollback);
        }
        *prev = n;
        Ok(())
    }

    /// The latest version of every item of `v` (`itemCount`, then `latestRange` pages of 16), each opened locally: a version
    /// that does not open is `Unreadable` on the device and changes nothing that is read or sent next. A lower version count
    /// than seen before is `Rollback`.
    pub async fn open_latest(&self, v: &Unlocked) -> Result<Vec<ItemVersion>> {
        let views = self.latest_views(&v.state.at, v.state.vault_id).await?;
        let mut out = vec![];
        for x in views {
            let item: B32 = get(&x, "itemId")?;
            let count = u32::try_from(get::<Num>(&x, "versionCount")?.0)
                .map_err(|_| Error::ChainUnverified)?;
            let epoch: B32 = get(&x, "epochId")?;
            let author: B32 = get(&x, "author")?;
            let ct: Bytes = get(&x, "ciphertext")?;
            self.seen_item(item, count)?;
            v.seen_items
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(item, (count, epoch));
            out.push(ItemVersion {
                item_id: item,
                version: count,
                version_count: count,
                epoch_id: epoch,
                author,
                value: self.open_version(v, item, count, epoch, author, &ct.0),
            });
        }
        Ok(out)
    }

    /// The latest version of every item of the vault at `at` as the views answer them (`itemCount`, `latestRange` pages).
    async fn latest_views(&self, at: &Instance, vault: B32) -> Result<Vec<Value>> {
        let c = self
            .read(
                at,
                "function itemCount(bytes32 vaultId) view returns (uint256 n)",
                json!({"vaultId": vault}),
            )
            .await?;
        let n: Num = get(&c, "n")?;
        let mut views = vec![];
        let mut off = 0u64;
        while off < n.0 {
            let p = self
                .read(
                    at,
                    "function latestRange(bytes32 vaultId,uint256 offset,uint256 limit) view returns ((bytes32 itemId,\
                     uint32 versionCount,bytes32 epochId,bytes32 author,bytes ciphertext)[] items)",
                    json!({"vaultId": vault, "offset": off.to_string(), "limit": LATEST.to_string()}),
                )
                .await?;
            let page = p
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .ok_or(Error::ChainUnverified)?;
            if page.is_empty() {
                break;
            }
            off += page.len() as u64;
            views.extend(page);
        }
        Ok(views)
    }

    async fn version_at(&self, at: &Instance, item: B32, n: u32) -> Result<Value> {
        let r = self
            .read(
                at,
                "function versionAt(bytes32 itemId,uint32 version) view returns ((bytes32 epochId,bytes32 author,\
                 uint64 nonce,uint32 version,bytes ciphertext,bytes32 sigHash) v)",
                json!({"itemId": item, "version": n.to_string()}),
            )
            .await?;
        r.get("v").cloned().ok_or(Error::ChainUnverified)
    }

    /// VC17: whether the vault read at `replica` holds the home state's records byte for byte (the create record, each epoch
    /// it has, its signatures with their `msig` version tags stripped: A-1, CTR-UA-0074, a copy carries the tag of the replica
    /// registry's current version, every other byte the home's), and each item's latest version there is the home's version of the same number (an item the
    /// home lacks, or another ciphertext or author, is a divergence). Items are read at home (recovery); this flags a replica.
    pub async fn replica_agrees(&self, home: &VaultState, replica: &Instance) -> Result<bool> {
        let r = self.fetch(replica, home.vault_id, home.me).await?;
        if r.create != home.create || r.epochs.len() > home.epochs.len() {
            return Ok(false);
        }
        let same = r
            .epochs
            .iter()
            .zip(&home.epochs)
            .all(|(a, b)| epoch_agrees(a, b));
        if !same {
            return Ok(false);
        }
        for x in self.latest_views(replica, home.vault_id).await? {
            let item: B32 = get(&x, "itemId")?;
            let n = u32::try_from(get::<Num>(&x, "versionCount")?.0)
                .map_err(|_| Error::ChainUnverified)?;
            let Ok(h) = self.version_at(&home.at, item, n).await else {
                return Ok(false);
            };
            if get::<Bytes>(&h, "ciphertext")? != get::<Bytes>(&x, "ciphertext")?
                || get::<B32>(&h, "author")? != get::<B32>(&x, "author")?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Every version of `item_id` (`itemOf`, then `versionAt` 1..count, all read before any is opened), oldest first.
    pub async fn history(&self, v: &Unlocked, item_id: B32) -> Result<Vec<ItemVersion>> {
        let at = &v.state.at;
        let i = self
            .read(
                at,
                "function itemOf(bytes32 itemId) view returns ((bytes32 vaultId,uint32 versionCount,bytes32 batchId) item)",
                json!({"itemId": item_id}),
            )
            .await?;
        let item = i.get("item").ok_or(Error::ChainUnverified)?;
        if get::<B32>(item, "vaultId")? != v.state.vault_id {
            return Err(Error::ChainUnverified);
        }
        let count = u32::try_from(get::<Num>(item, "versionCount")?.0)
            .map_err(|_| Error::ChainUnverified)?;
        self.seen_item(item_id, count)?;
        let mut raw = vec![];
        for n in 1..=count {
            raw.push(self.version_at(at, item_id, n).await?);
        }
        let mut out = vec![];
        for (k, x) in raw.iter().enumerate() {
            let n = u32::try_from(k + 1).map_err(|_| Error::ChainUnverified)?;
            if u32::try_from(get::<Num>(x, "version")?.0).ok() != Some(n) {
                return Err(Error::ChainUnverified);
            }
            let epoch: B32 = get(x, "epochId")?;
            let author: B32 = get(x, "author")?;
            let ct: Bytes = get(x, "ciphertext")?;
            out.push(ItemVersion {
                item_id,
                version: n,
                version_count: count,
                epoch_id: epoch,
                author,
                value: self.open_version(v, item_id, n, epoch, author, &ct.0),
            });
        }
        Ok(out)
    }

    /// The newest version of a history that opens (a member's unreadable latest version shown as such, the one before it
    /// read): spec §10 "Malicious member".
    pub fn newest_readable(history: Vec<ItemVersion>) -> Option<ItemVersion> {
        history.into_iter().rev().find(|x| x.value.is_ok())
    }

    // ------------------------------------------------------------------ the calls (what the user reviews and the SDK sends)

    /// The prepared call of a signed record (`AppCore::prepare_app_call`: the entry, the contract, each argument and the
    /// payer's quote, shown to the user before `Wallet::submit_native_send` sends it). Anyone may submit a signed record; a
    /// record of this device is signed and called by [`Self::confirm`].
    pub async fn prepare_signed<R: Record>(
        &self,
        at: &Instance,
        s: &Signed<R>,
        wraps: &[Wrap],
        payer: KeyRef,
    ) -> Result<AppCall> {
        let (entry, args) = call_args(&s.record, wraps, &s.sig)?;
        Ok(self
            .net
            .call(&at.chain, at.contract, &entry, args, payer, None)
            .await?)
    }

    // ------------------------------------------------------------------ recovery, acceptance, sharing, migration (spec §6.1, §7)

    /// The user's vaults from state alone (spec §6.1, §5.9; CTR-PQV-0010), locked: P1 first; the index vault (the per-vault UA
    /// at index 0) unlocked without a passphrase and its `vaultRef` items read; the vaults listing the main UA `account`; the
    /// personal vaults the refs name; with no index vault, the scan of per-vault indexes 1.. up to [`GAP`] empty ones. A vault
    /// the user did not create and whose ref is not `accepted` (at its accepted epoch) is pending. Each vault verified.
    pub async fn recover(&self, account: &KeyRef, at: &Instance) -> Result<Vec<VaultState>> {
        let seed = self.p1(account).await?;
        let main = self.ua(account)?;
        let mut out: Vec<VaultState> = vec![];
        let mut refs: BTreeMap<B32, Item> = BTreeMap::new();
        let mut personal: Vec<u32> = vec![];
        let idx_key = Self::vault_key(&seed, 0);
        let idx_ua = self.ua(&idx_key)?;
        let idx = self.own_vaults(at, idx_ua).await?;
        if let Some(s) = idx.into_iter().next() {
            let u = self.unlock(&idx_key, s.clone(), &Passphrase::Off).await?;
            for x in self.open_latest(&u).await? {
                let Ok(r) = x.value else { continue };
                if r.ty == "vaultRef" {
                    let id: Option<B32> = r
                        .plain("vaultId")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok());
                    if let (Some(id), Some(i)) = (id, r.plain("index").and_then(Value::as_u64)) {
                        personal.extend(u32::try_from(i).ok());
                        refs.insert(id, r.clone());
                    } else if let Some(id) = id {
                        refs.insert(id, r.clone());
                    }
                }
            }
            out.push(s);
        } else {
            let mut gap = 0;
            let mut i = 1u32;
            while gap < GAP {
                let k = Self::vault_key(&seed, i);
                let found = self.own_vaults(at, self.ua(&k)?).await?;
                if found.is_empty() {
                    gap += 1;
                } else {
                    gap = 0;
                    out.extend(found);
                }
                i += 1;
            }
        }
        for i in personal {
            let k = Self::vault_key(&seed, i);
            out.extend(self.own_vaults(at, self.ua(&k)?).await?);
        }
        for id in self.vaults_of(at, main).await? {
            if out.iter().any(|s| s.vault_id == id) {
                continue;
            }
            let mut s = self.load(at, id, main).await?;
            let accepted = refs.get(&id).is_some_and(|r| {
                r.plain("state").and_then(Value::as_str) == Some("accepted")
                    && r.plain("mode").and_then(Value::as_u64) == Some(s.create.mode.0)
            });
            if refs
                .get(&id)
                .and_then(|r| r.plain("mode"))
                .and_then(Value::as_u64)
                .is_some_and(|m| m != s.create.mode.0)
            {
                return Err(Error::ChainUnverified);
            }
            s.pending = s.create.creator != main && !accepted;
            out.push(s);
        }
        Ok(out)
    }

    /// The vaults a per-vault UA created itself (a per-vault UA accepts only the vault it created, VC18).
    async fn own_vaults(&self, at: &Instance, ua: B32) -> Result<Vec<VaultState>> {
        let mut out = vec![];
        for id in self.vaults_of(at, ua).await? {
            let s = self.load(at, id, ua).await?;
            if s.create.creator == ua {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// The `vaultRef` item (spec §6.8) that accepts or declines `vault` in the user's unlocked index vault `index`.
    pub async fn accept(
        &self,
        index: &Unlocked,
        vault: &VaultState,
        accept: bool,
        personal: Option<u32>,
        payer: KeyRef,
    ) -> Result<Prepared<ItemRecord>> {
        self.p1(&index.account).await?;
        let e = vault.newest().ok_or(Error::ChainUnverified)?;
        let mut r = Item::new("vaultRef");
        let p = |v: Value| Field::Plain(v);
        r.set("title", p(json!("vault")))
            .set("vaultId", p(json!(vault.vault_id)))
            .set("homeChain", p(json!(vault.create.home_chain)))
            .set(
                "homeVaultContract",
                p(json!(vault.create.home_vault_contract)),
            )
            .set("mode", p(json!(vault.create.mode.0)))
            .set("acceptedEpoch", p(json!(e.id)))
            .set(
                "state",
                p(json!(if accept { "accepted" } else { "declined" })),
            );
        if let Some(i) = personal {
            r.set("index", p(json!(i)));
        }
        self.create_item(index, &r, payer).await
    }

    /// The migration plan of `from` (VC12): the latest version of every live item (tombstones skipped), and the warning the
    /// user reads before anything is signed.
    pub fn migration_plan(from: &[(B32, Vec<ItemVersion>)]) -> MigrationPlan {
        let mut items = vec![];
        let mut unreadable = vec![];
        let mut skipped = 0;
        for (vault, latest) in from {
            for x in latest {
                match &x.value {
                    Ok(v) if v.ty == "deleted" => skipped += 1,
                    Ok(_) => items.push((*vault, x.item_id)),
                    Err(_) => unreadable.push((*vault, x.item_id)),
                }
            }
        }
        MigrationPlan {
            items,
            skipped_tombstones: skipped,
            unreadable,
            warning: MIGRATION_WARNING,
        }
    }
}

/// The epochs `members` could read in `v`: those they were members of, and every epoch those link back to with `prev`.
fn readable_by(v: &Unlocked, members: &[B32]) -> BTreeSet<B32> {
    let mut out = BTreeSet::new();
    for e in v.state.epochs.iter().rev() {
        if members.iter().any(|m| e.member_at(*m).is_some()) || out.contains(&e.id) {
            out.insert(e.id);
            let mut id = e.id;
            while let Some(p) = v
                .infos
                .get(&id)
                .and_then(|i| i.get("prev"))
                .and_then(|p| p.get("epochId"))
                .and_then(|h| serde_json::from_value::<B32>(h.clone()).ok())
            {
                if !out.insert(p) {
                    break;
                }
                id = p;
            }
        }
    }
    out
}

/// Whether `b` fits one transaction under `limits` and its typed JSON [`TYPED_MAX`].
fn fits(b: &BatchRecord, v: &Unlocked, limits: &ChainLimits) -> bool {
    let bytes: u64 = b.items.iter().map(|i| i.ciphertext.0.len() as u64).sum();
    let gas = limits
        .base_gas
        .saturating_add(limits.item_gas.saturating_mul(b.items.len() as u64))
        .saturating_add(limits.byte_gas.saturating_mul(bytes));
    let typed = typed_json(b, v.state.domain())
        .map(|t| t.len())
        .unwrap_or(usize::MAX);
    gas <= limits.max_gas && typed <= TYPED_MAX
}

/// The contract entry of a record (`IPqVault.sol`) and the name of its record argument.
fn entry_of(name: &str) -> Result<(String, &'static str)> {
    Ok(match name {
        "PqVaultCreate" => (
            format!(
                "function createVault({} v,{WRAP}[] wraps,{UASIG} sig) returns (bytes32 vaultId)",
                create_t()
            ),
            "v",
        ),
        "PqVaultEpoch" => (
            format!(
                "function rekeyVault({} e,{WRAP}[] wraps,{UASIG} sig) returns (bytes32 epochId)",
                epoch_t()
            ),
            "e",
        ),
        "PqVaultLeave" => (format!("function leaveVault({LEAVE} l,{UASIG} sig)"), "l"),
        "PqVaultRemove" => (
            format!("function removeVaultMembers({REMOVE} r,{UASIG} sig)"),
            "r",
        ),
        "PqVaultItem" => (
            format!("function createItem({ITEM} it,{UASIG} sig) returns (bytes32 itemId)"),
            "it",
        ),
        "PqVaultEdit" => (format!("function editItem({EDIT} d,{UASIG} sig)"), "d"),
        "PqVaultBatch" => (
            format!(
                "function createItems({} b,{UASIG} sig) returns (bytes32 batchId)",
                batch_t()
            ),
            "b",
        ),
        _ => return Err(Error::Shape),
    })
}

/// The entry of `r` and its named arguments: the record, its `wraps` (a create or a rekey), the signature `sig` (empty for
/// the quote before the signature).
fn call_args<R: Record>(r: &R, wraps: &[Wrap], sig: &UaSig) -> Result<(String, Value)> {
    let (entry, arg) = entry_of(R::NAME)?;
    let mut o = serde_json::Map::new();
    o.insert(
        arg.into(),
        serde_json::to_value(r).map_err(|_| Error::Shape)?,
    );
    o.insert("sig".into(), sig_json(sig));
    if entry.contains("[] wraps,") {
        o.insert("wraps".into(), json!(wraps));
    }
    Ok((entry, Value::Object(o)))
}
