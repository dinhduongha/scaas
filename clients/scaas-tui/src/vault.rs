// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the vault screens (plan T14 part A, spec §5.10; feature `pqvault`): it holds `pqvault-core`'s
//! `PqVault` scope, the vault states read (public), the vaults unlocked on this device and their opened versions, by vault id,
//! and turns its calls into view-model rows, items, review fields and codes. No vault logic, no cryptography: P1
//! (CLI-PQV-0006), verification, unlocking, opening, every record, every merge and locking are `pqvault-core`'s through the SDK;
//! every write is `pqvault-core`'s unsigned record and the SDK's quote of its call ([`Built`], CLI-SDK-0036), reviewed under
//! §6; on the confirm `PqVault::confirm` signs it and prepares the call, which is sent by `Wallet::submit_native_send` only
//! when `Confirmed::within_review()` holds, else it goes to a second review of the fresh quote (CLI-PQV-0018). Items cross as
//! the crate's redacting `Item` (a secret value an `Arc<SecretBytes>`, never a `String`). The passphrase crosses as the
//! secret field's `Sec` (CLI-TUI-0016) and is dropped after the call. An error crosses as its code only (no plaintext, key or
//! passphrase in any of them). UNAUDITED.

use crate::input::secret::Sec;
use crate::vm::vault::{At, Item, Row, VaultChain, BYTES_STAY, HAD_LEFT, LEFT_OUT, REMOVE_NEXT};
use pqvault_core::records::{
    hex, Addr, EditRecord, ItemRecord, Num, Record, VaultEpoch, VaultLeave, VaultRemove,
};
use pqvault_core::{
    Add, Error, Field, Instance, Item as PvItem, ItemVersion, Link, Merge, Passphrase, PqVault,
    Prepared, Unlocked, VaultState, B32,
};
use scaas_sdk::app_core::{AppCall, AppQuote};
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitQuote};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::sync::Mutex;

/// A `pqvault-core` error by code (`PassphraseWrong`, `SeedNotPqRooted`, ...); an SDK error by the SDK's code.
pub fn code(e: &Error) -> &'static str {
    match e {
        Error::SeedNotPqRooted => "SeedNotPqRooted",
        Error::UaKindNotPq => "UaKindNotPq",
        Error::PassphraseWrong => "PassphraseWrong",
        Error::PassphraseRequired => "PassphraseRequired",
        Error::PassphraseTooShort => "PassphraseTooShort",
        Error::PassphraseReused => "PassphraseReused",
        Error::PassphraseInvalid => "PassphraseInvalid",
        Error::PassKdfUnknown => "PassKdfUnknown",
        Error::EpochUnopenable { .. } => "EpochUnopenable",
        Error::ChainUnverified => "ChainUnverified",
        Error::Pending => "Pending",
        Error::Unreadable => "Unreadable",
        Error::Rollback => "Rollback",
        Error::Shape => "Shape",
        Error::NotAdmin => "NotAdmin",
        Error::NotMember => "NotMember",
        Error::NotHome { .. } => "NotHome",
        Error::OtherEpoch => "OtherEpoch",
        Error::MemberRemoved => "MemberRemoved",
        Error::Conflict(_) => "Conflict",
        Error::FileNotRead => "FileNotRead",
        Error::Sdk(e) => e.code(),
    }
}

fn c(e: Error) -> &'static str {
    code(&e)
}

/// The factory's catalogue page (`IOpenFactory.contractsPage`), every parameter and component named.
const CONTRACTS_PAGE: &str = "function contractsPage(uint16 contractClass,uint256 from,uint256 n) view returns \
((address addr,bytes32 creatorId,uint16 contractClass,uint16 kind,uint64 version,uint64 createdBlock,uint64 createdAt)[] page,\
uint256 total)";
/// PqVault's contract class (CTR-PQV-0013).
const CLASS: u16 = pqvault_core::CLASS;
/// A catalogue page asked at once, and the most records read.
const PAGE: u64 = 64;
const CATALOGUE_MAX: u64 = 4096;
/// The per-vault UA indexes tried for a state read for one of them (`recover` stops after `GAP` empty ones).
const INDEX_MAX: u32 = 256;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Created {
    addr: Addr,
    contract_class: Num,
    version: Num,
}

/// A vault write as the form gave it (named fields; a secret value a `Sec` or the crate's `Field::Secret`), and its payer
/// (a native EVM key of the seed). Its `Debug` names the kind only.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultReq {
    Accept {
        vault: B32,
        accept: bool,
    },
    Item {
        vault: B32,
        value: PvItem,
    },
    /// each edited field as the form gave it (a secret one `Field::Secret`; an emptied one `Plain(null)`)
    Edit {
        vault: B32,
        item: B32,
        changes: Vec<(String, Field)>,
    },
    Delete {
        vault: B32,
        item: B32,
    },
    Share {
        vault: B32,
        member: B32,
    },
    Remove {
        vault: B32,
        member: B32,
    },
    Leave {
        vault: B32,
    },
    Passphrase {
        vault: B32,
        pass: Sec,
    },
}

impl VaultReq {
    pub fn name(&self) -> &'static str {
        match self {
            VaultReq::Accept { accept: true, .. } => "pqvault accept",
            VaultReq::Accept { accept: false, .. } => "pqvault decline",
            VaultReq::Item { .. } => "pqvault prepare-item",
            VaultReq::Edit { .. } => "pqvault prepare-edit",
            VaultReq::Delete { .. } => "pqvault prepare-delete",
            VaultReq::Share { .. } => "pqvault prepare-share",
            VaultReq::Remove { .. } => "pqvault prepare-remove",
            VaultReq::Leave { .. } => "pqvault prepare-leave",
            VaultReq::Passphrase { .. } => "pqvault prepare-passphrase",
        }
    }
}

impl std::fmt::Debug for VaultReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn row(name: &str, value: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source,
    }
}

/// A field as a review row draws it, by the crate's kind: a plain value as its text, a secret as the placeholder
/// (CLI-PQV-0004: never shown outside its reveal), an opaque one never decoded; `None` for the custom list (its own rows).
fn field_text(f: &Field) -> Option<String> {
    Some(match f {
        Field::Plain(Value::String(s)) => s.clone(),
        Field::Plain(v) => v.to_string(),
        Field::Secret(_) => crate::input::secret::PLACEHOLDER.to_string(),
        Field::Opaque(_) => crate::vm::vault::OPAQUE.to_string(),
        Field::Custom(_) => return None,
    })
}

/// A stored secret the edit erases, in its review.
pub const ERASED: &str = "secret erased";

/// An item's fields as review rows (the type first), each drawn by its kind ([`field_text`]); a custom field by its name; a
/// secret of `base` (the version an edit started from) that is gone in `v` named as erased.
fn item_rows(prefix: &str, v: &PvItem, base: Option<&PvItem>) -> Vec<ReviewField> {
    let erased = |k: &str, f: &Field| {
        matches!(f, Field::Plain(Value::Null))
            && matches!(base.and_then(|b| b.fields.get(k)), Some(Field::Secret(_)))
    };
    let mut out = vec![row(&format!("{prefix}.type"), &v.ty, Source::Derived)];
    for (k, f) in &v.fields {
        match f {
            Field::Custom(c) => out.extend(c.iter().filter_map(|x| {
                let t = field_text(&x.value)?;
                Some(row(
                    &format!("{prefix}.{k}.{}", x.name),
                    &t,
                    Source::Derived,
                ))
            })),
            f if erased(k, f) => out.push(row(&format!("{prefix}.{k}"), ERASED, Source::Derived)),
            f => {
                if let Some(t) = field_text(f) {
                    out.push(row(&format!("{prefix}.{k}"), &t, Source::Derived));
                }
            }
        }
    }
    out
}

/// A plain field's text (a JSON text as it is, another value as JSON).
fn plain_text(f: &Field) -> Option<String> {
    match f {
        Field::Plain(Value::String(s)) => Some(s.clone()),
        Field::Plain(v) => Some(v.to_string()),
        _ => None,
    }
}

/// Whether an edit form's value `new` leaves field `old` as it was: the same value (the crate's comparison), the same text
/// of a plain one (a number typed back as its digits), or nothing typed where there was nothing.
fn unchanged(old: Option<&Field>, new: &Field) -> bool {
    match old {
        Some(o) => o == new || plain_text(o).is_some_and(|t| plain_text(new) == Some(t)),
        None => {
            matches!(new, Field::Plain(Value::Null))
                || plain_text(new).is_some_and(|t| t.is_empty())
        }
    }
}

/// A write built for its review and not signed (CLI-SDK-0036): `pqvault-core`'s record in its `Prepared` ([`Pending`]), the
/// SDK's review of its call with the signature empty, what the write means (`extra`), the quote from the gas rows (`None`:
/// unquoted), the chain and the key that signs the record on the confirm.
pub struct Built {
    pub pending: Pending,
    pub review: Vec<ReviewField>,
    pub extra: Vec<ReviewField>,
    pub quote: Option<SubmitQuote>,
    pub chain: String,
    pub signer: KeyRef,
}

/// The record of a write, unsigned (dropped: nothing was signed). An edit keeps what its merge needs when another device
/// wrote first.
pub enum Pending {
    Item(Prepared<ItemRecord>),
    Edit(Prepared<EditRecord>, Box<Redo>),
    Epoch(Prepared<VaultEpoch>),
    Remove(Prepared<VaultRemove>),
    Leave(Prepared<VaultLeave>),
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pending")
    }
}

/// What `resolve` takes when an edit's call is refused because a newer version landed: the vault, the item, the version
/// the edit started from (its value), this edit's value and its payer; `merged`: this edit is already the merge's.
pub struct Redo {
    vault: B32,
    item: B32,
    version: u32,
    base: PvItem,
    ours: PvItem,
    payer: KeyRef,
    merged: bool,
}

/// What a confirm led to.
pub enum Next {
    /// the fresh quote is within the reviewed one (`Confirmed::within_review()`): sent on the confirm given
    Send(AppCall),
    /// it is not (a higher cost, another payer, an unquoted review): the fresh call for a second review and its confirm
    /// (CLI-PQV-0018), with what changed
    Second(AppCall, Vec<ReviewField>),
    /// another device wrote a newer version: the merge's edit, built for its own review
    Merge(Box<Built>),
    /// signed, not sent: the call was refused (its code)
    NotSent(&'static str),
}

/// The vaults of this process: the scope, the states read (with the key that unlocks each), the unlocked ones and the
/// versions each opened.
pub struct Vaults {
    pub pv: PqVault,
    states: Mutex<BTreeMap<B32, (KeyRef, VaultState)>>,
    open: Mutex<BTreeMap<B32, Unlocked>>,
    items: Mutex<BTreeMap<B32, Vec<ItemVersion>>>,
}

impl Vaults {
    pub fn new(pv: PqVault) -> Vaults {
        Vaults {
            pv,
            states: Mutex::new(BTreeMap::new()),
            open: Mutex::new(BTreeMap::new()),
            items: Mutex::new(BTreeMap::new()),
        }
    }

    /// The PqVault instance of `chain` (owner 2026-11-27): the one `tui.toml` names, else the newest the chain profile's
    /// factory catalogues as class 4 (`contractsPage`, a version other than 0). `PqVaultNoInstance` when none.
    pub async fn instance(&self, chain: &str, cfg: &VaultChain) -> Result<At, &'static str> {
        let at = |contract: String, from_config| At {
            chain: chain.into(),
            chain_id: cfg.chain_id,
            contract,
            from_config,
        };
        if let Some(a) = &cfg.contract {
            return Ok(at(a.to_ascii_lowercase(), true));
        }
        let factory = cfg.factory.as_deref().ok_or("PqVaultNoInstance")?;
        let factory = addr(factory).ok_or("Argument")?;
        let (mut from, mut found) = (0u64, None);
        while from < CATALOGUE_MAX {
            let v = self
                .pv
                .net
                .read(
                    chain,
                    factory,
                    CONTRACTS_PAGE,
                    json!({"contractClass": CLASS.to_string(), "from": from.to_string(), "n": PAGE.to_string()}),
                )
                .await
                .map_err(|e| e.code())?;
            let page: Vec<Created> =
                serde_json::from_value(v.get("page").cloned().unwrap_or(Value::Null))
                    .map_err(|_| "Argument")?;
            let total: Num = serde_json::from_value(v.get("total").cloned().unwrap_or(Value::Null))
                .map_err(|_| "Argument")?;
            if page.len() as u64 > PAGE {
                return Err("Argument");
            }
            for p in &page {
                if p.contract_class.0 == u64::from(CLASS) && p.version.0 != 0 {
                    found = Some(p.addr);
                }
            }
            from += page.len() as u64;
            if page.is_empty() || from >= total.0 {
                break;
            }
        }
        found
            .map(|a| at(hex(&a.0), false))
            .ok_or("PqVaultNoInstance")
    }

    /// `vault list`: the user's vaults from state alone (P1 first, `SeedNotPqRooted` before any call), as rows; each state
    /// kept with the key whose UA it was read for (the main UA, or a per-vault UA of the seed).
    pub async fn list(&self, account: &KeyRef, at: &At) -> Result<Vec<Row>, &'static str> {
        let inst = instance(at)?;
        let all = self.pv.recover(account, &inst).await.map_err(c)?;
        let main = self.pv.ua(account).map_err(c)?;
        let seed = match account {
            KeyRef::Ua { seed, .. } => seed.clone(),
            _ => return Err("SeedNotPqRooted"),
        };
        let rows = all.iter().map(Row::of).collect();
        let mut st = self.states.lock().await;
        for s in all {
            let key = if s.me == main {
                account.clone()
            } else {
                self.key_of(&seed, s.me)?
            };
            st.insert(s.vault_id, (key, s));
        }
        Ok(rows)
    }

    /// The per-vault UA key of `seed` whose UA is `ua` (derived, no read).
    fn key_of(&self, seed: &str, ua: B32) -> Result<KeyRef, &'static str> {
        for i in 0..INDEX_MAX {
            let k = PqVault::vault_key(seed, i);
            if self.pv.ua(&k).map_err(c)? == ua {
                return Ok(k);
            }
        }
        Err("NotMember")
    }

    /// Keeps a state read elsewhere (a test's, a replica's) for [`Self::unlock`], with the key that unlocks it.
    pub async fn keep(&self, key: &KeyRef, s: VaultState) {
        self.states
            .lock()
            .await
            .insert(s.vault_id, (key.clone(), s));
    }

    /// `vault unlock`: a listed vault unlocked with the passphrase as typed (`None`: the vault has none), then its items
    /// opened. A pending vault is `Pending` and an unknown one `Argument`, before the call. The passphrase is dropped here.
    /// Nothing is sent: the state was read whole before (no network call on a wrong passphrase).
    pub async fn unlock(&self, vault: B32, pass: Option<Sec>) -> Result<Vec<Item>, &'static str> {
        let (account, s) = self
            .states
            .lock()
            .await
            .get(&vault)
            .cloned()
            .ok_or("Argument")?;
        if s.pending {
            return Err("Pending");
        }
        // unlocked already in the state just listed and no passphrase given: its items read again (no unlock); in another (a
        // new epoch, an exit) it is unlocked anew, or its next write would name the old epoch
        if pass.is_none() {
            let open = self.open.lock().await;
            if let Some(u) = open.get(&vault).filter(|u| u.state == s) {
                let opened = self.pv.open_latest(u).await.map_err(c)?;
                let items = opened.iter().map(Item::of).collect();
                self.items.lock().await.insert(vault, opened);
                return Ok(items);
            }
        }
        let pass = pass.map_or(Passphrase::Off, |p| Passphrase::Given(p.0));
        let u = self.pv.unlock(&account, s, &pass).await.map_err(c)?;
        drop(pass);
        let opened = match self.pv.open_latest(&u).await {
            Ok(v) => v,
            Err(e) => {
                self.pv.lock(u);
                return Err(code(&e));
            }
        };
        let items = opened.iter().map(Item::of).collect();
        self.items.lock().await.insert(vault, opened);
        if let Some(old) = self.open.lock().await.insert(vault, u) {
            self.pv.lock(old);
        }
        Ok(items)
    }

    /// The vaults unlocked now (their ids).
    pub async fn unlocked(&self) -> Vec<B32> {
        self.open.lock().await.keys().copied().collect()
    }

    /// Whether any opened version is held (for the lock tests).
    pub async fn holds_items(&self) -> bool {
        !self.items.lock().await.is_empty()
    }

    /// A seed locked, the idle deadline, a hang-up, a suspend: every vault locked (its key handles wiped in `scaas-ua`), every
    /// opened version dropped.
    pub async fn lock_all(&self) {
        let all = std::mem::take(&mut *self.open.lock().await);
        for u in all.into_values() {
            self.pv.lock(u);
        }
        self.items.lock().await.clear();
    }

    /// The index vault of `seed` (per-vault UA 0), unlocked (it has no passphrase): where accept and decline write.
    async fn index_vault(&self, seed: &str) -> Result<B32, &'static str> {
        let k = PqVault::vault_key(seed, 0);
        let ua = self.pv.ua(&k).map_err(c)?;
        let id = self
            .states
            .lock()
            .await
            .values()
            .find(|(_, s)| s.me == ua && s.create.creator == ua)
            .map(|(_, s)| s.vault_id)
            .ok_or("PqVaultNoIndex")?;
        if !self.open.lock().await.contains_key(&id) {
            self.unlock(id, None).await?;
        }
        Ok(id)
    }

    /// The latest opened version of `item` in `vault`.
    async fn base(&self, vault: B32, item: B32) -> Result<ItemVersion, &'static str> {
        let items = self.items.lock().await;
        let v = items
            .get(&vault)
            .and_then(|l| {
                l.iter()
                    .filter(|x| x.item_id == item)
                    .max_by_key(|x| x.version)
            })
            .ok_or("Argument")?;
        Ok(ItemVersion {
            item_id: v.item_id,
            version: v.version,
            version_count: v.version_count,
            epoch_id: v.epoch_id,
            author: v.author,
            value: v
                .value
                .as_ref()
                .map(Clone::clone)
                .map_err(|_| Error::Unreadable),
        })
    }

    /// A write built for its review (CLI-SDK-0036): `pqvault-core`'s unsigned record, paid by `payer`, with the SDK's quote of
    /// its call before the signature and what the review shows beyond the call (spec §5.10). Nothing is signed or sent here.
    pub async fn write(&self, req: VaultReq, payer: KeyRef) -> Result<Built, &'static str> {
        let pv = &self.pv;
        if let VaultReq::Accept { vault, accept } = &req {
            let s = self.state(*vault).await?;
            let seed = seed_of(&self.states.lock().await.get(vault).ok_or("Argument")?.0)?;
            let idx = self.index_vault(&seed).await?;
            let open = self.open.lock().await;
            let iu = open.get(&idx).ok_or("Argument")?;
            let p = pv.accept(iu, &s, *accept, None, payer).await.map_err(c)?;
            let word = if *accept { "accepted" } else { "declined" };
            let extra = vec![
                row("vaultRef.vault", &hex(&vault.0), Source::Derived),
                row("vaultRef.state", word, Source::Derived),
            ];
            return Ok(built(iu, quote_of(&p), extra, Pending::Item(p)));
        }
        let vault = match &req {
            VaultReq::Accept { vault, .. }
            | VaultReq::Item { vault, .. }
            | VaultReq::Edit { vault, .. }
            | VaultReq::Delete { vault, .. }
            | VaultReq::Share { vault, .. }
            | VaultReq::Remove { vault, .. }
            | VaultReq::Leave { vault }
            | VaultReq::Passphrase { vault, .. } => *vault,
        };
        let open = self.open.lock().await;
        let u = open.get(&vault).ok_or("Argument")?;
        Ok(match req {
            VaultReq::Accept { .. } => return Err("Argument"),
            VaultReq::Item { value, .. } => {
                let p = pv.create_item(u, &value, payer).await.map_err(c)?;
                built(
                    u,
                    quote_of(&p),
                    item_rows("item", &value, None),
                    Pending::Item(p),
                )
            }
            VaultReq::Edit { item, changes, .. } => {
                let base = self.base(vault, item).await?;
                let before = base.value.as_ref().map_err(|_| "Unreadable")?.clone();
                let mut value = before.clone();
                for (k, f) in changes {
                    if !unchanged(before.fields.get(&k), &f) {
                        value.set(&k, f);
                    }
                }
                let p = pv
                    .edit_item(u, &base, &value, payer.clone())
                    .await
                    .map_err(c)?;
                let rows = item_rows("item", &value, Some(&before));
                let redo = Redo {
                    vault,
                    item,
                    version: base.version,
                    base: before,
                    ours: value,
                    payer,
                    merged: false,
                };
                built(u, quote_of(&p), rows, Pending::Edit(p, Box::new(redo)))
            }
            VaultReq::Delete { item, .. } => {
                let base = self.base(vault, item).await?;
                let p = pv
                    .edit_item(u, &base, &PvItem::deleted(), payer.clone())
                    .await
                    .map_err(c)?;
                let extra = vec![row("deleted", BYTES_STAY, Source::Derived)];
                let before = base.value.as_ref().map_err(|_| "Unreadable")?.clone();
                let redo = Redo {
                    vault,
                    item,
                    version: base.version,
                    base: before,
                    ours: PvItem::deleted(),
                    payer,
                    merged: false,
                };
                built(u, quote_of(&p), extra, Pending::Edit(p, Box::new(redo)))
            }
            VaultReq::Share { member, .. } => {
                let k = pv.kept(u, &[Add::Member(member)]).await.map_err(c)?;
                let (p, x) = pv.rekey(u, &k, None, Link::Prev, payer).await.map_err(c)?;
                let mut extra = exposure(x.weaker, x.items, x.versions);
                extra.extend(left_rows(&k, Some(member)));
                built(u, quote_of(&p), extra, Pending::Epoch(p))
            }
            VaultReq::Remove { member, .. } => {
                let (p, affected) = pv.remove(u, &[member], payer).await.map_err(c)?;
                let mut extra = vec![row(
                    "affected items",
                    &affected.len().to_string(),
                    Source::Derived,
                )];
                for a in affected {
                    extra.push(row(
                        "affected",
                        &format!("{} version {}", hex(&a.item_id.0), a.version),
                        Source::Derived,
                    ));
                }
                extra.push(row("next", REMOVE_NEXT, Source::Derived));
                built(u, quote_of(&p), extra, Pending::Remove(p))
            }
            VaultReq::Leave { .. } => {
                let p = pv.leave(u, payer).await.map_err(c)?;
                built(u, quote_of(&p), vec![], Pending::Leave(p))
            }
            VaultReq::Passphrase { pass, .. } => {
                let pass = Passphrase::On(pass.0);
                let k = pv.kept(u, &[]).await.map_err(c)?;
                let (p, x) = pv
                    .rekey(u, &k, Some(&pass), Link::Prev, payer)
                    .await
                    .map_err(c)?;
                drop(pass);
                let mut extra = exposure(x.weaker, x.items, x.versions);
                extra.extend(left_rows(&k, None));
                built(u, quote_of(&p), extra, Pending::Epoch(p))
            }
        })
    }

    /// The user's confirm of a write's review: `pqvault-core` signs the record and prepares its call (`PqVault::confirm`);
    /// the call is to be sent on this confirm only when `Confirmed::within_review()` holds, else it goes to a second review
    /// (CLI-PQV-0018). An edit whose call is refused because another device wrote a newer version is merged (`resolve`) and
    /// built again for its own review; the signed, unsent record is dropped. `Err`: nothing was signed.
    pub async fn confirm(&self, p: Pending) -> Result<Next, &'static str> {
        let (within, call, reviewed) = match p {
            Pending::Item(p) => self.signed(p).await?,
            Pending::Epoch(p) => self.signed(p).await?,
            Pending::Remove(p) => self.signed(p).await?,
            Pending::Leave(p) => self.signed(p).await?,
            Pending::Edit(p, redo) => {
                let out = self.signed(p).await?;
                if out.1.is_err() && !redo.merged {
                    if let Some(b) = self.merge(*redo).await? {
                        return Ok(Next::Merge(Box::new(b)));
                    }
                }
                out
            }
        };
        Ok(match call {
            Ok(call) if within => Next::Send(call),
            Ok(call) => Next::Second(call, crate::runner::second_rows(&reviewed)),
            Err(e) => Next::NotSent(code(&e)),
        })
    }

    async fn signed<R: Record>(
        &self,
        p: Prepared<R>,
    ) -> Result<(bool, pqvault_core::Result<AppCall>, AppQuote), &'static str> {
        let k = self.pv.confirm(p).await.map_err(c)?;
        Ok((k.within_review(), k.call, k.reviewed))
    }

    /// An edit refused on chain: when the item's latest version is newer than the one the edit started from, the
    /// three-way merge against it (`pqvault-core`'s `resolve`) built for its review; else `None` (another refusal).
    async fn merge(&self, r: Redo) -> Result<Option<Built>, &'static str> {
        let open = self.open.lock().await;
        let u = open.get(&r.vault).ok_or("Argument")?;
        let latest = self.pv.history(u, r.item).await.map_err(c)?;
        if latest.last().is_none_or(|l| l.version <= r.version) {
            return Ok(None);
        }
        let (p, m) = self
            .pv
            .resolve(u, &r.base, &r.ours, r.item, r.payer.clone())
            .await
            .map_err(c)?;
        let (merged, both) = match &m {
            Merge::Clean(x) => (x, vec![]),
            Merge::Conflict(x, f) => (x, f.clone()),
        };
        let mut extra = vec![row(
            "merge",
            if both.is_empty() {
                "clean: a newer version was merged with this edit"
            } else {
                "conflict: both sides changed the fields below; this edit's values are kept"
            },
            Source::Derived,
        )];
        for f in both {
            extra.push(row("merge.both changed", &f, Source::Derived));
        }
        extra.extend(item_rows("merged", merged, Some(&r.base)));
        let ours = merged.clone();
        let redo = Redo {
            ours,
            merged: true,
            ..r
        };
        Ok(Some(built(
            u,
            quote_of(&p),
            extra,
            Pending::Edit(p, Box::new(redo)),
        )))
    }

    async fn state(&self, vault: B32) -> Result<VaultState, &'static str> {
        self.states
            .lock()
            .await
            .get(&vault)
            .map(|(_, s)| s.clone())
            .ok_or("Argument")
    }
}

/// What a rekey exposes (spec §6.5): weaker or not, the items and versions the linked history reaches.
fn exposure(weaker: bool, items: u64, versions: u64) -> Vec<ReviewField> {
    vec![
        row(
            "exposure.weaker",
            if weaker {
                "yes: the new epoch is weaker (a member added or the passphrase off)"
            } else {
                "no"
            },
            Source::Derived,
        ),
        row("exposure.items", &items.to_string(), Source::Derived),
        row("exposure.versions", &versions.to_string(), Source::Derived),
    ]
}

/// A new epoch's rows for the UAs that left the one before (`Kept::left`): `back`, the member shared with, is in the new one
/// again, every other is not.
fn left_rows(k: &pqvault_core::Kept, back: Option<B32>) -> Vec<ReviewField> {
    let words = |ua: &B32| match Some(*ua) == back {
        true => HAD_LEFT.to_string(),
        false => format!("{} {LEFT_OUT}", hex(&ua.0)),
    };
    let left = k.left().iter();
    left.map(|ua| row("member", &words(ua), Source::Derived))
        .collect()
}

/// A write's review parts: the SDK's quote of its call (its review, its figures), `extra`, the vault's chain and signer.
fn built(u: &Unlocked, q: AppQuote, extra: Vec<ReviewField>, pending: Pending) -> Built {
    Built {
        pending,
        review: q.review,
        extra,
        quote: q.quote,
        chain: u.state.at.chain.clone(),
        signer: u.account.clone(),
    }
}

fn quote_of<R>(p: &Prepared<R>) -> AppQuote {
    AppQuote {
        review: p.quote().review.clone(),
        quote: p.quote().quote.clone(),
    }
}

fn seed_of(k: &KeyRef) -> Result<String, &'static str> {
    match k {
        KeyRef::Ua { seed, .. } => Ok(seed.clone()),
        _ => Err("SeedNotPqRooted"),
    }
}

fn addr(s: &str) -> Option<Addr> {
    let b = pqvault_core::records::unhex(s, 20)?;
    Some(Addr(b.try_into().ok()?))
}

fn instance(at: &At) -> Result<Instance, &'static str> {
    Ok(Instance {
        chain: at.chain.clone(),
        chain_id: at.chain_id,
        contract: addr(&at.contract).ok_or("Argument")?,
    })
}
