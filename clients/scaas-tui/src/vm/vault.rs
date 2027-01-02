// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault's view models (plan T14 part A, spec §5.10; feature `pqvault`): rows built from `pqvault-core`'s `VaultState`
//! (public chain data: the vault id, creator, admins, members) and items built from its `ItemVersion`s. No vault logic, no
//! cryptography: every open, verify and signature is `pqvault-core`'s through the SDK. A pending vault (CLI-PQV-0011) offers
//! accept and decline only, never unlock and never items. An item's fields keep `pqvault-core`'s kinds (its one secret
//! table, CLI-PQV-0016): a `Secret` one held as the crate's `Arc<SecretBytes>` (never a `String`), drawn as the fixed
//! placeholder until the user's reveal key for that one field and hidden again after [`REVEAL`]; a `Plain` one drawn as
//! inert text; each custom field as it declares itself; an `Opaque` one drawn as such, never decoded. `Debug` prints nothing
//! of them. The view is one of an account row's (as T9's DEX), so a lock of the
//! row's seed closes it and forgets every item with it. UNAUDITED.

use super::ops::Op;
use crate::input::Action;
use crate::ui::text::{inert_label, inert_name, inert_value, Inert};
use pqvault_core::content::TYPES;
use pqvault_core::records::hex;
use pqvault_core::{Class, Field as PvField, ItemVersion, VaultState, B32};
use scaas_sdk::op::KeyRef;
use scaas_sdk::SecretBytes;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// CLI-PQV-0008: drawn on every vault screen.
pub const UNAUDITED: &str = "PqVault: UNAUDITED, test data only (CLI-PQV-08)";
/// CLI-PQV-0004: a revealed field is hidden again after this long.
pub const REVEAL: Duration = Duration::from_secs(30);
/// An opaque field's text (a field this client does not know, kept byte for byte by `pqvault-core`): never decoded.
pub const OPAQUE: &str = "(opaque: not supported by this client, kept as read)";
/// Where the instance came from (owner 2026-11-27, decisions §42 T14a (e)), drawn on every vault screen.
pub const FROM_CATALOGUE: &str = "from the factory catalogue (class 4)";
pub const FROM_CONFIG: &str = "from tui.toml, not the factory catalogue";
/// The delete's review row (spec §5.10).
pub const BYTES_STAY: &str =
    "a tombstone version: the earlier versions' bytes stay in contract state, readable by every member who could read them";
/// The remove's review row (spec §5.10): what to do next.
pub const REMOVE_NEXT: &str =
    "the removed member keeps what it could read; change the passphrase next (o, change passphrase)";
/// The share's review row when the UA named left the vault in its newest epoch.
pub const HAD_LEFT: &str = "this UA had left the vault; this share adds it again";
/// A new epoch's review row for each other UA that left the newest one (after the UA itself).
pub const LEFT_OUT: &str = "had left the vault: not in the new epoch";
/// A write refused because the vault was read at a copy, its home elsewhere (drawn with [`Row::home`]).
pub const NOT_HOME: &str = "NotHome";
/// A form's note: the two passphrase fields differ.
pub const AGAIN_DIFFERS: &str = "the two passphrases differ";
/// The note of a vault form whose value does not parse.
pub const UA_NOTE: &str = "member: a UA, 0x and 64 hex";

/// A chain profile's PqVault inputs (lib.rs, from the chain profile and `tui.toml`): its chain id and factory, and an
/// instance `tui.toml` names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultChain {
    pub chain_id: u64,
    pub factory: Option<String>,
    pub contract: Option<String>,
}

/// The instance found for a chain profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    pub chain: String,
    pub chain_id: u64,
    pub contract: String,
    /// named by `tui.toml` (shown as such), not read from the catalogue
    pub from_config: bool,
}

impl At {
    pub fn source(&self) -> &'static str {
        if self.from_config {
            FROM_CONFIG
        } else {
            FROM_CATALOGUE
        }
    }
}

/// A vault as listed: its ids and people as text (public chain data), whether it is pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub vault: B32,
    pub id_text: Inert,
    pub chain: Inert,
    pub creator: Inert,
    pub admins: Vec<Inert>,
    /// each member's UA and the key id its wrap names
    pub members: Vec<(Inert, u64)>,
    pub pending: bool,
    pub verified: bool,
    /// the newest epoch has a passphrase
    pub pass: bool,
    /// the user is an admin of the newest epoch
    pub admin: bool,
    /// read at a copy: the vault's home, where its changes are made (`None`: read at the home)
    pub home: Option<Inert>,
}

impl Row {
    pub fn of(s: &VaultState) -> Row {
        // a 66-character id is past `inert_name`'s bound: drawn whole as a value
        let ua = |b: &B32| inert_value(&hex(&b.0));
        let e = s.newest();
        let admins = e.map_or(&s.create.admins, |e| &e.admins);
        let members = e.map_or(&s.create.members, |e| &e.members);
        let home = s.at_home().is_err().then(|| {
            let at = hex(&s.create.home_vault_contract.0);
            inert_value(&if s.create.home_chain == s.chain_uid {
                format!("{at} on {}", s.at.chain)
            } else {
                format!("{at} on the chain {}", hex(&s.create.home_chain.0))
            })
        });
        Row {
            vault: s.vault_id,
            id_text: ua(&s.vault_id),
            chain: inert_name(&s.at.chain),
            creator: ua(&s.create.creator),
            admins: admins.iter().map(ua).collect(),
            members: members.iter().map(|m| (ua(&m.ua), m.key_id.0)).collect(),
            pending: s.pending,
            verified: s.verified,
            pass: e.map_or(s.create.pass_kdf.0, |e| u64::from(e.pass_kdf)) != 0,
            admin: admins.contains(&s.me),
            home,
        }
    }

    /// Every UA the row names (creator, admins, members) as its `0x` hex text, the key of [`Vault::kinds`].
    pub fn people(&self) -> Vec<String> {
        std::iter::once(&self.creator)
            .chain(&self.admins)
            .chain(self.members.iter().map(|(m, _)| m))
            .map(|u| u.text(false).to_string())
            .collect()
    }

    /// The members as distinct UAs (a UA may hold several keys, CTR-CHAT-0024).
    fn member_count(&self) -> usize {
        let mut u: Vec<&str> = self.members.iter().map(|(m, _)| m.text(false)).collect();
        u.sort_unstable();
        u.dedup();
        u.len()
    }
}

/// What a row offers (spec §5.10, CLI-PQV-0011): a pending vault accept or decline only; any other an unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Accept,
    Decline,
    Unlock,
}

pub fn offers(r: &Row) -> &'static [Offer] {
    if r.pending {
        &[Offer::Accept, Offer::Decline]
    } else {
        &[Offer::Unlock]
    }
}

/// The vault's operations (each a form, then `pqvault-core`'s record and the SDK's prepared call reviewed under §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOp {
    /// the account row's entry: the view of its vaults
    View,
    Unlock,
    Accept,
    Decline,
    NewLogin,
    NewNote,
    Edit,
    Delete,
    Share,
    Remove,
    Leave,
    Passphrase,
}

/// A field of a vault form: its name and whether it is secret.
pub type FormField = (&'static str, bool);

/// A form field of an item of type `ty`: secret when `pqvault-core`'s table says so (no table of this crate).
fn typed(ty: &str, name: &'static str) -> FormField {
    (
        name,
        pqvault_core::item::class(ty, name, false) == Class::Secret,
    )
}

pub const PASSPHRASE: &str = "vault passphrase";
pub const NEW_PASSPHRASE: &str = "new passphrase";
pub const AGAIN: &str = "again";
pub const MEMBER: &str = "member";
const PAYER: FormField = ("payer", false);

/// The fields an edit offers per item type, each secret as `pqvault-core`'s table types it (a card, an identity, a file or
/// a vault reference is not edited by hand here).
pub fn edit_fields(kind: &str) -> Option<Vec<FormField>> {
    let names: &[&'static str] = match kind {
        "login" => &["title", "username", "password", "notes", "totp"],
        "note" => &["title", "body"],
        "totp" => &["title", "secret", "algorithm", "digits", "period"],
        "sshKey" => &["title", "privateKey", "publicKey", "passphrase"],
        _ => return None,
    };
    Some(names.iter().map(|n| typed(kind, n)).collect())
}

impl VaultOp {
    pub fn title(self) -> &'static str {
        match self {
            VaultOp::View => "PqVault: your vaults (UNAUDITED)",
            VaultOp::Unlock => "Unlock the vault",
            VaultOp::Accept => "Accept the vault (a vaultRef in your index vault)",
            VaultOp::Decline => "Decline the vault (a vaultRef in your index vault)",
            VaultOp::NewLogin => "A new login",
            VaultOp::NewNote => "A new note",
            VaultOp::Edit => "Edit the item (a new version)",
            VaultOp::Delete => "Delete the item (a tombstone version)",
            VaultOp::Share => "Share: add a member (a new epoch)",
            VaultOp::Remove => "Remove a member",
            VaultOp::Leave => "Leave the vault",
            VaultOp::Passphrase => "Change the vault passphrase (a new epoch)",
        }
    }

    /// The form's fields (an edit's are its item type's, [`edit_fields`]).
    pub fn fields(self, kind: Option<&str>) -> Vec<FormField> {
        let mut v: Vec<FormField> = match self {
            VaultOp::View => return vec![],
            VaultOp::Unlock => return vec![(PASSPHRASE, true)],
            VaultOp::Accept | VaultOp::Decline | VaultOp::Delete | VaultOp::Leave => vec![],
            VaultOp::NewLogin => ["title", "username", "password", "notes"]
                .map(|n| typed("login", n))
                .to_vec(),
            VaultOp::NewNote => ["title", "body"].map(|n| typed("note", n)).to_vec(),
            VaultOp::Edit => kind.and_then(edit_fields).unwrap_or_default(),
            VaultOp::Share | VaultOp::Remove => vec![(MEMBER, false)],
            VaultOp::Passphrase => vec![(NEW_PASSPHRASE, true), (AGAIN, true)],
        };
        v.push(PAYER);
        v
    }
}

/// One field's value, of `pqvault-core`'s kind: a plain one as inert text (and its text, an edit's prefill), a secret one as
/// the crate's buffer (never an `Inert` or a `String` until the frame that reveals it), an opaque one never decoded.
#[derive(Clone)]
pub enum Val {
    Plain(Inert, String),
    Secret(Arc<SecretBytes>),
    Opaque,
}

impl PartialEq for Val {
    fn eq(&self, o: &Val) -> bool {
        match (self, o) {
            (Val::Plain(a, _), Val::Plain(b, _)) => a == b,
            (Val::Secret(a), Val::Secret(b)) => Arc::ptr_eq(a, b),
            (Val::Opaque, Val::Opaque) => true,
            _ => false,
        }
    }
}
impl Eq for Val {}

impl Val {
    fn of(f: &PvField) -> Val {
        match f {
            PvField::Plain(Value::String(t)) => Val::Plain(inert_value(t), t.clone()),
            PvField::Plain(v) => {
                let t = v.to_string();
                Val::Plain(inert_value(&t), t)
            }
            PvField::Secret(b) => Val::Secret(b.clone()),
            // the custom list is drawn field by field ([`Item::of`]); a value of another shape is kept, never decoded
            PvField::Custom(_) | PvField::Opaque(_) => Val::Opaque,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    pub name: Inert,
    /// the name as the item has it (an edit form's prefill; a custom field's `fields.<name>`)
    pub key: String,
    pub value: Val,
}

impl Field {
    pub fn secret(&self) -> bool {
        matches!(self.value, Val::Secret(_))
    }
    pub fn opaque(&self) -> bool {
        matches!(self.value, Val::Opaque)
    }
    /// An edit form's prefill: a plain one whole, or the field keeps what is stored; a secret one stands behind its field.
    pub fn prefill(&self, x: &mut crate::input::secret::Field) {
        match &self.value {
            Val::Plain(_, t) => x.fill(t.as_bytes()),
            Val::Secret(b) => b.with(|v| x.stand(v)),
            Val::Opaque => x.kept = Some(0),
        }
    }
}

/// An item as drawn: its type (an unknown one unsupported, never acted on), title, fields, and the one field revealed now.
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    pub item: B32,
    pub version: u32,
    /// the type when `pqvault-core` writes it, else `None` (unsupported)
    pub kind: Option<&'static str>,
    pub kind_text: Inert,
    pub title: Inert,
    pub fields: Vec<Field>,
    pub unreadable: bool,
    /// the field shown and when the clock first saw it (the idle clock; `None` until the next tick)
    pub revealed: Option<(usize, Option<Duration>)>,
}

impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Item(v{}, {} fields)", self.version, self.fields.len())
    }
}

impl Item {
    pub fn of(v: &ItemVersion) -> Item {
        let mut it = Item {
            item: v.item_id,
            version: v.version,
            kind: None,
            kind_text: inert_label("unreadable"),
            title: inert_label(""),
            fields: vec![],
            unreadable: true,
            revealed: None,
        };
        let Ok(x) = v.value.as_ref() else {
            return it;
        };
        it.unreadable = false;
        it.kind_text = inert_value(&x.ty);
        it.kind = TYPES.iter().copied().find(|t| *t == x.ty);
        if let Some(t) = x.plain("title") {
            it.title = inert_value(t.as_str().map_or(t.to_string(), str::to_string).as_str());
        }
        // an unknown type is drawn as unsupported: nothing of it beyond its type and title
        if it.kind.is_none() {
            return it;
        }
        for (k, f) in &x.fields {
            match f {
                // each custom field as it declares itself (`pqvault-core` types it plain or secret)
                PvField::Custom(c) => it.fields.extend(c.iter().map(|y| {
                    let key = format!("{k}.{}", y.name);
                    Field {
                        name: inert_value(&key),
                        key,
                        value: Val::of(&y.value),
                    }
                })),
                // the title is drawn once, as the title ([`Item::drawn`] skips it); kept for an edit's prefill
                f => it.fields.push(Field {
                    name: inert_value(k),
                    key: k.clone(),
                    value: Val::of(f),
                }),
            }
        }
        it
    }

    /// The title as the item has it (untrusted text).
    pub fn title_text(&self) -> String {
        match self
            .fields
            .iter()
            .find(|f| f.key == "title")
            .map(|f| &f.value)
        {
            Some(Val::Plain(_, t)) => t.clone(),
            _ => String::new(),
        }
    }

    /// The fields drawn under the title (the title itself aside).
    pub fn drawn(&self) -> impl Iterator<Item = (usize, &Field)> {
        self.fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.key != "title")
    }

    /// Whether the item is a tombstone (`deleted`): listed as such, never edited.
    pub fn deleted(&self) -> bool {
        self.kind == Some("deleted")
    }

    /// The reveal key on field `i`: shown only when it is a secret one (one field at a time); the clock starts at the next
    /// tick.
    pub fn reveal(&mut self, i: usize) -> bool {
        let ok = self.fields.get(i).is_some_and(Field::secret);
        if ok {
            self.revealed = Some((i, None));
        }
        ok
    }

    /// Hides a revealed field (a lock, a screen change, leaving the item): true when one was shown, so the caller overwrites
    /// the cells (CLI-TUI-0016).
    pub fn hide(&mut self) -> bool {
        self.revealed.take().is_some()
    }

    /// The clock: the reveal's start noted at its first tick, hidden after [`REVEAL`]; true when it hid one now.
    pub fn tick(&mut self, now: Duration) -> bool {
        match &mut self.revealed {
            Some((_, at @ None)) => {
                *at = Some(now);
                false
            }
            Some((_, Some(at))) if now.saturating_sub(*at) >= REVEAL => self.hide(),
            _ => false,
        }
    }

    /// The text field `i` draws now: the placeholder for a secret one unless it is the revealed one; an opaque one's mark.
    pub fn shown(&self, i: usize) -> Option<Inert> {
        let f = self.fields.get(i)?;
        Some(match &f.value {
            Val::Plain(t, _) => t.clone(),
            Val::Secret(s) if self.revealed.is_some_and(|(r, _)| r == i) => {
                s.with(|b| inert_value(&String::from_utf8_lossy(b)))
            }
            Val::Secret(_) => inert_label(crate::input::secret::PLACEHOLDER),
            Val::Opaque => inert_label(OPAQUE),
        })
    }
}

/// An unlocked vault's items, the one opened and its selected field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub vault: B32,
    pub items: Vec<Item>,
    pub sel: usize,
    /// the item shown (an index into `items`)
    pub item: Option<usize>,
    /// the selected field of the item shown (an index into its `fields`)
    pub field: usize,
}

/// The vault view of an account row (a UA row): the instance, the vaults it lists, the one unlocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    /// the account row's id, seed and key (the main UA `recover` takes)
    pub account: String,
    pub seed: String,
    pub key: KeyRef,
    pub chain: String,
    pub at: Option<Result<At, &'static str>>,
    pub rows: Option<Result<Vec<Row>, &'static str>>,
    pub sel: usize,
    pub open: Option<Open>,
    pub note: Option<&'static str>,
    /// the vaults the Runner holds unlocked (Enter reads their items again, no passphrase asked)
    pub unlocked: std::collections::BTreeSet<B32>,
    /// the first line the last frame drew, and whether the view follows the selection (a page key moves the view alone)
    pub top: usize,
    pub follow: bool,
    /// the registry's kind of each UA the rows name (`account ua-line`), by its `0x` hex text; absent: not read yet
    pub kinds: std::collections::BTreeMap<String, Result<u16, &'static str>>,
}

impl Vault {
    pub fn new(account: &str, seed: &str, key: KeyRef, chain: &str) -> Vault {
        Vault {
            account: account.into(),
            seed: seed.into(),
            key,
            chain: chain.into(),
            at: None,
            rows: None,
            sel: 0,
            open: None,
            note: None,
            unlocked: std::collections::BTreeSet::new(),
            top: 0,
            follow: true,
            kinds: std::collections::BTreeMap::new(),
        }
    }

    /// A page key: the view moves by `by` lines, the selection stays.
    pub fn page(&mut self, by: isize) {
        self.follow = false;
        self.top = self.top.saturating_add_signed(by);
    }

    /// Another level shown (the list, the items, an item): from its top, following the selection.
    pub fn reset_scroll(&mut self) {
        self.top = 0;
        self.follow = true;
    }

    /// The listing read (again): the selection kept on the same vault where it is still listed.
    pub fn set_rows(&mut self, r: Result<Vec<Row>, &'static str>) {
        let was = self.row().map(|r| r.vault);
        self.rows = Some(r);
        let rows = self.rows();
        self.sel = was
            .and_then(|v| rows.iter().position(|r| r.vault == v))
            .unwrap_or(self.sel)
            .min(rows.len().saturating_sub(1));
    }

    /// A vault's items opened (again): the selection kept on the same item where the same vault was open.
    pub fn set_items(&mut self, vault: B32, items: Vec<Item>) {
        let was = self
            .open
            .as_ref()
            .filter(|o| o.vault == vault)
            .and_then(|o| o.items.get(o.sel))
            .map(|i| i.item);
        let sel = was
            .and_then(|id| items.iter().position(|i| i.item == id))
            .unwrap_or(0);
        if was.is_none() {
            self.reset_scroll();
        }
        self.open = Some(Open {
            vault,
            items,
            sel,
            item: None,
            field: 0,
        });
    }

    pub fn rows(&self) -> &[Row] {
        self.rows
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map_or(&[], Vec::as_slice)
    }

    pub fn row(&self) -> Option<&Row> {
        self.rows().get(self.sel)
    }

    /// The row of the vault a key acts on: the one open, else the one selected.
    pub fn row_shown(&self) -> Option<&Row> {
        self.open_row().or_else(|| self.row())
    }

    /// The row of the vault unlocked now.
    pub fn open_row(&self) -> Option<&Row> {
        let v = self.open.as_ref()?.vault;
        self.rows().iter().find(|r| r.vault == v)
    }

    pub fn item(&self) -> Option<&Item> {
        let o = self.open.as_ref()?;
        o.items.get(o.item?)
    }

    /// The item `item` of the vault `vault`, while that vault is open.
    pub fn item_of(&self, vault: &B32, item: &B32) -> Option<&Item> {
        let o = self.open.as_ref().filter(|o| o.vault == *vault)?;
        o.items.iter().find(|i| i.item == *item)
    }

    /// Whether the vault `vault` is open or listed.
    pub fn holds(&self, vault: &B32) -> bool {
        self.open.as_ref().is_some_and(|o| o.vault == *vault)
            || self.rows().iter().any(|r| r.vault == *vault)
    }

    pub fn item_mut(&mut self) -> Option<&mut Item> {
        let o = self.open.as_mut()?;
        o.items.get_mut(o.item?)
    }

    /// Every revealed field hidden: true when one was shown.
    pub fn hide(&mut self) -> bool {
        self.open
            .as_mut()
            .is_some_and(|o| o.items.iter_mut().fold(false, |a, i| i.hide() | a))
    }

    /// The operations offered where the view is (`o`).
    pub fn ops(&self) -> Vec<Op> {
        let mut v = vec![];
        if let Some(it) = self.item() {
            if it.kind.is_some_and(|k| edit_fields(k).is_some()) {
                v.push(VaultOp::Edit);
            }
            if it.kind.is_some() && !it.deleted() {
                v.push(VaultOp::Delete);
            }
        } else if let Some(r) = self.open_row() {
            v.extend([VaultOp::NewLogin, VaultOp::NewNote]);
            if r.admin {
                v.extend([VaultOp::Share, VaultOp::Remove, VaultOp::Passphrase]);
            }
            // the only member does not leave (spec §5.10)
            if r.member_count() > 1 {
                v.push(VaultOp::Leave);
            }
        } else if self.row().is_some_and(|r| r.pending) {
            v.extend([VaultOp::Accept, VaultOp::Decline]);
        }
        v.into_iter().map(Op::Vault).collect()
    }

    /// The view's keys: moves where there are two rows or more, the page keys, Enter (unlock, open, read again), the reveal
    /// of a secret field, the operations, Esc.
    pub fn actions(&self) -> Vec<Action> {
        let mut v = vec![];
        let n = match (&self.open, self.item()) {
            (_, Some(it)) => it.drawn().count(),
            (Some(o), None) => o.items.len(),
            (None, _) => self.rows().len(),
        };
        if n >= 2 {
            v.extend([Action::Up, Action::Down]);
        }
        v.extend([Action::PageUp, Action::PageDown]);
        match (self.item(), &self.open) {
            (Some(it), _) => {
                let sel = self.open.as_ref().map_or(0, |o| o.field);
                if it.fields.get(sel).is_some_and(Field::secret) {
                    v.push(Action::Reveal);
                }
            }
            (None, Some(o)) if !o.items.is_empty() => v.push(Action::Open),
            (None, Some(_)) => {}
            // a pending vault is never unlocked (CLI-PQV-0011); a failed read is read again
            (None, None) => {
                if self.row().is_some_and(|r| !r.pending)
                    || matches!(self.rows, Some(Err(_)))
                    || matches!(self.at, Some(Err(_)))
                {
                    v.push(Action::Open);
                }
            }
        }
        if !self.ops().is_empty() {
            v.push(Action::Operations);
        }
        v.push(Action::Back);
        v
    }

    /// A move over the rows, the items or the item's fields.
    pub fn step(&mut self, by: isize) {
        self.follow = true;
        let rows = self.rows().len();
        match &mut self.open {
            Some(o) => match o.item {
                Some(i) => {
                    let idx: Vec<usize> = o
                        .items
                        .get(i)
                        .map(|it| it.drawn().map(|(j, _)| j).collect())
                        .unwrap_or_default();
                    let at = idx.iter().position(|j| *j == o.field).unwrap_or(0);
                    let to = at
                        .saturating_add_signed(by)
                        .min(idx.len().saturating_sub(1));
                    o.field = idx.get(to).copied().unwrap_or(0);
                }
                None => {
                    o.sel = o
                        .sel
                        .saturating_add_signed(by)
                        .min(o.items.len().saturating_sub(1))
                }
            },
            None => {
                self.sel = self
                    .sel
                    .saturating_add_signed(by)
                    .min(rows.saturating_sub(1))
            }
        }
    }
}
