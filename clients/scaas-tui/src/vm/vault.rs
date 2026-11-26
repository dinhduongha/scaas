// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault's view models (plan T14 part A, spec §5.10; feature `pqvault`): rows built from `pqvault-core`'s `VaultState`
//! (public chain data: the vault id, creator, admins, members) and items built from its `ItemVersion`s. No vault logic, no
//! cryptography: every open, verify and signature is `pqvault-core`'s through the SDK. A pending vault (CLI-PQV-11) offers
//! accept and decline only, never unlock and never items. An item's secret fields (CLI-PQV-04) are held as `Zeroizing`
//! strings, drawn as the fixed placeholder until the user's reveal key for that one field, hidden again after
//! [`REVEAL`]; their `Debug` prints nothing of them. UNAUDITED.

use crate::ui::text::{inert_label, inert_name, inert_value, Inert};
use pqvault_core::content::TYPES;
use pqvault_core::records::hex;
use pqvault_core::{ItemVersion, VaultState, B32};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

/// CLI-PQV-08: drawn on every vault screen.
pub const UNAUDITED: &str = "PqVault: UNAUDITED, test data only (CLI-PQV-08)";
/// CLI-PQV-04: a revealed field is hidden again after this long.
pub const REVEAL: Duration = Duration::from_secs(30);
/// The fields every item may carry (spec §6.8), drawn as plain text.
const COMMON: [&str; 4] = ["title", "folder", "tags", "ts"];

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
}

impl Row {
    pub fn of(s: &VaultState) -> Row {
        // a 66-character id is past `inert_name`'s bound: drawn whole as a value
        let ua = |b: &B32| inert_value(&hex(&b.0));
        let e = s.newest();
        let admins = e.map_or(&s.create.admins, |e| &e.admins);
        let members = e.map_or(&s.create.members, |e| &e.members);
        Row {
            vault: s.vault_id,
            id_text: ua(&s.vault_id),
            chain: inert_name(&s.at.chain),
            creator: ua(&s.create.creator),
            admins: admins.iter().map(ua).collect(),
            members: members.iter().map(|m| (ua(&m.ua), m.key_id.0)).collect(),
            pending: s.pending,
            verified: s.verified,
        }
    }
}

/// What a row offers (spec §5.10, CLI-PQV-11): a pending vault accept or decline only; any other an unlock.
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

/// One field of an item: its name, and its value (a secret one held apart, never as an `Inert` until revealed).
#[derive(Clone)]
pub enum Val {
    Plain(Inert),
    Secret(Zeroizing<String>),
}

#[derive(Clone)]
pub struct Field {
    pub name: Inert,
    pub value: Val,
}

impl Field {
    pub fn secret(&self) -> bool {
        matches!(self.value, Val::Secret(_))
    }
}

/// An item as drawn: its type (an unknown one unsupported, never acted on), title, fields, and the one field revealed now.
#[derive(Clone)]
pub struct Item {
    pub item: B32,
    pub version: u32,
    /// the type when `pqvault-core` writes it, else `None` (unsupported)
    pub kind: Option<&'static str>,
    pub kind_text: Inert,
    pub title: Inert,
    pub fields: Vec<Field>,
    pub unreadable: bool,
    /// the field shown and when it was revealed (the idle clock)
    pub revealed: Option<(usize, Duration)>,
}

impl std::fmt::Debug for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Item(v{}, {} fields)", self.version, self.fields.len())
    }
}

/// Whether field `name` of an item of type `ty` is secret (CLI-PQV-04): a login's `password` and `totp`, a `totp`'s `secret`,
/// an `sshKey`'s `privateKey` and `passphrase`, and every field of a `card` and an `identity` beyond the common ones (fail
/// closed: their fields are not pinned by the spec).
pub fn is_secret(ty: &str, name: &str) -> bool {
    match ty {
        "login" => matches!(name, "password" | "totp"),
        "totp" => name == "secret",
        "sshKey" => matches!(name, "privateKey" | "passphrase"),
        "card" | "identity" => true,
        _ => false,
    }
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        o => o.to_string(),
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
        let Ok(o) = v.value.as_ref().map(|x| x.as_object()) else {
            return it;
        };
        let Some(o) = o else { return it };
        it.unreadable = false;
        let ty = o.get("type").map(text_of).unwrap_or_default();
        it.kind_text = inert_value(&ty);
        it.kind = TYPES.iter().copied().find(|t| *t == ty);
        it.title = inert_value(&o.get("title").map(text_of).unwrap_or_default());
        // an unknown type is drawn as unsupported: nothing of it beyond its type and title
        let Some(kind) = it.kind else { return it };
        for (k, x) in o {
            if k == "type" || k == "title" {
                continue;
            }
            let value = if is_secret(kind, k) && !COMMON.contains(&k.as_str()) {
                Val::Secret(Zeroizing::new(text_of(x)))
            } else {
                Val::Plain(inert_value(&text_of(x)))
            };
            it.fields.push(Field {
                name: inert_value(k),
                value,
            });
        }
        it
    }

    /// The reveal key on field `i`: shown only when it is a secret one (one field at a time).
    pub fn reveal(&mut self, i: usize, now: Duration) -> bool {
        let ok = self.fields.get(i).is_some_and(Field::secret);
        if ok {
            self.revealed = Some((i, now));
        }
        ok
    }

    /// Hides a revealed field (a lock, a screen change, leaving the item): true when one was shown, so the caller overwrites
    /// the cells and draws two full frames (CLI-TUI-16).
    pub fn hide(&mut self) -> bool {
        self.revealed.take().is_some()
    }

    /// The clock: hidden after [`REVEAL`]; true when it hid one now.
    pub fn tick(&mut self, now: Duration) -> bool {
        match self.revealed {
            Some((_, at)) if now.saturating_sub(at) >= REVEAL => self.hide(),
            _ => false,
        }
    }

    /// The text field `i` draws now: the placeholder for a secret one unless it is the revealed one.
    pub fn shown(&self, i: usize) -> Option<Inert> {
        let f = self.fields.get(i)?;
        Some(match &f.value {
            Val::Plain(t) => t.clone(),
            Val::Secret(s) if self.revealed.is_some_and(|(r, _)| r == i) => inert_value(s),
            Val::Secret(_) => inert_label(crate::input::secret::PLACEHOLDER),
        })
    }
}
