// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a view's operation acts on, by its id: fixed when the operations list or the form opens, drawn on the form, looked up
//! again by that id at Enter and refused by name when it is gone. A row's place is never the target: a view's rows are read
//! again under an open form (another user's invite moves every row below it). UNAUDITED.

use super::accounts::View;
use super::ops::Op;
use crate::ui::text::{inert_label, inert_value, Inert};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Target {
    /// nothing beyond the account row the form names
    #[default]
    Account,
    /// a Matrix room, its name as it was listed
    #[cfg(feature = "pqchat")]
    Room { id: String, name: String },
    /// a PqChat session
    #[cfg(feature = "pqchat")]
    Session(String),
    /// a device verification
    #[cfg(feature = "pqchat")]
    Verification(scaas_matrix::Flow),
    /// the topics view's instance, the signer and what is selected there
    #[cfg(feature = "pqchat")]
    Topics(Box<TopicsAt>),
    /// a vault, and the item shown with its title
    #[cfg(feature = "pqvault")]
    Vault {
        vault: pqvault_core::B32,
        item: Option<(pqvault_core::B32, String)>,
    },
    /// a row of the DEX's view ([`super::dex::Dex::key`]); `None`: an order the venue gives no hash of its own
    #[cfg(feature = "dex")]
    Dex(Option<String>),
}

/// What a topics form acts on.
#[cfg(feature = "pqchat")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicsAt {
    pub at: Option<pqchat_core::topics::At>,
    pub key: scaas_sdk::op::KeyRef,
    pub ua: String,
    pub topic: Option<String>,
    pub entry: Option<String>,
}

/// The notes of a target that is gone at Enter.
pub const ROOM_GONE: &str = "this Matrix room is not listed any more: nothing was sent";
pub const SESSION_GONE: &str = "this PqChat session is not listed any more: nothing was sent";
pub const SAS_GONE: &str = "this verification has ended: nothing was sent";
pub const TOPICS_GONE: &str = "the topics view it was opened on is closed: nothing was sent";
pub const VAULT_GONE: &str = "this vault is not listed any more: nothing was sent";
pub const ITEM_GONE: &str = "this vault item is not listed any more: nothing was sent";
pub const ORDER_GONE: &str = "the selected market or order is not listed any more";
pub const ORDER_UNNAMED: &str = "the venue gave this order no hash of its own: not cancelled";
/// A cancel whose signature would close another order than the one its form was opened on.
pub const ORDER_OTHER: &str =
    "these terms are another order than the one listed (its order_hash differs): \
     their cancel would leave it open; nothing was signed";

impl Target {
    /// What the next operation of the open view acts on: what is open in it, else its selected row.
    pub fn of(v: &View) -> Target {
        match v {
            #[cfg(feature = "pqchat")]
            View::Chat(c) => c.target(),
            #[cfg(feature = "pqchat")]
            View::Topics(t) => Target::Topics(Box::new(TopicsAt {
                at: t.at.as_ref().and_then(|r| r.as_ref().ok()).cloned(),
                key: t.key.clone(),
                ua: t.ua.clone(),
                topic: t.topic(),
                entry: t.entry(),
            })),
            #[cfg(feature = "pqvault")]
            View::Vault(v) => {
                let open = v.open.as_ref().map(|o| o.vault);
                match open.or(v.row().map(|r| r.vault)) {
                    Some(vault) => Target::Vault {
                        vault,
                        item: v.item().map(|i| (i.item, i.title_text())),
                    },
                    None => Target::Account,
                }
            }
            #[cfg(feature = "dex")]
            View::Dex(d) if d.rows() > 0 => Target::Dex(d.key()),
            _ => Target::Account,
        }
    }

    /// The note when the open view does not hold it any more.
    pub fn gone(&self, v: &View) -> Option<&'static str> {
        let (held, note) = match (self, v) {
            (Target::Account, _) => (true, ""),
            #[cfg(feature = "pqchat")]
            (Target::Room { id, .. }, View::Chat(c)) => (c.holds_room(id), ROOM_GONE),
            #[cfg(feature = "pqchat")]
            (Target::Room { .. }, _) => (false, ROOM_GONE),
            #[cfg(feature = "pqchat")]
            (Target::Session(s), View::Chat(c)) => (c.session(s).is_some(), SESSION_GONE),
            #[cfg(feature = "pqchat")]
            (Target::Session(_), _) => (false, SESSION_GONE),
            #[cfg(feature = "pqchat")]
            (Target::Verification(f), View::Chat(c)) => {
                (c.sas.as_ref().is_some_and(|s| s.flow == *f), SAS_GONE)
            }
            #[cfg(feature = "pqchat")]
            (Target::Verification(_), _) => (false, SAS_GONE),
            #[cfg(feature = "pqchat")]
            (Target::Topics(x), v) => (
                matches!(v, View::Topics(t) if t.key == x.key
                    && t.at.as_ref().and_then(|r| r.as_ref().ok()) == x.at.as_ref()),
                TOPICS_GONE,
            ),
            #[cfg(feature = "pqvault")]
            (Target::Vault { vault, item }, View::Vault(v)) => match item {
                Some((i, _)) => (v.item_of(vault, i).is_some(), ITEM_GONE),
                None => (v.holds(vault), VAULT_GONE),
            },
            #[cfg(feature = "pqvault")]
            (Target::Vault { .. }, _) => (false, VAULT_GONE),
            #[cfg(feature = "dex")]
            (Target::Dex(None), _) => (true, ""),
            #[cfg(feature = "dex")]
            (Target::Dex(k), v) => (matches!(v, View::Dex(d) if d.key() == *k), ORDER_GONE),
        };
        (!held).then_some(note)
    }

    /// The form's lines that name it (`op`: a topics form names what it writes to, a sign-in or a creation names nothing).
    pub fn lines(&self, op: Op) -> Vec<Inert> {
        let _ = op;
        #[allow(unused_mut)]
        let mut out: Vec<Inert> = vec![];
        // a name the user or a room wrote through the label filter (bounded), an id whole
        #[allow(unused_variables)]
        let name = |k: &str, v: &str| inert_label(&format!("{k:<9}{v}"));
        #[allow(unused_variables)]
        let id = |k: &str, v: &str| inert_value(&format!("{k:<9}{v}"));
        match self {
            #[cfg(feature = "pqchat")]
            Target::Room { id: r, name: n } if matches!(op, Op::Chat(c) if c.matrix_room()) => {
                out.extend([name("room", n), id("room id", r)]);
            }
            #[cfg(feature = "pqchat")]
            Target::Session(s) if matches!(op, Op::Chat(c) if c.pqchat()) => {
                out.push(id("session", s));
            }
            #[cfg(feature = "pqchat")]
            Target::Topics(x) => {
                use super::topics::TopicOp;
                match op {
                    Op::Topics(TopicOp::Update | TopicOp::SetWriter | TopicOp::Post) => {
                        out.push(id("topic", x.topic.as_deref().unwrap_or("none")));
                    }
                    Op::Topics(TopicOp::Reply | TopicOp::Edit | TopicOp::Vote(_)) => {
                        out.push(id("entry", x.entry.as_deref().unwrap_or("none")));
                    }
                    _ => {}
                }
            }
            #[cfg(feature = "pqvault")]
            Target::Vault { vault, item } => {
                out.push(id("vault", &pqvault_core::records::hex(&vault.0)));
                out.extend(item.iter().map(|(_, title)| name("item", title)));
            }
            _ => {}
        }
        out
    }
}
