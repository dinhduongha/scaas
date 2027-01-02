// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The user profile (CLI-UPR-0002, CLI-UPR-0016; the user profiles' spec §13): the picker over the visible user profiles,
//! shown while none is open, and what is drawn of the open one. A hidden one is [`HIDDEN`] and nothing else: its name is
//! typed into a secret field, goes to the SDK and is kept nowhere here. UNAUDITED.

use crate::input::Action;
use crate::ui::text::{inert_label, inert_value, Inert};
use scaas_sdk::user_profile::{same_name, EndpointList, ImportReview, Setting, UserProfileInfo};
use std::sync::Arc;

/// What a hidden user profile is called, everywhere.
pub const HIDDEN: &str = "Hidden profile";

/// The user profile the start asks for (once: after a lock the picker only lists).
#[derive(Clone, PartialEq, Eq, Default)]
pub enum Want {
    /// the picker, whatever it lists
    #[default]
    Pick,
    /// the one visible user profile, else the picker
    One,
    /// `--profile <name>`
    Named(String),
    /// `--profile-hidden`
    Hidden,
}

/// A visible user profile. No `Debug`: its id names keychain items and stays out of every log (CLI-UPR-0010).
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    name: String,
    pub shown: Inert,
    pub protected: bool,
}

/// The open user profile as drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// none for a hidden one
    name: Option<Inert>,
    pub protected: bool,
    /// a migrated "default" not sealed yet: its seeds' count and labels, confirmed by the passphrase that seals them
    pub migrated: Option<(u32, Vec<Inert>)>,
    /// nothing works before its passphrase is set (a migrated keystore, or settings only a protected one applies)
    pub sealed_first: bool,
}

impl Open {
    pub fn new(info: &UserProfileInfo) -> Open {
        Open {
            name: (!info.hidden).then(|| inert_label(&info.name)),
            protected: info.protected,
            migrated: None,
            sealed_first: false,
        }
    }

    /// The hidden one, whose name the caller never hands over.
    pub fn hidden() -> Open {
        Open {
            name: None,
            protected: true,
            migrated: None,
            sealed_first: false,
        }
    }

    /// Whether it is a hidden one: its name stays out of every frame.
    pub fn is_hidden(&self) -> bool {
        self.name.is_none()
    }

    pub fn shown(&self, ascii: bool) -> &str {
        self.name.as_ref().map_or(HIDDEN, |n| n.text(ascii))
    }
}

/// The picker and the open user profile. The default (no picker, none open) is the App of the tests that have no store.
#[derive(Clone, Default)]
pub struct Picker {
    pub want: Want,
    /// none is open: the picker takes the screen
    pub picking: bool,
    /// `None`: being read
    pub rows: Option<Vec<Row>>,
    pub sel: usize,
    pub open: Option<Open>,
    /// a user profile's call (an open, a create, an export, an import) asked and not answered: no second one meanwhile
    pub busy: bool,
    pub note: Option<&'static str>,
}

impl std::fmt::Debug for Picker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Picker(picking {})", self.picking)
    }
}

/// What the picker does once its list is read.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Pick,
    /// the row `sel` opened
    Open,
    Hidden,
}

impl Picker {
    /// The rows as the SDK lists them.
    pub fn rows_of(v: Vec<UserProfileInfo>) -> Vec<Row> {
        v.into_iter()
            .map(|i| Row {
                shown: inert_label(&i.name),
                id: i.id,
                name: i.name,
                protected: i.protected,
            })
            .collect()
    }

    /// The list read: what the start asked for, resolved once. A name no visible user profile has is `ProfileUnknown` and asks
    /// no passphrase; two with it are `ProfileNameTaken`, none picked (as the CLI, CLI-UPR-0016).
    pub fn listed(&mut self, r: Result<Vec<Row>, &'static str>) -> Next {
        let rows = match r {
            Ok(v) => v,
            Err(code) => {
                self.rows = Some(vec![]);
                self.note = Some(code);
                return Next::Pick;
            }
        };
        self.sel = self.sel.min(rows.len().saturating_sub(1));
        let next = match std::mem::take(&mut self.want) {
            Want::Pick => Next::Pick,
            Want::Hidden => Next::Hidden,
            Want::One if rows.len() == 1 => Next::Open,
            Want::One => Next::Pick,
            Want::Named(n) => {
                let mut at = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| same_name(&r.name, &n))
                    .map(|(i, _)| i);
                match (at.next(), at.next()) {
                    (Some(i), None) => {
                        self.sel = i;
                        Next::Open
                    }
                    (found, _) => {
                        self.note = Some(match found {
                            None => "ProfileUnknown",
                            Some(_) => "ProfileNameTaken",
                        });
                        Next::Pick
                    }
                }
            }
        };
        self.rows = Some(rows);
        next
    }

    pub fn row(&self) -> Option<&Row> {
        self.rows.as_ref()?.get(self.sel)
    }

    pub fn step(&mut self, by: isize) {
        let n = self.rows.as_ref().map_or(0, Vec::len);
        self.sel = self.sel.saturating_add_signed(by).min(n.saturating_sub(1));
    }

    /// Whether an open user profile has no passphrase yet: it keeps no secret until one is set.
    pub fn unprotected(&self) -> bool {
        self.open.as_ref().is_some_and(|o| !o.protected)
    }

    pub fn actions(&self) -> Vec<Action> {
        if self.busy {
            return vec![Action::Quit];
        }
        let n = self.rows.as_ref().map_or(0, Vec::len);
        let mut v = vec![];
        if n > 1 {
            v.extend([Action::Up, Action::Down, Action::PageUp, Action::PageDown]);
        }
        if n > 0 {
            v.push(Action::Open);
        }
        v.extend([
            Action::OtherProfile,
            Action::NewProfile,
            Action::NewHiddenProfile,
            Action::ImportProfile,
            Action::Help,
            Action::Quit,
        ]);
        v
    }
}

/// A review's row: its name (none: a sentence) and its text.
pub type Row2 = (&'static str, Inert);

/// An opened export (CLI-UPR-0027): the SDK's review, its payload in memory only and wiped with its last holder (the form or
/// the review on screen). No `Debug` of what it holds.
#[derive(Clone)]
pub struct Preview {
    pub review: Arc<ImportReview>,
    /// its settings in words, made once: a file may hold many thousands, and every frame draws them
    asked: Arc<[(u32, Inert)]>,
    kept: Arc<[Inert]>,
}

impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Preview")
    }
}

impl PartialEq for Preview {
    fn eq(&self, o: &Preview) -> bool {
        Arc::ptr_eq(&self.review, &o.review)
    }
}

impl Eq for Preview {}

/// The SDK's warning codes of an import in words (an unknown one is drawn as it is).
fn warning(code: &str) -> &str {
    match code {
        scaas_sdk::OTHER_STORE => {
            "What these seeds sent from another device is not known here: pay again here only what is seen not to have landed and is past its deadline."
        }
        other => other,
    }
}

/// A setting in words. Every name in it is the file's: quoted, so none reads as the TUI's words, and an endpoint's label last,
/// after its real host; `http`: over plain http.
fn words(s: &Setting, http: bool) -> Inert {
    let list = |l: &EndpointList| match l {
        EndpointList::Rpc => "node",
        EndpointList::Gateways => "gateway",
        EndpointList::Verifiers => "verifier",
    };
    inert_value(&match s {
        Setting::Caps { chain, caps } => format!(
            "lowered caps of {}: {}",
            chain
                .as_ref()
                .map_or("every chain profile".into(), |c| format!("{c:?}")),
            serde_json::to_string(caps).unwrap_or_default()
        ),
        Setting::DefaultChain(c) => format!("the default chain profile: {c:?}"),
        Setting::StrictMajority(c) => format!("{c:?}: most of its nodes must agree"),
        Setting::Endpoint {
            chain,
            list: l,
            label,
            host,
        } => format!(
            "the {} at {}{}, for {chain:?}, labelled {label:?}",
            list(l),
            host.as_ref()
                .map_or(NO_HOST.into(), |h| format!("host {h}")),
            if http { PLAIN_HTTP } else { "" }
        ),
        Setting::First {
            chain,
            list: l,
            label,
        } => format!(
            "the {} labelled {label:?} of {chain:?} asked first",
            list(l)
        ),
        Setting::IdleLock(0) => "no idle lock".into(),
        Setting::IdleLock(n) => format!("the idle lock after {n} s"),
        Setting::Clipboard => "the clipboard on".into(),
    })
}

const NO_HOST: &str = "a host that is no plain name, so not shown";
const PLAIN_HTTP: &str = " over plain http (others can read and change it)";

impl Preview {
    pub fn new(review: Arc<ImportReview>) -> Preview {
        let http = review.plain_http();
        let (kept, asked): (Vec<_>, Vec<_>) = review
            .settings()
            .into_iter()
            .map(|i| {
                let t = words(&i.setting, http.binary_search(&i.id).is_ok());
                (i.kept, (i.id, t))
            })
            .partition(|(kept, _)| *kept);
        Preview {
            review,
            asked: asked.into_iter().map(|(_, x)| x).collect(),
            kept: kept.into_iter().map(|(_, (_, t))| t).collect(),
        }
    }

    /// What the file holds, and what the user is told of any import (the user profiles' spec §10.1).
    pub fn head(&self) -> Vec<Row2> {
        let r = &self.review;
        let name = match r.hidden() {
            true => inert_value(HIDDEN),
            false => inert_label(r.name()),
        };
        let held = format!(
            "It holds {} seed(s), {} account(s).",
            r.seeds(),
            r.accounts()
        );
        let mut v = vec![("name in the file", name), ("", inert_value(&held))];
        v.extend(r.warnings().iter().map(|w| ("", inert_value(warning(w)))));
        v.extend(OF_AN_IMPORT.iter().map(|t| ("", inert_value(t))));
        v
    }

    /// The settings that need the user's own confirm: item id and words.
    pub fn asked(&self) -> &[(u32, Inert)] {
        &self.asked
    }

    /// The settings kept without one: they only strengthen.
    pub fn kept(&self) -> &[Inert] {
        &self.kept
    }
}

const OF_AN_IMPORT: [&str; 2] = [
    "A copy of it kept elsewhere holds the same seeds.",
    "Funds sent to its addresses belong to whoever made its seeds.",
];
