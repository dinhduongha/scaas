// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The user profile (CLI-UPR-0002, CLI-UPR-0016; the user profiles' spec §13): the picker over the visible user profiles,
//! shown while none is open, and what is drawn of the open one. A hidden one is [`HIDDEN`] and nothing else: its name is
//! typed into a secret field, goes to the SDK and is kept nowhere here. UNAUDITED.

use crate::input::Action;
use crate::ui::text::{inert_label, Inert};
use scaas_sdk::user_profile::{same_name, UserProfileInfo};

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
    /// an open asked and not answered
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
            v.extend([Action::Up, Action::Down]);
        }
        if n > 0 {
            v.push(Action::Open);
        }
        v.extend([Action::OtherProfile, Action::Help, Action::Quit]);
        v
    }
}
