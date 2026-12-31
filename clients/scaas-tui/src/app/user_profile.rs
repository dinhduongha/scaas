// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's side of the user profile (`vm::user_profile`; CLI-UPR-0016, CLI-UPR-0029): the picker and its two prompts, the
//! passphrase asked before the first secret, and the action that locks it. The event loop opens and locks (`crate::user_profile`);
//! after a lock it starts a new App, so no view model outlives the user profile it was read from. UNAUDITED.

use super::{retype, App, Cmd, Exit, EMPTY, R};
use crate::input::secret::{Field, Sec};
use crate::input::Action;
use crate::ui::text::inert_value;
use crate::vm::seeds::{Dialog, Form, Kind};
use crate::vm::user_profile::{Next, Open, Row};

impl App {
    /// The picker's keys.
    pub(super) fn act_picker(&mut self, a: Action) -> Vec<Cmd> {
        self.user_profile.note = None;
        match a {
            Action::Up => self.user_profile.step(-1),
            Action::Down => self.user_profile.step(1),
            Action::Open => return self.open_row(),
            Action::OtherProfile => self.dialog = Some(Dialog::Form(Form::profile_hidden())),
            _ => {}
        }
        vec![]
    }

    /// The picker's row opened: a protected one asks its passphrase first.
    fn open_row(&mut self) -> Vec<Cmd> {
        let Some(r) = self.user_profile.row().cloned() else {
            return vec![];
        };
        if r.protected {
            self.dialog = Some(Dialog::Form(Form::profile_open()));
            return vec![];
        }
        self.user_profile.busy = true;
        vec![Cmd::ProfileOpen {
            id: r.id,
            passphrase: None,
        }]
    }

    pub(super) fn profiles_listed(&mut self, r: R<Vec<Row>>) -> Vec<Cmd> {
        match self.user_profile.listed(r) {
            Next::Pick => vec![],
            Next::Open => self.open_row(),
            Next::Hidden => {
                self.dialog = Some(Dialog::Form(Form::profile_hidden()));
                vec![]
            }
        }
    }

    /// The command of a user profile's form (`None`: another form's).
    pub(super) fn profile_submit(&mut self) -> Option<Vec<Cmd>> {
        let id = self.user_profile.row().map(|r| r.id.clone());
        let seeds = self
            .user_profile
            .open
            .as_ref()
            .and_then(|o| o.migrated.as_ref())
            .map(|(n, _)| *n);
        let f = self.form()?;
        // not a closure: it would hold the fields the arms read
        fn take(f: &mut Form, i: usize) -> Option<Sec> {
            f.fields.get_mut(i)?.take().ok()
        }
        let cmd = match f.kind {
            Kind::ProfileOpen => Cmd::ProfileOpen {
                id: id?,
                passphrase: Some(take(f, 0)?),
            },
            Kind::ProfileHidden => {
                if f.fields.iter().any(Field::is_empty) {
                    f.note = Some(EMPTY);
                    return Some(vec![]);
                }
                Cmd::ProfileOpenHidden {
                    name: take(f, 0)?,
                    passphrase: take(f, 1)?,
                }
            }
            Kind::ProfileProtect => {
                let typed = f.fields.first().map(|x| x.text_value().trim().parse().ok());
                if seeds.is_some() && typed.flatten() != seeds {
                    f.note = Some("type the number of seeds it holds, then the passphrase");
                    return Some(vec![]);
                }
                let at = f.fields.len().saturating_sub(2);
                let same = f.fields.get(at).zip(f.fields.get(at + 1));
                if !same.is_some_and(|(a, b)| a.same(b)) {
                    f.note = retype(f, at);
                    return Some(vec![]);
                }
                let passphrase = take(f, at)?;
                f.fields.iter_mut().for_each(Field::clear);
                Cmd::ProfileProtect { passphrase, seeds }
            }
            #[cfg(feature = "pqchat")]
            Kind::OldMatrix => {
                let remove = match f.fields.first().map(Field::text_value) {
                    Some("yes") => true,
                    Some("no") => false,
                    _ => {
                        f.note = Some("yes removes it, no keeps it");
                        return Some(vec![]);
                    }
                };
                return Some(self.old_matrix_answer(remove));
            }
            _ => return None,
        };
        f.note = None;
        f.busy = true;
        Some(vec![cmd])
    }

    /// A user profile open: its seeds read, or its passphrase asked where nothing works before it.
    pub(super) fn profile_opened(&mut self, r: R<Box<Open>>) -> Vec<Cmd> {
        self.user_profile.busy = false;
        let open = match r {
            Ok(o) => *o,
            Err(code) => {
                if self.dialog.is_none() {
                    self.user_profile.note = Some(code);
                }
                return self.refused(code);
            }
        };
        let first = open.sealed_first;
        self.user_profile.picking = false;
        self.user_profile.open = Some(open);
        let mut out = self.close();
        if first {
            self.dialog = self.sealing_form();
            return out;
        }
        out.extend(self.start());
        out.extend(self.resume());
        #[cfg(feature = "pqchat")]
        self.name_old_matrix();
        out
    }

    /// The Matrix data of the time before the user profile named, once, where no other dialog is open.
    #[cfg(feature = "pqchat")]
    fn name_old_matrix(&mut self) {
        if self.dialog.is_none() && self.settings.old_matrix == Some(false) {
            self.settings.old_matrix = Some(true);
            self.dialog = Some(Dialog::Form(Form::old_matrix()));
        }
    }

    #[cfg(feature = "pqchat")]
    pub(super) fn old_matrix_answer(&mut self, remove: bool) -> Vec<Cmd> {
        let mut out = self.close();
        out.push(Cmd::OldMatrix { remove });
        out
    }

    /// Its passphrase set: what waited for it goes on.
    pub(super) fn profile_protected(&mut self, r: R<Box<Open>>) -> Vec<Cmd> {
        let open = match r {
            Ok(o) => *o,
            Err(code) => return self.refused(code),
        };
        let first = self
            .user_profile
            .open
            .replace(open)
            .is_some_and(|o| o.sealed_first);
        let then = match &self.dialog {
            Some(Dialog::Form(f)) => f.then,
            _ => None,
        };
        let mut out = self.close();
        out.extend(self.start());
        if first {
            out.extend(self.resume());
        }
        self.dialog = match then {
            Some(Kind::Generate) => Some(Dialog::Form(Form::generate())),
            Some(Kind::Import) => Some(Dialog::Form(Form::import())),
            _ => None,
        };
        #[cfg(feature = "pqchat")]
        self.name_old_matrix();
        out
    }

    /// Whether nothing works before the open user profile's passphrase is set.
    pub(super) fn sealed_first(&self) -> bool {
        self.user_profile
            .open
            .as_ref()
            .is_some_and(|o| o.sealed_first)
    }

    /// Its form, with the seeds a migrated one holds: their count typed is the confirm, not the passphrase (CLI-UPR-0011).
    pub(super) fn sealing_form(&self) -> Option<Dialog> {
        let mut f = Form::profile_protect(None);
        if let Some((n, labels)) = self
            .user_profile
            .open
            .as_ref()
            .and_then(|o| o.migrated.as_ref())
        {
            f.shown.push(inert_value(&format!(
                "It holds {n} seed(s), moved from the older data directory; type their number:"
            )));
            f.shown.extend(labels.iter().cloned());
            f.fields.insert(0, Field::text("number of seeds", 8));
        }
        Some(Dialog::Form(f))
    }

    /// A form that makes a secret, or the passphrase it needs first (`ProfilePassphraseRequired`, never met by a typed phrase).
    pub(super) fn secret_form(&mut self, form: Form) {
        self.dialog = Some(Dialog::Form(match self.user_profile.unprotected() {
            true => Form::profile_protect(Some(form.kind)),
            false => form,
        }));
    }

    /// The action `profile`: the user profile locked, then the picker. It waits for the signed rows' sends, as a quit does.
    pub(super) fn switch(&mut self) -> Vec<Cmd> {
        self.leave(Exit::Switch)
    }
}
