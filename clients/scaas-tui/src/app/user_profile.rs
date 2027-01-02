// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's side of the user profile (`vm::user_profile`; CLI-UPR-0016, CLI-UPR-0029): the picker and its two prompts, the
//! passphrase asked before the first secret, and the action that locks it. The event loop opens and locks (`crate::user_profile`);
//! after a lock it starts a new App, so no view model outlives the user profile it was read from. UNAUDITED.

use super::{App, Cmd, Exit, DIFFER, EMPTY, R};
use crate::input::secret::{Field, Sec};
use crate::input::Action;
use crate::ui::text::{inert_label, inert_value, Inert};
use crate::vm::review::{Review, Shown};
use crate::vm::seeds::{Dialog, Form, Kind, Note};
use crate::vm::user_profile::{Next, Open, Preview, Row, Row2, HIDDEN};
use scaas_sdk::op::{KeyRef, SubmitPath};

/// The list's line after a create or an import.
pub const MADE: &str =
    "The user profile is made. A hidden one is not listed: it opens by its name.";
pub const EXPORTED: &str = "The user profile is exported to the new file.";
pub const FILE_NAME: &str = "a file's path holds no line break or other control character";
pub const YES_NO: &str = "yes keeps a setting; no or nothing leaves it out";

impl App {
    /// The picker's keys.
    pub(super) fn act_picker(&mut self, a: Action) -> Vec<Cmd> {
        if !super::pages(a) {
            self.user_profile.note = None;
        }
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        match a {
            Action::Up => self.user_profile.step(-1),
            Action::Down => self.user_profile.step(1),
            Action::PageUp => self.user_profile.step(-page),
            Action::PageDown => self.user_profile.step(page),
            Action::Open => return self.open_row(),
            Action::OtherProfile => self.dialog = Some(Dialog::Form(Form::profile_hidden())),
            Action::NewProfile => self.dialog = Some(Dialog::Form(Form::profile_create())),
            Action::NewHiddenProfile => {
                self.dialog = Some(Dialog::Form(Form::profile_create_hidden()))
            }
            Action::ImportProfile => self.dialog = Some(Dialog::Form(Form::profile_import())),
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
        let open = self.user_profile.open.clone();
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
                    f.note = Some(DIFFER);
                    return Some(vec![]);
                }
                let passphrase = take(f, at)?;
                f.fields
                    .iter_mut()
                    .filter(|x| x.secret)
                    .for_each(Field::clear);
                Cmd::ProfileProtect { passphrase, seeds }
            }
            Kind::ProfileCreate | Kind::ProfileCreateHidden | Kind::ProfileExport => {
                if f.fields.iter().any(Field::is_empty) {
                    f.note = Some(EMPTY);
                    return Some(vec![]);
                }
                if f.kind == Kind::ProfileExport && f.fields.last().is_some_and(broken) {
                    f.note = Some(FILE_NAME);
                    return Some(vec![]);
                }
                let twice: &[usize] = match f.kind {
                    Kind::ProfileCreateHidden => &[0, 2],
                    Kind::ProfileExport => &[2],
                    _ => &[],
                };
                if twice.iter().any(|i| !typed_twice(f, *i)) {
                    return Some(vec![]);
                }
                let doc = match f.kind {
                    Kind::ProfileCreate => created(f),
                    Kind::ProfileCreateHidden => sentences(&OF_A_HIDDEN),
                    _ => exported(f, open.as_ref()),
                };
                return Some(self.ask_local(doc));
            }
            Kind::ProfileImport => {
                if f.fields.iter().any(Field::is_empty) {
                    f.note = Some(EMPTY);
                    return Some(vec![]);
                }
                if f.fields.first().is_some_and(broken) {
                    f.note = Some(FILE_NAME);
                    return Some(vec![]);
                }
                Cmd::ProfilePreview {
                    file: f.fields.first()?.text_value().into(),
                    passphrase: take(f, 1)?,
                }
            }
            Kind::ProfileChoices => {
                let asked = f.import.as_ref()?.asked().len();
                let known = |x: &Field| matches!(x.text_value(), "yes" | "no" | "");
                if !f.fields.iter().take(asked).all(known) {
                    f.note = Some(YES_NO);
                    return Some(vec![]);
                }
                if f.fields.iter().skip(asked + 1).any(Field::is_empty) {
                    f.note = Some(EMPTY);
                    return Some(vec![]);
                }
                if !typed_twice(f, asked + 1) {
                    return Some(vec![]);
                }
                let doc = imported(f)?;
                return Some(self.ask_local(doc));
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
        self.user_profile.busy = true;
        Some(vec![cmd])
    }

    /// A user profile open: its seeds read, or its passphrase asked where nothing works before it.
    pub(super) fn profile_opened(&mut self, r: R<Box<Open>>) -> Vec<Cmd> {
        let open = match r {
            Ok(o) => *o,
            Err(code) => return self.answered(&OPENS, Err(code)),
        };
        self.user_profile.busy = false;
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
            Err(code) => return self.answered(&[Kind::ProfileProtect], Err(code)),
        };
        self.user_profile.busy = false;
        let first = self
            .user_profile
            .open
            .replace(open)
            .is_some_and(|o| o.sealed_first);
        // closed meanwhile: what the user opened since stays
        let asked = match &self.dialog {
            Some(Dialog::Form(f)) if f.kind == Kind::ProfileProtect => Some(f.then),
            _ => None,
        };
        let mut out = match asked {
            Some(_) => self.close(),
            None => vec![],
        };
        out.extend(self.start());
        if first {
            out.extend(self.resume());
        }
        match asked.flatten() {
            Some(Kind::Generate) => self.dialog = Some(Dialog::Form(Form::generate())),
            Some(Kind::Import) => self.dialog = Some(Dialog::Form(Form::import())),
            _ => {}
        }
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

/// What the user reads before a hidden one is made (CLI-UPR-0013).
const OF_A_HIDDEN: [&str; 3] = [
    "Its name is not drawn, here or later. It opens only by that name and that passphrase.",
    "Nothing recovers either of them.",
    "It is in no list, but it is not deniable: its directory stays on this disk.",
];
const OF_AN_EXPORT: [&str; 4] = [
    "In the file: every seed and account, the operations' history, the settings.",
    "Not in it: the chats, the Matrix login, an endpoint's credentials.",
    "Whoever has the file and its passphrase has this user profile. A seed in it still",
    "asks its own vault passphrase. A file that exists already is never written over.",
];

fn sentences(t: &[&str]) -> Vec<Row2> {
    t.iter().map(|t| ("", inert_value(t))).collect()
}

fn created(f: &Form) -> Vec<Row2> {
    let name = f.fields.first().map_or("", Field::text_value);
    let mut v = vec![("name", inert_label(name))];
    v.extend(sentences(&[
        "It has no passphrase yet: one is asked before its first secret.",
    ]));
    v
}

fn exported(f: &Form, open: Option<&Open>) -> Vec<Row2> {
    let name = open.map_or_else(|| inert_value(HIDDEN), |o| inert_label(o.shown(false)));
    let file = f.fields.last().map(target).unwrap_or_default();
    let mut v = vec![("name", name), ("new file", inert_value(&file))];
    v.extend(sentences(&OF_AN_EXPORT));
    v
}

/// The import as it is asked: what is in the file, then every setting under what becomes of it.
fn imported(f: &Form) -> Option<Vec<Row2>> {
    let p = f.import.as_ref()?;
    let asked = p.asked();
    let mut v = p.head();
    let name = f.fields.get(asked.len())?;
    v.push((
        "name here",
        match (name.is_empty(), p.review.hidden()) {
            (true, _) => inert_value("as in the file"),
            (_, true) => inert_value("another one, not drawn"),
            _ => inert_label(name.text_value()),
        },
    ));
    let mut part = |title: &str, rows: Vec<&Inert>| {
        if !rows.is_empty() {
            v.push(("", inert_value(title)));
            v.extend(rows.into_iter().map(|t| ("  -", t.clone())));
        }
    };
    part(
        "Kept without your word, they only strengthen:",
        p.kept().iter().collect(),
    );
    let said = |yes: bool| {
        let all = asked.iter().zip(&f.fields);
        all.filter(|(_, x)| (x.text_value() == "yes") == yes)
            .map(|((_, t), _)| t)
            .collect()
    };
    part("Kept on your word:", said(true));
    part("Left out:", said(false));
    Some(v)
}

/// Whether the fields `i` and `i + 1` hold the same; else said.
fn typed_twice(f: &mut Form, i: usize) -> bool {
    let same = f.fields.get(i).zip(f.fields.get(i + 1));
    if same.is_some_and(|(a, b)| a.same(b)) {
        return true;
    }
    f.note = Some(DIFFER);
    false
}

impl App {
    /// The review of what the open form asks for (plan S9a), the form kept in it: read to its end, then `Ctrl-Y`.
    fn ask_local(&mut self, doc: Vec<Row2>) -> Vec<Cmd> {
        let Some(Dialog::Form(mut f)) = self.dialog.take() else {
            return vec![];
        };
        f.note = None;
        let none = Shown {
            id: String::new(),
            chain: String::new(),
            entry: String::new(),
            fields: vec![],
            signer: KeyRef::Key {
                seed: String::new(),
                id: String::new(),
            },
            expires_at: u64::MAX,
            opaque: false,
        };
        let mut r = Review::new("", none, SubmitPath::Gateway, Some(f));
        r.doc = Some(doc);
        self.dialog = Some(Dialog::Local(Box::new(r)));
        vec![]
    }

    /// Its confirm: the call, its names and passphrases copied from the form's fields, which a refusal goes back to.
    pub(super) fn local_confirmed(&mut self) -> Vec<Cmd> {
        let Some(Dialog::Local(r)) = &self.dialog else {
            return vec![];
        };
        let c = r.form.as_ref().and_then(local_call);
        self.user_profile.busy = c.is_some();
        c.into_iter().collect()
    }

    /// The answer to a user profile's call: its dialog, the one of `kinds` that waits for it, closed or given back. Closed
    /// meanwhile (the idle lock, a suspend), no other dialog is touched and a refusal is said where a success is.
    fn answered(&mut self, kinds: &[Kind], r: R<()>) -> Vec<Cmd> {
        self.user_profile.busy = false;
        let waits = match &self.dialog {
            Some(Dialog::Form(f)) => f.busy && kinds.contains(&f.kind),
            Some(Dialog::Local(r)) => {
                let kind = r.form.as_ref().map(|f| f.kind);
                r.busy && kind.is_some_and(|k| kinds.contains(&k))
            }
            _ => false,
        };
        match (r, waits) {
            (Ok(()), true) => self.close(),
            (Ok(()), false) => vec![],
            (Err(code), true) => self.refused(code),
            (Err(code), false) => {
                if self.user_profile.picking {
                    self.user_profile.note = Some(code);
                } else {
                    self.seeds.note = Some(Note::Code(code));
                }
                vec![]
            }
        }
    }

    pub(super) fn profile_previewed(&mut self, r: R<Preview>) -> Vec<Cmd> {
        let waits = matches!(&self.dialog, Some(Dialog::Form(f)) if f.busy && f.kind == Kind::ProfileImport);
        match r {
            Ok(p) => {
                self.user_profile.busy = false;
                // its form was closed (the idle lock): the opened file is dropped, so wiped
                if waits {
                    self.dialog = Some(Dialog::Form(Form::profile_choices(p)));
                }
                vec![]
            }
            Err(code) => self.answered(&[Kind::ProfileImport], Err(code)),
        }
    }

    /// One made (created or imported): the list with it.
    pub(super) fn profile_made(&mut self, r: R<Vec<Row>>) -> Vec<Cmd> {
        let r = r.map(|rows| {
            self.user_profile.rows = Some(rows);
            self.user_profile.note = Some(MADE);
        });
        self.answered(&[Kind::ProfileCreate, Kind::ProfileChoices], r)
    }

    pub(super) fn profile_exported(&mut self, r: R<()>) -> Vec<Cmd> {
        if r.is_ok() {
            self.seeds.note = Some(Note::Said(EXPORTED));
        }
        self.answered(&[Kind::ProfileExport], r)
    }
}

/// The forms answered by an opened user profile.
const OPENS: [Kind; 3] = [
    Kind::ProfileOpen,
    Kind::ProfileHidden,
    Kind::ProfileCreateHidden,
];

/// A path that would break its line, or a pasted line break in it.
fn broken(x: &Field) -> bool {
    x.text_value().chars().any(char::is_control)
}

/// An export's file as it is reviewed and written: its absolute path.
fn target(x: &Field) -> String {
    let p = std::path::absolute(x.text_value()).ok();
    p.and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| x.text_value().into())
}

fn local_call(f: &Form) -> Option<Cmd> {
    let copy = |i: usize| f.fields.get(i)?.copy().ok();
    let text = |i: usize| Some(f.fields.get(i)?.text_value().to_string());
    Some(match f.kind {
        Kind::ProfileCreate => Cmd::ProfileCreate { name: text(0)? },
        Kind::ProfileCreateHidden => Cmd::ProfileCreateHidden {
            name: copy(0)?,
            passphrase: copy(2)?,
        },
        Kind::ProfileExport => Cmd::ProfileExport {
            name: copy(0)?,
            passphrase: copy(1)?,
            file_passphrase: copy(2)?,
            file: target(f.fields.get(4)?),
        },
        Kind::ProfileChoices => {
            let p = f.import.clone()?;
            let asked = p.asked();
            let yes = asked.iter().zip(&f.fields);
            let yes = yes.filter(|(_, x)| x.text_value() == "yes");
            let n = asked.len();
            Cmd::ProfileImport {
                confirm: yes.map(|((id, _), _)| *id).collect(),
                name: match f.fields.get(n)?.is_empty() {
                    true => None,
                    false => Some(copy(n)?),
                },
                passphrase: copy(n + 1)?,
                file: p,
            }
        }
        _ => return None,
    })
}
