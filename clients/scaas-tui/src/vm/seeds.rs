// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seed list (spec §5.3): `vault seeds` as rows keyed by the seed's id, each with its marks as words (CLI-TUI-0007); the
//! selection follows the id, never the index (CLI-TUI-0008 (7)). The dialogs over it (plan T3): generate, import, unlock, a hidden
//! set, remove, and the backup's gate, reveal, purge and check ([`Dialog`]), each a form of [`Field`]s. UNAUDITED.

use crate::input::secret::{Field, Sec, WORD};
use crate::input::Action;
use crate::ui::text::{inert_label, Inert};
use scaas_sdk::vault::SeedInfo;
use std::collections::BTreeMap;

/// A state a row shows, always as its word; colour is only an extra (spec §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Unlocked,
    Locked,
    BackupPending,
    ShortSeed,
    ImportedKey,
}

impl Mark {
    pub const ALL: [Mark; 5] = [
        Mark::Unlocked,
        Mark::Locked,
        Mark::BackupPending,
        Mark::ShortSeed,
        Mark::ImportedKey,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Mark::Unlocked => "unlocked",
            Mark::Locked => "locked",
            Mark::BackupPending => "backup pending",
            Mark::ShortSeed => "short_seed",
            Mark::ImportedKey => "imported_key",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRow {
    pub id: String,
    pub label: Inert,
    pub marks: Vec<Mark>,
}

impl SeedRow {
    pub fn of(s: &SeedInfo) -> SeedRow {
        let mut marks = vec![if s.unlocked {
            Mark::Unlocked
        } else {
            Mark::Locked
        }];
        if s.backup == "pending" {
            marks.push(Mark::BackupPending);
        }
        for (w, m) in [
            ("short_seed", Mark::ShortSeed),
            ("imported_key", Mark::ImportedKey),
        ] {
            if s.warnings.iter().any(|x| x == w) {
                marks.push(m);
            }
        }
        SeedRow {
            id: s.id.clone(),
            label: inert_label(&s.label),
            marks,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Flow {
    #[default]
    Reading,
    Ready,
    /// the read failed: the SDK's code
    Failed(&'static str),
}

/// A hidden set open in this session (spec §5.3): its seed and its session id; never written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenSet {
    pub seed: String,
    pub id: String,
}

/// A line under the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// `HiddenOpsAbandoned { count }` (Fable I3)
    Abandoned(u32),
    /// an SDK error code
    Code(&'static str),
    /// a user profile's event, or what became of its stored settings, in words
    Said(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seeds {
    pub rows: Vec<SeedRow>,
    /// each seed's label as the keystore holds it, by id (the typed confirmation of a removal is compared with it)
    pub labels: BTreeMap<String, String>,
    pub hidden: Vec<HiddenSet>,
    pub note: Option<Note>,
    /// the selected row's id
    pub selected: Option<String>,
    pub flow: Flow,
    /// the first document line the last completed frame drew (set by `App::frame_done`)
    pub top: usize,
    /// `/` over the list (plan T6, as the accounts list's): the rows whose drawn label holds the query
    pub search: super::accounts::Search,
}

impl Seeds {
    /// `vault seeds`' result: the rows replaced, the selection kept by id (else the first row shown).
    pub fn read(&mut self, r: Result<Vec<SeedInfo>, &'static str>) {
        match r {
            Ok(list) => {
                self.rows = list.iter().map(SeedRow::of).collect();
                self.labels = list
                    .iter()
                    .map(|s| (s.id.clone(), s.label.clone()))
                    .collect();
                self.flow = Flow::Ready;
                self.keep();
            }
            Err(code) => self.flow = Flow::Failed(code),
        }
    }

    /// The rows shown: those whose drawn label holds the search's query (an escape is found as drawn).
    pub fn visible(&self) -> Vec<&SeedRow> {
        let q = &self.search.query;
        self.rows
            .iter()
            .filter(|r| q.is_empty() || r.label.text(false).contains(q.as_str()))
            .collect()
    }

    /// The selected row's place among the shown rows.
    pub fn index(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.visible().iter().position(|r| &r.id == id)
    }

    /// The selection moved by `by` shown rows, held to the list.
    pub fn step(&mut self, by: isize) {
        let v = self.visible();
        let Some(last) = v.len().checked_sub(1) else {
            return;
        };
        let i = self.index().unwrap_or(0) as isize;
        let j = (i + by).clamp(0, last as isize) as usize;
        self.selected = v.get(j).map(|r| r.id.clone());
    }

    /// The selection kept by id while its row is shown, else the first shown row.
    pub fn keep(&mut self) {
        if self.index().is_none() {
            self.selected = self.visible().first().map(|r| r.id.clone());
        }
    }

    /// A character typed into the search (refused past the accounts search's bound).
    pub fn typed(&mut self, c: char) {
        if self.search.query.len() + c.len_utf8() <= super::accounts::QUERY_MAX {
            self.search.query.push(c);
            self.keep();
        }
    }

    pub fn row(&self) -> Option<&SeedRow> {
        self.visible().get(self.index()?).copied()
    }

    /// The actions this list takes: moving needs two rows; open (unlock) a locked row, lock an unlocked one; a new seed and
    /// an import always; a hidden set and remove on a selected row.
    pub fn actions(&self) -> Vec<Action> {
        if self.search.active {
            return vec![Action::Back, Action::Open, Action::Delete];
        }
        let mut v = vec![];
        if self.visible().len() >= 2 {
            v.extend([
                Action::Up,
                Action::Down,
                Action::PageUp,
                Action::PageDown,
                Action::First,
                Action::Last,
            ]);
        }
        let row = self.row();
        match row.map(|r| r.marks.contains(&Mark::Unlocked)) {
            Some(false) => v.push(Action::Open),
            Some(true) => v.push(Action::Lock),
            None => {}
        }
        v.extend([Action::Generate, Action::Import]);
        if row.is_some() {
            v.extend([Action::Hidden, Action::Remove]);
        }
        if !self.rows.is_empty() {
            v.push(Action::Search);
        }
        if !self.search.query.is_empty() {
            v.push(Action::Back);
        }
        v
    }
}

/// What a form is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// label, the vault passphrase twice
    Generate,
    /// label, one field per word (24), the vault passphrase twice
    Import,
    /// the vault passphrase
    Unlock,
    /// the vault passphrase, the BIP-39 passphrase twice (the SDK can store no check value, so every open asks twice)
    Hidden,
    /// the user profile's passphrase, asked by the picker (CLI-UPR-0016)
    ProfileOpen,
    /// a hidden user profile's name and its passphrase, both secret fields
    ProfileHidden,
    /// a new passphrase for the open user profile, twice
    ProfileProtect,
    /// plan S9a. A new visible user profile's name
    ProfileCreate,
    /// a new hidden one's name and passphrase, each twice, all secret fields
    ProfileCreateHidden,
    /// the open one's name typed again (a hidden one's a secret field), its passphrase, the file's twice, the file
    ProfileExport,
    /// an export's file and its passphrase
    ProfileImport,
    /// an opened export: one answer a setting to confirm, another name, the new passphrase twice
    ProfileChoices,
    /// the Matrix data of the time before the user profile: `yes` removes it, `no` keeps it
    #[cfg(feature = "pqchat")]
    OldMatrix,
    /// the seed's label typed; for a seed whose backup is pending, typed a second time
    Remove,
    /// the typed word `reveal` (CLI-TUI-0015)
    Gate,
    /// three words of the new seed, at the SDK's positions
    Check,
    /// the transfer on ids (`mtxExecuteTransfer`) and a pay (`mtxPay`), plan T5 (`super::send`)
    Transfer,
    Pay,
    /// the lane's cancel (`UACancelNonce`) of an operation in flight (plan T5, `super::send`)
    Cancel,
    /// an account operation of plan T7 (`super::ops`)
    Op(super::ops::Op),
}

impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Kind::Generate => "A new seed",
            Kind::Import => "Import a seed from its words",
            Kind::Unlock => "Unlock",
            Kind::Hidden => "Open a hidden set",
            Kind::ProfileOpen => "Open the user profile",
            Kind::ProfileHidden => "Open a hidden user profile",
            Kind::ProfileProtect => "Set the user profile's passphrase",
            Kind::ProfileCreate => "A new user profile",
            Kind::ProfileCreateHidden => "A new hidden user profile",
            Kind::ProfileExport => "Export the user profile",
            Kind::ProfileImport | Kind::ProfileChoices => "Import a user profile",
            #[cfg(feature = "pqchat")]
            Kind::OldMatrix => "Older Matrix data",
            Kind::Remove => "Remove",
            Kind::Gate => "The new seed's words",
            Kind::Check => "Check the backup",
            Kind::Transfer => "Send (a transfer on ids)",
            Kind::Pay => "Pay (with its PayMeta)",
            Kind::Cancel => "Cancel a lane's nonce (UACancelNonce)",
            Kind::Op(op) => op.title(),
        }
    }
}

/// The import form's word fields: indices 1 to 24.
pub const IMPORT_WORDS: std::ops::RangeInclusive<usize> = 1..=24;

#[derive(Debug, Clone)]
pub struct Form {
    pub kind: Kind,
    /// the seed it acts on (none for generate and import)
    pub seed: Option<String>,
    pub fields: Vec<Field>,
    pub focus: usize,
    /// the TUI's own words or an SDK code
    pub note: Option<&'static str>,
    /// sent to the SDK, waiting for the answer: keys do nothing
    pub busy: bool,
    /// a removal's second confirmation (backup pending)
    pub second: bool,
    /// a send or pay form's signer, account and chain (plan T5)
    pub op: Option<Box<super::send::Ctx>>,
    /// the user profile's passphrase form: the form opened once it is set
    pub then: Option<Kind>,
    /// lines drawn before the fields (the seeds a migrated user profile holds)
    pub shown: Vec<crate::ui::text::Inert>,
    /// the opened export this form's answers are about (plan S9a)
    pub import: Option<super::user_profile::Preview>,
    /// what a view's form acts on (`super::target`), fixed when it opened
    pub target: super::target::Target,
}

impl Form {
    fn new(kind: Kind, seed: Option<String>, fields: Vec<Field>) -> Form {
        Form {
            kind,
            seed,
            fields,
            focus: 0,
            note: None,
            busy: false,
            second: false,
            op: None,
            then: None,
            shown: vec![],
            import: None,
            target: Default::default(),
        }
    }

    /// A send or pay form of `seed` (`super::send::form`).
    pub fn with_op(kind: Kind, seed: &str, fields: Vec<Field>, op: super::send::Ctx) -> Form {
        let mut f = Form::new(kind, Some(seed.into()), fields);
        f.op = Some(Box::new(op));
        f
    }

    /// The form bound to `t`, drawn on it.
    pub fn on(mut self, op: super::ops::Op, t: super::target::Target) -> Form {
        self.shown.extend(t.lines(op));
        self.target = t;
        self
    }

    pub fn generate() -> Form {
        let f = vec![
            Field::text("label", 256),
            Field::secret("vault passphrase"),
            Field::secret("again"),
        ];
        Form::new(Kind::Generate, None, f)
    }

    pub fn import() -> Form {
        let mut f = vec![Field::text("label", 256)];
        f.extend(IMPORT_WORDS.map(|n| Field::new("word", Some(n as u32), true, WORD)));
        f.extend([Field::secret("vault passphrase"), Field::secret("again")]);
        Form::new(Kind::Import, None, f)
    }

    pub fn unlock(seed: &str) -> Form {
        let f = vec![Field::secret("vault passphrase")];
        Form::new(Kind::Unlock, Some(seed.into()), f)
    }

    pub fn hidden(seed: &str) -> Form {
        let f = vec![
            Field::secret("vault passphrase"),
            Field::secret("BIP-39 passphrase"),
            Field::secret("again"),
        ];
        Form::new(Kind::Hidden, Some(seed.into()), f)
    }

    pub fn profile_open() -> Form {
        let f = vec![Field::secret("profile passphrase")];
        Form::new(Kind::ProfileOpen, None, f)
    }

    pub fn profile_hidden() -> Form {
        let f = vec![
            Field::secret("profile name"),
            Field::secret("profile passphrase"),
        ];
        Form::new(Kind::ProfileHidden, None, f)
    }

    /// `then`: what waits for it.
    pub fn profile_protect(then: Option<Kind>) -> Form {
        let f = vec![Field::secret("profile passphrase"), Field::secret("again")];
        let mut f = Form::new(Kind::ProfileProtect, None, f);
        f.then = then;
        f
    }

    pub fn profile_create() -> Form {
        Form::new(
            Kind::ProfileCreate,
            None,
            vec![Field::text("profile name", 256)],
        )
    }

    pub fn profile_create_hidden() -> Form {
        let f = vec![
            Field::secret("profile name"),
            Field::secret("again"),
            Field::secret("profile passphrase"),
            Field::secret("again"),
        ];
        Form::new(Kind::ProfileCreateHidden, None, f)
    }

    /// `hidden`: its name is typed in a secret field.
    pub fn profile_export(hidden: bool) -> Form {
        let f = vec![
            Field::new("profile name", None, hidden, 256),
            Field::secret("profile passphrase"),
            Field::secret("file passphrase"),
            Field::secret("again"),
            Field::text("new file", 1024),
        ];
        Form::new(Kind::ProfileExport, None, f)
    }

    pub fn profile_import() -> Form {
        let f = vec![Field::text("file", 1024), Field::secret("file passphrase")];
        Form::new(Kind::ProfileImport, None, f)
    }

    /// The answers about `p`: one field a setting to confirm, in [`super::user_profile::Preview::asked`]'s order, then the
    /// three of every import.
    pub fn profile_choices(p: super::user_profile::Preview) -> Form {
        let mut f: Vec<Field> = (1..=p.asked().len())
            .map(|n| Field::new("keep", u32::try_from(n).ok(), false, 8))
            .collect();
        f.extend([
            Field::new("another name", None, p.review.hidden(), 256),
            Field::secret("new passphrase"),
            Field::secret("again"),
        ]);
        let mut f = Form::new(Kind::ProfileChoices, None, f);
        for (name, t) in p.head() {
            if !name.is_empty() {
                f.shown.push(crate::ui::text::inert_value(name));
            }
            f.shown.push(t);
        }
        f.import = Some(p);
        f
    }

    #[cfg(feature = "pqchat")]
    pub fn old_matrix() -> Form {
        let f = vec![Field::text("remove it (yes/no)", 8)];
        Form::new(Kind::OldMatrix, None, f)
    }

    pub fn remove(seed: &str) -> Form {
        Form::new(
            Kind::Remove,
            Some(seed.into()),
            vec![Field::text("label", 256)],
        )
    }

    pub fn gate(seed: &str) -> Form {
        Form::new(
            Kind::Gate,
            Some(seed.into()),
            vec![Field::text("type reveal", 16)],
        )
    }

    /// The check, waiting for its positions (`busy` until they come).
    pub fn check(seed: &str) -> Form {
        let mut f = Form::new(Kind::Check, Some(seed.into()), vec![]);
        f.busy = true;
        f
    }

    /// The SDK's positions: three empty word fields.
    pub fn ask(&mut self, positions: &[u32]) {
        self.fields = positions
            .iter()
            .map(|p| Field::new("word", Some(*p), true, WORD))
            .collect();
        self.focus = 0;
        self.busy = false;
    }

    /// It takes keys again, with `note`: the one way back, from a review, a refusal or an answer. What is typed next is never
    /// added to a secret the user cannot see: every one is wiped, the focus on the first. The plain fields stay, and so do an
    /// import's words (typing them again is a risk of its own; drawn as filled, wiped when the form closes).
    pub fn again(&mut self, note: Option<&'static str>) {
        self.busy = false;
        self.note = note;
        let words = self.kind == Kind::Import;
        let wiped = |x: &Field| x.secret && !(words && x.number.is_some());
        if let Some(i) = self.fields.iter().position(wiped) {
            self.focus = i;
        }
        self.fields
            .iter_mut()
            .filter(|x| wiped(x))
            .for_each(Field::wipe);
    }

    pub fn has_secret(&self) -> bool {
        self.fields.iter().any(|f| f.secret)
    }

    pub fn field(&mut self) -> Option<&mut Field> {
        self.fields.get_mut(self.focus)
    }
}

/// A dialog over the seed list.
#[derive(Debug, Clone)]
pub enum Dialog {
    Form(Form),
    /// the new seed's words, once (CLI-TUI-0015)
    Reveal {
        seed: String,
        words: Sec,
    },
    /// after the reveal, where the alternate screen was not confirmed: the scrollback purge offered (CLI-TUI-0016)
    Purge {
        seed: String,
    },
    /// the review and confirm of a prepared operation of `seed` (plan T5); its state is the seed's `Held::review`
    Review {
        seed: String,
    },
    /// the review of a user profile's create, export or import (plan S9a): no seed's, its form in it
    Local(Box<super::review::Review>),
    /// a prepared value refused before its review (CLI-TUI-0009): its lane or `payNo` has the operations `ops` in flight;
    /// wait (back to `form`), resend or cancel the first
    Blocked {
        seed: String,
        ops: Vec<String>,
        form: Box<Form>,
    },
    /// resend of `op`: the same request prepared again for its new quote (`note`: the SDK's code when that failed)
    Resending {
        seed: String,
        op: String,
        note: Option<&'static str>,
    },
    /// the operations the account row `account` (by id) of `seed` offers on `chain` (plan T7): one chosen opens its form
    Ops {
        seed: String,
        account: String,
        chain: String,
        ops: Vec<super::ops::Op>,
        sel: usize,
    },
}

impl Dialog {
    pub fn seed(&self) -> Option<&str> {
        match self {
            Dialog::Form(f) => f.seed.as_deref(),
            Dialog::Local(_) => None,
            Dialog::Reveal { seed, .. }
            | Dialog::Purge { seed }
            | Dialog::Review { seed }
            | Dialog::Blocked { seed, .. }
            | Dialog::Resending { seed, .. }
            | Dialog::Ops { seed, .. } => Some(seed),
        }
    }

    /// Leaving it overwrites the cells (CLI-TUI-0016): the reveal, or a form with a secret field.
    pub fn secret(&self) -> bool {
        match self {
            Dialog::Form(f) => f.has_secret() || f.kind == Kind::Check,
            Dialog::Reveal { .. } | Dialog::Local(_) => true,
            Dialog::Purge { .. }
            | Dialog::Review { .. }
            | Dialog::Blocked { .. }
            | Dialog::Resending { .. }
            | Dialog::Ops { .. } => false,
        }
    }
}
