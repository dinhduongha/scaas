// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's side of a UA registration (`vm::registration`; CLI-TUI-0009's Change of 2026-12-13): the whole review, its
//! confirm (`account prepare-register` of the reviewed value and nothing else), each write's own review and quote, and the
//! third outcome. UNAUDITED.

use super::{quote, App, Cmd, Screen, R, REGISTERED};
use crate::vm::activity::word_of;
use crate::vm::registration::{End, Registration, Stage, State};
use crate::vm::review::{Note, Review};
use crate::vm::seeds::{Dialog, Form};
use scaas_sdk::op::SubmitPath;
use scaas_sdk::OpState;

impl App {
    /// `account review-register` answered: the review of every write, nothing signed and no quote asked.
    pub(super) fn registration(&mut self, seed: &str, r: R<Box<Registration>>) -> Vec<Cmd> {
        let reg = match r {
            Ok(r) => r,
            Err(code) => return self.refused(code),
        };
        match self.dialog.take() {
            Some(Dialog::Form(mut f)) => {
                f.busy = false;
                f.note = None;
                if reg.writes.is_empty() {
                    f.note = Some(REGISTERED);
                    self.dialog = Some(Dialog::Form(f));
                    return vec![];
                }
                let path =
                    f.op.as_ref()
                        .map_or(SubmitPath::Auto { payer: None }, |o| o.path.clone());
                let mut rv = Review::new(seed, reg.whole.clone(), path, Some(f));
                rv.reg = Some(reg);
                self.put_review(rv);
            }
            d => self.dialog = d,
        }
        vec![]
    }

    /// The reviewed value `id` signed (or not): the first write's review.
    pub(super) fn registration_signed(
        &mut self,
        id: &str,
        r: R<Vec<crate::vm::review::Shown>>,
    ) -> Vec<Cmd> {
        let Some(rv) = self
            .review_mut()
            .filter(|rv| rv.busy && rv.prepared.id == id)
        else {
            return vec![];
        };
        match r {
            Ok(signed) => {
                if let Some(reg) = &mut rv.reg {
                    reg.signed = signed;
                }
                self.registration_next(0)
            }
            Err(code) => {
                rv.busy = false;
                // these two leave the value unsigned (`Account::prepare_register`); any other may come after a signature was
                // made, and says only that none is left and nothing was sent
                rv.note = Some(match code {
                    "PreparedUnknown" | "WalletLocked" => Note::NothingSigned(code),
                    c => Note::NotAllSigned(c),
                });
                vec![]
            }
        }
    }

    /// The registration under review, taken with its seed, form and path.
    fn registration_take(
        &mut self,
    ) -> Option<(String, Option<Form>, SubmitPath, Box<Registration>)> {
        let rv = self.review_mut()?;
        let reg = rv.reg.take()?;
        Some((rv.seed.clone(), rv.form.take(), rv.path.clone(), reg))
    }

    /// The review of write `at`, its quote asked at once, or once the write sent before it landed; past the last write the
    /// activity list, or, when nothing was sent last, the outcome.
    pub(super) fn registration_next(&mut self, at: usize) -> Vec<Cmd> {
        let Some((seed, form, path, mut reg)) = self.registration_take() else {
            return vec![];
        };
        let sent = reg.writes.iter().take(at).rev().find_map(|(_, s)| match s {
            State::Sent(op) => Some(op.clone()),
            _ => None,
        });
        let Some(shown) = reg.signed.get(at).cloned() else {
            if matches!(reg.writes.last(), Some((_, State::Sent(_)))) {
                self.close_review();
                self.screen = Screen::Activity;
                return vec![];
            }
            let mut rv = Review::new(&seed, reg.whole.clone(), path, form);
            reg.stage = Stage::Ended(End::Done);
            rv.reg = Some(reg);
            self.put_review(rv);
            return vec![];
        };
        let mut rv = Review::new(&seed, shown, path, form);
        let ask = sent.is_none().then(|| quote(&mut rv));
        reg.stage = Stage::Write { at, after: sent };
        rv.reg = Some(reg);
        self.put_review(rv);
        // the write before may have landed already
        ask.map_or_else(|| self.registration_followed(), |c| vec![c])
    }

    /// The write under review `id` is now `state`: sent, or stored on chain already (no transaction, no confirm); the next one.
    pub(super) fn registration_moved(
        &mut self,
        id: &str,
        serial: Option<u64>,
        state: State,
    ) -> Vec<Cmd> {
        let Some(rv) = self
            .review_mut()
            .filter(|rv| rv.prepared.id == id && serial.is_none_or(|s| s == rv.serial))
        else {
            return vec![];
        };
        let Some(reg) = &mut rv.reg else {
            return vec![];
        };
        let Stage::Write { at, .. } = reg.stage else {
            return vec![];
        };
        if let Some((_, s)) = reg.writes.get_mut(at) {
            *s = state;
        }
        self.registration_next(at + 1)
    }

    /// An operation's state changed: the quote of the write that waits for it asked once it landed, the outcome when it
    /// ended otherwise.
    pub(super) fn registration_followed(&mut self) -> Vec<Cmd> {
        let Some(Stage::Write {
            after: Some(op), ..
        }) = self.review().and_then(|r| r.reg.as_ref()).map(|r| &r.stage)
        else {
            return vec![];
        };
        let Some((row, s)) = self
            .activity
            .get(op)
            .and_then(|r| Some((r, r.state.as_ref().filter(|s| s.is_terminal())?)))
        else {
            return vec![];
        };
        if !matches!(s, OpState::Landed { .. }) {
            let word = word_of(row, s);
            return self.registration_end(End::NotLanded(word));
        }
        let Some(rv) = self.review_mut() else {
            return vec![];
        };
        if let Some(Stage::Write { after, .. }) = rv.reg.as_mut().map(|r| &mut r.stage) {
            *after = None;
        }
        vec![quote(rv)]
    }

    /// Whether the review is a write of a signed registration: an error or a cancel there is the third outcome.
    pub(super) fn registration_writes(&self) -> bool {
        self.review()
            .and_then(|r| r.reg.as_ref())
            .is_some_and(|r| matches!(r.stage, Stage::Write { .. }))
    }

    /// A stop after the signatures and before a write's row (CLI-TUI-0009's third outcome): the review of the registration
    /// again, saying what was signed, sent and dropped. No confirm; the writes dropped are never sent from here.
    pub(super) fn registration_end(&mut self, why: End) -> Vec<Cmd> {
        let Some((seed, form, path, mut reg)) = self.registration_take() else {
            return vec![];
        };
        let mut rv = Review::new(&seed, reg.whole.clone(), path, form);
        reg.stage = Stage::Ended(why);
        rv.reg = Some(reg);
        self.put_review(rv);
        vec![]
    }
}
