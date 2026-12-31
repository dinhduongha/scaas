// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's chat view (plan T14 part B1, spec §5.10, CLI-TUI-0031; owner rulings 2026-11-27 G1-G7; feature `pqchat`): a UA
//! row's view over the process's one Matrix client, opened from the row's operations list as the topics view. Opening asks
//! for the stored session; the login form (homeserver, user, password in a secret field) only when none opens. The list is
//! the Runner's answer: pending PqChat sessions first (plan B2), then the Matrix invites and rooms; the two kinds never
//! mix. A Matrix room's timeline is read by page and followed by the sync; a message is a compose field sent once per Enter
//! (a paste never sends). The device verification (SAS) and the recovery key (a secret field, never drawn) are the crate's.
//! The client is closed at the seed's lock, at the lock of every seed (not the idle lock, Q-UP6) and at exit. UNAUDITED.

use super::{App, Cmd, Msg};
use crate::input::secret::Field as Input;
use crate::input::Action;
use crate::topics::Exit;
use crate::vm::accounts::View;
use crate::vm::chat::{
    Chat, ChatOp, Client, Pane, Room, Row, Sas, Session, StoresReview, ACCEPTED, DECLINED,
    NO_PREVIEW, PQ_EVENT, RECOVERED, SAS_BUSY, SENT, SPEND_KEPT, STORES_CONFIRMED, TEXT,
};
use crate::vm::ops::Op;
use crate::vm::review::{Note, Review, Shown};
use crate::vm::seeds::{Dialog, Form, Kind};
use crate::vm::send;
use crate::vm::target::Target;
use scaas_matrix::{Step, Update};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, SubmitPath};

/// A login's fields as the form gave them; the password a secret (`Debug` prints none of them).
#[derive(Clone, PartialEq, Eq)]
pub struct MatrixLogin {
    pub homeserver: String,
    pub user: String,
    pub password: crate::input::secret::Sec,
}

impl std::fmt::Debug for MatrixLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MatrixLogin")
    }
}

impl App {
    pub(super) fn chat(&self) -> Option<&Chat> {
        match &self.accounts.view {
            View::Chat(c) => Some(c),
            _ => None,
        }
    }

    fn chat_mut(&mut self) -> Option<&mut Chat> {
        match &mut self.accounts.view {
            View::Chat(c) => Some(c),
            _ => None,
        }
    }

    /// The chat view of the UA row `account`: the stored Matrix session asked for.
    pub(super) fn chat_view(&mut self, account: &str) -> Vec<Cmd> {
        let Some(row) = self.accounts.row(&self.seeds, account) else {
            return vec![];
        };
        let Some(key) = send::key_ref(&row.info).filter(|k| matches!(k, KeyRef::Ua { .. })) else {
            return vec![];
        };
        let c = Chat::new(account, &row.info.seed, key, &row.info.id_text);
        let (seed, ua) = (c.seed.clone(), c.ua.clone());
        self.accounts.view = View::Chat(Box::new(c));
        self.matrix_seed = Some(seed.clone());
        self.idle_locked = false;
        vec![Cmd::MatrixOpen {
            seed,
            ua,
            login: None,
        }]
    }

    /// The view's keys (`None`: a shell action).
    pub(super) fn act_chat(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let (at, len) = self
            .last
            .as_ref()
            .map_or((0..1, 1), |(d, _)| (d.lines.clone(), d.len));
        let c = self.chat_mut()?;
        c.note = None;
        let page = at.len().max(1) as isize;
        let out = match a {
            Action::Up | Action::Down | Action::PageUp | Action::PageDown => {
                let by = match a {
                    Action::Up => -1,
                    Action::Down => 1,
                    Action::PageUp => -page,
                    _ => page,
                };
                if c.scrolls() {
                    c.scroll(by, at, len);
                } else {
                    c.move_by(by);
                }
                vec![]
            }
            // a room's older page, or the selected Matrix room opened (its newest page read)
            Action::Open => match (&c.room, c.row().cloned()) {
                (Some(r), _) => match &r.before {
                    Some(b) => vec![Cmd::MatrixMessages {
                        room: r.room.clone(),
                        before: Some(b.clone()),
                    }],
                    None => vec![],
                },
                // plan B2: an accepted PqChat session opened (its timeline read), a pending one previewed
                (None, Some(Row::PqChat(x))) if c.pane.is_none() => {
                    let (key, ua) = (c.key.clone(), c.ua.clone());
                    c.pane = Some(Pane::new(x.clone()));
                    c.reopen();
                    // plan B2c: an accepted tree session's state read beside its timeline (the compromise warning on open)
                    match (x.accepted, x.tree) {
                        (true, true) => vec![
                            Cmd::ChatPreview {
                                s: x.clone(),
                                key: key.clone(),
                                ua: ua.clone(),
                            },
                            Cmd::ChatOpen { s: x, key, ua },
                        ],
                        (true, false) => vec![Cmd::ChatOpen { s: x, key, ua }],
                        _ => vec![Cmd::ChatPreview { s: x, key, ua }],
                    }
                }
                // an open session read again: on from where its stores were read to
                (None, _) if c.pane.as_ref().is_some_and(|p| p.s.accepted) => {
                    let (key, ua) = (c.key.clone(), c.ua.clone());
                    let s = c.pane.as_ref().map(|p| p.s.clone());
                    s.map(|s| Cmd::ChatOpen { s, key, ua })
                        .into_iter()
                        .collect()
                }
                (None, Some(Row::Matrix(m))) if !m.invited && c.pane.is_none() => {
                    c.reopen();
                    c.room = Some(Room {
                        room: m.room_id.clone(),
                        name: m.name.clone(),
                        items: vec![],
                        before: None,
                        note: None,
                    });
                    vec![Cmd::MatrixMessages {
                        room: m.room_id,
                        before: None,
                    }]
                }
                _ => vec![],
            },
            Action::Operations => {
                let ops: Vec<Op> = c.ops().into_iter().map(Op::Chat).collect();
                let (seed, account) = (c.seed.clone(), c.account.clone());
                let chain = self.accounts.chain.clone().unwrap_or_default();
                if !ops.is_empty() {
                    self.dialog = Some(Dialog::Ops {
                        seed,
                        account,
                        chain,
                        ops,
                        sel: 0,
                    });
                }
                vec![]
            }
            Action::Back => {
                // an ended verification first, then the open room or session, then the view
                let ended = c.sas.take_if(|s| !s.live()).is_some();
                c.reopen();
                if !ended && c.room.take().is_none() && c.pane.take().is_none() {
                    self.accounts.view = View::List;
                }
                vec![]
            }
            _ => return None,
        };
        Some(out)
    }

    /// An operation chosen from the chat view's list: a form, or the action at once.
    pub(super) fn chat_op(&mut self, op: ChatOp) -> Vec<Cmd> {
        let t = std::mem::take(&mut self.target);
        let gone = acts(op).then(|| t.gone(&self.accounts.view)).flatten();
        let Some(c) = self.chat_mut() else {
            return vec![];
        };
        if gone.is_some() {
            c.note = gone;
            return vec![];
        }
        // the acceptance confirms the stores a preview showed (CLI-PQC-0006)
        if op == ChatOp::SessionAccept
            && !c
                .pane
                .as_ref()
                .is_some_and(|p| matches!(p.preview, Some(Ok(_))))
        {
            c.note = Some(NO_PREVIEW);
            return vec![];
        }
        if !op.fields().is_empty() {
            return self.chat_form(op, t);
        }
        let (key, ua) = (c.key.clone(), c.ua.clone());
        let session = session_of(c, &t);
        match op {
            ChatOp::Sessions => return vec![Cmd::ChatSessions { key, ua }],
            ChatOp::SessionStores => return self.stores_review(),
            // plan B2: a pending session's preview (its pane), its decline (local, nothing written)
            ChatOp::SessionPreview => {
                let Some(s) = session else {
                    return vec![];
                };
                if let Some(c) = self.chat_mut() {
                    c.pane = Some(Pane::new(s.clone()));
                    c.reopen();
                }
                return vec![Cmd::ChatPreview { s, key, ua }];
            }
            ChatOp::SessionDecline => {
                return session
                    .filter(|s| !s.accepted)
                    .map(|s| Cmd::ChatConsent {
                        s,
                        accept: false,
                        chain_spend: false,
                    })
                    .into_iter()
                    .collect();
            }
            _ => {}
        }
        match (op, t) {
            (ChatOp::AcceptInvite, Target::Room { id, .. }) => vec![Cmd::MatrixAccept { room: id }],
            (_, Target::Verification(flow)) => vec![Cmd::MatrixSas { flow, op }],
            // plan B2: the PqChat sessions' actions
            _ => vec![],
        }
    }

    /// The review of the open session's stores that wait (CLI-TUI-0031), under the confirm gate of every review: nothing is
    /// asked, of a store or of anyone.
    fn stores_review(&mut self) -> Vec<Cmd> {
        let Some(c) = self.chat() else {
            return vec![];
        };
        let Some(p) = c.pane.as_ref().filter(|p| !p.waits.list.is_empty()) else {
            return vec![];
        };
        let shown = Shown {
            id: String::new(),
            chain: p.s.chain.clone(),
            entry: String::new(),
            fields: vec![],
            signer: c.key.clone(),
            expires_at: u64::MAX,
            opaque: false,
        };
        let mut r = Review::new(&c.seed, shown, SubmitPath::Gateway, None);
        r.stores = Some(Box::new(StoresReview {
            session: p.s.clone(),
            waits: p.waits.clone(),
            changed: false,
        }));
        self.put_review(r);
        vec![]
    }

    /// The open review of `session`'s waiting stores.
    fn stores_reviewed(&mut self, session: &str) -> Option<&mut Review> {
        let on = |r: &Review| {
            r.stores
                .as_ref()
                .is_some_and(|x| x.session.session == session)
        };
        self.review_mut().filter(|r| on(r))
    }

    /// The core's answer to a confirmation: the session read again, the new stores with it; the gas asked at once where no
    /// answer stands. A list that changed meanwhile: the review waits for the new one ([`Self::stores_again`]).
    fn stores_done(&mut self, session: String, r: Result<bool, &'static str>) -> Vec<Cmd> {
        let open = self.stores_reviewed(&session).is_some();
        match r {
            Ok(_) if open => self.close_review(),
            Err(code) => {
                if let Some(v) = self.stores_reviewed(&session) {
                    v.busy = code == "StoreListChanged";
                    v.note = Some(Note::NotConfirmed(code));
                }
            }
            _ => {}
        }
        if r.is_err_and(|code| code != "StoreListChanged") {
            return vec![];
        }
        let Some(c) = self.chat_mut() else {
            return vec![];
        };
        let (key, ua) = (c.key.clone(), c.ua.clone());
        let Some(p) = c.pane.as_mut().filter(|p| p.s.session == session) else {
            return vec![];
        };
        if r.is_ok() {
            p.note = Some(STORES_CONFIRMED);
            p.waits = Default::default();
        }
        let s = p.s.clone();
        let ended = p.ended().is_some();
        if r == Ok(true) && open && !ended {
            self.chat_form(ChatOp::SessionSpend, Target::Session(session));
        }
        vec![Cmd::ChatOpen { s, key, ua }]
    }

    /// The session read again after its list changed under the review: the review drawn from the new list, every line of it to
    /// be seen again; closed when nothing waits any more or the read failed.
    fn stores_again(&mut self, session: &str) {
        let Some(waits) = self.chat_pane(session).map(|p| p.waits.clone()) else {
            return;
        };
        let refused = Some(Note::NotConfirmed("StoreListChanged"));
        let Some(r) = self.stores_reviewed(session).filter(|r| r.note == refused) else {
            return;
        };
        if waits.list.is_empty() {
            self.close_review();
            return;
        }
        (r.busy, r.note, r.top) = (false, None, 0);
        r.void();
        if let Some(x) = r.stores.as_mut() {
            (x.waits, x.changed) = (waits, true);
        }
    }

    fn chat_form(&mut self, op: ChatOp, t: Target) -> Vec<Cmd> {
        let Some(c) = self.chat() else {
            return vec![];
        };
        let all: Vec<AccountInfo> = self
            .accounts
            .all(&self.seeds)
            .into_iter()
            .map(|r| r.info)
            .collect();
        let Some(row) = all.iter().find(|i| i.id == c.account) else {
            return vec![];
        };
        let chain = self.accounts.chain.clone().unwrap_or_default();
        let Some(mut f) = send::form(Kind::Op(Op::Chat(op)), row, &chain, &all) else {
            return vec![];
        };
        f.fields = op
            .fields()
            .into_iter()
            .map(|(n, secret)| {
                Input::new(
                    n,
                    None,
                    secret,
                    if secret {
                        crate::input::secret::WORD
                    } else {
                        TEXT
                    },
                )
            })
            .collect();
        // a sign-in, a recovery key or a creation acts on no row: a form with no target is never refused for one
        let t = if acts(op) { t } else { Target::Account };
        self.dialog = Some(Dialog::Form(f.on(Op::Chat(op), t)));
        vec![]
    }

    /// Enter on a chat form (`None`: not one): its command, once (the form is busy until the answer).
    pub(super) fn chat_submit(&mut self) -> Option<Vec<Cmd>> {
        let (op, t) = match &self.dialog {
            Some(Dialog::Form(f)) => match f.kind {
                Kind::Op(Op::Chat(op)) => (op, &f.target),
                _ => return None,
            },
            _ => return None,
        };
        let c = self.chat()?;
        let (seed, key, ua) = (c.seed.clone(), c.key.clone(), c.ua.clone());
        // what the form named when it opened, looked up by its id: never the row selected now
        let gone = t.gone(&self.accounts.view);
        let session = session_of(c, t);
        let room = match t {
            Target::Room { id, .. } => Some(id.clone()),
            _ => None,
        };
        let Some(Dialog::Form(f)) = &mut self.dialog else {
            return None;
        };
        if f.busy {
            return Some(vec![]);
        }
        f.note = gone;
        if gone.is_some() {
            return Some(vec![]);
        }
        match chat_cmd(op, f, (seed, key, ua), room, session, &self.chat_chains) {
            Ok(cmd) => {
                f.busy = true;
                Some(vec![cmd])
            }
            Err(n) => {
                f.note = Some(n);
                Some(vec![])
            }
        }
    }

    /// The form waiting for `op`'s answer: closed on success, given the code back on a refusal.
    fn chat_form_done(&mut self, op: ChatOp, r: Result<(), &'static str>) {
        if let Some(Dialog::Form(f)) = &mut self.dialog {
            if f.kind == Kind::Op(Op::Chat(op)) && f.busy {
                match r {
                    Ok(()) => self.dialog = None,
                    Err(code) => {
                        f.busy = false;
                        f.note = Some(code);
                    }
                }
            }
        }
    }

    /// A chat result (`Err`: not one; the message given back).
    pub(super) fn chat_msg(&mut self, m: Msg) -> Result<Vec<Cmd>, Box<Msg>> {
        let out = match m {
            // it opened after the lock that closed it (or with no view asked for it since): closed again at once
            Msg::MatrixOpened { r, .. } if self.matrix_seed.is_none() => {
                r.map(|_| Cmd::MatrixClose).into_iter().collect()
            }
            Msg::MatrixOpened { seed, ua, r } => {
                // another row's view asked since: its own answer comes
                if self.chat().is_some_and(|c| c.ua != ua) {
                    return Ok(vec![]);
                }
                let login = matches!(&self.dialog, Some(Dialog::Form(f)) if f.kind == Kind::Op(Op::Chat(ChatOp::Login)));
                if login {
                    self.chat_form_done(ChatOp::Login, r.as_ref().map(|_| ()).map_err(|c| *c));
                }
                let Some(c) = self.chat_mut().filter(|c| c.seed == seed) else {
                    return Ok(vec![]);
                };
                match r {
                    Ok(o) => {
                        c.client = Client::Open {
                            user: o.user,
                            bound: o.bound,
                        };
                        let (key, ua) = (c.key.clone(), c.ua.clone());
                        vec![Cmd::MatrixRooms, Cmd::ChatSessions { key, ua }]
                    }
                    Err(code) => {
                        c.client = Client::SignedOut(Some(code));
                        vec![]
                    }
                }
            }
            Msg::MatrixRooms { r, at } => {
                if let Some(c) = self.chat_mut() {
                    c.take_rooms(r, at);
                }
                vec![]
            }
            Msg::ChatSessions { ua, r, at } => {
                if let Some(c) = self.chat_mut().filter(|c| c.ua == ua) {
                    c.take_sessions(r, at);
                }
                vec![]
            }
            Msg::MatrixPage { room, r } => {
                let Some(c) = self.chat_mut() else {
                    return Ok(vec![]);
                };
                match r {
                    Ok((items, before)) => {
                        // the newest item read: its read position sent (a private receipt unless the user turned public
                        // receipts on in the crate's settings; the TUI never does)
                        let newest = items.last().map(|i| i.event_id.clone());
                        let open = c.room.as_ref().filter(|r| r.room == room);
                        let first = open.is_some_and(|r| r.items.is_empty());
                        // an older page is shown from its first message
                        if open.is_some() && !first {
                            (c.top, c.end) = (0, Some(false));
                        }
                        c.page(&room, items, before);
                        match newest {
                            Some(event) if first => vec![Cmd::MatrixMarkRead { room, event }],
                            _ => vec![],
                        }
                    }
                    Err(code) => {
                        if let Some(r) = c.room.as_mut().filter(|r| r.room == room) {
                            r.note = Some(code);
                        }
                        vec![]
                    }
                }
            }
            Msg::MatrixDone { op, r } => {
                self.chat_form_done(op, r);
                if let (Some(c), Ok(())) = (self.chat_mut(), r) {
                    match op {
                        ChatOp::Compose => c.note = Some(SENT),
                        ChatOp::Recover => c.note = Some(RECOVERED),
                        ChatOp::SessionAccept => c.note = Some(ACCEPTED),
                        ChatOp::SessionDecline => c.note = Some(DECLINED),
                        _ => {}
                    }
                }
                match (op, r) {
                    (ChatOp::AcceptInvite, _) => vec![Cmd::MatrixRooms],
                    // plan B2: the list read again (an accepted session listed apart, a declined one gone)
                    (ChatOp::SessionAccept | ChatOp::SessionDecline, Ok(())) => {
                        let Some(c) = self.chat_mut() else {
                            return Ok(vec![]);
                        };
                        c.pane = None;
                        c.reopen();
                        let (key, ua) = (c.key.clone(), c.ua.clone());
                        vec![Cmd::ChatSessions { key, ua }]
                    }
                    // the session read again: it asks no more after a yes
                    (ChatOp::SessionSpend, Ok(())) => {
                        let Some(c) = self.chat_mut() else {
                            return Ok(vec![]);
                        };
                        let (key, ua) = (c.key.clone(), c.ua.clone());
                        c.pane
                            .as_mut()
                            .map(|p| {
                                p.note = Some(SPEND_KEPT);
                                Cmd::ChatOpen {
                                    s: p.s.clone(),
                                    key,
                                    ua,
                                }
                            })
                            .into_iter()
                            .collect()
                    }
                    (ChatOp::Compose | ChatOp::Recover, _) => vec![],
                    (_, Err(code)) => {
                        if let Some(c) = self.chat_mut() {
                            c.note = Some(code);
                        }
                        vec![]
                    }
                    _ => vec![],
                }
            }
            Msg::MatrixSas { flow, r } => {
                if let Some(s) = self
                    .chat_mut()
                    .and_then(|c| c.sas.as_mut())
                    .filter(|s| s.flow == flow)
                {
                    match r {
                        Ok((step, emoji)) => {
                            s.step = step;
                            if emoji.is_some() {
                                s.emoji = emoji;
                            }
                        }
                        Err(code) => {
                            if let Some(c) = self.chat_mut() {
                                c.note = Some(code);
                            }
                        }
                    }
                }
                vec![]
            }
            Msg::ChatPreview { session, r } => {
                if let Some(p) = self.chat_pane(&session) {
                    p.preview = Some(r);
                }
                vec![]
            }
            Msg::ChatTimeline { session, r } => {
                if let Some(p) = self.chat_pane(&session) {
                    p.asks_spend = r.as_ref().is_ok_and(|t| t.asks_spend);
                    p.unread = r.as_ref().map(|t| t.unread.clone()).unwrap_or_default();
                    p.waits = r.as_ref().map(|t| t.waits.clone()).unwrap_or_default();
                    p.messages = Some(r.map(|t| t.said));
                }
                self.stores_again(&session);
                vec![]
            }
            Msg::ChatStores { session, r } => self.stores_done(session, r),
            // a message's send: the form closed, the timeline read again (the crate shows its own send)
            Msg::ChatSent { session, r } => {
                self.chat_form_done(ChatOp::SessionCompose, r.map(|_| ()));
                let Some(c) = self.chat_mut() else {
                    return Ok(vec![]);
                };
                let (key, ua) = (c.key.clone(), c.ua.clone());
                let Some(p) = c.pane.as_mut().filter(|p| p.s.session == session) else {
                    return Ok(vec![]);
                };
                p.note = Some(match r {
                    Ok(x) => match (x.failed, x.unconfirmed, x.sent) {
                        (Some(code), ..) => code,
                        (_, 0, _) => SENT_PQ,
                        (_, _, 0) => NOT_SENT_PQ,
                        _ => PART_SENT_PQ,
                    },
                    Err(code) => code,
                });
                vec![Cmd::ChatOpen {
                    s: p.s.clone(),
                    key,
                    ua,
                }]
            }
            Msg::MatrixUpdate(u) => self.matrix_update(*u),
            Msg::MatrixClosed => vec![],
            m => return Err(Box::new(m)),
        };
        Ok(out)
    }

    /// The open pane of `session`.
    fn chat_pane(&mut self, session: &str) -> Option<&mut Pane> {
        self.chat_mut()?
            .pane
            .as_mut()
            .filter(|p| p.s.session == session)
    }

    fn matrix_update(&mut self, u: Update) -> Vec<Cmd> {
        let Some(c) = self.chat_mut() else {
            return vec![];
        };
        match u {
            Update::RoomsChanged | Update::Lagged => vec![Cmd::MatrixRooms],
            Update::Timeline { room, item } => {
                c.live(&room, item);
                vec![]
            }
            // one that waits for the user's answer is never replaced under their keys
            Update::VerificationRequest { flow, .. }
                if c.sas.as_ref().is_some_and(|s| s.live() && s.flow != flow) =>
            {
                c.note = Some(SAS_BUSY);
                vec![]
            }
            Update::VerificationRequest { flow, device } => {
                c.reopen();
                c.sas = Some(Sas {
                    flow,
                    device,
                    step: Step::Requested,
                    emoji: None,
                });
                vec![]
            }
            Update::Verification { flow, step } => {
                let Some(s) = c.sas.as_mut().filter(|s| s.flow == flow) else {
                    return vec![];
                };
                s.step = step;
                let ask = step == Step::SasEmoji && s.emoji.is_none();
                c.reopen();
                // the emoji are read once both sides hold them
                if ask {
                    return vec![Cmd::MatrixSas {
                        flow,
                        op: ChatOp::View,
                    }];
                }
                vec![]
            }
            Update::SessionInvalid => {
                c.client = Client::SignedOut(Some("MatrixSession"));
                c.rooms = Default::default();
                c.rows = None;
                c.room = None;
                vec![]
            }
            Update::SyncFailing => {
                c.note = Some("MatrixSyncFailing");
                vec![]
            }
            // a PqChat room's events are read by the session's open (nothing is read or spent by an event): said, not shown
            Update::PqChatEvent { .. } | Update::PqChatGap { .. } => {
                c.note = Some(PQ_EVENT);
                vec![]
            }
            // a Matrix room's skipped events are read again by Enter on the room
            Update::Gap { .. } => vec![],
        }
    }

    /// The chat closed with `seed` (its lock) or with every seed: the Matrix client closed (CLI-TUI-0016; G7).
    pub(super) fn chat_forget(&mut self, seed: Option<&str>) -> Vec<Cmd> {
        match (&self.matrix_seed, seed) {
            (Some(s), Some(x)) if s != x => vec![],
            (None, _) => vec![],
            _ => {
                self.matrix_seed = None;
                if self.chat().is_some() {
                    self.accounts.view = View::List;
                }
                vec![Cmd::MatrixClose]
            }
        }
    }
}

/// A message's send in a PqChat session (each store's outcome is the crate's).
pub const SENT_PQ: &str =
    "sent to the session's stores (PqChat: post-quantum end-to-end, UNAUDITED)";

/// A send that some or all of the session's stores did not get, because the user has not confirmed them (CLI-PQC-0006).
pub const PART_SENT_PQ: &str =
    "sent, but not to every store: the session lists a store you have not confirmed";
pub const NOT_SENT_PQ: &str = "NOT SENT: you have not confirmed any store the session lists";

/// The session `t` names, as the view holds it now.
fn session_of(c: &Chat, t: &Target) -> Option<Session> {
    match t {
        Target::Session(id) => c.session(id).cloned(),
        _ => None,
    }
}

/// Whether `op` acts on the target its list opened on (a sign-in, a recovery key and a creation act on none).
fn acts(op: ChatOp) -> bool {
    op.pqchat()
        || op.matrix_room()
        || matches!(
            op,
            ChatOp::SasAccept
                | ChatOp::SasStart
                | ChatOp::SasMatch
                | ChatOp::SasMismatch
                | ChatOp::SasCancel
        )
}

fn field<'a>(f: &'a Form, name: &str) -> &'a str {
    f.fields
        .iter()
        .find(|x| x.name == name)
        .map_or("", |x| x.text_value())
}

/// A secret field's value moved out (the field wiped).
fn secret(f: &mut Form, name: &str) -> Result<crate::input::secret::Sec, &'static str> {
    let x = f
        .fields
        .iter_mut()
        .find(|x| x.name == name)
        .ok_or(send::EMPTY)?;
    if x.is_empty() {
        return Err(send::EMPTY);
    }
    x.take()
}

/// The payer a form names, needed (a native EVM account of the seed: the picker's list, CLI-TUI-0013).
fn form_payer(f: &Form) -> Result<KeyRef, &'static str> {
    let ctx = f.op.as_deref().ok_or(send::EMPTY)?;
    send::payer(f, ctx)?.ok_or(send::PAYER_NOTE)
}

/// The command of a chat form.
fn chat_cmd(
    op: ChatOp,
    f: &mut Form,
    (seed, key, ua): (String, KeyRef, String),
    room: Option<String>,
    session: Option<Session>,
    chains: &std::collections::BTreeMap<String, (u64, String)>,
) -> Result<Cmd, &'static str> {
    use crate::vm::chat::{
        ACK, CHAIN_SPEND, HOMESERVER, MEMBERS, MESSAGE, NAME, PASSWORD, RECOVERY_KEY, TOPIC, USER,
    };
    Ok(match op {
        ChatOp::Login => {
            let homeserver = field(f, HOMESERVER).trim().to_string();
            let user = field(f, USER).trim().to_string();
            if homeserver.is_empty() || user.is_empty() {
                return Err(send::EMPTY);
            }
            Cmd::MatrixOpen {
                seed,
                ua,
                login: Some(Box::new(MatrixLogin {
                    homeserver,
                    user,
                    password: secret(f, PASSWORD)?,
                })),
            }
        }
        ChatOp::Recover => Cmd::MatrixRecover {
            key: secret(f, RECOVERY_KEY)?,
        },
        ChatOp::Compose => {
            // the text as typed (never trimmed); needed
            let text = field(f, MESSAGE).to_string();
            if text.trim().is_empty() {
                return Err(send::EMPTY);
            }
            Cmd::MatrixSend {
                room: room.ok_or(send::EMPTY)?,
                text,
            }
        }
        // plan B2: the acceptance with its chain-spend answer; a message (its chain stores paid by the payer); a creation
        ChatOp::SessionAccept => Cmd::ChatConsent {
            s: session.filter(|s| !s.accepted).ok_or(send::EMPTY)?,
            accept: true,
            chain_spend: send::yes_no(f, CHAIN_SPEND)?,
        },
        ChatOp::SessionSpend => Cmd::ChatConsent {
            s: session.filter(|s| s.accepted).ok_or(send::EMPTY)?,
            accept: true,
            chain_spend: send::yes_no(f, CHAIN_SPEND)?,
        },
        ChatOp::SessionCompose => {
            let text = field(f, MESSAGE).to_string();
            if text.trim().is_empty() {
                return Err(send::EMPTY);
            }
            Cmd::ChatSend {
                s: session.filter(|s| s.accepted).ok_or(send::EMPTY)?,
                payer: form_payer(f)?,
                key,
                ua,
                text,
            }
        }
        ChatOp::SessionCreate | ChatOp::TreeCreate => {
            let members = list(field(f, MEMBERS));
            if members.is_empty() {
                return Err(send::EMPTY);
            }
            let chain = f.op.as_ref().ok_or(send::EMPTY)?.chain.clone();
            Cmd::ChatCreate {
                serial: 0,
                pair: chains.get(&chain).cloned().ok_or("ChainUnknown")?,
                chain,
                payer: form_payer(f)?,
                seed,
                key,
                ua,
                members,
                name: field(f, NAME).trim().to_string(),
                topic: field(f, TOPIC).trim().to_string(),
                chain_spend: send::yes_no(f, CHAIN_SPEND)?,
                tree: op == ChatOp::TreeCreate,
            }
        }
        // plan B2c: a tree session's commit (Adds, Removes, a refresh), leave or next transaction, each for its review
        ChatOp::TreeAdd
        | ChatOp::TreeRemove
        | ChatOp::TreeRefresh
        | ChatOp::TreeLeave
        | ChatOp::TreeNext => {
            let members = || {
                let m = list(field(f, MEMBERS));
                if m.is_empty() {
                    Err(send::EMPTY)
                } else {
                    Ok(m)
                }
            };
            let exit = match op {
                ChatOp::TreeAdd => Exit::Add(members()?, send::yes_no(f, ACK)?),
                ChatOp::TreeRemove => Exit::Evict(members()?, send::yes_no(f, ACK)?),
                ChatOp::TreeRefresh => Exit::Refresh(send::yes_no(f, ACK)?),
                ChatOp::TreeLeave => Exit::Leave,
                _ => Exit::Next,
            };
            Cmd::ChatExit {
                serial: 0,
                s: session
                    .filter(|s| s.accepted && s.tree)
                    .ok_or(send::EMPTY)?,
                payer: form_payer(f)?,
                seed,
                key,
                ua,
                exit,
            }
        }
        // plan B2: an accepted session's rekey, removal, leave or next wraps, each built for its review
        ChatOp::SessionRekey
        | ChatOp::SessionRemove
        | ChatOp::SessionLeave
        | ChatOp::SessionWraps => {
            let exit = match op {
                ChatOp::SessionRekey => Exit::Rekey,
                ChatOp::SessionLeave => Exit::Leave,
                ChatOp::SessionWraps => Exit::Wraps,
                _ => {
                    let m = list(field(f, MEMBERS));
                    if m.is_empty() {
                        return Err(send::EMPTY);
                    }
                    Exit::Remove(m)
                }
            };
            Cmd::ChatExit {
                serial: 0,
                s: session
                    .filter(|s| s.accepted && !s.tree)
                    .ok_or(send::EMPTY)?,
                payer: form_payer(f)?,
                seed,
                key,
                ua,
                exit,
            }
        }
        _ => return Err(send::EMPTY),
    })
}

/// A comma-separated list of UAs, each trimmed, the empty ones dropped.
fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .collect()
}
