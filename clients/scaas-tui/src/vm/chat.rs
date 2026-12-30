// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chat view's models (plan T14 part B1, spec §5.10, CLI-TUI-0031; owner rulings 2026-11-27 G1-G7; feature `pqchat`): a UA
//! row's chat over the one Matrix client of `scaas-matrix` (its login, its rooms, a room's timeline, the device's SAS
//! verification, the recovery key) and, beside it and never mixed with it, the row's PqChat sessions (plan B2: found from
//! contract state, a pending one previewed, accepted or declined; an accepted one opened, its timeline read, a message
//! written; a session created, reviewed and confirmed).
//! Two row kinds (G1): a Matrix room is never offered a PqChat action and a PqChat session never a Matrix one. Pending PqChat
//! sessions are previewed before the Matrix invites are listed. Matrix bodies, names and ids are untrusted text, drawn inert
//! by `crate::ui::chat` (CLI-TUI-0005). No Matrix logic, no cryptography: every call is `scaas-matrix`'s, run by the Runner.
//! UNAUDITED.

use crate::input::Action;
use scaas_matrix::{Flow, RoomRow, Step, TimelineItem};
use scaas_sdk::op::KeyRef;

type R<T> = Result<T, &'static str>;

/// Drawn first on every chat screen.
pub const HEAD: &str =
    "Chat: Matrix rooms (classical encryption) and PqChat sessions, apart (UNAUDITED)";
/// The events a room's page asks for.
pub const PAGE: u32 = 30;
/// A room's timeline items kept at most (every page read together).
pub const ITEMS_MAX: usize = 1024;
/// The compose field's capacity (a Matrix text is at most 60,000 bytes; the field is bounded below that).
pub const TEXT: usize = 4096;
/// The device name a login gives the homeserver (visible to it and to every user listing the account's devices).
pub const DEVICE: &str = "scaas-tui";
/// The login form's fields: the password is a secret field (CLI-TUI-0016).
pub const HOMESERVER: &str = "homeserver";
pub const USER: &str = "user";
pub const PASSWORD: &str = "password";
/// The recovery form's one field: a secret field, never drawn (CLI-TUI-0016).
pub const RECOVERY_KEY: &str = "recovery key";
/// The compose form's field.
pub const MESSAGE: &str = "message";
/// Notes.
pub const SENT: &str = "sent (the room's encryption: classical)";
pub const RECOVERED: &str = "the recovery key opened this device's secret storage";
pub const NOT_SIGNED_IN: &str = "not signed in to Matrix: o, then Sign in";

/// The compose form's chain-spend field of an acceptance (CLI-PQC-0006: each chain store costs gas on every message).
pub const CHAIN_SPEND: &str = "pay gas per message";
/// The cost of one message, on the two forms that ask [`CHAIN_SPEND`] and in a creation's review: neither the SDK's gas rows
/// nor `pqchat-core` gives a figure today, so words, never a number of the TUI's own (the core's answer takes this place).
pub const MESSAGE_COST: &str = "gas per message";
pub const NO_GAS_FIGURE: &str = "no gas figure for this chain in this release";
/// A tree commit's form (plan B2c): the leaves under review acknowledged (the path-less delta §6.2, F-3: a commit over them
/// is refused without it).
pub const ACK: &str = "acknowledge the leaves under review";
/// A session's create form: its members (UAs, comma separated), its name and topic (sealed in `sealedInfo`).
pub const MEMBERS: &str = "members";
pub const NAME: &str = "name";
pub const TOPIC: &str = "topic";
/// Notes.
pub const ACCEPTED: &str = "accepted on this device: Enter opens it";
pub const SPEND_KEPT: &str = "the answer is kept on this device";
/// The open session's question on the gas of a message (none given, or its store failed when a creation was signed).
pub const ASKS_SPEND: &str =
    "its messages go to a chain and are refused until you agree to pay their gas: o, then answer on the gas";
pub const DECLINED: &str = "declined on this device: nothing written";
pub const NO_PREVIEW: &str =
    "preview it first (o, then preview): the acceptance confirms the stores it showed";

/// A PqChat session of the row's UA, as found from contract state (`pqchat-core` recovery): pending ones are previewed
/// before the Matrix invites, accepted ones listed apart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub session: String,
    /// its creator, once a preview read it (empty before)
    pub from: String,
    pub chain: String,
    pub home: String,
    pub accepted: bool,
    /// a tree session (`groupMode` 1, plan B2c): its own actions, never a `groupMode` 0 one
    pub tree: bool,
}

/// What a pending session's preview showed (`pqchat-core`'s `Preview`): its latest epoch opened on this device; the name
/// and topic from its `sealedInfo` (untrusted text); the chain stores a message writes (each costs gas); a Matrix room listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub creator: String,
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub name: String,
    pub topic: String,
    pub chain_stores: usize,
    pub matrix: bool,
    /// a tree session's state as this device replays it (plan B2c)
    pub tree: Option<Tree>,
}

/// A tree session as this device replays it from contract state (plan B2c; `pqchat-core`'s `TreeState`): its head epoch,
/// whether the device follows it, the compromise warnings (F-1) and the leaves under review.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    pub head: u64,
    pub followed: bool,
    /// the epoch at which this device's range ended before the head (a removed member's): its messages stay readable, nothing
    /// is written
    pub ended: Option<u64>,
    pub closed: bool,
    pub unconfirmed: bool,
    pub pin_replaced: bool,
    /// completed commits under this device's own `(ua, keyId)` that its seed does not reproduce (R10)
    pub warnings: Vec<Warn>,
    /// epochs whose author did not hold the epoch (C45)
    pub suspects: Vec<Warn>,
    /// the still-live leaves a warning or a suspect names (F-3)
    pub review: Vec<u32>,
}

/// What one warned commit changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Warn {
    pub epoch: u64,
    pub adds: usize,
    pub removes: usize,
    pub admins_changed: bool,
    /// its added leaves still in the tree at the head
    pub leaves_left: Vec<u32>,
}

/// A message of an open session's timeline as drawn: its sender, time, and its text (`None`: a content kind the TUI does
/// not show; `edited`: the sender's edit shown).
#[derive(Clone, PartialEq, Eq)]
pub struct Said {
    pub id: String,
    pub sender: String,
    pub ts: Option<u64>,
    pub text: Option<String>,
    pub edited: bool,
}

impl std::fmt::Debug for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Said")
    }
}

/// An open session as read: its messages, and whether it writes to a chain without the user's yes to the gas (asked then).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    pub said: Vec<Said>,
    pub asks_spend: bool,
}

/// A PqChat session open in the view: a pending one's preview, or an accepted one's timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pane {
    pub s: Session,
    pub preview: Option<R<Preview>>,
    pub messages: Option<R<Vec<Said>>>,
    pub asks_spend: bool,
    pub note: Option<&'static str>,
}

impl Pane {
    /// The epoch at which the session ended for this device (a removed member's).
    pub fn ended(&self) -> Option<u64> {
        self.preview.as_ref()?.as_ref().ok()?.tree.as_ref()?.ended
    }
}

/// A row of the chat list: a PqChat session or a Matrix room, never both (G1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    PqChat(Session),
    Matrix(RoomRow),
}

/// What the chat view's operations list offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChatOp {
    /// the entry on a UA row's operations list
    View,
    /// sign in to Matrix (homeserver, user, password)
    Login,
    /// the recovery key typed: this device's secret storage opened (cross-signing, key backup)
    Recover,
    // Matrix room actions
    Compose,
    AcceptInvite,
    // the device verification's actions (SAS)
    SasAccept,
    SasStart,
    SasMatch,
    SasMismatch,
    SasCancel,
    // PqChat session actions (plan B2)
    SessionPreview,
    SessionAccept,
    SessionDecline,
    /// the gas of a message answered again, while the open session asks for it
    SessionSpend,
    /// a message in the open session (its chain stores paid by the payer)
    SessionCompose,
    /// a new session of `groupMode` 0 at the chain's newest PqChat instance (reviewed, signed on the confirm)
    SessionCreate,
    /// a plain rekey of the open session: a fresh epoch key, the same members, admins and info (reviewed, signed on the
    /// confirm; the payer's `rekey` with the wraps that fit)
    SessionRekey,
    /// an admin's removal of members (UAs) from the session (reviewed, signed on the confirm)
    SessionRemove,
    /// the account's leave of the session (reviewed, signed on the confirm)
    SessionLeave,
    /// the next `addWraps` of a creation or rekey this process confirmed, once its earlier writes landed (reviewed as the
    /// payer's call, sent on the confirm)
    SessionWraps,
    // plan B2c: tree sessions (`groupMode` 1), every commit with its path
    /// a new tree session at the chain's newest PqChat instance, created small in one transaction
    TreeCreate,
    /// a commit adding members (UAs) to the tree
    TreeAdd,
    /// a commit removing members (UAs) from the tree
    TreeRemove,
    /// a commit refreshing this device's own path (the key refresh)
    TreeRefresh,
    /// the account's `treeLeave` (an admin's next commit drops its leaf)
    TreeLeave,
    /// the next transaction of the commit this process signed
    TreeNext,
}

impl ChatOp {
    pub fn title(self) -> &'static str {
        match self {
            ChatOp::View => "Chat: Matrix rooms and PqChat sessions (UNAUDITED)",
            ChatOp::Login => "Sign in to Matrix",
            ChatOp::Recover => "Enter the Matrix recovery key",
            ChatOp::Compose => "Write a message to this Matrix room",
            ChatOp::AcceptInvite => "Accept this Matrix invite",
            ChatOp::SasAccept => "Verification: accept the request",
            ChatOp::SasStart => "Verification: compare emoji",
            ChatOp::SasMatch => "Verification: the emoji match",
            ChatOp::SasMismatch => "Verification: the emoji do not match",
            ChatOp::SasCancel => "Verification: cancel",
            ChatOp::SessionPreview => "PqChat: preview this pending session",
            ChatOp::SessionAccept => "PqChat: accept this session",
            ChatOp::SessionDecline => "PqChat: decline this session",
            ChatOp::SessionSpend => "PqChat: answer on the gas of this session's messages",
            ChatOp::SessionCompose => "PqChat: write a message to this session",
            ChatOp::SessionCreate => "PqChat: create a session (groupMode 0)",
            ChatOp::SessionRekey => "PqChat: rekey this session (a fresh key, the same members)",
            ChatOp::SessionRemove => "PqChat: remove members from this session (admin)",
            ChatOp::SessionLeave => "PqChat: leave this session",
            ChatOp::SessionWraps => "PqChat: send the wraps left of this session's new epoch",
            ChatOp::TreeCreate => "PqChat: create a tree session (groupMode 1, TreeKEM)",
            ChatOp::TreeAdd => "PqChat tree: add members (a commit with its path)",
            ChatOp::TreeRemove => "PqChat tree: remove members (a commit with its path)",
            ChatOp::TreeRefresh => "PqChat tree: refresh this device's key (a commit of its path)",
            ChatOp::TreeLeave => "PqChat tree: leave this session",
            ChatOp::TreeNext => "PqChat tree: send the next transaction of the commit",
        }
    }

    /// A PqChat session's action (never offered on a Matrix room). A session's creation is no session's action: it is
    /// offered beside the rows, whichever is selected, as the recovery key is.
    pub fn pqchat(self) -> bool {
        matches!(
            self,
            ChatOp::SessionPreview
                | ChatOp::SessionAccept
                | ChatOp::SessionDecline
                | ChatOp::SessionSpend
                | ChatOp::SessionCompose
                | ChatOp::SessionRekey
                | ChatOp::SessionRemove
                | ChatOp::SessionLeave
                | ChatOp::SessionWraps
                | ChatOp::TreeAdd
                | ChatOp::TreeRemove
                | ChatOp::TreeRefresh
                | ChatOp::TreeLeave
                | ChatOp::TreeNext
        )
    }

    /// A Matrix room's action (never offered on a PqChat session).
    pub fn matrix_room(self) -> bool {
        matches!(self, ChatOp::Compose | ChatOp::AcceptInvite)
    }

    /// The form's fields: (name, secret).
    pub fn fields(self) -> Vec<(&'static str, bool)> {
        match self {
            ChatOp::Login => vec![(HOMESERVER, false), (USER, false), (PASSWORD, true)],
            ChatOp::Recover => vec![(RECOVERY_KEY, true)],
            ChatOp::Compose => vec![(MESSAGE, false)],
            ChatOp::SessionAccept | ChatOp::SessionSpend => vec![(CHAIN_SPEND, false)],
            ChatOp::SessionCompose => vec![(MESSAGE, false), (crate::vm::send::PAYER, false)],
            ChatOp::SessionCreate | ChatOp::TreeCreate => vec![
                (MEMBERS, false),
                (NAME, false),
                (TOPIC, false),
                (CHAIN_SPEND, false),
                (crate::vm::send::PAYER, false),
            ],
            ChatOp::SessionRemove => vec![(MEMBERS, false), (crate::vm::send::PAYER, false)],
            ChatOp::TreeAdd | ChatOp::TreeRemove => vec![
                (MEMBERS, false),
                (ACK, false),
                (crate::vm::send::PAYER, false),
            ],
            ChatOp::TreeRefresh => vec![(ACK, false), (crate::vm::send::PAYER, false)],
            ChatOp::TreeLeave | ChatOp::TreeNext => vec![(crate::vm::send::PAYER, false)],
            ChatOp::SessionRekey | ChatOp::SessionLeave | ChatOp::SessionWraps => {
                vec![(crate::vm::send::PAYER, false)]
            }
            _ => vec![],
        }
    }
}

/// An accepted session's actions (a pending one is previewed, accepted or declined first).
pub const ACCEPTED_OPS: [ChatOp; 5] = [
    ChatOp::SessionCompose,
    ChatOp::SessionRekey,
    ChatOp::SessionRemove,
    ChatOp::SessionLeave,
    ChatOp::SessionWraps,
];

/// An accepted tree session's actions (plan B2c): never a `groupMode` 0 one.
pub const TREE_OPS: [ChatOp; 6] = [
    ChatOp::SessionCompose,
    ChatOp::TreeAdd,
    ChatOp::TreeRemove,
    ChatOp::TreeRefresh,
    ChatOp::TreeLeave,
    ChatOp::TreeNext,
];

/// An accepted session's actions by its mode.
fn accepted_ops(s: &Session) -> Vec<ChatOp> {
    if s.tree {
        TREE_OPS.to_vec()
    } else {
        ACCEPTED_OPS.to_vec()
    }
}

/// The actions a row offers by its kind (G1: the kinds never mix).
pub fn offers(row: &Row) -> Vec<ChatOp> {
    match row {
        Row::Matrix(r) if r.invited => vec![ChatOp::AcceptInvite],
        Row::Matrix(_) => vec![ChatOp::Compose],
        Row::PqChat(s) if s.accepted => accepted_ops(s),
        Row::PqChat(_) => vec![
            ChatOp::SessionPreview,
            ChatOp::SessionAccept,
            ChatOp::SessionDecline,
        ],
    }
}

/// The Matrix client's state as the view knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Client {
    /// the Matrix profile's stored session asked for
    Opening,
    /// no stored session (or it failed by this code): the login is offered
    SignedOut(Option<&'static str>),
    /// open: the Matrix user, the PqChat rooms `pqchat-core` was told of
    Open { user: String, bound: usize },
}

/// A room's timeline as read: its items (newest last), the token of the page before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    pub room: String,
    pub name: String,
    pub items: Vec<TimelineItem>,
    pub before: Option<String>,
    pub note: Option<&'static str>,
}

/// A verification's step and its emoji (`(symbol, name)`, once both sides hold them), as the crate reports them.
pub type SasRead = (Step, Option<Vec<(String, String)>>);

/// A device verification (SAS) in progress: the flow, the other device, its step, the emoji once both sides hold them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sas {
    pub flow: Flow,
    pub device: String,
    pub step: Step,
    pub emoji: Option<Vec<(String, String)>>,
}

impl Sas {
    /// The actions its step offers.
    pub fn ops(&self) -> Vec<ChatOp> {
        match self.step {
            Step::Requested => vec![ChatOp::SasAccept, ChatOp::SasCancel],
            Step::Ready => vec![ChatOp::SasStart, ChatOp::SasCancel],
            Step::SasStarted => vec![ChatOp::SasAccept, ChatOp::SasCancel],
            Step::SasEmoji => vec![ChatOp::SasMatch, ChatOp::SasMismatch, ChatOp::SasCancel],
            Step::Confirmed => vec![ChatOp::SasCancel],
            _ => vec![],
        }
    }
}

/// The chat view of a UA row.
#[derive(Clone, PartialEq, Eq)]
pub struct Chat {
    pub account: String,
    pub seed: String,
    pub key: KeyRef,
    /// the row's UA (its id text)
    pub ua: String,
    pub client: Client,
    /// pending PqChat sessions (B2) and Matrix rooms, as last read
    pub rows: Option<R<Vec<Row>>>,
    pub sel: usize,
    pub room: Option<Room>,
    /// a PqChat session open (B2): its preview or its timeline
    pub pane: Option<Pane>,
    pub sas: Option<Sas>,
    pub note: Option<&'static str>,
    pub top: usize,
}

impl std::fmt::Debug for Chat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Chat(room open {})", self.room.is_some())
    }
}

impl Chat {
    pub fn new(account: &str, seed: &str, key: KeyRef, ua: &str) -> Chat {
        Chat {
            account: account.into(),
            seed: seed.into(),
            key,
            ua: ua.into(),
            client: Client::Opening,
            rows: None,
            sel: 0,
            room: None,
            pane: None,
            sas: None,
            note: None,
            top: 0,
        }
    }

    /// The rows in order: pending PqChat sessions first (previewed before any Matrix invite), then the Matrix invites, then
    /// the accepted PqChat sessions, then the Matrix rooms.
    pub fn set_rows(&mut self, sessions: Vec<Session>, rooms: Vec<RoomRow>) {
        let (invites, joined): (Vec<RoomRow>, Vec<RoomRow>) =
            rooms.into_iter().partition(|r| r.invited);
        let (accepted, pending): (Vec<Session>, Vec<Session>) =
            sessions.into_iter().partition(|s| s.accepted);
        let rows: Vec<Row> = pending
            .into_iter()
            .map(Row::PqChat)
            .chain(invites.into_iter().map(Row::Matrix))
            .chain(accepted.into_iter().map(Row::PqChat))
            .chain(joined.into_iter().map(Row::Matrix))
            .collect();
        self.sel = self.sel.min(rows.len().saturating_sub(1));
        self.rows = Some(Ok(rows));
    }

    pub fn row(&self) -> Option<&Row> {
        self.rows.as_ref()?.as_ref().ok()?.get(self.sel)
    }

    pub fn move_by(&mut self, by: isize) {
        let n = match &self.rows {
            Some(Ok(r)) => r.len(),
            _ => 0,
        };
        self.sel = self.sel.saturating_add_signed(by).min(n.saturating_sub(1));
    }

    /// A page of `room`'s timeline read: older pages go before what is held; the newest `ITEMS_MAX` kept.
    pub fn page(&mut self, room: &str, mut items: Vec<TimelineItem>, before: Option<String>) {
        let Some(r) = self.room.as_mut().filter(|r| r.room == room) else {
            return;
        };
        items.append(&mut r.items);
        let cut = items.len().saturating_sub(ITEMS_MAX);
        r.items = items.split_off(cut);
        r.before = before;
    }

    /// A live item of `room` from the sync (appended once).
    pub fn live(&mut self, room: &str, item: TimelineItem) {
        if let Some(r) = self.room.as_mut().filter(|r| r.room == room) {
            if !r.items.iter().any(|i| i.event_id == item.event_id) {
                r.items.push(item);
                let cut = r.items.len().saturating_sub(ITEMS_MAX);
                r.items.drain(..cut);
            }
        }
    }

    /// The operations list here: the SAS's when one is up, else the selected row's (by kind) and the client's.
    pub fn ops(&self) -> Vec<ChatOp> {
        if let Some(s) = &self.sas {
            return s.ops();
        }
        match &self.client {
            Client::Open { .. } => {
                let mut v = match (&self.room, &self.pane, self.row()) {
                    (Some(_), _, _) => vec![ChatOp::Compose],
                    (None, Some(p), _) if p.s.accepted && p.ended().is_some() => vec![],
                    (None, Some(p), _) if p.s.accepted => {
                        let mut v = accepted_ops(&p.s);
                        v.extend(p.asks_spend.then_some(ChatOp::SessionSpend));
                        v
                    }
                    (None, Some(p), _) => offers(&Row::PqChat(p.s.clone())),
                    (None, None, Some(r)) => offers(r),
                    (None, None, None) => vec![],
                };
                v.extend([ChatOp::SessionCreate, ChatOp::TreeCreate, ChatOp::Recover]);
                v
            }
            Client::SignedOut(_) => vec![ChatOp::Login],
            Client::Opening => vec![],
        }
    }

    pub fn actions(&self) -> Vec<Action> {
        vec![
            Action::Up,
            Action::Down,
            Action::Open,
            Action::Operations,
            Action::Back,
        ]
    }
}
