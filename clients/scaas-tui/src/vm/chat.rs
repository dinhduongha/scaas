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

use super::target::Target;
use crate::input::Action;
pub use pqchat_core::stores::StoreAdded;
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
pub const SAS_BUSY: &str =
    "another verification request came and was not taken: finish or cancel this one, then ask again";
pub const PQ_EVENT: &str = "new events in a PqChat room: Enter in the session reads it again";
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
pub const STORES_CONFIRMED: &str =
    "confirmed on this device: these stores are read and written to from now on";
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

/// A list as last read: a read that fails keeps the list before it, with the time it is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held<T> {
    pub list: Option<Vec<T>>,
    /// when `list` was read (Unix seconds)
    pub at: u64,
    /// the last read's failure
    pub failed: Option<&'static str>,
}

impl<T> Default for Held<T> {
    fn default() -> Held<T> {
        Held {
            list: None,
            at: 0,
            failed: None,
        }
    }
}

impl<T> Held<T> {
    fn take(&mut self, r: R<Vec<T>>, at: u64) {
        self.failed = r.as_ref().err().copied();
        if let Ok(l) = r {
            (self.list, self.at) = (Some(l), at);
        }
    }
}

/// A store of an open session that waits for the user (CLI-PQC-0006 #store-confirmed), as `pqchat-core` names it: its kind and
/// its chain id or host (a member's text), the chain profile that serves it, who added it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub index: u32,
    pub kind: &'static str,
    pub place: String,
    pub chain: Option<String>,
    pub added: StoreAdded,
}

/// The stores that wait as one read gave them; `read` names that list to the Runner, so that a confirmation is of these.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Waits {
    pub read: u64,
    pub list: Vec<Waiting>,
}

/// The review of a session's waiting stores (CLI-TUI-0031): `changed` once the core refused an earlier list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoresReview {
    pub session: Session,
    pub waits: Waits,
    pub changed: bool,
}

/// An open session as read: its messages, and whether it writes to a chain without the user's yes to the gas (asked then).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    pub said: Vec<Said>,
    pub asks_spend: bool,
    /// what of its stores was not read, each in words: the messages above are then not all of them
    pub unread: Vec<String>,
    /// its stores the user has not confirmed: not used
    pub waits: Waits,
}

/// A PqChat session open in the view: a pending one's preview, or an accepted one's timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pane {
    pub s: Session,
    pub preview: Option<R<Preview>>,
    pub messages: Option<R<Vec<Said>>>,
    pub asks_spend: bool,
    pub unread: Vec<String>,
    pub waits: Waits,
    pub note: Option<&'static str>,
}

impl Pane {
    /// Whether its tree state holds a warning, drawn above the timeline.
    fn warned(&self) -> bool {
        let tree = self
            .preview
            .as_ref()
            .and_then(|r| r.as_ref().ok()?.tree.as_ref());
        tree.is_some_and(|t| {
            !t.warnings.is_empty()
                || !t.suspects.is_empty()
                || t.pin_replaced
                || !t.review.is_empty()
        })
    }

    pub fn new(s: Session) -> Pane {
        Pane {
            s,
            preview: None,
            messages: None,
            asks_spend: false,
            unread: vec![],
            waits: Waits::default(),
            note: None,
        }
    }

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

impl Row {
    /// The room's or the session's id (a room's never equals a session's: they are of two kinds).
    fn id(&self) -> (bool, &str) {
        match self {
            Row::PqChat(s) => (true, &s.session),
            Row::Matrix(m) => (false, &m.room_id),
        }
    }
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
    /// the PqChat sessions looked for again on the chain
    Sessions,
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
    /// the open session's stores that wait for the user, reviewed and confirmed on this device (nothing signed)
    SessionStores,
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
            ChatOp::Sessions => "PqChat: look for sessions again (reads the chain)",
            ChatOp::SasAccept => "Verification: accept the request",
            ChatOp::SasStart => "Verification: compare emoji",
            ChatOp::SasMatch => "Verification: the emoji match",
            ChatOp::SasMismatch => "Verification: the emoji do not match",
            ChatOp::SasCancel => "Verification: cancel",
            ChatOp::SessionPreview => "PqChat: preview this pending session",
            ChatOp::SessionAccept => "PqChat: accept this session",
            ChatOp::SessionDecline => "PqChat: decline this session",
            ChatOp::SessionSpend => "PqChat: answer on the gas of this session's messages",
            ChatOp::SessionStores => "PqChat: review this session's stores",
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
                | ChatOp::SessionStores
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
    /// Whether it still waits for an answer; an ended one keeps nothing from the list.
    pub fn live(&self) -> bool {
        !self.ops().is_empty()
    }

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
    /// the PqChat sessions (B2) and the Matrix rooms as last read, each on its own
    pub sessions: Held<Session>,
    pub rooms: Held<RoomRow>,
    /// both in one list ([`Chat::relist`]); `Err`: neither was ever read
    pub rows: Option<R<Vec<Row>>>,
    pub sel: usize,
    pub room: Option<Room>,
    /// a PqChat session open (B2): its preview or its timeline
    pub pane: Option<Pane>,
    pub sas: Option<Sas>,
    pub note: Option<&'static str>,
    pub top: usize,
    /// whether the open room, session or verification stays at its end as it grows; `None`: not moved since it opened
    pub end: Option<bool>,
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
            sessions: Held::default(),
            rooms: Held::default(),
            rows: None,
            sel: 0,
            room: None,
            pane: None,
            sas: None,
            note: None,
            top: 0,
            end: None,
        }
    }

    pub fn take_sessions(&mut self, r: R<Vec<Session>>, at: u64) {
        self.sessions.take(r, at);
        self.relist();
    }

    pub fn take_rooms(&mut self, r: R<Vec<RoomRow>>, at: u64) {
        self.rooms.take(r, at);
        self.relist();
    }

    /// Whether Up, Down and the page keys move the text (a room, a session or a verification is up), not the selection.
    pub fn scrolls(&self) -> bool {
        self.room.is_some() || self.pane.is_some() || self.sas.as_ref().is_some_and(Sas::live)
    }

    /// Whether the text is shown from its end: a timeline with nothing above it that asks to be read first (a verification, a
    /// tree's compromise warning), or where the user left it.
    pub fn at_end(&self) -> bool {
        self.end.unwrap_or_else(|| {
            !self.sas.as_ref().is_some_and(Sas::live)
                && match (&self.room, &self.pane) {
                    (Some(_), _) => true,
                    (_, Some(p)) => p.s.accepted && !p.warned(),
                    _ => false,
                }
        })
    }

    /// The view's text put back to where it opens.
    pub fn reopen(&mut self) {
        (self.top, self.end) = (0, None);
    }

    /// The text moved by `by` lines from `at`, the lines `len` long the last frame drew.
    pub fn scroll(&mut self, by: isize, at: std::ops::Range<usize>, len: usize) {
        self.top = at.start.saturating_add_signed(by);
        self.end = Some(self.top + at.len() >= len);
    }

    /// The rows in order: pending PqChat sessions first (previewed before any Matrix invite), then the Matrix invites, then
    /// the accepted PqChat sessions, then the Matrix rooms.
    fn relist(&mut self) {
        if self.sessions.list.is_none() && self.rooms.list.is_none() {
            self.rows = self.sessions.failed.or(self.rooms.failed).map(Err);
            return;
        }
        let sessions = self.sessions.list.clone().unwrap_or_default();
        let rooms = self.rooms.list.clone().unwrap_or_default();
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
        // the selection stays on the same room or session: another user's invite moves every row below it
        self.sel = self
            .row()
            .and_then(|was| rows.iter().position(|r| r.id() == was.id()))
            .unwrap_or(self.sel)
            .min(rows.len().saturating_sub(1));
        self.rows = Some(Ok(rows));
    }

    fn listed(&self) -> &[Row] {
        match &self.rows {
            Some(Ok(r)) => r,
            _ => &[],
        }
    }

    /// Whether the Matrix room `id` is open or listed.
    pub fn holds_room(&self, id: &str) -> bool {
        self.room.as_ref().is_some_and(|r| r.room == id)
            || self
                .listed()
                .iter()
                .any(|r| matches!(r, Row::Matrix(m) if m.room_id == id))
    }

    /// The PqChat session `id` as it is open or listed now.
    pub fn session(&self, id: &str) -> Option<&Session> {
        let open = self.pane.as_ref().map(|p| &p.s);
        let rows = self.listed().iter().filter_map(|r| match r {
            Row::PqChat(s) => Some(s),
            Row::Matrix(_) => None,
        });
        open.into_iter().chain(rows).find(|s| s.session == id)
    }

    /// What the operations list acts on: the verification up, the open room or session, else the selected row.
    pub fn target(&self) -> Target {
        let room = |id: &str, name: &str| Target::Room {
            id: id.into(),
            name: name.into(),
        };
        let sas = self.sas.as_ref().filter(|s| s.live());
        match (sas, &self.room, &self.pane, self.row()) {
            (Some(s), ..) => Target::Verification(s.flow.clone()),
            (_, Some(r), ..) => room(&r.room, &r.name),
            (_, _, Some(p), _) => Target::Session(p.s.session.clone()),
            (.., Some(Row::PqChat(s))) => Target::Session(s.session.clone()),
            (.., Some(Row::Matrix(m))) => room(&m.room_id, &m.name),
            _ => Target::Account,
        }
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

    /// The operations list here: the SAS's while one waits for an answer, else the selected row's (by kind) and the client's.
    pub fn ops(&self) -> Vec<ChatOp> {
        if let Some(s) = self.sas.as_ref().filter(|s| s.live()) {
            return s.ops();
        }
        match &self.client {
            Client::Open { .. } => {
                let mut v = match (&self.room, &self.pane, self.row()) {
                    (Some(_), _, _) => vec![ChatOp::Compose],
                    (None, Some(p), _) if p.s.accepted => {
                        let mut v = vec![];
                        if p.ended().is_none() {
                            v = accepted_ops(&p.s);
                            v.extend(p.asks_spend.then_some(ChatOp::SessionSpend));
                        }
                        // an ended session's messages may lie in a store that waits
                        v.extend((!p.waits.list.is_empty()).then_some(ChatOp::SessionStores));
                        v
                    }
                    (None, Some(p), _) => offers(&Row::PqChat(p.s.clone())),
                    (None, None, Some(r)) => offers(r),
                    (None, None, None) => vec![],
                };
                v.extend([
                    ChatOp::Sessions,
                    ChatOp::SessionCreate,
                    ChatOp::TreeCreate,
                    ChatOp::Recover,
                ]);
                v
            }
            Client::SignedOut(_) => vec![ChatOp::Login],
            Client::Opening => vec![],
        }
    }

    pub fn actions(&self) -> Vec<Action> {
        let mut v = vec![Action::Up, Action::Down];
        if self.scrolls() {
            v.extend([Action::PageUp, Action::PageDown]);
        }
        v.extend([Action::Open, Action::Operations, Action::Back]);
        v
    }
}
