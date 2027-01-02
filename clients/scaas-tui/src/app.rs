// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App (Elm style): input batches, SDK results and events, ticks and completed frames go in; commands come out; it
//! never calls the SDK. The state's actions ([`App::actions`]) are the one source of what keys do and of what the footer and
//! the help list. Secrets typed into its fields leave it only as `SecretBytes` in a command; its `Debug` and `Clone` carry no
//! typed value (`input::secret`). UNAUDITED.

use crate::config::Keymap;
use crate::idle::Idle;
use crate::input::secret::{join, Check, Sec, PHRASE, WORD};
use crate::input::{Action, Key, Keys, Mode};
use crate::ui::{self, layout, text::Inert, Drawn, Look};
use crate::vm::accounts::{Accounts, View};
use crate::vm::activity::{is_cancel, lane_of, same_id, Activity};
use crate::vm::backup::GATE_WORD;
use crate::vm::ops;
use crate::vm::registration::{End, Registration, State};
use crate::vm::review::{Note as Said, Review, Shown};
use crate::vm::seeds::{Dialog, Form, HiddenSet, Kind, Mark, Note, Seeds, IMPORT_WORDS};
use crate::vm::send::{self, Req};
use crate::vm::target::Target;
use crate::vm::user_profile::Open;
use crate::vm::{Held, NodeRefusal, Palette, Public, Screen};
use crossterm::event::{Event as Term, KeyEventKind};
use ratatui::layout::{Constraint, Layout};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use scaas_rpc::FailureKind;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, SubmitPath, SubmitQuote};
use scaas_sdk::vault::SeedInfo;
use scaas_sdk::wallet::{Balances, CancelNonce, OpItem, Pay, TokenInfo, Transfer};
use scaas_sdk::{Limits, OpState};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[cfg(feature = "pqchat")]
mod chat;
mod registration;
mod user_profile;
#[cfg(feature = "pqchat")]
pub use chat::MatrixLogin;
#[cfg(feature = "pqchat")]
mod topics;
#[cfg(feature = "pqvault")]
mod vault;

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// the user quit: lock all, restore, exit 0
    Quit,
    /// `Internal` from the SDK (CLI-TUI-0010): lock all, restore, exit non-zero
    Internal,
    /// the user profile locked (CLI-UPR-0016): the session goes on at the picker with a new App
    Switch,
}

/// What the App asks of the event loop and the [`crate::runner::Runner`]; named after the CLI's subcommands. `Debug` prints
/// the name only (no form value, no secret).
#[derive(Clone, PartialEq, Eq)]
pub enum Cmd {
    Exit(Exit),
    /// the event loop's user-profile calls (`crate::user_profile`): the visible ones, one opened, a hidden one opened, the open one
    /// protected (`seeds`: the migrated count shown)
    ProfileList,
    ProfileOpen {
        id: String,
        passphrase: Option<Sec>,
    },
    ProfileOpenHidden {
        name: Sec,
        passphrase: Sec,
    },
    ProfileProtect {
        passphrase: Sec,
        seeds: Option<u32>,
    },
    /// plan S9a, each after its review's confirm but the preview: a new one, a new hidden one (then open), the open one
    /// exported to a new file, an export opened in memory, its import with the settings `confirm` names
    ProfileCreate {
        name: String,
    },
    ProfileCreateHidden {
        name: Sec,
        passphrase: Sec,
    },
    ProfileExport {
        name: Sec,
        passphrase: Sec,
        file_passphrase: Sec,
        file: String,
    },
    ProfilePreview {
        file: String,
        passphrase: Sec,
    },
    ProfileImport {
        file: crate::vm::user_profile::Preview,
        confirm: Vec<u32>,
        passphrase: Sec,
        name: Option<Sec>,
    },
    /// the event loop: the user's answer about the Matrix data of the time before the user profile
    #[cfg(feature = "pqchat")]
    OldMatrix {
        remove: bool,
    },
    /// the event loop: the cells overwritten with spaces in two full frames, the cursor homed, the next frame drawn in full
    /// (CLI-TUI-0016: leaving a secret screen, a lock)
    Overwrite,
    /// the event loop: the scrollback purged (CSI 3 J), only after a reveal where the alternate screen was not confirmed, on
    /// the user's consent (CLI-TUI-0016)
    Purge,
    VaultSeeds,
    VaultLockAll,
    VaultLock {
        seed: String,
    },
    VaultUnlock {
        seed: String,
        passphrase: Sec,
    },
    VaultOpenHidden {
        seed: String,
        passphrase: Sec,
        bip39: Sec,
    },
    VaultGenerate {
        label: String,
        passphrase: Sec,
    },
    VaultImportWords {
        label: String,
        words: Sec,
        passphrase: Sec,
    },
    /// the import form's word field `field`: on the list or not
    VaultWordInList {
        field: usize,
        word: Sec,
    },
    VaultConfirmBackup {
        seed: String,
    },
    VaultRemove {
        seed: String,
        unbacked: bool,
    },
    BackupReveal {
        seed: String,
    },
    BackupChallenge {
        seed: String,
    },
    BackupVerify {
        seed: String,
        answers: Sec,
    },
    AccountAccounts {
        seed: String,
    },
    AccountMarks {
        seed: String,
        chain: String,
    },
    WalletTokens {
        chain: String,
        with_index: bool,
    },
    WalletBalances {
        id: String,
        chain: String,
    },
    /// the seed's imported keys (owner 2026-11-30: the payer picker's imports; no secret)
    WalletImported {
        seed: String,
    },
    /// plan T5: the request as the form read it, for `seed`'s form
    WalletPrepareTransfer {
        serial: u64,
        seed: String,
        req: Box<Transfer>,
    },
    WalletPreparePay {
        serial: u64,
        seed: String,
        req: Box<Pay>,
    },
    /// the quote of the prepared value `id` on `path`; `serial`: the review's, so a late answer for another path is dropped
    OpQuote {
        id: String,
        path: SubmitPath,
        serial: u64,
    },
    /// the reviewed registration `id` signed, exactly as reviewed (`account prepare-register`); nothing sent
    RegisterSign {
        id: String,
    },
    /// the prepared value `id` with the quote shown, as shown (nothing rebuilt)
    OpSubmit {
        id: String,
        quote: Box<SubmitQuote>,
    },
    WalletPrepareCancelNonce {
        serial: u64,
        seed: String,
        req: Box<CancelNonce>,
    },
    /// plan T7: an account operation's prepare (`wallet prepare-burn`, `account prepare-register`, ...: [`Req::cli`])
    /// `serial` (here and in every command answered by `Msg::Prepared`): the App's number of the request, echoed in
    /// [`Msg::Asked`], so an answer that outlived its form (a lock) is dropped
    Prepare {
        serial: u64,
        seed: String,
        req: Box<Req>,
    },
    /// at start: every row still `signed` sent, the same bytes (the rows it sends listed first)
    OpResume,
    /// the state of `op` now (a read: nothing is sent)
    OpState {
        op: String,
    },
    /// the operations of `account` on `chain` (`wallet history`'s first page: its `ops`)
    WalletHistory {
        account: String,
        chain: String,
    },
    /// the same signed bytes of `op` again on the quote shown (the user's confirm only, CLI-TUI-0003)
    OpResend {
        op: String,
        quote: Box<SubmitQuote>,
    },
    /// the event loop: one public value onto the clipboard by OSC 52 (CLI-TUI-0014; only when it is turned on)
    Copy(Public),
    /// plan T9: a venue read through the gateway list (`dex markets`, `ticker`, `depth`, `trades` of `market`, `orders` of
    /// `maker`)
    #[cfg(feature = "dex")]
    DexRead {
        chain: String,
        read: crate::vm::dex::Read,
        market: Option<i64>,
        maker: Option<String>,
    },
    /// the trade order `id` as reviewed, signed and placed (the user's confirm only)
    #[cfg(feature = "dex")]
    DexPlace {
        id: String,
    },
    /// plan T10: the CREATE3 preview of the creation under review `id` (pure: nothing read or signed)
    #[cfg(feature = "admin")]
    AdminCreate3 {
        id: String,
        factory: String,
        creator: String,
        class: u16,
        kind: u16,
        salt: String,
    },
    /// plan T14 part A: the PqVault instance of `chain` (`tui.toml`'s, else the factory catalogue's class 4)
    #[cfg(feature = "pqvault")]
    VaultInstance {
        chain: String,
        cfg: crate::vm::vault::VaultChain,
    },
    /// the vaults of the main UA `account` at the instance (pqvault-core's `recover`: P1 first)
    #[cfg(feature = "pqvault")]
    VaultList {
        account: KeyRef,
        at: crate::vm::vault::At,
    },
    /// the registry's kind of each UA the listed vaults name (creator, admins, members: public chain data), read on the chain
    /// chain profile's registry line (`account ua-line`)
    #[cfg(feature = "pqvault")]
    VaultKinds {
        chain: String,
        uas: Vec<String>,
    },
    /// a listed vault unlocked with the passphrase typed (`None`: it has none), its items opened
    #[cfg(feature = "pqvault")]
    VaultOpen {
        vault: pqvault_core::B32,
        pass: Option<Sec>,
    },
    /// a vault write built (pqvault-core's unsigned record, the SDK's quote of its call), its review next: `Msg::Prepared`
    #[cfg(feature = "pqvault")]
    VaultWrite {
        serial: u64,
        seed: String,
        req: Box<crate::vault::VaultReq>,
        payer: KeyRef,
    },
    /// the user's confirm of a vault write's review `id`: signed by `pqvault-core` (`PqVault::confirm`), sent only when the
    /// fresh quote is within the reviewed one (`Msg::Submitted`), else a second review (`Msg::VaultAgain`, CLI-PQV-0018)
    #[cfg(feature = "pqvault")]
    VaultConfirm {
        id: String,
    },
    /// every vault locked (a seed's lock; the exit and `SIGTSTP` lock them in `Runner::lock_all`)
    #[cfg(feature = "pqvault")]
    VaultsLock,
    /// plan T14 part C: a public topics read at the instance (`read`'s name: `pqchat instances`, `pqchat topic-page`...)
    #[cfg(feature = "pqchat")]
    TopicRead {
        at: pqchat_core::topics::At,
        read: crate::vm::topics::Read,
    },
    /// a topic record of the UA `key` (`ua`) built for its review on `path` (pqchat-core's `Prepared`, nothing signed): relayed
    /// by default, the payer's own transaction when the user chose it on the review (`p`); its review next: `Msg::Prepared`
    #[cfg(feature = "pqchat")]
    TopicWrite {
        serial: u64,
        seed: String,
        at: pqchat_core::topics::At,
        key: KeyRef,
        ua: String,
        req: Box<crate::topics::TopicReq>,
        path: pqchat_core::confirm::Path,
    },
    /// the user's confirm of a topic write's review `id` (CLI-PQC-0021): signed by `pqchat-core` (`PqChat::confirm`), then
    /// relayed (`Msg::TopicRelayed`), or the payer's call sent within the reviewed quote (`Msg::Submitted`), else a second
    /// review (`Msg::TopicAgain`)
    #[cfg(feature = "pqchat")]
    TopicConfirm {
        id: String,
    },
    /// plan T14 part B1: the process's Matrix client opened for the UA row `account` (`ua`) of `seed`: its stored session,
    /// else (`login` given) a password login; then `pqchat-core` attached and told of its bound rooms (`Msg::MatrixOpened`)
    #[cfg(feature = "pqchat")]
    MatrixOpen {
        seed: String,
        ua: String,
        login: Option<Box<MatrixLogin>>,
    },
    /// the Matrix rooms (`RoomFilter::Matrix`), from the client's own state
    #[cfg(feature = "pqchat")]
    MatrixRooms,
    /// the PqChat sessions of the UA `ua` (`key`) found from contract state: many chain reads, never by a room's event
    #[cfg(feature = "pqchat")]
    ChatSessions {
        key: KeyRef,
        ua: String,
    },
    /// a page of a Matrix room's timeline (`before`: the page before that token)
    #[cfg(feature = "pqchat")]
    MatrixMessages {
        room: String,
        before: Option<String>,
    },
    /// the read position at `event` (a private receipt unless the user turned public ones on)
    #[cfg(feature = "pqchat")]
    MatrixMarkRead {
        room: String,
        event: String,
    },
    /// a text sent in a Matrix room (`Debug`: the name only)
    #[cfg(feature = "pqchat")]
    MatrixSend {
        room: String,
        text: String,
    },
    #[cfg(feature = "pqchat")]
    MatrixAccept {
        room: String,
    },
    /// the recovery key typed: the device's secret storage opened
    #[cfg(feature = "pqchat")]
    MatrixRecover {
        key: Sec,
    },
    /// a verification step (`op` one of the SAS actions; `View` reads the step and the emoji only)
    #[cfg(feature = "pqchat")]
    MatrixSas {
        flow: scaas_matrix::Flow,
        op: crate::vm::chat::ChatOp,
    },
    /// the Matrix client closed (`pqchat-core` detached first)
    #[cfg(feature = "pqchat")]
    MatrixClose,
    /// plan B2: a pending PqChat session's preview for the UA `ua` (`key`)
    #[cfg(feature = "pqchat")]
    ChatPreview {
        s: crate::vm::chat::Session,
        key: KeyRef,
        ua: String,
    },
    /// a session accepted (with the chain-spend consent) or declined on this device: local, nothing written
    #[cfg(feature = "pqchat")]
    ChatConsent {
        s: crate::vm::chat::Session,
        accept: bool,
        chain_spend: bool,
    },
    /// an accepted session opened and its timeline read
    #[cfg(feature = "pqchat")]
    ChatOpen {
        s: crate::vm::chat::Session,
        key: KeyRef,
        ua: String,
    },
    /// the stores the read `read` of the session named, confirmed on this device: local, nothing signed or sent
    #[cfg(feature = "pqchat")]
    ChatStores {
        s: crate::vm::chat::Session,
        read: u64,
    },
    /// a text sent to the session's stores, its chain stores paid by `payer` (`Debug`: the name only)
    #[cfg(feature = "pqchat")]
    ChatSend {
        s: crate::vm::chat::Session,
        key: KeyRef,
        ua: String,
        text: String,
        payer: KeyRef,
    },
    /// a session of `groupMode` 0, or (`tree`, plan B2c) a tree session, built for its review (`Msg::Prepared`; nothing
    /// signed)
    #[cfg(feature = "pqchat")]
    ChatCreate {
        serial: u64,
        seed: String,
        chain: String,
        key: KeyRef,
        ua: String,
        members: Vec<String>,
        name: String,
        topic: String,
        /// the creator's per-session consent to chain-store gas (pqchat-core §7: asked at creation or acceptance)
        chain_spend: bool,
        payer: KeyRef,
        /// the chain's (chain id, chain uid), as its chain profile pins them
        pair: (u64, String),
        tree: bool,
    },
    /// plan B2: a rekey, removal or leave of the session built for its review (`Msg::Prepared`; nothing signed), or the
    /// next `addWraps` of an epoch this process confirmed (`Msg::Prepared`: the payer's call)
    #[cfg(feature = "pqchat")]
    ChatExit {
        serial: u64,
        seed: String,
        s: crate::vm::chat::Session,
        key: KeyRef,
        ua: String,
        exit: crate::topics::Exit,
        payer: KeyRef,
    },
}

impl Cmd {
    /// The request number of a command that prepares a form's operation (or decrypts its balance).
    pub fn serial(&mut self) -> Option<&mut u64> {
        match self {
            Cmd::WalletPrepareTransfer { serial, .. }
            | Cmd::WalletPreparePay { serial, .. }
            | Cmd::WalletPrepareCancelNonce { serial, .. }
            | Cmd::Prepare { serial, .. } => Some(serial),
            #[cfg(feature = "pqvault")]
            Cmd::VaultWrite { serial, .. } => Some(serial),
            #[cfg(feature = "pqchat")]
            Cmd::TopicWrite { serial, .. }
            | Cmd::ChatCreate { serial, .. }
            | Cmd::ChatExit { serial, .. } => Some(serial),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Cmd::Exit(Exit::Switch) => "profile lock",
            Cmd::Exit(_) => "exit",
            Cmd::ProfileList => "profile list",
            Cmd::ProfileOpen { .. } => "profile open",
            Cmd::ProfileOpenHidden { .. } => "profile open-hidden",
            Cmd::ProfileProtect { .. } => "profile set-passphrase",
            Cmd::ProfileCreate { .. } => "profile create",
            Cmd::ProfileCreateHidden { .. } => "profile create-hidden",
            Cmd::ProfileExport { .. } => "profile export",
            Cmd::ProfilePreview { .. } => "profile import-preview",
            Cmd::ProfileImport { .. } => "profile import",
            #[cfg(feature = "pqchat")]
            Cmd::OldMatrix { remove: true } => "matrix remove-old",
            #[cfg(feature = "pqchat")]
            Cmd::OldMatrix { .. } => "matrix keep-old",
            Cmd::Overwrite => "overwrite",
            Cmd::Purge => "purge",
            Cmd::VaultSeeds => "vault seeds",
            Cmd::VaultLockAll => "vault lock-all",
            Cmd::VaultLock { .. } => "vault lock",
            Cmd::VaultUnlock { .. } => "vault unlock",
            Cmd::VaultOpenHidden { .. } => "vault open-hidden",
            Cmd::VaultGenerate { .. } => "vault generate",
            Cmd::VaultImportWords { .. } => "vault import-words",
            Cmd::VaultWordInList { .. } => "vault word-in-list",
            Cmd::VaultConfirmBackup { .. } => "vault confirm-backup",
            Cmd::VaultRemove { .. } => "vault remove",
            Cmd::BackupReveal { .. } => "backup reveal",
            Cmd::BackupChallenge { .. } => "backup challenge",
            Cmd::BackupVerify { .. } => "backup verify",
            Cmd::AccountAccounts { .. } => "account accounts",
            Cmd::AccountMarks { .. } => "account marks",
            Cmd::WalletTokens { .. } => "wallet tokens",
            Cmd::WalletBalances { .. } => "wallet balances",
            Cmd::WalletImported { .. } => "vault imported-keys",
            Cmd::WalletPrepareTransfer { .. } => "wallet prepare-transfer",
            Cmd::WalletPreparePay { .. } => "wallet prepare-pay",
            Cmd::OpQuote { .. } => "op quote",
            Cmd::RegisterSign { .. } => "account prepare-register",
            Cmd::OpSubmit { .. } => "op submit",
            Cmd::WalletPrepareCancelNonce { .. } => "wallet prepare-cancel-nonce",
            Cmd::Prepare { req, .. } => req.cli(),
            Cmd::OpResume => "op resume",
            Cmd::OpState { .. } => "op state",
            Cmd::WalletHistory { .. } => "wallet history",
            Cmd::OpResend { .. } => "op resend",
            Cmd::Copy(_) => "copy",
            #[cfg(feature = "dex")]
            Cmd::DexRead { read, .. } => read.cli(),
            #[cfg(feature = "dex")]
            Cmd::DexPlace { .. } => "dex place",
            #[cfg(feature = "admin")]
            Cmd::AdminCreate3 { .. } => "admin create3-address",
            #[cfg(feature = "pqvault")]
            Cmd::VaultInstance { .. } => "pqvault instance",
            #[cfg(feature = "pqvault")]
            Cmd::VaultList { .. } => "pqvault list",
            #[cfg(feature = "pqvault")]
            Cmd::VaultKinds { .. } => "account ua-line",
            #[cfg(feature = "pqvault")]
            Cmd::VaultOpen { .. } => "pqvault unlock",
            #[cfg(feature = "pqvault")]
            Cmd::VaultWrite { req, .. } => req.name(),
            #[cfg(feature = "pqvault")]
            Cmd::VaultConfirm { .. } => "pqvault confirm",
            #[cfg(feature = "pqvault")]
            Cmd::VaultsLock => "pqvault lock-all",
            #[cfg(feature = "pqchat")]
            Cmd::TopicRead { read, .. } => read.cli(),
            #[cfg(feature = "pqchat")]
            Cmd::TopicWrite { req, .. } => req.name(),
            #[cfg(feature = "pqchat")]
            Cmd::TopicConfirm { .. } => "pqchat confirm",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixOpen { login: None, .. } => "matrix open",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixOpen { .. } => "matrix login",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixRooms => "matrix rooms",
            #[cfg(feature = "pqchat")]
            Cmd::ChatSessions { .. } => "pqchat sessions",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixMessages { .. } => "matrix messages",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixMarkRead { .. } => "matrix mark-read",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixSend { .. } => "matrix send",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixAccept { .. } => "matrix accept",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixRecover { .. } => "matrix recover",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixSas { .. } => "matrix verify",
            #[cfg(feature = "pqchat")]
            Cmd::MatrixClose => "matrix close",
            #[cfg(feature = "pqchat")]
            Cmd::ChatPreview { .. } => "pqchat preview",
            #[cfg(feature = "pqchat")]
            Cmd::ChatConsent {
                s, accept: true, ..
            } if s.accepted => "pqchat chain-spend",
            #[cfg(feature = "pqchat")]
            Cmd::ChatConsent { accept: true, .. } => "pqchat accept",
            #[cfg(feature = "pqchat")]
            Cmd::ChatConsent { .. } => "pqchat decline",
            #[cfg(feature = "pqchat")]
            Cmd::ChatOpen { .. } => "pqchat open-session",
            #[cfg(feature = "pqchat")]
            Cmd::ChatStores { .. } => "pqchat confirm-stores",
            #[cfg(feature = "pqchat")]
            Cmd::ChatSend { .. } => "pqchat send",
            #[cfg(feature = "pqchat")]
            Cmd::ChatCreate { .. } => "pqchat prepare-create-session",
            #[cfg(feature = "pqchat")]
            Cmd::ChatExit { exit, .. } => exit.name(),
        }
    }

    /// Handled by the event loop, not the Runner: no `Msg` comes back.
    pub fn local(&self) -> bool {
        #[cfg(feature = "pqchat")]
        if matches!(self, Cmd::OldMatrix { .. }) {
            return true;
        }
        matches!(
            self,
            Cmd::Exit(_)
                | Cmd::Overwrite
                | Cmd::Purge
                | Cmd::Copy(_)
                | Cmd::ProfileList
                | Cmd::ProfileOpen { .. }
                | Cmd::ProfileOpenHidden { .. }
                | Cmd::ProfileProtect { .. }
                | Cmd::ProfileCreate { .. }
                | Cmd::ProfileCreateHidden { .. }
                | Cmd::ProfileExport { .. }
                | Cmd::ProfilePreview { .. }
                | Cmd::ProfileImport { .. }
        )
    }
}

impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

type R<T> = Result<T, &'static str>;

/// A result coming back to the App: an SDK error crosses as its `code()`. `Debug` prints the variant and a code only.
#[derive(Clone, PartialEq, Eq)]
pub enum Msg {
    Failed(&'static str),
    /// the answer to the request of that number ([`Cmd::serial`]); an earlier one's is dropped
    Asked(u64, Box<Msg>),
    /// the user profiles (`crate::user_profile`): the visible ones, one open, the open one protected
    UserProfiles(R<Vec<crate::vm::user_profile::Row>>),
    ProfileOpened(R<Box<crate::vm::user_profile::Open>>),
    ProfileProtected(R<Box<crate::vm::user_profile::Open>>),
    /// plan S9a: an export opened in memory, one made (the list with it), the open one exported
    ProfilePreviewed(R<crate::vm::user_profile::Preview>),
    ProfileMade(R<Vec<crate::vm::user_profile::Row>>),
    ProfileExported(R<()>),
    Seeds(R<Vec<SeedInfo>>),
    Generated(R<SeedInfo>),
    Imported(R<SeedInfo>),
    Unlocked(String, R<()>),
    /// a hidden set's session id
    Hidden(String, R<String>),
    Locked,
    Removed(R<()>),
    Confirmed(R<()>),
    WordInList(usize, bool),
    Revealed(String, R<Sec>),
    Challenge(String, R<Vec<u32>>),
    Verified(String, R<bool>),
    /// `account accounts` (`chain` none) or `account marks` (`chain` the chain profile) of `seed`
    Accounts {
        seed: String,
        chain: Option<String>,
        r: R<Vec<AccountInfo>>,
    },
    Tokens {
        chain: String,
        r: R<Vec<TokenInfo>>,
    },
    Balances {
        id: String,
        chain: String,
        r: R<Balances>,
    },
    /// the seed's imported keys (the payer picker's)
    ImportedKeys {
        seed: String,
        r: R<Vec<scaas_sdk::vault::ImportedRow>>,
    },
    /// a send or pay form's prepared value (what `Prepared` shows; the Runner keeps the object by its id)
    Prepared {
        seed: String,
        r: R<Shown>,
    },
    Quoted {
        id: String,
        serial: u64,
        r: R<SubmitQuote>,
    },
    /// a registration as `account review-register` gave it: every write unsigned, the value kept by its id
    Registration {
        seed: String,
        r: R<Box<Registration>>,
    },
    /// the reviewed registration `id` signed: its writes, each kept by its id, nothing sent
    RegisterSigned {
        id: String,
        r: R<Vec<Shown>>,
    },
    /// the registry write `id` is stored on chain already: no quote, no transaction
    RegistryStored {
        id: String,
        serial: u64,
    },
    /// `submit` of the prepared value `id` (its chain and entry for the activity row): the operation's id once its row is
    /// written; an `Err` means nothing was signed or sent (CLI-TUI-0009)
    Submitted {
        id: String,
        chain: String,
        entry: String,
        r: R<String>,
    },
    /// `op resume`: how many rows it sent
    Resumed(R<u32>),
    /// `op state` of `op`
    OpRead {
        op: String,
        r: R<OpState>,
    },
    /// `wallet history`'s operations of `account` on `chain`
    History {
        account: String,
        chain: String,
        r: R<Vec<OpItem>>,
    },
    /// `op resend` of `op`: an `Err` means nothing was sent
    Resent {
        op: String,
        r: R<()>,
    },
    /// a confidential balance read (plan T8): the decrypted amount and the final block it was read at, for the holder's form
    /// only; nothing the App does depends on it (CLI-TUI-0003)
    Decrypted {
        seed: String,
        r: R<(String, u64)>,
    },
    /// what an SDK error said beyond its code, sent by the Runner just before the result it belongs to (spec §7, §11): a
    /// node's own refusal (its HTTP status, `code`, empty when it sent none, `detail`), and the endpoints of `chain`'s RPC
    /// list a read named as failed
    Seen {
        chain: Option<String>,
        node: Option<(u16, String, Option<String>)>,
        failed: Vec<(usize, FailureKind)>,
    },
    /// a venue read (plan T9): the gateway's JSON as text, drawn through the filters only
    #[cfg(feature = "dex")]
    DexRead {
        chain: String,
        read: crate::vm::dex::Read,
        market: Option<i64>,
        /// whose orders were asked
        maker: Option<String>,
        r: R<String>,
    },
    /// `dex place` of the order `id`: its hash; an `Err` after the signature may still have reached a gateway (the orders
    /// read says)
    #[cfg(feature = "dex")]
    Placed {
        id: String,
        r: R<String>,
    },
    /// the CREATE3 preview of the creation `id`: its salt word, proxy and instance
    #[cfg(feature = "admin")]
    Create3 {
        id: String,
        r: R<[String; 3]>,
    },
    /// plan T14 part A: the PqVault instance of `chain`
    #[cfg(feature = "pqvault")]
    VaultAt {
        chain: String,
        r: R<crate::vm::vault::At>,
    },
    /// the vaults of `account` (public chain data)
    #[cfg(feature = "pqvault")]
    VaultRows {
        account: KeyRef,
        r: R<Vec<crate::vm::vault::Row>>,
    },
    /// each UA's registry kind, or the code its read failed with (public chain data)
    #[cfg(feature = "pqvault")]
    VaultKinds {
        chain: String,
        r: Vec<(String, R<u16>)>,
    },
    /// a vault unlocked: its items (decrypted: `Debug` names none)
    #[cfg(feature = "pqvault")]
    VaultItems {
        vault: pqvault_core::B32,
        r: R<Vec<crate::vm::vault::Item>>,
    },
    /// a vault write's confirm `id` signed and not sent: the review it opens next (the fresh call's second review, CLI-PQV-0018;
    /// or a merge's edit, built for its own review), or the code the call was refused with (signed, nothing sent)
    #[cfg(feature = "pqvault")]
    VaultAgain {
        id: String,
        r: R<Shown>,
    },
    /// plan T14 part C: a public topics read's answer (public chain data; `Debug` names the variant only)
    #[cfg(feature = "pqchat")]
    TopicRead {
        at: pqchat_core::topics::At,
        read: crate::vm::topics::Read,
        r: R<crate::vm::topics::Answer>,
    },
    /// a topic write's confirm `id` relayed (signed): whether a gateway queued it, each refusal in the gateway's words
    #[cfg(feature = "pqchat")]
    TopicRelayed {
        id: String,
        r: scaas_sdk::app_core::AppRelay,
    },
    /// a topic write's confirm `id` signed and not sent: the fresh call's second review (CLI-PQC-0021), or the code its
    /// dispatch was refused with
    #[cfg(feature = "pqchat")]
    TopicAgain {
        id: String,
        r: R<Shown>,
    },
    /// plan T14 part B1: the Matrix client opened for `seed`'s row (its user, the bound PqChat rooms), or why not
    #[cfg(feature = "pqchat")]
    MatrixOpened {
        seed: String,
        ua: String,
        r: R<crate::matrix::Opened>,
    },
    /// the Matrix rooms, read at `at` (Unix seconds)
    #[cfg(feature = "pqchat")]
    MatrixRooms {
        r: R<Vec<scaas_matrix::RoomRow>>,
        at: u64,
    },
    /// `ua`'s PqChat sessions (a declined one left out), read at `at`
    #[cfg(feature = "pqchat")]
    ChatSessions {
        ua: String,
        r: R<Vec<crate::vm::chat::Session>>,
        at: u64,
    },
    /// a page of a room's timeline (bodies: `Debug` names the variant only), and the token of the page before
    #[cfg(feature = "pqchat")]
    MatrixPage {
        room: String,
        r: R<(Vec<scaas_matrix::TimelineItem>, Option<String>)>,
    },
    /// a send, an invite accepted, a read position, the recovery key: done or its code
    #[cfg(feature = "pqchat")]
    MatrixDone {
        op: crate::vm::chat::ChatOp,
        r: R<()>,
    },
    /// a verification's step and its emoji (once both sides hold them)
    #[cfg(feature = "pqchat")]
    MatrixSas {
        flow: scaas_matrix::Flow,
        r: R<crate::vm::chat::SasRead>,
    },
    /// what the client's sync reported (a body inside: `Debug` names the variant only)
    #[cfg(feature = "pqchat")]
    MatrixUpdate(Box<scaas_matrix::Update>),
    #[cfg(feature = "pqchat")]
    MatrixClosed,
    /// plan B2: a pending session's preview
    #[cfg(feature = "pqchat")]
    ChatPreview {
        session: String,
        r: R<crate::vm::chat::Preview>,
    },
    /// an accepted session opened: its timeline (bodies inside: `Debug` names the variant only)
    #[cfg(feature = "pqchat")]
    ChatTimeline {
        session: String,
        r: R<crate::vm::chat::Timeline>,
    },
    /// a session's waiting stores confirmed: whether its gas is to be asked now
    #[cfg(feature = "pqchat")]
    ChatStores {
        session: String,
        r: R<bool>,
    },
    /// a message's send: the stores that took it, the first refusal
    #[cfg(feature = "pqchat")]
    ChatSent {
        session: String,
        r: R<crate::topics::Sent2>,
    },
}

impl Msg {
    /// The SDK's code when the call failed.
    pub fn code(&self) -> Option<&'static str> {
        fn e<T>(r: &R<T>) -> Option<&'static str> {
            r.as_ref().err().copied()
        }
        match self {
            Msg::Failed(c) => Some(c),
            Msg::Asked(_, m) => m.code(),
            Msg::UserProfiles(r) => e(r),
            Msg::ProfileOpened(r) | Msg::ProfileProtected(r) => e(r),
            Msg::ProfilePreviewed(r) => e(r),
            Msg::ProfileMade(r) => e(r),
            Msg::ProfileExported(r) => e(r),
            Msg::Seeds(r) => e(r),
            Msg::Generated(r) | Msg::Imported(r) => e(r),
            Msg::Unlocked(_, r) | Msg::Removed(r) | Msg::Confirmed(r) => e(r),
            Msg::Hidden(_, r) => e(r),
            Msg::Revealed(_, r) => e(r),
            Msg::Challenge(_, r) => e(r),
            Msg::Verified(_, r) => e(r),
            Msg::Accounts { r, .. } => e(r),
            Msg::Tokens { r, .. } => e(r),
            Msg::Balances { r, .. } => e(r),
            Msg::ImportedKeys { r, .. } => e(r),
            Msg::Prepared { r, .. } => e(r),
            Msg::Quoted { r, .. } => e(r),
            Msg::Registration { r, .. } => e(r),
            Msg::RegisterSigned { r, .. } => e(r),
            Msg::RegistryStored { .. } => None,
            Msg::Submitted { r, .. } => e(r),
            Msg::Resumed(r) => e(r),
            Msg::OpRead { r, .. } => e(r),
            Msg::History { r, .. } => e(r),
            Msg::Resent { r, .. } => e(r),
            Msg::Decrypted { r, .. } => e(r),
            #[cfg(feature = "dex")]
            Msg::DexRead { r, .. } | Msg::Placed { r, .. } => e(r),
            #[cfg(feature = "admin")]
            Msg::Create3 { r, .. } => e(r),
            #[cfg(feature = "pqvault")]
            Msg::VaultAt { r, .. } => e(r),
            #[cfg(feature = "pqvault")]
            Msg::VaultRows { r, .. } => e(r),
            #[cfg(feature = "pqvault")]
            Msg::VaultKinds { .. } => None,
            #[cfg(feature = "pqvault")]
            Msg::VaultItems { r, .. } => e(r),
            #[cfg(feature = "pqvault")]
            Msg::VaultAgain { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::TopicRead { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::TopicAgain { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::TopicRelayed { .. } => None,
            #[cfg(feature = "pqchat")]
            Msg::MatrixOpened { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::MatrixRooms { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::ChatSessions { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::MatrixPage { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::MatrixDone { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::MatrixSas { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::MatrixUpdate(_) | Msg::MatrixClosed => None,
            #[cfg(feature = "pqchat")]
            Msg::ChatPreview { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::ChatTimeline { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::ChatStores { r, .. } => e(r),
            #[cfg(feature = "pqchat")]
            Msg::ChatSent { r, .. } => e(r),
            Msg::Locked | Msg::WordInList(..) | Msg::Seen { .. } => None,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Msg::Failed(_) => "Failed",
            Msg::Asked(_, m) => m.name(),
            Msg::UserProfiles(_) => "UserProfiles",
            Msg::ProfileOpened(_) => "ProfileOpened",
            Msg::ProfileProtected(_) => "ProfileProtected",
            Msg::ProfilePreviewed(_) => "ProfilePreviewed",
            Msg::ProfileMade(_) => "ProfileMade",
            Msg::ProfileExported(_) => "ProfileExported",
            Msg::Seeds(_) => "Seeds",
            Msg::Generated(_) => "Generated",
            Msg::Imported(_) => "Imported",
            Msg::Unlocked(..) => "Unlocked",
            Msg::Hidden(..) => "Hidden",
            Msg::Locked => "Locked",
            Msg::Removed(_) => "Removed",
            Msg::Confirmed(_) => "Confirmed",
            Msg::WordInList(..) => "WordInList",
            Msg::Revealed(..) => "Revealed",
            Msg::Challenge(..) => "Challenge",
            Msg::Verified(..) => "Verified",
            Msg::Accounts { .. } => "Accounts",
            Msg::Tokens { .. } => "Tokens",
            Msg::Balances { .. } => "Balances",
            Msg::ImportedKeys { .. } => "ImportedKeys",
            Msg::Prepared { .. } => "Prepared",
            Msg::Quoted { .. } => "Quoted",
            Msg::Registration { .. } => "Registration",
            Msg::RegisterSigned { .. } => "RegisterSigned",
            Msg::RegistryStored { .. } => "RegistryStored",
            Msg::Submitted { .. } => "Submitted",
            Msg::Resumed(_) => "Resumed",
            Msg::OpRead { .. } => "OpRead",
            Msg::History { .. } => "History",
            Msg::Resent { .. } => "Resent",
            Msg::Seen { .. } => "Seen",
            Msg::Decrypted { .. } => "Decrypted",
            #[cfg(feature = "dex")]
            Msg::DexRead { .. } => "DexRead",
            #[cfg(feature = "dex")]
            Msg::Placed { .. } => "Placed",
            #[cfg(feature = "admin")]
            Msg::Create3 { .. } => "Create3",
            #[cfg(feature = "pqvault")]
            Msg::VaultAt { .. } => "VaultAt",
            #[cfg(feature = "pqvault")]
            Msg::VaultRows { .. } => "VaultRows",
            #[cfg(feature = "pqvault")]
            Msg::VaultKinds { .. } => "VaultKinds",
            #[cfg(feature = "pqvault")]
            Msg::VaultItems { .. } => "VaultItems",
            #[cfg(feature = "pqvault")]
            Msg::VaultAgain { .. } => "VaultAgain",
            #[cfg(feature = "pqchat")]
            Msg::TopicRead { .. } => "TopicRead",
            #[cfg(feature = "pqchat")]
            Msg::TopicRelayed { .. } => "TopicRelayed",
            #[cfg(feature = "pqchat")]
            Msg::TopicAgain { .. } => "TopicAgain",
            #[cfg(feature = "pqchat")]
            Msg::MatrixOpened { .. } => "MatrixOpened",
            #[cfg(feature = "pqchat")]
            Msg::MatrixRooms { .. } => "MatrixRooms",
            #[cfg(feature = "pqchat")]
            Msg::ChatSessions { .. } => "ChatSessions",
            #[cfg(feature = "pqchat")]
            Msg::MatrixPage { .. } => "MatrixPage",
            #[cfg(feature = "pqchat")]
            Msg::MatrixDone { .. } => "MatrixDone",
            #[cfg(feature = "pqchat")]
            Msg::MatrixSas { .. } => "MatrixSas",
            #[cfg(feature = "pqchat")]
            Msg::MatrixUpdate(_) => "MatrixUpdate",
            #[cfg(feature = "pqchat")]
            Msg::MatrixClosed => "MatrixClosed",
            #[cfg(feature = "pqchat")]
            Msg::ChatPreview { .. } => "ChatPreview",
            #[cfg(feature = "pqchat")]
            Msg::ChatTimeline { .. } => "ChatTimeline",
            #[cfg(feature = "pqchat")]
            Msg::ChatStores { .. } => "ChatStores",
            #[cfg(feature = "pqchat")]
            Msg::ChatSent { .. } => "ChatSent",
        }
    }
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.code() {
            // the amount never reaches a log line or `Debug` output (spec §8, §13)
            None if matches!(self, Msg::Decrypted { .. }) => f.write_str("Decrypted(Ok)"),
            Some(c) => write!(f, "{}(Err({c}))", self.name()),
            None => f.write_str(self.name()),
        }
    }
}

/// The TUI's own notes on a form.
pub const DIFFER: &str = "the two passphrases differ: type them again";
pub const TYPE_REVEAL: &str = "type the word reveal to see the words";
pub const WRONG_WORD: &str = "a word is wrong: three words are asked again";
pub const FULL: &str = "the field is full";
/// A stored value a field does not hold ([`crate::input::secret::Field::kept`]).
pub const KEPT: &str =
    "a value is kept as it is stored: a field here cannot hold it whole, so it is not edited";
/// A paste into a one-line secret (a passphrase, a word, a password): one line break at its end is dropped, any other
/// control character refuses it, since the field never shows what it holds.
pub const CONTROL: &str =
    "nothing was pasted: the text has a line break or a control character inside";
/// The fields that hold text of several lines.
const LINES: [&str; 4] = ["notes", "body", "privateKey", "publicKey"];
pub const PASTE_WORDS: &str = "a paste into word 1 fills the fields: 12 to 24 words";
pub const EMPTY: &str = "every field is needed";
/// A new seed's words left behind before their check.
pub const WORDS_LEFT: &str =
    "the new seed's words are not shown again: without a copy you wrote down, make a new seed and \
do not use this one";
pub const LABEL_AGAIN: &str = "backup pending, its words never checked: type the label again";
pub const LABEL_WRONG: &str = "the label differs: type the seed's label to remove it";
pub const STALE: &str =
    "PreparedStale: nothing was signed; Enter prepares it again with these fields";

/// A busy lane's form, back from the refusal.
pub const BUSY_LANE: &str =
    "this lane or pay number has an operation in flight: wait for it, resend it or cancel it";
/// Resend needs the request the operation was prepared from (rows this process submitted).
pub const NO_RESEND: &str = "resend: this row was read from the SDK's state, which keeps its request private; wait or cancel";
/// A registration with nothing left to write (the SDK gives only what the registry misses).
pub const REGISTERED: &str =
    "nothing to register: the registry holds this key's registration already";
/// Cancel needs the operation's account, unlocked, among the listed accounts.
pub const NO_CANCEL: &str =
    "cancel: the operation's account is not listed here unlocked: unlock its seed, then again";

/// Quit and hang-up wait at most this long for every signed row to reach `sent`, said on screen (CLI-TUI-0009, spec §5.5).
pub const QUIT_WAIT: Duration = Duration::from_secs(30);
/// The rows in flight have their state read this often (`op state`: a read, never a send).
pub const FOLLOW: Duration = Duration::from_secs(15);

/// More key events than this in one batch are a paste (CLI-TUI-0008 (4)): no Enter submits and no `Ctrl-Y` confirms in it.
pub const BURST: usize = 8;

/// A page key moves the view only: what the last action came to stays said.
fn pages(a: Action) -> bool {
    matches!(a, Action::PageUp | Action::PageDown)
}

/// Why a field took nothing.
fn refusal(x: &crate::input::secret::Field) -> &'static str {
    if x.kept.is_some() {
        KEPT
    } else {
        FULL
    }
}

/// Whether the form writes only the fields that differ: one kept as it is stored is left out of its changes.
fn edits(k: Kind) -> bool {
    #[cfg(feature = "pqvault")]
    if k == Kind::Op(ops::Op::Vault(crate::vm::vault::VaultOp::Edit)) {
        return true;
    }
    let _ = k;
    false
}

#[derive(Debug, Clone, Default)]
pub struct App {
    /// the `dev-chain-profiles` banner's lines, drawn on every screen (CLI-TUI-0011)
    pub banner: Vec<Inert>,
    pub look: Look,
    pub keys: Keys,
    pub screen: Screen,
    pub help: bool,
    pub seeds: Seeds,
    pub accounts: Accounts,
    /// the dialog over the seed list
    pub dialog: Option<Dialog>,
    pub idle: Idle,
    /// the session looks remote or multiplexed (`vm::backup::remote`)
    pub remote: bool,
    /// the terminal confirmed the alternate screen (DECRQM 1049)
    pub alt_confirmed: bool,
    /// per seed, what goes at its lock
    pub held: BTreeMap<String, Held>,
    /// the last completed frame and when it completed
    pub last: Option<(Drawn, Instant)>,
    /// the operations `submit` wrote (plan T5)
    pub activity: Activity,
    /// the caps in force, shown on every quote (CLI-TUI-0012)
    pub limits: Limits,
    /// per chain profile, its gateways' labels in the chain profile's order (the quote names them by index)
    pub gateways: BTreeMap<String, Vec<Inert>>,
    /// `op submit`, `op resend` and `op resume` sent and not answered: quit waits for them
    pub writes: usize,
    /// quit or hang-up asked: waiting for the signed rows, until the deadline (set at the next tick)
    pub quitting: Option<Option<Duration>>,
    /// what the wait ends in: the exit, or the user profile's lock
    leaving: Option<Exit>,
    /// the user profile: the picker, and the open one (CLI-UPR-0016)
    pub user_profile: crate::vm::user_profile::Picker,
    /// the quit wait, shorter only through the test hooks (`None`: [`QUIT_WAIT`])
    pub quit_wait: Option<Duration>,
    /// the next follow of the rows in flight, on the idle clock
    follow_at: Option<Duration>,
    /// the activity list is read again: at the next seed list, the seeds whose accounts come next give their `wallet history`
    reread_seeds: bool,
    reread: std::collections::BTreeSet<String>,
    /// the endpoints screen's and the settings screen's models (plan T6)
    pub endpoints: crate::vm::endpoints::Endpoints,
    pub settings: crate::vm::settings::Settings,
    /// the command palette, open (CLI-TUI-0018)
    pub palette: Option<Palette>,
    /// what the operations list open now acts on, fixed when it opened ([`Target`])
    pub target: Target,
    /// the number of the last request sent for a form or a resend ([`Cmd::serial`])
    pub asked: u64,
    /// the last node refusal (CLI-TUI-0005): its code on a line, its detail on request
    pub refusal: Option<NodeRefusal>,
    /// per chain profile, its PqVault inputs (plan T14 part A: the chain id, the factory, `tui.toml`'s instance)
    #[cfg(feature = "pqvault")]
    pub vault_chains: BTreeMap<String, crate::vm::vault::VaultChain>,
    /// a vault was unlocked since the last `VaultsLock`: a seed's lock locks the vaults too
    #[cfg(feature = "pqvault")]
    vaults_open: bool,
    /// plan T14 part B1: the seed whose UA row opened the Matrix client : its lock closes it, the
    /// idle lock does not
    #[cfg(feature = "pqchat")]
    pub matrix_seed: Option<String>,
    /// the idle lock fell due and no seed was unlocked since: its `SeedLocked` leaves the Matrix client open (Q-UP6)
    #[cfg(feature = "pqchat")]
    idle_locked: bool,
    /// plan B2: per EVM chain profile, its (chain id, chain uid): a new session's `chain` store names its home by them
    #[cfg(feature = "pqchat")]
    pub chat_chains: BTreeMap<String, (u64, String)>,
}

impl App {
    pub fn new(banner: Vec<Inert>, look: Look, keymap: Keymap) -> App {
        App {
            banner,
            look,
            keys: Keys::new(keymap),
            ..App::default()
        }
    }

    /// The commands at the start of a session.
    pub fn start(&self) -> Vec<Cmd> {
        if self.user_profile.picking {
            return vec![Cmd::ProfileList];
        }
        vec![Cmd::VaultSeeds]
    }

    /// At start, after [`App::start`]: the rows still `signed` sent again by the SDK (`op resume`); the ones it sends are
    /// listed first (CLI-TUI-0009).
    pub fn resume(&mut self) -> Vec<Cmd> {
        self.writes += 1;
        self.activity.resuming = true;
        vec![Cmd::OpResume]
    }

    /// Whether quit waits: a write not answered, or a signed row whose send is not reported.
    fn waits(&self) -> usize {
        self.writes + self.activity.sending()
    }

    /// Quit or hang-up (CLI-TUI-0009): at once when no signed row waits for its send, else after the wait (said on screen,
    /// at most [`QUIT_WAIT`]); the exit locks every seed.
    pub fn quit(&mut self) -> Vec<Cmd> {
        self.leave(Exit::Quit)
    }

    /// [`App::quit`], or the user profile's lock: the same wait.
    fn leave(&mut self, how: Exit) -> Vec<Cmd> {
        self.leaving = Some(how);
        if self.waits() == 0 {
            return vec![Cmd::Exit(how)];
        }
        self.quitting.get_or_insert(None);
        vec![]
    }

    /// The quit's wait over (`now`: a tick on the idle clock, which also starts the deadline): the exit.
    fn quit_check(&mut self, now: Option<Duration>) -> Vec<Cmd> {
        let wait = self.quit_wait.unwrap_or(QUIT_WAIT);
        let how = self.leaving.unwrap_or(Exit::Quit);
        let Some(end) = self.quitting.as_mut() else {
            return vec![];
        };
        if let Some(now) = now {
            if now >= *end.get_or_insert(now + wait) {
                return vec![Cmd::Exit(how)];
            }
        }
        if self.waits() == 0 {
            return vec![Cmd::Exit(how)];
        }
        vec![]
    }

    /// The activity list read again (focus, `StateChanged`, `Lagged`, after `op resume`): the seeds, their accounts, each
    /// account's operations on each chain.
    fn reread(&mut self) -> Vec<Cmd> {
        self.reread_seeds = true;
        vec![Cmd::VaultSeeds]
    }

    fn too_small(&self) -> bool {
        self.last.as_ref().is_some_and(|(d, _)| d.too_small)
    }

    /// Where keys go now: a form's field takes them (never while the too-small message is up).
    pub fn mode(&self) -> Mode {
        match &self.dialog {
            Some(Dialog::Form(_)) if !self.too_small() => Mode::Field,
            Some(Dialog::Review { .. } | Dialog::Local(_)) if !self.too_small() => Mode::Confirm,
            None if (self.palette.is_some() || self.searching()) && !self.too_small() => {
                Mode::Field
            }
            _ => Mode::Keys,
        }
    }

    /// A list's search takes keys (help, a dialog and the palette aside).
    fn searching(&self) -> bool {
        let on = match self.screen {
            Screen::Accounts => self.accounts.search.active,
            Screen::Seeds => self.seeds.search.active && self.dialog.is_none(),
            _ => false,
        };
        on && !self.help && self.palette.is_none()
    }

    /// The current screen's actions, without an overlay.
    fn screen_actions(&self) -> Vec<Action> {
        if self.user_profile.picking {
            return self.user_profile.actions();
        }
        let mut v = match self.screen {
            Screen::Seeds => self.seeds.actions(),
            Screen::Accounts => self.accounts.actions(&self.seeds),
            Screen::Activity => self.activity.actions(),
            Screen::Endpoints => self.endpoint_moves(),
            // the older Matrix data's offer stands while it is there
            Screen::Settings if self.settings.old_matrix.is_some() => vec![Action::Open],
            Screen::Settings => vec![],
        };
        if self.searching() {
            return v;
        }
        if self.settings.clipboard && self.public().is_some() {
            v.push(Action::Copy);
        }
        if self.refusal.is_some() {
            v.push(Action::Detail);
        }
        v.extend([
            Action::Palette,
            Action::NextScreen,
            Action::PrevScreen,
            Action::Help,
            Action::LockAll,
        ]);
        if let Some(o) = &self.user_profile.open {
            v.push(Action::UserProfile);
            // the seeds screen draws its form; an unprotected one keeps no secret to export
            if o.protected && self.screen == Screen::Seeds && !self.user_profile.busy {
                v.push(Action::ExportProfile);
            }
        }
        v.push(Action::Quit);
        v
    }

    /// The endpoints screen scrolls when the last frame did not show its whole document.
    fn endpoint_moves(&self) -> Vec<Action> {
        let Some((d, _)) = self
            .last
            .as_ref()
            .filter(|(d, _)| d.screen == Screen::Endpoints)
        else {
            return vec![];
        };
        let mut v = vec![];
        if d.lines.start > 0 {
            v.extend([Action::Up, Action::PageUp]);
        }
        if d.lines.end < d.len {
            v.extend([Action::Down, Action::PageDown]);
        }
        v
    }

    /// The public value the copy key takes here (CLI-TUI-0014): the selected account's id, the receive view's, the selected
    /// operation's id.
    fn public(&self) -> Option<Public> {
        match self.screen {
            Screen::Accounts => {
                let id = match &self.accounts.view {
                    View::List => self.accounts.selected.clone()?,
                    View::Receive { id } => id.clone(),
                    View::Balances(_) => return None,
                    #[cfg(any(feature = "zether", feature = "pqz"))]
                    View::Confidential { .. } => return None,
                    #[cfg(feature = "dex")]
                    View::Dex(_) => return None,
                    #[cfg(feature = "pqvault")]
                    View::Vault(_) => return self.vault_public(),
                    #[cfg(feature = "pqchat")]
                    View::Topics(_) => return None,
                    #[cfg(feature = "pqchat")]
                    View::Chat(_) => return None,
                };
                Some(Public::account(&self.accounts.row(&self.seeds, &id)?.info))
            }
            Screen::Activity => {
                let op = self.activity.selected.as_ref()?;
                self.activity.get(op).map(Public::op)
            }
            _ => None,
        }
    }

    /// The palette's entries: the screen's actions (itself aside) whose name holds the query.
    pub fn palette_entries(&self) -> Vec<Action> {
        let q = self.palette.as_ref().map_or("", |p| p.query.as_str());
        self.screen_actions()
            .into_iter()
            .filter(|a| *a != Action::Palette && a.name().contains(q))
            .collect()
    }

    /// The actions the current state takes (`too_small`: the last frame showed only the message).
    pub fn actions(&self, too_small: bool) -> Vec<Action> {
        if self.quitting.is_some() {
            return vec![];
        }
        if too_small {
            return vec![Action::Quit];
        }
        if self.help {
            if self.review().is_some() {
                return vec![Action::Back, Action::Help];
            }
            return vec![Action::Back, Action::Help, Action::Quit];
        }
        if self.refusal.as_ref().is_some_and(|r| r.open) {
            return vec![Action::Back, Action::Detail];
        }
        if self.palette.is_some() {
            let mut v = vec![Action::Back, Action::Open];
            if self.palette_entries().len() > 1 {
                v.extend([Action::NextField, Action::PrevField]);
            }
            v.push(Action::Delete);
            return v;
        }
        match &self.dialog {
            // plan T8: a proof the SDK makes cannot be cancelled; the form takes no key until it is made (spec §5.6)
            Some(Dialog::Form(f)) if f.busy && proving(f) => vec![],
            Some(Dialog::Form(f)) => {
                let mut v = vec![Action::Back];
                if f.fields.len() > 1 {
                    v.extend([Action::NextField, Action::PrevField]);
                }
                v.extend([Action::Open, Action::Delete]);
                // the payer picker's arrows, on its field only
                if send::on_payer(f) {
                    v.extend([Action::PrevPayer, Action::NextPayer]);
                }
                v
            }
            Some(Dialog::Reveal { .. }) => vec![Action::Open, Action::LockAll, Action::Quit],
            Some(Dialog::Purge { .. }) => vec![Action::Open, Action::Back],
            // CLI-TUI-0009: the second operation refused, wait, resend and cancel offered
            Some(Dialog::Blocked { .. }) => {
                vec![Action::Wait, Action::Resend, Action::Cancel, Action::Back]
            }
            Some(Dialog::Resending { .. }) => vec![Action::Back],
            Some(Dialog::Ops { ops, .. }) => {
                let mut v = vec![];
                if ops.len() >= 2 {
                    v.extend([Action::Up, Action::Down]);
                }
                v.extend([Action::Open, Action::Back]);
                v
            }
            // by line or page only, no jump to the end (CLI-TUI-0008 (2))
            Some(Dialog::Review { .. } | Dialog::Local(_)) => {
                let mut v = vec![Action::Up, Action::Down, Action::PageUp, Action::PageDown];
                // a trade order has no path: the venue places it; nor a registration before a write's own quote
                if !self.review().is_some_and(|r| {
                    r.order || r.local() || r.reg.as_ref().is_some_and(|g| !g.quotes())
                }) {
                    v.push(Action::Path);
                }
                // a registration's outcome confirms nothing
                if !self.review().is_some_and(Review::ended) {
                    v.push(Action::Confirm);
                }
                v.extend([Action::Back, Action::Help]);
                v
            }
            None => self.screen_actions(),
        }
    }

    /// A batch of terminal events read together, at `at`. A key moves the idle deadline (at the next [`App::tick`]). More
    /// than [`BURST`] keys in the batch are a paste: no Enter acts in a field and no `Ctrl-Y` confirms (CLI-TUI-0008 (4)); keys
    /// read before the review's first frame are drained (CLI-TUI-0008 (3)).
    pub fn input(&mut self, batch: &[Term], at: Instant) -> Vec<Cmd> {
        let mut out = self.batch(batch, at);
        for serial in out.iter_mut().filter_map(Cmd::serial) {
            self.asked += 1;
            *serial = self.asked;
        }
        out
    }

    fn batch(&mut self, batch: &[Term], at: Instant) -> Vec<Cmd> {
        let mut out = vec![];
        if self.quitting.is_some() {
            return out;
        }
        let keys = batch
            .iter()
            .filter(|e| matches!(e, Term::Key(k) if k.kind != KeyEventKind::Release))
            .count();
        let burst = keys > BURST;
        for e in batch {
            match e {
                Term::Key(k) => {
                    self.idle.touched = true;
                    if self.review().is_some_and(|r| r.drained(at)) {
                        continue;
                    }
                    let mode = self.mode();
                    match self.keys.key(mode, k) {
                        Key::Act(Action::Open) if burst && mode == Mode::Field => {}
                        Key::Act(Action::Confirm)
                            if self.actions(self.too_small()).contains(&Action::Confirm) =>
                        {
                            out.extend(self.confirm(at, k.kind == KeyEventKind::Repeat, burst))
                        }
                        Key::Act(a) if self.actions(self.too_small()).contains(&a) => {
                            out.extend(self.act(a))
                        }
                        Key::Input(c) => self.typed(c),
                        _ => {}
                    }
                }
                Term::Paste(s) if self.mode() == Mode::Field => {
                    self.idle.touched = true;
                    out.extend(self.pasted(s));
                }
                _ => {}
            }
        }
        out.extend(self.payer_reads());
        out
    }

    /// The payer picker's reads (CLI-TUI-0013): an open form with payers asks each one's native balance on its chain, once.
    fn payer_reads(&mut self) -> Vec<Cmd> {
        let Some(Dialog::Form(f)) = &mut self.dialog else {
            return vec![];
        };
        if !f.fields.iter().any(|x| x.name == send::PAYER) {
            return vec![];
        }
        let seed = f.seed.clone();
        let Some(c) = f.op.as_deref_mut().filter(|c| !c.asked) else {
            return vec![];
        };
        c.asked = true;
        c.payers
            .iter()
            .map(|(a, _)| Cmd::WalletBalances {
                id: a.clone(),
                chain: c.chain.clone(),
            })
            .chain(seed.map(|seed| Cmd::WalletImported { seed }))
            .collect()
    }

    fn form(&mut self) -> Option<&mut Form> {
        match &mut self.dialog {
            Some(Dialog::Form(f)) if !f.busy => Some(f),
            _ => None,
        }
    }

    fn typed(&mut self, c: char) {
        if let Some(p) = &mut self.palette {
            if p.query.len() + c.len_utf8() <= crate::vm::accounts::QUERY_MAX {
                p.query.push(c);
                p.sel = 0;
            }
            return;
        }
        if self.searching() {
            return match self.screen {
                Screen::Seeds => self.seeds.typed(c),
                _ => self.accounts.typed(&self.seeds, c),
            };
        }
        if let Some(f) = self.form() {
            send::touched(f);
            f.note = f.field().and_then(|x| (!x.push(c)).then(|| refusal(x)));
        }
    }

    /// A paste into a field: copied whole or refused (the `String` is zeroed by `input::secret::wipe` after the batch). In the
    /// import form's first word field, 12 to 24 words fill the word fields in order.
    fn pasted(&mut self, s: &str) -> Vec<Cmd> {
        let Some(f) = self.form() else { return vec![] };
        let first = *IMPORT_WORDS.start();
        let n = s.split_whitespace().count();
        if f.kind == Kind::Import && f.focus == first && n > 1 {
            if !(12..=24).contains(&n) {
                f.note = Some(PASTE_WORDS);
                return vec![];
            }
            let mut out = vec![];
            for (i, w) in IMPORT_WORDS.zip(s.split_whitespace()) {
                if let Some(x) = f.fields.get_mut(i) {
                    x.clear();
                    if !x.paste(w) {
                        f.note = Some(FULL);
                    }
                }
                out.extend(ask_word(f, i));
            }
            f.focus = (first + n).min(*IMPORT_WORDS.end());
            return out;
        }
        send::touched(f);
        f.note = f.field().and_then(|x| {
            let mut s = s;
            if x.secret && !LINES.contains(&x.name) {
                s = s.strip_suffix('\n').unwrap_or(s);
                s = s.strip_suffix('\r').unwrap_or(s);
                if s.contains(char::is_control) {
                    return Some(CONTROL);
                }
            }
            (!x.paste(s)).then(|| refusal(x))
        });
        vec![]
    }

    fn act(&mut self, a: Action) -> Vec<Cmd> {
        if self.palette.is_some() {
            return self.act_palette(a);
        }
        if a == Action::Quit {
            return self.quit();
        }
        if self.refusal.as_ref().is_some_and(|r| r.open) {
            // leaving the detail dismisses the refusal
            self.refusal = None;
            return vec![];
        }
        if self.dialog.is_some() && !self.help {
            return self.act_dialog(a);
        }
        if self.user_profile.picking && !self.help && a != Action::Help {
            return self.act_picker(a);
        }
        if !self.help {
            match a {
                Action::UserProfile => return self.switch(),
                Action::Palette => {
                    self.palette = Some(Palette::default());
                    return vec![];
                }
                Action::Detail => {
                    if let Some(r) = &mut self.refusal {
                        r.open = true;
                    }
                    return vec![];
                }
                Action::Copy => return self.public().map(Cmd::Copy).into_iter().collect(),
                _ => {}
            }
        }
        if self.screen == Screen::Seeds && !self.help {
            if let Some(out) = self.act_search(a) {
                return out;
            }
        }
        #[cfg(feature = "pqchat")]
        if self.screen == Screen::Settings && !self.help && a == Action::Open {
            if self.settings.old_matrix.is_some() {
                self.dialog = Some(Dialog::Form(Form::old_matrix()));
            }
            return vec![];
        }
        if self.screen == Screen::Endpoints && !self.help {
            let (shown, top) = self
                .last
                .as_ref()
                .map_or((1, 0), |(d, _)| (d.lines.len().max(1), d.lines.start));
            let by = match a {
                Action::Up => -1,
                Action::Down => 1,
                Action::PageUp => -(shown as isize),
                Action::PageDown => shown as isize,
                _ => 0,
            };
            if by != 0 {
                self.endpoints.top = top.saturating_add_signed(by);
                return vec![];
            }
        }
        if self.screen == Screen::Accounts && !self.help {
            if let Some(out) = self.act_accounts(a) {
                return out;
            }
        }
        if self.screen == Screen::Activity && !self.help {
            if let Some(out) = self.act_activity(a) {
                return out;
            }
        }
        // ponytail: a page is the lines the last frame showed, counted as rows; rows of several lines page a little further
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let sel = self.seeds.selected.clone();
        if !pages(a) {
            self.seeds.note = None;
        }
        let open = |d: fn(&str) -> Form| sel.as_deref().map(|s| Dialog::Form(d(s)));
        match a {
            Action::Up => self.seeds.step(-1),
            Action::Down => self.seeds.step(1),
            Action::PageUp => self.seeds.step(-page),
            Action::PageDown => self.seeds.step(page),
            Action::First => self.seeds.step(isize::MIN / 2),
            Action::Last => self.seeds.step(isize::MAX / 2),
            Action::NextScreen => return self.enter_screen(self.screen.step(1)),
            Action::PrevScreen => return self.enter_screen(self.screen.step(-1)),
            Action::Help => self.help = !self.help,
            Action::Back => self.help = false,
            Action::LockAll => return self.lock_all(),
            Action::Quit => return self.quit(),
            Action::Generate => self.secret_form(Form::generate()),
            Action::Import => self.secret_form(Form::import()),
            Action::Open => self.dialog = open(Form::unlock),
            Action::Hidden => self.dialog = open(Form::hidden),
            Action::Remove => self.dialog = open(Form::remove),
            Action::ExportProfile => {
                let hidden = self.user_profile.open.as_ref().is_none_or(Open::is_hidden);
                self.dialog = Some(Dialog::Form(Form::profile_export(hidden)));
            }
            Action::Lock => {
                if let Some(seed) = sel {
                    return vec![Cmd::Overwrite, Cmd::VaultLock { seed }];
                }
            }
            Action::Confirm
            | Action::NextField
            | Action::PrevField
            | Action::Delete
            | Action::PrevPayer
            | Action::NextPayer
            | Action::UserProfile
            | Action::OtherProfile
            | Action::NewProfile
            | Action::NewHiddenProfile
            | Action::ImportProfile
            | Action::Receive
            | Action::Chain
            | Action::Search
            | Action::Send
            | Action::Pay
            | Action::Path
            | Action::Resend
            | Action::Cancel
            | Action::Wait
            | Action::Palette
            | Action::Detail
            | Action::Copy
            | Action::Operations
            | Action::Reveal
            | Action::NextPage
            | Action::PrevPage
            | Action::Expand
            | Action::VoteUp
            | Action::VoteDown
            | Action::VoteWithdraw => {}
        }
        vec![]
    }

    /// The palette's keys: Esc closes it, Tab and Shift-Tab choose, Backspace edits the query, Enter runs the chosen action.
    fn act_palette(&mut self, a: Action) -> Vec<Cmd> {
        let entries = self.palette_entries();
        let Some(p) = &mut self.palette else {
            return vec![];
        };
        let n = entries.len().max(1);
        match a {
            Action::NextField => p.sel = (p.sel + 1) % n,
            Action::PrevField => p.sel = (p.sel + n - 1) % n,
            Action::Delete => {
                p.query.pop();
                p.sel = 0;
            }
            Action::Open => {
                let chosen = entries.get(p.sel).copied();
                self.palette = None;
                return chosen.map_or(vec![], |x| self.act(x));
            }
            _ => self.palette = None,
        }
        vec![]
    }

    /// The seed list's search (as the accounts list's): `/` opens it, typed into like a field; Enter keeps the filter, Esc
    /// clears it.
    fn act_search(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let s = &mut self.seeds;
        match a {
            Action::Search => s.search.active = true,
            Action::Back if s.search.active || !s.search.query.is_empty() => {
                s.search = Default::default();
                s.keep();
            }
            Action::Open if s.search.active => s.search.active = false,
            Action::Delete if s.search.active => {
                s.search.query.pop();
                s.keep();
            }
            _ => return None,
        }
        Some(vec![])
    }

    /// A screen gains focus: the accounts screen reads the seed list (its result reads every seed's rows); the activity
    /// list is read again (another process may have changed the SDK's state, Fable I2).
    fn enter_screen(&mut self, s: Screen) -> Vec<Cmd> {
        // plan T14 part A: a screen change hides a revealed vault field, its cells overwritten
        #[cfg(feature = "pqvault")]
        let mut out = self.vault_hide();
        #[cfg(not(feature = "pqvault"))]
        let mut out = vec![];
        self.screen = s;
        out.extend(match s {
            Screen::Accounts => vec![Cmd::VaultSeeds],
            Screen::Activity => self.reread(),
            _ => vec![],
        });
        out
    }

    /// The activity screen's own actions (`None`: a shell action).
    fn act_activity(&mut self, a: Action) -> Option<Vec<Cmd>> {
        // ponytail: a page is half the lines the last frame showed (a row takes two lines or more)
        let page = self
            .last
            .as_ref()
            .map_or(1, |(d, _)| (d.lines.len() / 2).max(1)) as isize;
        let by = match a {
            Action::Up => -1,
            Action::Down => 1,
            Action::PageUp => -page,
            Action::PageDown => page,
            Action::First => isize::MIN / 2,
            Action::Last => isize::MAX / 2,
            _ => 0,
        };
        if by != 0 {
            self.activity.step(by);
            return Some(vec![]);
        }
        let op = self.activity.selected.clone()?;
        match a {
            Action::Resend => Some(self.resend(op)),
            Action::Cancel => Some(self.cancel(op)),
            _ => None,
        }
    }

    /// Resend of `op` (the user's, CLI-TUI-0003): the request it was prepared from prepared again, for the new quote; the
    /// review then shows the stored operation's fields beside it.
    fn resend(&mut self, op: String) -> Vec<Cmd> {
        self.activity.note = None;
        let again = self
            .activity
            .get(&op)
            .filter(|r| r.in_flight() && r.shown.is_some())
            .and_then(|r| r.again.clone());
        let Some((seed, req, ..)) = again else {
            self.activity.note = Some(NO_RESEND);
            return vec![];
        };
        self.dialog = Some(Dialog::Resending {
            seed: seed.clone(),
            op,
            note: None,
        });
        vec![prepare(seed, req)]
    }

    /// Cancel of `op`'s lane (CLI-TUI-0003): a new operation, its form filled with the token and the lane where known, then
    /// reviewed like any other.
    fn cancel(&mut self, op: String) -> Vec<Cmd> {
        self.activity.note = None;
        let Some(row) = self.activity.get(&op).filter(|r| r.in_flight()) else {
            return vec![];
        };
        let all: Vec<AccountInfo> = self
            .accounts
            .all(&self.seeds)
            .into_iter()
            .map(|r| r.info)
            .collect();
        let form = all
            .iter()
            .find(|i| same_id(&i.id_text, &row.from))
            .filter(|_| !row.chain.is_empty())
            .and_then(|i| send::form(Kind::Cancel, i, &row.chain, &all));
        let Some(mut f) = form else {
            self.activity.note = Some(NO_CANCEL);
            return vec![];
        };
        if let Some(c) = row.field("contract") {
            send::set(&mut f, send::CONTRACT, c);
        }
        if let Some(b) = &row.batch {
            send::set(&mut f, send::CANCELLED, b);
        }
        self.dialog = Some(Dialog::Form(f));
        vec![]
    }

    /// The accounts screen's own actions (`None`: a shell action).
    fn act_accounts(&mut self, a: Action) -> Option<Vec<Cmd>> {
        // what the list's operation will act on, fixed now: the rows may move under it
        if a == Action::Operations {
            self.target = Target::of(&self.accounts.view);
        }
        #[cfg(any(feature = "zether", feature = "pqz"))]
        if let View::Confidential { family, id } = &self.accounts.view {
            return self.act_confidential(*family, id.clone(), a);
        }
        #[cfg(feature = "dex")]
        if matches!(self.accounts.view, View::Dex(_)) {
            return self.act_dex(a);
        }
        #[cfg(feature = "pqvault")]
        if matches!(self.accounts.view, View::Vault(_)) {
            return self.act_vault(a);
        }
        #[cfg(feature = "pqchat")]
        if matches!(self.accounts.view, View::Topics(_)) {
            return self.act_topics(a);
        }
        #[cfg(feature = "pqchat")]
        if matches!(self.accounts.view, View::Chat(_)) {
            return self.act_chat(a);
        }

        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let (acc, seeds) = (&mut self.accounts, &self.seeds);
        let by = match a {
            Action::Up => -1,
            Action::Down => 1,
            Action::PageUp => -page,
            Action::PageDown => page,
            Action::First => isize::MIN / 2,
            Action::Last => isize::MAX / 2,
            _ => 0,
        };
        if by != 0 {
            match &mut acc.view {
                View::Balances(b) => b.top = b.top.saturating_add_signed(by),
                _ => acc.step(seeds, by),
            }
            return Some(vec![]);
        }
        Some(match a {
            Action::Search => {
                acc.search.active = true;
                vec![]
            }
            Action::Back if acc.search.active || acc.view == View::List => {
                acc.search = Default::default();
                vec![]
            }
            Action::Back => {
                acc.view = View::List;
                vec![]
            }
            Action::Open if acc.search.active => {
                acc.search.active = false;
                vec![]
            }
            Action::Open => acc.open_balances(seeds),
            Action::Delete => {
                acc.search.query.pop();
                acc.keep(seeds);
                vec![]
            }
            Action::Receive => {
                let id = match &acc.view {
                    View::Balances(b) => Some(b.account.clone()),
                    _ => acc.selected.clone(),
                };
                if let Some(id) = id {
                    acc.view = View::Receive { id };
                }
                vec![]
            }
            Action::Chain => acc.next_chain(seeds),
            Action::Send | Action::Pay => {
                let kind = if a == Action::Send {
                    Kind::Transfer
                } else {
                    Kind::Pay
                };
                let all: Vec<AccountInfo> = acc.all(seeds).into_iter().map(|r| r.info).collect();
                let form = acc
                    .selected_row(seeds)
                    .zip(acc.chain.clone())
                    .and_then(|(r, chain)| send::form(kind, &r.info, &chain, &all));
                if let Some(f) = form {
                    self.dialog = Some(Dialog::Form(f));
                }
                vec![]
            }
            Action::Operations => {
                if let Some((r, chain)) = acc.selected_row(seeds).zip(acc.chain.clone()) {
                    let ops = ops::offered(&r.info);
                    if !ops.is_empty() {
                        self.dialog = Some(Dialog::Ops {
                            seed: r.info.seed.clone(),
                            account: r.info.id.clone(),
                            chain,
                            ops,
                            sel: 0,
                        });
                    }
                }
                vec![]
            }
            _ => return None,
        })
    }

    /// A confidential family's view (plan T8): Enter opens the balance read's form, `o` the family's operations, Esc the list.
    #[cfg(any(feature = "zether", feature = "pqz"))]
    fn act_confidential(
        &mut self,
        family: crate::vm::confidential::Family,
        id: String,
        a: Action,
    ) -> Option<Vec<Cmd>> {
        let all: Vec<AccountInfo> = self
            .accounts
            .all(&self.seeds)
            .into_iter()
            .map(|r| r.info)
            .collect();
        let row = all.iter().find(|i| i.id == id)?;
        let chain = self.accounts.chain.clone()?;
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        match a {
            Action::Up => self.accounts.scroll(-1),
            Action::Down => self.accounts.scroll(1),
            Action::PageUp => self.accounts.scroll(-page),
            Action::PageDown => self.accounts.scroll(page),
            Action::Open => {
                self.dialog = ops::form(family.balance(), row, &chain, &all).map(Dialog::Form);
            }
            Action::Operations => {
                let ops: Vec<ops::Op> = family
                    .ops()
                    .into_iter()
                    .filter(|o| o.offered_for(row))
                    .collect();
                if !ops.is_empty() {
                    self.dialog = Some(Dialog::Ops {
                        seed: row.seed.clone(),
                        account: row.id.clone(),
                        chain,
                        ops,
                        sel: 0,
                    });
                }
            }
            Action::Back => {
                self.accounts.top = 0;
                self.accounts.view = View::List;
            }
            _ => return None,
        }
        Some(vec![])
    }

    /// The DEX's view (plan T9): a move over the markets and orders (a market's reads asked when it is selected), Enter
    /// reads it all again, `o` the DEX's operations, Esc the list.
    #[cfg(feature = "dex")]
    fn act_dex(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let View::Dex(d) = &mut self.accounts.view else {
            return None;
        };
        if !pages(a) {
            d.note = None;
        }
        Some(match a {
            Action::Up | Action::Down => {
                d.step(if a == Action::Up { -1 } else { 1 });
                market_reads(d)
            }
            Action::PageUp | Action::PageDown => {
                d.follow = false;
                d.top = d
                    .top
                    .saturating_add_signed(if a == Action::PageUp { -page } else { page });
                vec![]
            }
            Action::Open => {
                let mut out = dex_reads(d);
                d.market = None;
                out.extend(market_reads(d));
                out
            }
            Action::Operations => {
                let (seed, account, chain) = (d.seed.clone(), d.id.clone(), d.chain.clone());
                let all: Vec<AccountInfo> = self
                    .accounts
                    .all(&self.seeds)
                    .into_iter()
                    .map(|r| r.info)
                    .collect();
                let row = all.iter().find(|i| i.id == account)?;
                let ops: Vec<ops::Op> = crate::vm::dex::OPS
                    .into_iter()
                    .filter(|o| o.offered_for(row))
                    .collect();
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
                self.accounts.view = View::List;
                vec![]
            }
            _ => return None,
        })
    }

    /// The operations list (plan T7): a move, its form opened, or closed.
    fn act_ops(&mut self, a: Action) -> Vec<Cmd> {
        let Some(Dialog::Ops {
            account,
            chain,
            ops,
            sel,
            ..
        }) = &mut self.dialog
        else {
            return vec![];
        };
        match a {
            Action::Up => *sel = sel.saturating_sub(1),
            Action::Down => *sel = (*sel + 1).min(ops.len().saturating_sub(1)),
            Action::Open => {
                let (op, account, chain) = (ops.get(*sel).copied(), account.clone(), chain.clone());
                // plan T8: a confidential family's entry opens its view of the row
                #[cfg(any(feature = "zether", feature = "pqz"))]
                if let Some(family) = crate::vm::confidential::Family::ALL
                    .iter()
                    .copied()
                    .find(|f| Some(f.entry()) == op)
                {
                    self.dialog = None;
                    self.accounts.top = 0;
                    self.accounts.view = View::Confidential {
                        family,
                        id: account,
                    };
                    return vec![];
                }
                // plan T10: the admin entry opens the list of the router's entries, each its form
                #[cfg(feature = "admin")]
                if op == Some(ops::Op::Admin) {
                    if let Some(Dialog::Ops { ops, sel, .. }) = &mut self.dialog {
                        *ops = (0..crate::vm::admin::ENTRIES.len())
                            .map(ops::Op::AdminEntry)
                            .collect();
                        *sel = 0;
                    }
                    return vec![];
                }
                // plan T14 part A: the vault entry opens the row's vaults; the view's own operations their forms
                #[cfg(feature = "pqvault")]
                if let Some(ops::Op::Vault(v)) = op {
                    self.dialog = None;
                    return match v {
                        crate::vm::vault::VaultOp::View => self.vault_view(&account, &chain),
                        v => {
                            let t = std::mem::take(&mut self.target);
                            self.vault_form(v, t)
                        }
                    };
                }
                // plan T14 part B1: the chat entry opens the row's view; the view's own operations their forms or actions
                #[cfg(feature = "pqchat")]
                if let Some(ops::Op::Chat(c)) = op {
                    self.dialog = None;
                    return match c {
                        crate::vm::chat::ChatOp::View => self.chat_view(&account),
                        c => self.chat_op(c),
                    };
                }
                // plan T14 part C: the topics entry opens the row's view; the view's lists at once, its writes their forms
                #[cfg(feature = "pqchat")]
                if let Some(ops::Op::Topics(t)) = op {
                    self.dialog = None;
                    return match t {
                        crate::vm::topics::TopicOp::View => self.topics_view(&account, &chain),
                        t => self.topics_op(t),
                    };
                }
                // plan T9: the DEX's entry opens its view of the row, its reads asked
                #[cfg(feature = "dex")]
                if op == Some(ops::Op::Dex) {
                    self.dialog = None;
                    let Some(row) = self.accounts.row(&self.seeds, &account) else {
                        return vec![];
                    };
                    let mut d = crate::vm::dex::Dex::new(
                        &account,
                        &row.info.seed,
                        &row.info.id_text,
                        &chain,
                    );
                    let out = dex_reads(&mut d);
                    self.accounts.view = View::Dex(Box::new(d));
                    return out;
                }
                let all: Vec<AccountInfo> = self
                    .accounts
                    .all(&self.seeds)
                    .into_iter()
                    .map(|r| r.info)
                    .collect();
                #[allow(unused_mut)]
                let mut form = op
                    .zip(all.iter().find(|i| i.id == account))
                    .and_then(|(op, row)| ops::form(op, row, &chain, &all));
                // plan T9: a DEX form takes what the view holds (the selected market, the selected order)
                #[cfg(feature = "dex")]
                {
                    let gone = match (&self.target, op) {
                        (Target::Dex(None), Some(ops::Op::DexCancel)) => {
                            Some(crate::vm::target::ORDER_UNNAMED)
                        }
                        _ => self.target.gone(&self.accounts.view),
                    };
                    if let (View::Dex(d), Some(op), Some(f)) =
                        (&mut self.accounts.view, op, form.as_mut())
                    {
                        if let Some(n) = gone {
                            d.note = Some(crate::ui::text::inert_label(n));
                            self.dialog = None;
                            return vec![];
                        }
                        d.fill(op, f);
                    }
                }
                self.dialog = form.map(Dialog::Form);
            }
            Action::Back => self.dialog = None,
            _ => {}
        }
        vec![]
    }

    fn act_dialog(&mut self, a: Action) -> Vec<Cmd> {
        match (&self.dialog, a) {
            (Some(Dialog::Reveal { seed, .. }), Action::Open) => {
                let seed = seed.clone();
                self.leave_reveal(seed)
            }
            (Some(Dialog::Reveal { .. }), Action::LockAll) => self.lock_all(),
            (Some(Dialog::Blocked { .. }), Action::Wait | Action::Back) => {
                if let Some(Dialog::Blocked { form, .. }) = self.dialog.take() {
                    let mut f = *form;
                    f.again(Some(BUSY_LANE));
                    self.dialog = Some(Dialog::Form(f));
                }
                vec![]
            }
            // ponytail: resend and cancel act on the first operation in flight there (a lane holds one at a time)
            (Some(Dialog::Blocked { ops, .. }), Action::Resend | Action::Cancel) => {
                let Some(op) = ops.first().cloned() else {
                    return vec![];
                };
                self.dialog = None;
                self.screen = Screen::Activity;
                self.activity.selected = Some(op.clone());
                if a == Action::Resend {
                    self.resend(op)
                } else {
                    self.cancel(op)
                }
            }
            (Some(Dialog::Resending { .. }), Action::Back) => {
                self.dialog = None;
                vec![]
            }
            (Some(Dialog::Purge { seed }), Action::Open) => {
                let seed = seed.clone();
                let mut out = vec![Cmd::Purge];
                out.extend(self.challenge(seed));
                out
            }
            (Some(Dialog::Purge { seed }), Action::Back) => {
                let seed = seed.clone();
                self.challenge(seed)
            }
            (Some(Dialog::Ops { .. }), a) => self.act_ops(a),
            (Some(Dialog::Form(_)), a) => self.act_form(a),
            (Some(Dialog::Review { .. } | Dialog::Local(_)), a) => self.act_review(a),
            _ => vec![],
        }
    }

    /// The review under the dialog.
    pub fn review(&self) -> Option<&Review> {
        match &self.dialog {
            Some(Dialog::Review { seed }) => self.held.get(seed)?.review.as_deref(),
            Some(Dialog::Local(r)) => Some(r),
            _ => None,
        }
    }

    /// Whether the open review is `id`'s, its confirm running.
    #[cfg(feature = "pqchat")]
    fn busy_review(&self, id: &str) -> bool {
        self.review().is_some_and(|r| r.busy && r.prepared.id == id)
    }

    fn review_mut(&mut self) -> Option<&mut Review> {
        match &mut self.dialog {
            Some(Dialog::Review { seed }) => self.held.get_mut(seed)?.review.as_deref_mut(),
            Some(Dialog::Local(r)) => Some(r),
            _ => None,
        }
    }

    /// The review of `shown`, prepared from `form` (none: a test hook's), on `path`; its quote asked.
    pub fn open_review(
        &mut self,
        seed: &str,
        shown: Shown,
        path: SubmitPath,
        form: Option<Form>,
    ) -> Vec<Cmd> {
        let mut r = Review::new(seed, shown, path, form);
        #[cfg(feature = "dex")]
        {
            r.order = r.prepared.entry == crate::vm::dex::ORDER_ENTRY;
        }
        #[cfg(feature = "pqvault")]
        {
            r.app = r.prepared.id.starts_with(crate::runner::VAULT_ID);
        }
        // a topic write (CLI-PQC-0021): relayed unless the user chose the payer's transaction; a relayed one has no quote
        #[cfg(feature = "pqchat")]
        if r.prepared.id.starts_with(crate::runner::TOPIC_ID) {
            r.app = true;
            r.relayed = !matches!(r.path, SubmitPath::SelfRelay { .. });
        }
        // a trade order has no quote (plan T9), nor a relayed topic record: nothing asked
        #[allow(unused_mut)]
        let mut c: Vec<Cmd> = (!r.order && !r.relayed)
            .then(|| quote(&mut r))
            .into_iter()
            .collect();
        // plan T10: a router creation's review waits for its CREATE3 preview
        #[cfg(feature = "admin")]
        if let Some(Kind::Op(ops::Op::AdminEntry(i))) = r.form.as_ref().map(|f| f.kind) {
            let name = crate::vm::admin::ENTRIES.get(i).map_or("", |e| e.name);
            if crate::vm::admin::CREATIONS.contains(&name) {
                r.creation = true;
                match crate::vm::admin::create3_inputs(name, &r.prepared.fields) {
                    Some((factory, creator, class, kind, salt)) => c.push(Cmd::AdminCreate3 {
                        id: r.prepared.id.clone(),
                        factory,
                        creator,
                        class,
                        kind,
                        salt,
                    }),
                    None => r.preview = Some(Err("Argument")),
                }
            }
        }
        self.put_review(r);
        c
    }

    /// `r` on its seed, open.
    fn put_review(&mut self, r: Review) {
        let seed = r.seed.clone();
        self.held.entry(seed.clone()).or_default().review = Some(Box::new(r));
        self.dialog = Some(Dialog::Review { seed });
    }

    fn act_review(&mut self, a: Action) -> Vec<Cmd> {
        let view = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1));
        // a second key while the submission runs does nothing (spec §6); Esc leaves a review that only waits for its new list:
        // nothing was signed or sent, and a slow node must not hold the dialog
        let held = |r: &Review| r.busy && !(a == Action::Back && r.waits_for_list());
        if self.review().is_none_or(held) {
            return vec![];
        }
        match a {
            Action::Help => {
                self.help = true;
                return vec![];
            }
            // CLI-TUI-0009's Change of 2026-12-13: signed already, so the third outcome, never "nothing signed"
            Action::Back if self.registration_writes() => return self.registration_end(End::Left),
            Action::Back => return self.back_to_form(None),
            // a topic write's path (CLI-PQC-0021): relayed, or the payer's own transaction; built again for its review
            #[cfg(feature = "pqchat")]
            Action::Path
                if self
                    .review()
                    .is_some_and(|r| r.prepared.id.starts_with(crate::runner::TOPIC_ID)) =>
            {
                return self.topics_path();
            }
            _ => {}
        }
        let Some(r) = self.review_mut() else {
            return vec![];
        };
        let page = view as isize;
        match a {
            Action::Up => r.scroll(-1, view),
            Action::Down => r.scroll(1, view),
            Action::PageUp => r.scroll(-page, view),
            Action::PageDown => r.scroll(page, view),
            // a registry write's or a native send's path is its payer's own transaction: `p` asks the quote again
            Action::Path if r.order || r.reg.as_ref().is_some_and(|g| !g.quotes()) => {}
            Action::Path if r.fixed_path() => return vec![quote(r)],
            Action::Path => {
                r.path = match &r.path {
                    SubmitPath::Auto { .. } => SubmitPath::Gateway,
                    SubmitPath::Gateway => match payer(r) {
                        Ok(Some(payer)) => SubmitPath::SelfRelay { payer },
                        Ok(None) => SubmitPath::Auto { payer: None },
                        Err(n) => {
                            r.note = Some(Said::Payer(n));
                            r.redrawn();
                            return vec![];
                        }
                    },
                    SubmitPath::SelfRelay { payer } => SubmitPath::Auto {
                        payer: Some(payer.clone()),
                    },
                };
                return vec![quote(r)];
            }
            _ => {}
        }
        vec![]
    }

    /// `Ctrl-Y` read at `at`: one submission of the prepared value with the quote shown, when the gate is open.
    fn confirm(&mut self, at: Instant, repeat: bool, burst: bool) -> Vec<Cmd> {
        let Some(r) = self.review_mut() else {
            return vec![];
        };
        if !r.confirm(at, repeat, burst) {
            return vec![];
        }
        // a user profile's create, export or import: on this device only
        if r.doc.is_some() {
            r.busy = true;
            return self.local_confirmed();
        }
        // a session's stores (CLI-TUI-0031): kept on this device, nothing signed or sent
        #[cfg(feature = "pqchat")]
        if let Some(x) = r.stores.as_deref() {
            let c = Cmd::ChatStores {
                s: x.session.clone(),
                read: x.waits.read,
            };
            r.busy = true;
            return vec![c];
        }
        #[cfg(feature = "dex")]
        if r.order {
            r.busy = true;
            let id = r.prepared.id.clone();
            self.writes += 1;
            return vec![Cmd::DexPlace { id }];
        }
        // a topic write (CLI-PQC-0021): signed now, relayed, or sent only within this review's quote
        #[cfg(feature = "pqchat")]
        if r.app && r.prepared.id.starts_with(crate::runner::TOPIC_ID) {
            r.busy = true;
            let id = r.prepared.id.clone();
            self.writes += 1;
            return vec![Cmd::TopicConfirm { id }];
        }
        // a vault write (CLI-SDK-0036): signed now, sent only within this review's quote (the Runner decides by the crate)
        #[cfg(feature = "pqvault")]
        if r.app {
            r.busy = true;
            let id = r.prepared.id.clone();
            self.writes += 1;
            return vec![Cmd::VaultConfirm { id }];
        }
        // the whole registration reviewed: exactly that value signed, nothing sent
        if r.whole() {
            r.busy = true;
            let id = r.prepared.id.clone();
            self.writes += 1;
            return vec![Cmd::RegisterSign { id }];
        }
        let Some(q) = r.quote.clone() else {
            return vec![];
        };
        r.busy = true;
        let c = match r.resend.clone() {
            Some(op) => Cmd::OpResend {
                op,
                quote: Box::new(q),
            },
            None => Cmd::OpSubmit {
                id: r.prepared.id.clone(),
                quote: Box::new(q),
            },
        };
        self.writes += 1;
        vec![c]
    }

    /// The review closed (its operation submitted or resent).
    fn close_review(&mut self) {
        if let Some(Dialog::Review { seed }) = self.dialog.take() {
            if let Some(h) = self.held.get_mut(&seed) {
                h.review = None;
            }
        }
    }

    /// A resend's prepared value `new` (the same request again): the review of the stored operation's fields with the new
    /// value's quote (its id), on the row's path; confirm resends (`op resend`).
    fn open_resend(&mut self, seed: &str, new: Shown) -> Vec<Cmd> {
        let Some(Dialog::Resending { op, .. }) = self.dialog.take() else {
            return vec![];
        };
        let Some((stored, (_, _, path, payer))) = self
            .activity
            .get(&op)
            .and_then(|r| Some((r.shown.clone()?, r.again.clone()?)))
        else {
            return vec![];
        };
        let shown = Shown {
            id: new.id,
            ..stored
        };
        // a native payer picked back then is one of the seed's accounts still (an imported key's: the SDK's quote says)
        let gone = |k: &KeyRef| {
            let all = self.accounts.all(&self.seeds);
            matches!(k, KeyRef::Native { .. })
                && !all
                    .iter()
                    .any(|r| send::key_ref(&r.info).as_ref() == Some(k))
        };
        let payer = match payer {
            Ok(Some(k)) if gone(&k) => Err(send::PAYER_NOTE),
            p => p,
        };
        let out = self.open_review(seed, shown, path, None);
        if let Some(r) = self.review_mut() {
            r.resend = Some(op);
            r.payer = payer;
        }
        out
    }

    /// The review left: back to its form, its plain fields kept (`note` on it), or closed; nothing signed.
    fn back_to_form(&mut self, note: Option<&'static str>) -> Vec<Cmd> {
        let r = match self.dialog.take() {
            Some(Dialog::Review { seed }) => self.held.get_mut(&seed).and_then(|h| h.review.take()),
            Some(Dialog::Local(r)) => Some(r),
            _ => None,
        };
        let Some(r) = r else {
            return vec![];
        };
        // the payer picker marks a balance below the quote the user saw (CLI-TUI-0013)
        let max_cost = r.quote.as_ref().map(|q| q.max_cost.clone());
        if let Some(mut f) = r.form {
            if let Some(c) = f.op.as_deref_mut() {
                c.max_cost = max_cost.or(c.max_cost.take());
            }
            f.again(note);
            self.dialog = Some(Dialog::Form(f));
        }
        vec![]
    }

    /// A new seed's gate, words or check left before the check passed: said, since nothing shows the words again
    /// (CLI-TUI-0004).
    fn words_left(&mut self) {
        let open = match &self.dialog {
            Some(Dialog::Form(f)) => matches!(f.kind, Kind::Gate | Kind::Check),
            Some(Dialog::Reveal { .. } | Dialog::Purge { .. }) => true,
            _ => false,
        };
        if open {
            self.seeds.note = Some(Note::Said(WORDS_LEFT));
        }
    }

    fn act_form(&mut self, a: Action) -> Vec<Cmd> {
        if a == Action::Back {
            // an erase of the focused field's stored secret is taken back first
            if self
                .form()
                .and_then(Form::field)
                .is_some_and(|x| x.unerase())
            {
                return vec![];
            }
            if self.form().is_some() {
                self.words_left();
            }
            // nothing works before this user profile's passphrase: leaving its form locks it
            if self.sealed_first() && self.form().is_some() {
                return self.switch();
            }
            #[cfg(feature = "pqchat")]
            if self.form().is_some_and(|f| f.kind == Kind::OldMatrix) {
                return self.old_matrix_answer(false);
            }
            return match self.form() {
                Some(_) => self.close(),
                None => vec![],
            };
        }
        let Some(f) = self.form() else {
            return vec![];
        };
        let n = f.fields.len().max(1);
        match a {
            Action::Delete => {
                send::touched(f);
                if let Some(x) = f.field() {
                    x.pop();
                }
                vec![]
            }
            Action::PrevPayer => {
                send::pick(f, -1);
                vec![]
            }
            Action::NextPayer => {
                send::pick(f, 1);
                vec![]
            }
            Action::NextField => {
                let out = ask_word(f, f.focus);
                f.focus = (f.focus + 1) % n;
                out
            }
            Action::PrevField => {
                let out = ask_word(f, f.focus);
                f.focus = (f.focus + n - 1) % n;
                out
            }
            Action::Open if f.focus + 1 < n => {
                let out = ask_word(f, f.focus);
                f.focus += 1;
                out
            }
            Action::Open => self.submit(),
            _ => vec![],
        }
    }

    /// The form's last Enter. Refused on the form itself (its note said, nothing sent), it takes keys again.
    fn submit(&mut self) -> Vec<Cmd> {
        let out = self.submit_form();
        if let Some(f) = self.form().filter(|f| f.note.is_some()) {
            f.again(f.note);
        }
        out
    }

    fn submit_form(&mut self) -> Vec<Cmd> {
        // a stored value no field here can hold is never written over (a vault edit leaves such a field out of its changes)
        if let Some(f) = self.form().filter(|f| !edits(f.kind)) {
            if f.fields.iter().any(|x| x.kept.is_some()) {
                f.note = Some(KEPT);
                return vec![];
            }
        }
        if let Some(out) = self.profile_submit() {
            return out;
        }
        // plan T14 part C: a topics form (a list chosen, or a write and its payer)
        #[cfg(feature = "pqchat")]
        if let Some(out) = self.topics_submit() {
            return out;
        }
        // plan T14 part B1: a chat form (the login, the recovery key, a message)
        #[cfg(feature = "pqchat")]
        if let Some(out) = self.chat_submit() {
            return out;
        }

        let pending = self.pending_seed();
        let label = self
            .dialog
            .as_ref()
            .and_then(Dialog::seed)
            .and_then(|s| self.seeds.labels.get(s))
            .cloned();
        // a view's form acts on what it named when it opened, or on nothing
        let gone = match &self.dialog {
            Some(Dialog::Form(f)) => f.target.gone(&self.accounts.view),
            _ => None,
        };
        let Some(f) = self.form() else {
            return vec![];
        };
        f.note = gone;
        if gone.is_some() {
            return vec![];
        }
        let seed = f.seed.clone().unwrap_or_default();
        let cmd = match f.kind {
            // plan T14 part A: a vault form's command (the unlock, or a write and its payer)
            #[cfg(feature = "pqvault")]
            Kind::Op(ops::Op::Vault(v)) => match vault::vault_cmd(v, f) {
                Ok(c) => c,
                Err(note) => {
                    f.note = Some(note);
                    return vec![];
                }
            },
            Kind::Transfer | Kind::Pay | Kind::Cancel | Kind::Op(_) => match send::request(f) {
                Ok((req, path)) => {
                    if let Some(op) = &mut f.op {
                        op.path = path;
                    }
                    prepare(seed, req)
                }
                Err(note) => {
                    f.note = Some(note);
                    return vec![];
                }
            },
            Kind::Generate | Kind::Import => match new_seed(f) {
                Ok(c) => c,
                Err(note) => {
                    f.note = note;
                    return vec![];
                }
            },
            // `profile_submit` took them
            Kind::ProfileOpen
            | Kind::ProfileHidden
            | Kind::ProfileProtect
            | Kind::ProfileCreate
            | Kind::ProfileCreateHidden
            | Kind::ProfileExport
            | Kind::ProfileImport
            | Kind::ProfileChoices => return vec![],
            #[cfg(feature = "pqchat")]
            Kind::OldMatrix => return vec![],
            Kind::Unlock => match f.fields.first_mut().map(|x| x.take()) {
                Some(Ok(passphrase)) => Cmd::VaultUnlock { seed, passphrase },
                _ => return vec![],
            },
            Kind::Hidden => match hidden(f, seed) {
                Ok(c) => c,
                Err(note) => {
                    f.note = note;
                    return vec![];
                }
            },
            Kind::Remove => {
                let ok = f.fields.first().zip(label).is_some_and(|(x, l)| x.is(&l));
                f.fields.iter_mut().for_each(|x| x.clear());
                if !ok {
                    f.note = Some(LABEL_WRONG);
                    return vec![];
                }
                if pending && !f.second {
                    f.second = true;
                    f.note = Some(LABEL_AGAIN);
                    return vec![];
                }
                Cmd::VaultRemove {
                    seed,
                    unbacked: pending,
                }
            }
            Kind::Gate => {
                let ok = f.fields.first().is_some_and(|x| x.is(GATE_WORD));
                f.fields.iter_mut().for_each(|x| x.clear());
                if !ok {
                    f.note = Some(TYPE_REVEAL);
                    return vec![];
                }
                Cmd::BackupReveal { seed }
            }
            Kind::Check => {
                if f.fields.iter().any(|x| x.is_empty()) {
                    f.note = Some(EMPTY);
                    return vec![];
                }
                match join(f.fields.iter(), 3 * WORD) {
                    Ok(answers) => Cmd::BackupVerify { seed, answers },
                    Err(c) => {
                        f.note = Some(c);
                        return vec![];
                    }
                }
            }
        };
        f.busy = true;
        vec![cmd]
    }

    /// Whether the dialog's seed has its backup pending.
    fn pending_seed(&self) -> bool {
        let Some(id) = self.dialog.as_ref().and_then(Dialog::seed) else {
            return false;
        };
        self.seeds
            .rows
            .iter()
            .any(|r| r.id == id && r.marks.contains(&Mark::BackupPending))
    }

    /// The dialog closed; the cells overwritten when it held a secret.
    fn close(&mut self) -> Vec<Cmd> {
        match self.dialog.take() {
            Some(d) if d.secret() => vec![Cmd::Overwrite],
            _ => vec![],
        }
    }

    /// Leaving the reveal: overwritten, then the purge offer where the alternate screen was not confirmed, else the check.
    fn leave_reveal(&mut self, seed: String) -> Vec<Cmd> {
        let mut out = self.close();
        if self.alt_confirmed {
            out.extend(self.challenge(seed));
        } else {
            self.dialog = Some(Dialog::Purge { seed });
        }
        out
    }

    fn challenge(&mut self, seed: String) -> Vec<Cmd> {
        self.dialog = Some(Dialog::Form(Form::check(&seed)));
        vec![Cmd::BackupChallenge { seed }]
    }

    /// Every seed locked: the dialogs closed, the cells overwritten, the seed list shown.
    fn lock_seeds(&mut self) -> Vec<Cmd> {
        self.suspend();
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    }

    /// The user's lock of every seed.
    fn lock_all(&mut self) -> Vec<Cmd> {
        #[allow(unused_mut)]
        let mut out = self.lock_seeds();
        // plan T14 part B1: the Matrix client closed with every seed
        #[cfg(feature = "pqchat")]
        out.extend(self.chat_forget(None));
        out
    }

    /// A result of a command; a quit waiting for the signed rows ends when none waits.
    pub fn msg(&mut self, m: Msg) -> Vec<Cmd> {
        let mut out = self.msg_of(m);
        out.extend(self.payer_reads());
        out.extend(self.quit_check(None));
        out
    }

    fn msg_of(&mut self, m: Msg) -> Vec<Cmd> {
        if m.code() == Some("Internal") {
            return vec![Cmd::Exit(Exit::Internal)];
        }
        #[cfg(feature = "pqchat")]
        if matches!(m, Msg::Unlocked(_, Ok(()))) {
            self.idle_locked = false;
        }
        let m = match m {
            // its form was closed (a lock) or its resend left, and another request sent since
            Msg::Asked(n, _) if n != self.asked => return vec![],
            Msg::Asked(_, m) => *m,
            m => m,
        };
        let m = match m {
            Msg::UserProfiles(r) => return self.profiles_listed(r),
            Msg::ProfileOpened(r) => return self.profile_opened(r),
            Msg::ProfileProtected(r) => return self.profile_protected(r),
            Msg::ProfilePreviewed(r) => return self.profile_previewed(r),
            Msg::ProfileMade(r) => return self.profile_made(r),
            Msg::ProfileExported(r) => return self.profile_exported(r),
            m => m,
        };
        #[cfg(feature = "pqvault")]
        let m = match self.vault_msg(m) {
            Ok(out) => return out,
            Err(m) => *m,
        };
        #[cfg(feature = "pqchat")]
        let m = match self.topics_msg(m) {
            Ok(out) => return out,
            Err(m) => *m,
        };
        #[cfg(feature = "pqchat")]
        let m = match self.chat_msg(m) {
            Ok(out) => return out,
            Err(m) => *m,
        };

        let on = self
            .dialog
            .as_ref()
            .and_then(Dialog::seed)
            .map(str::to_owned);
        let waiting =
            |k: Kind| matches!(&self.dialog, Some(Dialog::Form(f)) if f.kind == k && f.busy);
        let on_seed = |k: Kind, s: &String| waiting(k) && on.as_ref() == Some(s);
        let operation = waiting(Kind::Transfer)
            || waiting(Kind::Pay)
            || waiting(Kind::Cancel)
            || matches!(&self.dialog, Some(Dialog::Form(f)) if matches!(f.kind, Kind::Op(_)) && f.busy);
        let resending =
            |s: &String| matches!(&self.dialog, Some(Dialog::Resending { seed, .. }) if seed == s);
        match m {
            Msg::Seen {
                chain,
                node,
                failed,
            } => {
                if let Some((status, code, detail)) = node {
                    self.refusal = Some(NodeRefusal {
                        code: if code.is_empty() {
                            crate::ui::text::inert_value(&format!(
                                "it gave no code (HTTP {status})"
                            ))
                        } else {
                            crate::ui::text::node_code(&code)
                        },
                        detail: detail.as_deref().map(crate::ui::text::inert_detail),
                        open: false,
                    });
                }
                if let Some(c) = chain {
                    for (i, k) in failed {
                        self.endpoints.failed(&c, i, k);
                    }
                }
                vec![]
            }
            Msg::Seeds(r) => {
                let ok = r.is_ok();
                self.seeds.read(r);
                let reread = ok && std::mem::take(&mut self.reread_seeds);
                if reread {
                    self.reread = self.seeds.rows.iter().map(|r| r.id.clone()).collect();
                }
                if ok && (self.screen == Screen::Accounts || reread) {
                    self.accounts.keep(&self.seeds);
                    return self.accounts.reads(&self.seeds);
                }
                vec![]
            }
            Msg::Accounts { seed, chain, r } => {
                // the activity list read again: each of the seed's accounts' operations on each chain
                let mut out = vec![];
                if chain.is_none() && r.is_ok() && self.reread.remove(&seed) {
                    for i in r.iter().flatten() {
                        for c in &self.accounts.chains {
                            out.push(Cmd::WalletHistory {
                                account: i.id_text.clone(),
                                chain: c.key.clone(),
                            });
                        }
                    }
                }
                self.accounts.read(seed, chain, r);
                self.accounts.keep(&self.seeds);
                out
            }
            Msg::Tokens { chain, r } => {
                match &mut self.accounts.view {
                    View::Balances(b) if b.chain == chain => b.set_tokens(r),
                    // plan T9: a pair token is `listed` only on the chain profile's list (an error: every token unlisted)
                    #[cfg(feature = "dex")]
                    View::Dex(d) if d.chain == chain => {
                        d.listed = r.ok().map(|l| {
                            l.into_iter()
                                .filter(|t| t.listed)
                                .map(|t| t.address)
                                .collect()
                        });
                    }
                    _ => {}
                }
                vec![]
            }
            Msg::Balances { id, chain, r } => {
                if let View::Balances(b) = &mut self.accounts.view {
                    if b.id_text == id && b.chain == chain {
                        b.set_balances(r.clone());
                    }
                }
                // the payer picker's list (CLI-TUI-0013): a balance not read stays so, never 0
                if let Some(Dialog::Form(f)) = &mut self.dialog {
                    let native = r.clone().map(|b| b.native.unwrap_or_else(|| "none".into()));
                    send::payer_balance(f, &id, &chain, native);
                }
                if let Some(rv) = self.review_mut() {
                    let payer = rv.quote.as_ref().and_then(|q| q.payer.as_deref());
                    if payer == Some(id.as_str()) && rv.prepared.chain == chain {
                        rv.payer_balance =
                            Some(r.map(|b| b.native.unwrap_or_else(|| "none".into())));
                        rv.redrawn();
                    }
                }
                vec![]
            }
            // the payer picker's imports (owner 2026-11-30): the open ones join the payers, their balances read; a refusal
            // leaves the derived payers as they are
            Msg::ImportedKeys { seed, r: Ok(rows) } => match &mut self.dialog {
                Some(Dialog::Form(f)) => {
                    let chain = f.op.as_ref().map(|c| c.chain.clone()).unwrap_or_default();
                    send::imported(f, &seed, &rows)
                        .into_iter()
                        .map(|id| Cmd::WalletBalances {
                            id,
                            chain: chain.clone(),
                        })
                        .collect()
                }
                _ => vec![],
            },
            Msg::ImportedKeys { .. } => vec![],
            Msg::Generated(r) if waiting(Kind::Generate) => match r {
                Ok(info) => {
                    let mut out = self.close();
                    self.dialog = Some(Dialog::Form(Form::gate(&info.id)));
                    out.push(Cmd::VaultSeeds);
                    out
                }
                Err(code) => self.refused(code),
            },
            Msg::Imported(r) if waiting(Kind::Import) => self.done(r.map(|_| ())),
            Msg::Unlocked(s, r) if on_seed(Kind::Unlock, &s) => self.done(r),
            Msg::Removed(r) if waiting(Kind::Remove) => self.done(r),
            Msg::Hidden(s, r) if on_seed(Kind::Hidden, &s) => match r {
                Ok(id) => {
                    self.seeds.hidden.push(HiddenSet { seed: s, id });
                    self.close()
                }
                Err(code) => self.refused(code),
            },
            Msg::Revealed(s, r) if on_seed(Kind::Gate, &s) => match r {
                Ok(words) => {
                    self.dialog = Some(Dialog::Reveal { seed: s, words });
                    vec![]
                }
                Err(code) => self.refused(code),
            },
            Msg::Challenge(s, r) if on_seed(Kind::Check, &s) => match r {
                Ok(p) => {
                    if let Some(Dialog::Form(f)) = &mut self.dialog {
                        f.ask(&p);
                    }
                    vec![]
                }
                Err(code) => self.refused(code),
            },
            Msg::Verified(s, r) if on_seed(Kind::Check, &s) => match r {
                Ok(true) => {
                    let mut out = self.close();
                    out.push(Cmd::VaultConfirmBackup { seed: s });
                    out
                }
                Ok(false) => {
                    if let Some(Dialog::Form(f)) = &mut self.dialog {
                        f.fields.iter_mut().for_each(|x| x.clear());
                        f.note = Some(WRONG_WORD);
                    }
                    vec![Cmd::BackupChallenge { seed: s }]
                }
                Err(code) => self.refused(code),
            },
            Msg::Prepared { seed, r } if resending(&seed) => match r {
                Ok(shown) => self.open_resend(&seed, shown),
                Err(code) => {
                    if let Some(Dialog::Resending { note, .. }) = &mut self.dialog {
                        *note = Some(code);
                    }
                    vec![]
                }
            },
            Msg::Prepared { seed, r } if operation => {
                if on.as_ref() != Some(&seed) {
                    return vec![];
                }
                match r {
                    Ok(mut shown) => match self.dialog.take() {
                        Some(Dialog::Form(mut f)) => {
                            // the terms are the venue's word: a cancel that closes another order than the one listed is not reviewed
                            #[cfg(feature = "dex")]
                            if let (Target::Dex(Some(k)), Kind::Op(ops::Op::DexCancel)) =
                                (&self.target, f.kind)
                            {
                                if !crate::vm::dex::closes(k, &shown) {
                                    f.again(Some(crate::vm::target::ORDER_OTHER));
                                    self.dialog = Some(Dialog::Form(f));
                                    return vec![];
                                }
                            }
                            f.busy = false;
                            f.note = None;
                            // CLI-TUI-0009: a second operation on a lane or `payNo` in flight is refused before its review
                            let (from, batch, pay_no) = lane_of(&shown);
                            let cancel = is_cancel(&shown.entry);
                            if cancel {
                                let said = self.activity.cancels(&shown);
                                shown.fields.extend(said);
                            }
                            // an order's lane is the venue's, not an envelope's: no operation of the lane blocks it
                            let ops = if is_order(&shown.entry) {
                                vec![]
                            } else {
                                self.activity.blocking(
                                    &shown.chain,
                                    &from,
                                    batch.as_deref(),
                                    pay_no.as_deref(),
                                    cancel,
                                )
                            };
                            if !ops.is_empty() {
                                self.dialog = Some(Dialog::Blocked {
                                    seed,
                                    ops,
                                    form: Box::new(f),
                                });
                                return vec![];
                            }
                            let path =
                                f.op.as_ref()
                                    .map_or(SubmitPath::Auto { payer: None }, |o| o.path.clone());
                            self.open_review(&seed, shown, path, Some(f))
                        }
                        d => {
                            self.dialog = d;
                            vec![]
                        }
                    },
                    Err(code) => self.refused(code),
                }
            }
            // plan T8: a decrypted balance is stored for its form's row and drawn; nothing is sent, read or timed from it
            Msg::Decrypted { seed, r } if operation && on.as_ref() == Some(&seed) => match r {
                Ok((amount, block)) => {
                    if let Some(Dialog::Form(f)) = &self.dialog {
                        if let Some(d) = decrypted(f, &amount, block) {
                            let held = &mut self.held.entry(seed).or_default().decrypted;
                            held.retain(|x| {
                                (x.family, &x.account, &x.chain, &x.token, &x.part)
                                    != (d.family, &d.account, &d.chain, &d.token, &d.part)
                            });
                            held.push(d);
                        }
                    }
                    self.close()
                }
                Err(code) => self.refused(code),
            },
            Msg::Registration { seed, r } if operation => {
                if on.as_ref() != Some(&seed) {
                    return vec![];
                }
                self.registration(&seed, r)
            }
            Msg::RegisterSigned { id, r } => {
                self.writes = self.writes.saturating_sub(1);
                self.registration_signed(&id, r)
            }
            Msg::RegistryStored { id, serial } => {
                self.registration_moved(&id, Some(serial), State::Stored)
            }
            #[cfg(feature = "dex")]
            Msg::DexRead {
                chain,
                read,
                market,
                maker,
                r,
            } => {
                match &mut self.accounts.view {
                    // another account's orders are never listed as this one's
                    View::Dex(d) if d.chain == chain && maker.is_none_or(|m| m == d.maker) => {
                        d.set(read, market, r);
                        // the first market's reads once the markets came
                        if read == crate::vm::dex::Read::Markets && d.market.is_none() {
                            return market_reads(d);
                        }
                        vec![]
                    }
                    _ => vec![],
                }
            }
            // plan T9: the order placed (or not): the review closed, the view says so, the orders read again
            #[cfg(feature = "dex")]
            Msg::Placed { id, r } => {
                self.writes = self.writes.saturating_sub(1);
                let mine = self
                    .review()
                    .is_some_and(|rv| rv.busy && rv.prepared.id == id);
                if !mine {
                    return vec![];
                }
                self.close_review();
                let View::Dex(d) = &mut self.accounts.view else {
                    return vec![];
                };
                d.note = Some(crate::ui::text::inert_value(&match r {
                    Ok(hash) => format!("placed: order {hash}"),
                    Err(c) => format!(
                        "not placed: {}; a gateway may hold it: read your orders",
                        crate::ui::messages::said(c)
                    ),
                }));
                vec![Cmd::DexRead {
                    chain: d.chain.clone(),
                    read: crate::vm::dex::Read::Orders,
                    market: None,
                    maker: Some(d.maker.clone()),
                }]
            }
            #[cfg(feature = "admin")]
            Msg::Create3 { id, r } => {
                if let Some(rv) = self.review_mut().filter(|rv| rv.prepared.id == id) {
                    rv.preview = Some(r);
                    rv.redrawn();
                }
                vec![]
            }
            Msg::Quoted { id, serial, r } => {
                let Some(rv) = self.review_mut() else {
                    return vec![];
                };
                if rv.prepared.id != id || rv.serial != serial {
                    return vec![];
                }
                match r {
                    Ok(q) => {
                        // CLI-TUI-0013: a self-relay's payer is shown with its balance, read now
                        let read = q.payer.clone().map(|id| Cmd::WalletBalances {
                            id,
                            chain: rv.prepared.chain.clone(),
                        });
                        rv.quote = Some(q);
                        rv.payer_balance = None;
                        rv.void();
                        return read.into_iter().collect();
                    }
                    Err(code) if rv.reg.is_some() => {
                        return self.registration_end(End::Refused(code))
                    }
                    Err("PreparedStale") => return self.back_to_form(Some(STALE)),
                    // a vault write with no gas row (CLI-PQV-0018): reviewed unquoted, so its send always takes a second review
                    Err("GasUnquoted") if rv.app => {
                        rv.unquoted = true;
                        rv.void();
                    }
                    Err(code) => rv.note = Some(Said::Quote(code)),
                }
                vec![]
            }
            Msg::Submitted {
                id,
                chain,
                entry,
                r,
            } => {
                self.writes = self.writes.saturating_sub(1);
                let mine = self
                    .review()
                    .filter(|rv| rv.busy && rv.prepared.id == id && rv.resend.is_none());
                // what the review showed and the request, kept on the row for resend
                let kept = mine.map(|rv| {
                    let again = rv
                        .form
                        .as_ref()
                        .and_then(|f| send::request(f).ok())
                        .filter(|(req, _)| req.resendable())
                        .map(|(req, _)| (rv.seed.clone(), req, rv.path.clone(), payer(rv)));
                    (rv.prepared.clone(), again)
                });
                let writes = mine.is_some_and(|rv| rv.reg.is_some());
                let mine = mine.is_some();
                match r {
                    // CLI-TUI-0009: the row exists, whatever the send does: an activity row, never an error
                    Ok(op) => {
                        let (shown, again) = kept.map_or((None, None), |(s, a)| (Some(s), a));
                        self.activity.add(op.clone(), chain, entry, shown, again);
                        // a registration's next write: its own review, its quote once this one landed
                        if writes {
                            return self.registration_moved(&id, None, State::Sent(op));
                        }
                        if mine {
                            self.close_review();
                            self.screen = Screen::Activity;
                        }
                        vec![]
                    }
                    Err(code) if writes => self.registration_end(End::Refused(code)),
                    Err("PreparedStale") if mine => self.back_to_form(Some(STALE)),
                    Err(code) => {
                        if let Some(rv) = self.review_mut().filter(|_| mine) {
                            rv.busy = false;
                            rv.note = Some(Said::NothingSigned(code));
                        }
                        vec![]
                    }
                }
            }
            Msg::Resent { op, r } => {
                self.writes = self.writes.saturating_sub(1);
                let mine = self
                    .review()
                    .is_some_and(|rv| rv.busy && rv.resend.as_ref() == Some(&op));
                match r {
                    Ok(()) => {
                        if mine {
                            self.close_review();
                            self.screen = Screen::Activity;
                        }
                    }
                    Err(code) => {
                        if let Some(rv) = self.review_mut().filter(|_| mine) {
                            rv.busy = false;
                            rv.note = Some(Said::NothingSent(code));
                        }
                    }
                }
                vec![]
            }
            Msg::Resumed(r) => {
                self.writes = self.writes.saturating_sub(1);
                // its rows are listed as their events come (they may come after this answer); once all came, the list read
                // again names their chain and entry
                if self.activity.resumed(r.ok()) {
                    self.reread()
                } else {
                    vec![]
                }
            }
            Msg::History { account, chain, r } => match r {
                Ok(items) => {
                    self.activity.failed = None;
                    items
                        .iter()
                        .filter(|i| {
                            self.activity
                                .listed(&i.op, &chain, &i.entry, &account, &i.state)
                        })
                        .map(|i| Cmd::OpState { op: i.op.clone() })
                        .collect()
                }
                Err(code) => {
                    self.activity.failed = Some(code);
                    vec![]
                }
            },
            Msg::OpRead { op, r } => {
                match r {
                    Ok(state) => {
                        self.activity.state(&op, &state, false);
                        return self.registration_followed();
                    }
                    Err(_) => {
                        if let Some(row) = self.activity.get_mut(&op) {
                            row.reading = false;
                        }
                    }
                }
                vec![]
            }
            Msg::Confirmed(r) => {
                if let Err(code) = r {
                    self.seeds.note = Some(Note::Code(code));
                }
                vec![Cmd::VaultSeeds]
            }
            Msg::WordInList(i, yes) => {
                if let Some(Dialog::Form(f)) = &mut self.dialog {
                    if let Some(x) = f.fields.get_mut(i).filter(|x| x.check == Check::Asked) {
                        x.check = if yes { Check::InList } else { Check::NotInList };
                    }
                }
                vec![]
            }
            // a seed opened after its form was closed (a lock came first): locked again at once, a new one's words forgotten
            Msg::Generated(Ok(i)) => {
                self.seeds.note = Some(Note::Said(WORDS_LEFT));
                vec![Cmd::VaultLock { seed: i.id }]
            }
            Msg::Imported(Ok(i)) => vec![Cmd::VaultLock { seed: i.id }],
            Msg::Unlocked(seed, Ok(())) | Msg::Hidden(seed, Ok(_)) => vec![Cmd::VaultLock { seed }],
            // `Failed`, `Locked`, and a result for a dialog no longer open (locked, left): nothing to show
            _ => vec![],
        }
    }

    /// A form's call succeeded: closed, the list read again.
    fn done(&mut self, r: R<()>) -> Vec<Cmd> {
        match r {
            Ok(()) => {
                let mut out = self.close();
                out.push(Cmd::VaultSeeds);
                out
            }
            Err(code) => self.refused(code),
        }
    }

    /// A form's call failed: its code on the form, which takes keys again.
    fn refused(&mut self, code: &'static str) -> Vec<Cmd> {
        if let Some(Dialog::Local(_)) = &self.dialog {
            return self.back_to_form(Some(code));
        }
        if let Some(Dialog::Form(f)) = &mut self.dialog {
            f.again(Some(code));
        }
        vec![]
    }

    /// What the view models hold of `seed` dropped (CLI-TUI-0016, Fable U17): its per-seed models, its hidden sets, a dialog
    /// on it (overwritten when it held a secret).
    fn forget(&mut self, seed: &str) -> Vec<Cmd> {
        self.held.remove(seed);
        // plan T14 part A: a revealed vault field overwritten, the view (its items) closed, every vault locked
        #[cfg(feature = "pqvault")]
        let mut out = self.vault_hide();
        #[cfg(feature = "pqvault")]
        if std::mem::take(&mut self.vaults_open) {
            out.push(Cmd::VaultsLock);
        }
        #[cfg(not(feature = "pqvault"))]
        let mut out = vec![];
        // plan T14 part B1: the Matrix client opened for this seed's UA closed, but not by the idle lock
        #[cfg(feature = "pqchat")]
        if !self.idle_locked {
            out.extend(self.chat_forget(Some(seed)));
        }
        self.accounts.forget(seed);
        self.seeds.hidden.retain(|h| h.seed != seed);
        if self.dialog.as_ref().and_then(Dialog::seed) == Some(seed) {
            out.extend(self.close());
        }
        // a form of another seed or of none: an import closed, its words wiped; any other's typed secrets wiped
        match &self.dialog {
            Some(Dialog::Form(f)) if f.kind == Kind::Import => out.extend(self.close()),
            _ => {
                if let Some(f) = self.form().filter(|f| f.has_secret()) {
                    f.again(f.note);
                }
            }
        }
        out
    }

    /// An SDK event: the models it touches are read again; it never moves focus (CLI-TUI-0008 (7)) and never moves the idle
    /// deadline.
    pub fn event(&mut self, e: &scaas_sdk::Event) -> Vec<Cmd> {
        let mut out = self.event_of(e);
        out.extend(self.quit_check(None));
        out
    }

    fn event_of(&mut self, e: &scaas_sdk::Event) -> Vec<Cmd> {
        use scaas_sdk::Event as E;
        match e {
            E::SeedLocked { seed } => {
                let mut out = self.forget(seed);
                out.push(Cmd::VaultSeeds);
                out
            }
            E::HiddenOpsAbandoned { count } => {
                self.seeds.note = Some(Note::Abandoned(*count));
                vec![]
            }
            // missed events: everything shown read again (spec §11), never an error
            E::Lagged { .. } => {
                // a resumed row's event may be among those missed: the list read again lists it
                self.activity.resumed(None);
                let mut out = self.reread();
                out.extend(self.accounts.balance_reads());
                out
            }
            // another process changed the SDK's state (Fable I2): the list read again
            E::StateChanged { .. } => self.reread(),
            // a new log of an account on `chain` may be an operation's landing: the rows in flight there read
            E::HistoryAdded { chain, .. } => self
                .activity
                .follow(Some(chain))
                .into_iter()
                .map(|op| Cmd::OpState { op })
                .collect(),
            E::BalanceChanged { account, chain, .. } => match &self.accounts.view {
                View::Balances(b) if b.about(account, chain) => vec![Cmd::WalletBalances {
                    id: b.id_text.clone(),
                    chain: b.chain.clone(),
                }],
                _ => vec![],
            },
            // a model changes, never the focus (CLI-TUI-0008 (7))
            E::OpState { op, state } => {
                if self.activity.state(op, state, true) {
                    return self.reread();
                }
                self.registration_followed()
            }
            E::SeedUnlocked { .. }
            | E::KeystoreChanged { .. }
            | E::KeystoreMismatch { .. }
            | E::KeystoreRollback => vec![Cmd::VaultSeeds],
            // a pool's note changed (known by its name): no screen shows a pool's notes, so nothing is redrawn, and nothing is
            // asked for it (CLI-TUI-0003)
            #[cfg(feature = "zether-anon")]
            E::ZetherAnonNoteChanged { .. } => vec![],
            #[cfg(feature = "pqz")]
            E::PqzAnonNoteChanged { .. } => vec![],
            // the user profile's store (CLI-UPR-0022): said, and the seeds read again, as for the keystore's
            E::ProfileIndexMismatch
            | E::ProfileRollback
            | E::ProfileDamaged
            | E::ProfileKeychainStale => {
                self.seeds.note = crate::user_profile::event_code(e).map(Note::Said);
                vec![Cmd::VaultSeeds]
            }
        }
    }

    /// The tick, `now` on the idle clock (`idle::now`): past the deadline, every seed locked and the seed list shown.
    pub fn tick(&mut self, now: Duration) -> Vec<Cmd> {
        let mut out = vec![];
        if self.idle.due(now) {
            out = self.lock_seeds();
            // the idle lock locks the seeds, not the user profile (Q-UP6): the Matrix client and the part `pqchat` stay open
            #[cfg(feature = "pqchat")]
            {
                self.idle_locked = true;
            }
        }
        // following (CLI-TUI-0003): the rows in flight read, never sent
        if self.follow_at.is_none_or(|t| now >= t) {
            self.follow_at = Some(now + FOLLOW);
            out.extend(
                self.activity
                    .follow(None)
                    .into_iter()
                    .map(|op| Cmd::OpState { op }),
            );
        }
        #[cfg(feature = "pqvault")]
        out.extend(self.vault_tick(now));
        out.extend(self.quit_check(Some(now)));
        out
    }

    /// Before the process stops (`SIGTSTP`) and at a lock: the dialogs closed, the seed list.
    pub fn suspend(&mut self) {
        self.words_left();
        self.dialog = None;
        self.help = false;
        self.palette = None;
        self.seeds.search.active = false;
        if let Some(r) = &mut self.refusal {
            r.open = false;
        }
        self.screen = Screen::Seeds;
        self.accounts.view = View::List;
        self.accounts.search.active = false;
        if self.sealed_first() {
            self.dialog = self.sealing_form();
        }
    }

    /// After `SIGCONT`: the seed list, and the idle deadline checked at `now` (the clock may have run past it while stopped).
    pub fn cont(&mut self, now: Duration) -> Vec<Cmd> {
        self.suspend();
        let mut out = self.start();
        out.extend(self.tick(now));
        out
    }

    /// The frame `d` completed at `at`: what it drew is what was seen.
    pub fn frame_done(&mut self, d: Drawn, at: Instant) {
        // under a dialog the lines are the dialog's: every view stays where it was
        if !d.too_small && self.dialog.is_none() {
            let top = d.lines.start;
            match d.screen {
                Screen::Seeds => self.seeds.top = top,
                Screen::Activity => self.activity.top = top,
                Screen::Endpoints => self.endpoints.top = top,
                Screen::Accounts => match &mut self.accounts.view {
                    View::Balances(b) => b.top = top,
                    View::List => self.accounts.top = top,
                    #[cfg(any(feature = "zether", feature = "pqz"))]
                    View::Confidential { .. } => self.accounts.top = top,
                    View::Receive { .. } => {}
                    #[cfg(feature = "dex")]
                    View::Dex(x) => x.top = top,
                    #[cfg(feature = "pqvault")]
                    View::Vault(v) => v.top = top,
                    #[cfg(feature = "pqchat")]
                    View::Topics(t) => t.set_top(top),
                    #[cfg(feature = "pqchat")]
                    View::Chat(c) => c.top = top,
                },
                _ => {}
            }
        }
        if let Some(r) = self.review_mut() {
            r.frame(&d, at);
        }
        self.last = Some((d, at));
    }

    /// The frame, a pure function of the App and the area; what it drew.
    pub fn render(&self, f: &mut Frame) -> Drawn {
        let area = f.area();
        let small = layout::too_small(area);
        let mut d = Drawn {
            width: area.width,
            height: area.height,
            too_small: small,
            covered: small || self.help,
            screen: self.screen,
            lines: 0..0,
            len: 0,
            prompt: false,
        };
        if small {
            layout::draw_too_small(f);
            return d;
        }
        let map = self.keys.map;
        let foot = layout::footer(
            self.mode(),
            &self.actions(false),
            map,
            self.look,
            area.width,
        );
        let [banner, tabs, main, said, footer] = Layout::vertical([
            Constraint::Length(self.banner.len() as u16),
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(u16::from(self.refusal.is_some())),
            Constraint::Length(foot.len() as u16),
        ])
        .areas(area);
        if let Some(r) = &self.refusal {
            ui::messages::refusal_line(f, said, r, self.look);
        }
        let lines: Vec<Line> = self
            .banner
            .iter()
            .map(|b| ui::line(b, self.look.ascii))
            .collect();
        f.render_widget(Paragraph::new(lines), banner);
        let line = match self.user_profile.picking {
            true => layout::name(self.look),
            false => layout::tabs(self.screen, self.look),
        };
        f.render_widget(Paragraph::new(line), tabs);
        let review = self.review();
        let title = match (review, self.quitting) {
            (_, Some(_)) if self.leaving == Some(Exit::Switch) => "Locking the user profile",
            (_, Some(_)) => "Quitting",
            _ if self.user_profile.picking => "User profiles",
            (Some(r), _) if r.resend.is_some() => "Resend",
            (Some(_), _) => "Review",
            (None, _) => self.screen.title(),
        };
        let block = Block::bordered()
            .border_set(self.look.border())
            .title(format!(" {title} "));
        // the open user profile, a hidden one never by its name (CLI-UPR-0016)
        let block = match &self.user_profile.open {
            Some(o) => block.title_bottom(format!(" {} ", o.shown(self.look.ascii))),
            None => block,
        };
        let inner = block.inner(main);
        f.render_widget(block, main);
        if self.quitting.is_some() {
            let wait = self.quit_wait.unwrap_or(QUIT_WAIT).as_secs();
            ui::activity::quitting(f, inner, self.waits(), wait);
            d.covered = true;
            f.render_widget(Paragraph::new(foot), footer);
            return d;
        }
        d.lines = match (self.screen, &self.dialog) {
            (_, Some(d @ (Dialog::Blocked { .. } | Dialog::Resending { .. }))) => {
                ui::activity::dialog(f, inner, d, &self.activity, self.look)
            }
            (_, Some(Dialog::Review { .. } | Dialog::Local(_))) => match review {
                Some(r) => {
                    let gw = self
                        .gateways
                        .get(&r.prepared.chain)
                        .map_or(&[][..], |g| g.as_slice());
                    let (lines, len, prompt) =
                        ui::review::draw(f, inner, r, &self.limits, gw, self.look);
                    d.len = len;
                    d.prompt = prompt && !self.help;
                    lines
                }
                None => 0..0,
            },
            (_, Some(dialog @ Dialog::Ops { .. })) => {
                ui::backup::dialog(f, inner, dialog, &self.seeds, false, self.look)
            }
            (_, Some(dialog @ Dialog::Form(x))) if x.op.is_some() => {
                ui::backup::dialog(f, inner, dialog, &self.seeds, false, self.look)
            }
            (Screen::Seeds, Some(dialog)) => {
                let warn = self.remote || !self.alt_confirmed;
                ui::backup::dialog(f, inner, dialog, &self.seeds, warn, self.look)
            }
            (Screen::Seeds, None) if self.user_profile.picking => {
                ui::user_profile::picker(f, inner, &self.user_profile, self.look)
            }
            (Screen::Seeds, None) => ui::seeds::list(f, inner, &self.seeds, self.look),
            #[cfg(any(feature = "zether", feature = "pqz"))]
            (Screen::Accounts, _) if matches!(self.accounts.view, View::Confidential { .. }) => {
                let View::Confidential { family, id } = &self.accounts.view else {
                    return d;
                };
                let row = self.accounts.row(&self.seeds, id);
                let held = row
                    .as_ref()
                    .and_then(|r| self.held.get(&r.info.seed))
                    .map_or(&[][..], |h| h.decrypted.as_slice());
                let on = (row.as_ref(), self.accounts.chain.as_deref().unwrap_or(""));
                let (lines, len) = ui::confidential::draw(
                    f,
                    inner,
                    *family,
                    on,
                    held,
                    self.accounts.top,
                    self.look,
                );
                d.len = len;
                lines
            }
            #[cfg(feature = "dex")]
            (Screen::Accounts, _) if matches!(self.accounts.view, View::Dex(_)) => {
                let View::Dex(x) = &self.accounts.view else {
                    return d;
                };
                let (lines, len) = ui::dex::draw(f, inner, x, self.look);
                d.len = len;
                lines
            }
            #[cfg(feature = "pqvault")]
            (Screen::Accounts, _) if matches!(self.accounts.view, View::Vault(_)) => {
                let View::Vault(v) = &self.accounts.view else {
                    return d;
                };
                let (lines, len) = ui::vault::draw(f, inner, v, self.look);
                d.len = len;
                lines
            }
            #[cfg(feature = "pqchat")]
            (Screen::Accounts, _) if matches!(self.accounts.view, View::Chat(_)) => {
                let View::Chat(c) = &self.accounts.view else {
                    return d;
                };
                let (lines, len) = ui::chat::draw(f, inner, c, self.look);
                d.len = len;
                lines
            }
            #[cfg(feature = "pqchat")]
            (Screen::Accounts, _) if matches!(self.accounts.view, View::Topics(_)) => {
                let View::Topics(t) = &self.accounts.view else {
                    return d;
                };
                let (lines, len) = ui::topics::draw(f, inner, t, self.look);
                d.len = len;
                lines
            }
            (Screen::Accounts, _) => {
                ui::accounts::draw(f, inner, &self.accounts, &self.seeds, self.look)
            }
            (Screen::Activity, _) => ui::activity::draw(f, inner, &self.activity, self.look),
            (Screen::Endpoints, _) => {
                let (lines, len) = ui::endpoints::draw(f, inner, &self.endpoints, self.look);
                d.len = len;
                lines
            }
            (Screen::Settings, _) => ui::settings::draw(f, inner, &self.settings, self.look),
        };
        f.render_widget(Paragraph::new(foot), footer);
        if self.help {
            layout::help(f, main, &self.screen_actions(), map, self.look);
        }
        if let Some(r) = self.refusal.as_ref().filter(|r| r.open) {
            ui::messages::detail(f, main, r, self.look);
            d.covered = true;
        }
        if let Some(p) = &self.palette {
            layout::palette(f, main, p, &self.palette_entries(), map, self.look);
            d.covered = true;
        }
        d
    }
}

/// An import word field left: its word asked of the SDK's list once (none for an empty field or another form).
fn ask_word(f: &mut Form, i: usize) -> Vec<Cmd> {
    if f.kind != Kind::Import || !IMPORT_WORDS.contains(&i) {
        return vec![];
    }
    let Some(x) = f
        .fields
        .get_mut(i)
        .filter(|x| !x.is_empty() && x.check == Check::None)
    else {
        return vec![];
    };
    match x.copy() {
        Ok(word) => {
            x.check = Check::Asked;
            vec![Cmd::VaultWordInList { field: i, word }]
        }
        Err(_) => vec![],
    }
}

/// Generate or import: the label, the words (import), the vault passphrase typed twice (the last two fields).
fn new_seed(f: &mut Form) -> Result<Cmd, Option<&'static str>> {
    let last = f.fields.len().saturating_sub(1);
    let pass = last.saturating_sub(1);
    let same = f
        .fields
        .get(pass)
        .zip(f.fields.get(last))
        .is_some_and(|(a, b)| a.same(b));
    if !same {
        return Err(Some(DIFFER));
    }
    let label = f
        .fields
        .first()
        .map(|x| x.text_value().to_owned())
        .unwrap_or_default();
    let words = match f.kind {
        Kind::Import => Some(
            join(
                f.fields.get(IMPORT_WORDS).unwrap_or_default().iter(),
                PHRASE,
            )
            .map_err(Some)?,
        ),
        _ => None,
    };
    if let Some(x) = f.fields.get_mut(last) {
        x.clear();
    }
    let passphrase = f.fields.get_mut(pass).ok_or(None)?.take().map_err(Some)?;
    Ok(match words {
        Some(words) => Cmd::VaultImportWords {
            label,
            words,
            passphrase,
        },
        None => Cmd::VaultGenerate { label, passphrase },
    })
}

/// A hidden set: the vault passphrase, the BIP-39 passphrase typed twice (never empty: that is the main set).
fn hidden(f: &mut Form, seed: String) -> Result<Cmd, Option<&'static str>> {
    let (Some(p), Some(b), Some(b2)) = (f.fields.first(), f.fields.get(1), f.fields.get(2)) else {
        return Err(None);
    };
    if p.is_empty() || b.is_empty() {
        return Err(Some(EMPTY));
    }
    if !b.same(b2) {
        return Err(Some(DIFFER));
    }
    let bip39 = f.fields.get_mut(1).ok_or(None)?.take().map_err(Some)?;
    let passphrase = f.fields.first_mut().ok_or(None)?.take().map_err(Some)?;
    f.fields.iter_mut().for_each(|x| x.clear());
    Ok(Cmd::VaultOpenHidden {
        seed,
        passphrase,
        bip39,
    })
}

/// A new quote asked on the review's path: what was seen of the old one goes.
fn quote(r: &mut Review) -> Cmd {
    r.quote = None;
    r.note = None;
    r.void();
    Cmd::OpQuote {
        id: r.prepared.id.clone(),
        path: r.path.clone(),
        serial: r.serial,
    }
}

/// The payer picked on the form, whatever path the form names, if any (`Err`: its field names no account of the seed).
fn payer(r: &Review) -> Result<Option<KeyRef>, &'static str> {
    match r.form.as_ref().and_then(|f| Some((f, f.op.as_deref()?))) {
        Some((f, ctx)) => send::payer(f, ctx),
        None => r.payer.clone(),
    }
}

/// The prepare command of a request read from a form (or kept on an activity row, for a resend).
fn prepare(seed: String, req: Req) -> Cmd {
    match req {
        Req::Transfer(t) => Cmd::WalletPrepareTransfer {
            serial: 0,
            seed,
            req: Box::new(t),
        },
        Req::Pay(p) => Cmd::WalletPreparePay {
            serial: 0,
            seed,
            req: Box::new(p),
        },
        Req::Cancel(c) => Cmd::WalletPrepareCancelNonce {
            serial: 0,
            seed,
            req: Box::new(c),
        },
        req => Cmd::Prepare {
            serial: 0,
            seed,
            req: Box::new(req),
        },
    }
}

/// Whether the form waits for a proof (plan T8: a confidential transfer's or unshield's prepare).
fn proving(f: &Form) -> bool {
    #[cfg(any(feature = "zether", feature = "pqz"))]
    if let Kind::Op(op) = f.kind {
        return crate::vm::confidential::proved(op);
    }
    let _ = f;
    false
}

/// The decrypted balance a balance form's read gave (plan T8); `None`: not such a form.
fn decrypted(f: &Form, amount: &str, block: u64) -> Option<crate::vm::Decrypted> {
    #[cfg(any(feature = "zether", feature = "pqz"))]
    if let Kind::Op(op) = f.kind {
        let family = crate::vm::confidential::Family::of(op).filter(|x| x.balance() == op)?;
        let token = f
            .fields
            .iter()
            .find(|x| x.name == send::TOKEN)?
            .text_value();
        let of = |n: &str| {
            f.fields
                .iter()
                .find(|x| x.name == n)
                .map(|x| x.text_value())
        };
        // which balance of the token: a PQZ key version's, or Zether's part
        let part = match (of("key version"), of("pending").map(str::trim)) {
            (Some(v), _) => format!("key version {}", v.trim()),
            (_, Some("yes")) => "received, not rolled over".into(),
            _ => "spendable".into(),
        };
        return Some(crate::vm::Decrypted {
            account: f.op.as_ref()?.account.clone(),
            chain: f.op.as_ref()?.chain.clone(),
            part: crate::ui::text::inert_value(&part),
            family: family.name(),
            token: crate::ui::text::inert_name(token),
            amount: crate::ui::text::inert_value(amount),
            block,
        });
    }
    let _ = (f, amount, block);
    None
}

/// Whether a review's entry is a trade order's (plan T9: placed at the venue, no quote).
fn is_order(entry: &str) -> bool {
    #[cfg(feature = "dex")]
    if entry == crate::vm::dex::ORDER_ENTRY {
        return true;
    }
    let _ = entry;
    false
}

/// The DEX view's reads of the venue (its markets and the row's open orders) and the chain profile's token list (the pairs'
/// marks).
#[cfg(feature = "dex")]
fn dex_reads(d: &mut crate::vm::dex::Dex) -> Vec<Cmd> {
    use crate::vm::dex::Read;
    d.markets = None;
    d.orders = None;
    let read = |read, maker| Cmd::DexRead {
        chain: d.chain.clone(),
        read,
        market: None,
        maker,
    };
    vec![
        read(Read::Markets, None),
        read(Read::Orders, Some(d.maker.clone())),
        Cmd::WalletTokens {
            chain: d.chain.clone(),
            with_index: false,
        },
    ]
}

/// The selected market's reads (ticker, depth, trades), asked when the selection moved to another market.
#[cfg(feature = "dex")]
fn market_reads(d: &mut crate::vm::dex::Dex) -> Vec<Cmd> {
    use crate::vm::dex::Read;
    let Some(id) = d.pair().map(|p| p.id) else {
        return vec![];
    };
    if d.market == Some(id) {
        return vec![];
    }
    d.market = Some(id);
    (d.ticker, d.depth, d.trades) = (None, None, None);
    [Read::Ticker, Read::Depth, Read::Trades]
        .into_iter()
        .map(|read| Cmd::DexRead {
            chain: d.chain.clone(),
            read,
            market: Some(id),
            maker: None,
        })
        .collect()
}
