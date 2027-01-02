// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas`: the command line over `scaas-sdk` (CLI-SDK-0017; spec §20; plan T22). One command per SDK call
//! (`scaas <group> <call> --flag value…`, the call's own name with `-` for `_`), named flags read into the SDK's own types, JSON
//! (`--json`) or a table out. Operations print the review and the quote and ask before anything is submitted; secrets come
//! only from a file descriptor (`--<name>-fd N`, one descriptor per secret) or the terminal without echo, never from argv or
//! the environment. Every command runs inside one user profile of the root it shares with the TUI and the app (CLI-UPR-0016:
//! `--profile`, `--profile-name-fd` or `--profile-hidden`, else "default", never `last`; one instance per profile). No logic of
//! its own. UNAUDITED.
//!
//! `scaas [options] <group> <call> [--flag value…]`; `scaas [options] session` reads one command per line from stdin, each a
//! JSON array of words, so objects an SDK call returns (a prepared operation, a quote, an app key) are named (`--as`) and
//! passed to later calls by name. `scaas commands` lists every command with its flags.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod calls;
mod config;
mod flex;

use scaas_sdk::account::{RegistryWrite, UnsignedRegistration};
use scaas_sdk::confidential::receive::{
    AnonReceive, AnonReceiveRequest, AnonReceiveStep, AnonReceiveTerm, AnonReceived,
};
use scaas_sdk::confidential::{
    Confidential, PqzAnonCarrier, PqzAnonOwed, PqzAnonOwedBy, PqzAnonOwnSteps,
    PqzAnonRequestReview, PqzAnonStepTwo, PqzAnonTaxNext, PqzAnonTaxReview,
};
use scaas_sdk::op::{
    ConfirmPayerLink, InFlight, KeyRef, OpState, Prepared, ReviewField, SubmitPath, SubmitQuote,
};
use scaas_sdk::user_profile::{
    same_name, HiddenMatch, ProfileSdkConfig, ProfileUnlock, UserProfile, UserProfileInfo,
    UserProfiles,
};
use scaas_sdk::{Sdk, SdkError};
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// The largest output of one command (1 MiB): above it `OutputTooLarge`, nothing printed.
pub const OUTPUT_MAX: usize = 1 << 20;
/// The state of a write its simulation refused: signed, kept, not sent.
const SIM_REFUSED: OpState = OpState::InFlight {
    detail: InFlight::SimRefused,
};
/// How long a command waits for its operation's send to be reported (as CLI-TUI-0009's bounded wait at quit).
const SEND_WAIT_MS: u64 = 30_000;
/// What `scaas commands` says of a flag whose value names a payment or a hidden amount.
const PROCESS_LIST: &str =
    "the machine's process list shows this flag's value while the command runs";
/// What stands where a review's salt would.
const SALT_HELD: &str =
    "the reference has a salt, not shown: its command writes it to `--out-file <new file>`";
/// The secrets that are bytes (a key, a signature), read as `0x` + hex.
const BINARY_SECRETS: &[&str] = &["secret", "key", "sig", "signature1", "signature2"];
/// The longest secret line read from a descriptor or the terminal.
const SECRET_MAX: usize = 4096;

/// A refusal: an SDK code, or the CLI's own code with a short detail (never a secret: details name flags and files).
#[derive(Debug)]
pub enum Fail {
    Sdk(SdkError),
    Cli(&'static str, String),
}

impl Fail {
    pub fn cli(code: &'static str, detail: impl Into<String>) -> Fail {
        Fail::Cli(code, flex::short(&detail.into()))
    }
    pub fn code(&self) -> &'static str {
        match self {
            Fail::Sdk(e) => e.code(),
            Fail::Cli(c, _) => c,
        }
    }
}

impl From<SdkError> for Fail {
    fn from(e: SdkError) -> Fail {
        Fail::Sdk(e)
    }
}

impl From<flex::Error> for Fail {
    fn from(e: flex::Error) -> Fail {
        Fail::cli("Argument", e.to_string())
    }
}

/// The options before the command.
#[derive(Default)]
pub struct Globals {
    pub data_dir: Option<String>,
    pub chain_profiles: Option<String>,
    pub json: bool,
    pub yes: bool,
    pub unlock: Vec<String>,
    /// the secrets' descriptors given before the command (`--<name>-fd N`: `--passphrase-fd`, `--profile-passphrase-fd`, …)
    pub fds: Vec<(String, String)>,
    /// the visible profile by name (`--profile`)
    pub profile: Option<String>,
    /// `--profile-hidden`: a hidden profile by its name and passphrase
    pub profile_hidden: bool,
    /// `--profile-hidden-match <match>`: the hidden profile chosen among `profile hidden-matches`
    pub hidden_match: Option<String>,
    pub app: Option<String>,
    pub path: Option<String>,
    pub name: Option<String>,
}

/// What a call returned: JSON, or an object kept for later calls (a session) or carried through its operation (one command).
pub enum Out {
    Json(Value),
    /// why there is no answer yet: printed, whatever sink was named
    State(Value),
    Prepared(Arc<Prepared>),
    Withdraw(Withdraw),
    Writes(Vec<Arc<RegistryWrite>>),
    /// a reviewed registration's writes, signed
    Registration(Vec<Arc<RegistryWrite>>, Registration),
    Receive(Receive),
    Order(Arc<scaas_sdk::dex::PreparedOrder>),
    /// a chain transaction: the rows of what it calls, where the SDK gives them, and its quote
    Native(Vec<ReviewField>, Box<scaas_sdk::wallet::NativeQuote>),
    Seed(scaas_sdk::vault::NewSeed),
    Handle(Arc<dyn Any + Send + Sync>, Value),
}

/// An operation object, the body of an `op` command (`calls!`): `finish` shows its review and quote and asks before one
/// command submits it, so a command that returns one cannot submit it unasked.
pub trait IntoOp {
    fn into_op(self) -> Out;
}

impl IntoOp for Arc<Prepared> {
    fn into_op(self) -> Out {
        Out::Prepared(self)
    }
}

/// What the builder of a group's PQZ pool deposit is told before anything is built (PQP-0090).
pub const BUILDER_TOLD: &str = "this wallet's seed alone will hold and recover the note's opening, and alone spends a deposit for the group itself";

/// What a pool entry sent again by the user's own account is asked with (PQP-0093, ZAP-0059 "The own account").
pub const RESENT: &str = "whoever was given this entry before, a gateway among them, may still land it first: this account's transaction then fails, costs its gas and still shows the account beside the call";

/// An attempt of a pool withdraw (ZAP-0059): `of`, the operation it is the next attempt of.
pub struct Withdraw {
    pub p: Arc<Prepared>,
    pub of: Option<String>,
}

/// A withdraw over all its attempts as the SDK states it, whether a job of it read `dead`, and what the way on is then.
pub struct WithdrawState {
    pub state: Value,
    pub dead: bool,
    pub next: &'static str,
}

impl IntoOp for Withdraw {
    fn into_op(self) -> Out {
        Out::Withdraw(self)
    }
}

impl IntoOp for (Arc<UnsignedRegistration>, Vec<Arc<RegistryWrite>>) {
    fn into_op(self) -> Out {
        let r = Registration::of(&self.0, &self.1);
        Out::Registration(self.1, r)
    }
}

impl IntoOp for Receive {
    fn into_op(self) -> Out {
        Out::Receive(self)
    }
}

/// Where a hidden deposit's step 2 stands: the SDK's state, no error, or the transaction to ask for.
impl IntoOp for PqzAnonStepTwo {
    fn into_op(self) -> Out {
        let state = match self {
            PqzAnonStepTwo::Ready { prepared } => return Out::Prepared(prepared),
            PqzAnonStepTwo::Landed => json!("Landed"),
            PqzAnonStepTwo::Waits { op } => json!({"Waits": {"op": op}}),
        };
        named("step_two", state)
    }
}

/// Where what a spend owes stands: the SDK's state, no error, with the exits it lists and none taken; or the transaction to ask for.
impl IntoOp for PqzAnonOwed {
    fn into_op(self) -> Out {
        let state = match self {
            PqzAnonOwed::Ready { prepared } => return Out::Prepared(prepared),
            PqzAnonOwed::Landed => json!("Landed"),
            PqzAnonOwed::Waits => json!("Waits"),
            PqzAnonOwed::FeeBelowEveryQuote { exits } => {
                json!({"FeeBelowEveryQuote": {"exits": exits}})
            }
        };
        named("owed", state)
    }
}

/// A taxed payment's next transaction where nothing changed, or its review once more, for `pqz-anon-tax-pay` as the first one.
impl IntoOp for PqzAnonTaxNext {
    fn into_op(self) -> Out {
        match self {
            PqzAnonTaxNext::Owed(o) => o.into_op(),
            PqzAnonTaxNext::Confirm(r) => tax_review(r),
        }
    }
}

/// No next step: the record it waits for is not final yet, or nothing is owed any more.
impl IntoOp for Option<Receive> {
    fn into_op(self) -> Out {
        match self {
            Some(r) => Out::Receive(r),
            None => named("next", Value::Null),
        }
    }
}

impl IntoOp for Vec<Arc<RegistryWrite>> {
    fn into_op(self) -> Out {
        Out::Writes(self)
    }
}

impl IntoOp for Arc<scaas_sdk::dex::PreparedOrder> {
    fn into_op(self) -> Out {
        Out::Order(self)
    }
}

impl IntoOp for scaas_sdk::wallet::NativeQuote {
    fn into_op(self) -> Out {
        Out::Native(vec![], Box::new(self))
    }
}

/// The holder's own transaction, or the router's operation: each goes the way its kind goes everywhere else.
impl IntoOp for scaas_sdk::admin::exclusion::AnonExclusion {
    fn into_op(self) -> Out {
        match self {
            Self::Direct { review, quote } => Out::Native(review, quote),
            Self::Router(p) => Out::Prepared(p),
        }
    }
}

/// Objects named in this process (`--as`), by name.
static HANDLES: Mutex<Option<HashMap<String, Arc<dyn Any + Send + Sync>>>> = Mutex::new(None);

fn keep(name: &str, h: Arc<dyn Any + Send + Sync>) {
    HANDLES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(HashMap::new)
        .insert(name.to_string(), h);
}

/// An object named earlier in the session, given to a call by its name.
pub struct H<T>(pub T);

impl<'de, T: Clone + Send + Sync + 'static> serde::Deserialize<'de> for H<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        let found = HANDLES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|m| m.get(&name).cloned());
        found
            .and_then(|h| h.downcast_ref::<T>().cloned())
            .map(H)
            .ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "no object named {} of this kind",
                    flex::short(&name)
                ))
            })
    }
}

/// Where a command's raw key bytes are read, once its notice is answered.
pub enum KeySource {
    File(String),
    Fd(u32),
}

impl KeySource {
    /// Every byte, at most `max` (`FileTooLarge`), into a wiped buffer; a file that group or others can open is refused.
    pub fn read(self, max: usize) -> Result<Arc<SecretBytes>, Fail> {
        let (mut f, name, code) = match self {
            KeySource::File(p) => (config::private(&p)?, p, "FileUnreadable"),
            KeySource::Fd(fd) => {
                let name = format!("descriptor {fd}");
                let f = open_fd(fd).map_err(|_| Fail::cli("SecretUnreadable", &name))?;
                (f, name, "SecretUnreadable")
            }
        };
        let mut buf = Zeroizing::new(vec![0u8; max + 1]);
        let mut n = 0;
        while let Some(rest) = buf.get_mut(n..).filter(|r| !r.is_empty()) {
            match f.read(rest) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Fail::cli(code, name)),
            }
        }
        if n > max {
            return Err(Fail::cli("FileTooLarge", name));
        }
        buf.truncate(n);
        let b = SecretBytes::from_zeroizing(buf).map_err(|e| Fail::Sdk(SdkError::Ua(e)))?;
        Ok(Arc::new(b))
    }
}

/// Descriptor `fd` as a file; stdin through a copy of descriptor 0 (its offset shared), never through std's buffer.
fn open_fd(fd: u32) -> std::io::Result<std::fs::File> {
    match fd {
        0 => stdin_file(),
        _ => std::fs::File::open(format!("/dev/fd/{fd}")),
    }
}

/// The input the CLI reads lines from: stdin for one command, the terminal in a session (stdin carries the commands).
pub struct Cx {
    /// the open profile's `Sdk`; none for a command of [`calls::NO_PROFILE`]
    sdk: Option<Arc<Sdk>>,
    /// the SDK's events since the start: an operation's send result arrives here, never as `submit`'s error
    events: Option<Arc<scaas_sdk::Subscription>>,
    pub profiles: Arc<UserProfiles>,
    pub profile: Option<Arc<UserProfile>>,
    /// the profile passphrase the open read, the one value of `profile-passphrase` for every call that takes it
    pub profile_pass: Option<Arc<SecretBytes>>,
    pub g: Globals,
    app: Option<Arc<scaas_sdk::app_core::AppCore>>,
    session: bool,
    /// stdin gave a record (`--<name>-file -`) or a key, so a confirm is answered on the terminal
    stdin_record: bool,
    stdin: std::io::StdinLock<'static>,
    fds: Vec<(String, String)>,
    /// the registrations a session signed, for what a refusal at one of their writes says
    registrations: Vec<Registration>,
    /// the next attempts of a withdraw prepared here, each with the operation it belongs to
    attempts: Vec<(String, String)>,
    /// the descriptors read in this process, by number (review E-16: `3` and `03` are one): one descriptor per secret
    /// (CLI-UPR-0016), so a second read is refused
    read_fds: HashSet<u32>,
}

impl Cx {
    pub fn sdk(&self) -> Result<Arc<Sdk>, Fail> {
        self.sdk
            .clone()
            .ok_or_else(|| Fail::cli("Internal", "no profile open"))
    }

    /// Whether a descriptor is given for secret `name` (after or before the command).
    pub fn has_fd(&self, name: &str) -> bool {
        self.fds.iter().chain(&self.g.fds).any(|(n, _)| n == name)
    }

    /// The app core of `--app <file>` (an `AppDesc` as JSON).
    pub fn app(&mut self) -> Result<Arc<scaas_sdk::app_core::AppCore>, Fail> {
        if let Some(a) = &self.app {
            return Ok(a.clone());
        }
        let file = self
            .g
            .app
            .clone()
            .ok_or_else(|| Fail::cli("AppMissing", "--app <file>"))?;
        let desc: scaas_sdk::app_core::AppDesc =
            serde_json::from_str(&config::read_bounded(&file)?)?;
        let a = scaas_sdk::app_core::AppCore::new(self.sdk()?, desc)?;
        self.app = Some(a.clone());
        Ok(a)
    }

    /// Secret `name` (`--<name>-fd N` after or before the command, else the terminal without echo); never argv, never the
    /// environment. One descriptor per secret (CLI-UPR-0016, owner 2026-11-28): a descriptor this process read once is never
    /// read again (`SecretFdReused`, nothing read). The profile passphrase is read once, at the profile's open.
    pub fn secret(&mut self, name: &str) -> Result<Arc<SecretBytes>, Fail> {
        if let Some(p) = self
            .profile_pass
            .as_ref()
            .filter(|_| name == "profile-passphrase")
        {
            return Ok(p.clone());
        }
        self.read_secret(name)
    }

    /// The descriptor given for secret `name`, taken: read once in this process, never 0 in a session.
    fn descriptor(&mut self, name: &str) -> Result<Option<u32>, Fail> {
        let fd = self
            .fds
            .iter()
            .chain(&self.g.fds)
            .find(|(n, _)| n == name)
            .map(|(_, fd)| fd.clone());
        let fd = match fd {
            Some(fd) => Some(
                fd.bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| fd.parse::<u32>().ok())
                    .flatten()
                    .ok_or_else(|| {
                        Fail::cli("Argument", format!("--{name}-fd takes a descriptor number"))
                    })?,
            ),
            None => None,
        };
        if let Some(fd) = fd {
            if fd == 0 && self.session {
                return Err(Fail::cli(
                    "Argument",
                    format!("--{name}-fd 0: stdin carries the session's commands"),
                ));
            }
            if !self.read_fds.insert(fd) {
                return Err(Fail::cli("SecretFdReused", format!("descriptor {fd}")));
            }
        }
        Ok(fd)
    }

    /// Where the raw key `name` comes from, nothing read yet: `--<name>-fd N` or the file `file`. Read from stdin, the confirm
    /// is answered on the terminal or by `--yes`, never by the key's own bytes.
    pub fn key_source(&mut self, name: &str, file: Option<String>) -> Result<KeySource, Fail> {
        match (self.descriptor(name)?, file) {
            (Some(fd), None) => {
                if fd == 0 {
                    self.stdin_record = true;
                    if !self.g.yes {
                        terminal()?;
                    }
                }
                Ok(KeySource::Fd(fd))
            }
            (None, Some(f)) => Ok(KeySource::File(f)),
            _ => {
                let why = format!("one of --file and --{name}-fd gives the key");
                Err(Fail::cli("Argument", why))
            }
        }
    }

    /// The text of `file` (`-`: stdin, one input of one command), at most `max` bytes. It is whoever's made it.
    pub fn text_file(&mut self, file: &str, max: u64) -> Result<String, Fail> {
        if file != "-" {
            let f = std::fs::File::open(file).map_err(|_| Fail::cli("FileUnreadable", file))?;
            return config::bounded(f, max, file);
        }
        let mut fds = self.g.fds.iter();
        if self.session || self.stdin_record || fds.any(|(_, d)| d.parse() == Ok(0)) {
            return Err(Fail::cli(
                "Argument",
                "stdin gives one input of one command",
            ));
        }
        self.stdin_record = true;
        config::bounded(&mut self.stdin, max, "stdin")
    }

    /// Secret `name` read now, never the open's profile passphrase (review E-6: `profile hidden-matches` searches with the
    /// passphrase given for it). Descriptor 0 in a session is `Argument`, nothing read (review H-7: stdin carries the
    /// commands); a descriptor that is a terminal is read without echo (review E-16).
    pub fn read_secret(&mut self, name: &str) -> Result<Arc<SecretBytes>, Fail> {
        let fd = self.descriptor(name)?;
        let prompt = || {
            rpassword::prompt_password(format!("{name}: "))
                .map(Zeroizing::new)
                .map_err(|_| {
                    Fail::cli(
                        "NoTerminal",
                        format!("no terminal for {name}; give --{name}-fd"),
                    )
                })
        };
        let line = match fd {
            Some(fd) => {
                let mut f = open_fd(fd)
                    .map_err(|_| Fail::cli("SecretUnreadable", format!("descriptor {fd}")))?;
                if f.is_terminal() {
                    prompt()?
                } else {
                    read_line(&mut f)?
                }
            }
            None => prompt()?,
        };
        let text = line.trim_end_matches(['\n', '\r']);
        // a key or a signature is bytes, written `0x` + hex on its line; a passphrase or words are the line's text
        let bytes = if BINARY_SECRETS.contains(&name) {
            // review G-6 (b): decoded into a wiped buffer of its final size (a failed digit leaves no plain copy)
            let mut b = Zeroizing::new(Vec::with_capacity(text.len() / 2));
            flex::hex_into(text, &mut b)
                .map_err(|_| Fail::cli("Argument", format!("{name}: 0x + hex")))?;
            b
        } else {
            Zeroizing::new(text.as_bytes().to_vec())
        };
        Ok(Arc::new(
            SecretBytes::from_zeroizing(bytes).map_err(|e| Fail::Sdk(SdkError::Ua(e)))?,
        ))
    }

    /// One line from the user: stdin for one command, the terminal in a session or where stdin gave a record.
    fn answer(&mut self) -> Result<String, Fail> {
        let mut s = String::new();
        if self.session || self.stdin_record {
            std::io::BufReader::new(terminal()?)
                .read_line(&mut s)
                .map_err(|_| Fail::cli("NoTerminal", "the terminal"))?;
        } else {
            self.stdin
                .read_line(&mut s)
                .map_err(|_| Fail::cli("NoTerminal", "stdin"))?;
        }
        Ok(s.trim().to_string())
    }

    /// The one reveal of a seed's words (CLI-SDK-0004): the typed word `reveal`, never answered by `--yes`; no answer (no
    /// terminal in a session) keeps them hidden.
    pub fn typed_reveal(&mut self) -> bool {
        eprint!("type `reveal` to show the words once, anything else to keep them hidden: ");
        self.answer().is_ok_and(|a| a == "reveal")
    }

    /// Prints what is about to be signed or sent and asks; `--yes` answers for a script.
    pub fn confirm(&mut self, what: Value) -> Result<(), Fail> {
        self.ask(what, "nothing was signed or sent")
    }

    /// [`Self::confirm`] of a later step: `no` is what a refusal says, for something was signed or sent before it.
    pub fn ask(&mut self, what: Value, no: &str) -> Result<(), Fail> {
        print_out(&self.g, &what)?;
        if self.g.yes {
            return Ok(());
        }
        eprint!("confirm? [y/N] ");
        let a = self.answer()?;
        if a == "y" || a == "yes" {
            Ok(())
        } else {
            Err(Fail::cli("NotConfirmed", no))
        }
    }

    /// `{"op": id, "state": …}` once the SDK reports the send of `op` (CLI-SDK-0018: in flight until a chain fact); the process
    /// waits for it, at most [`SEND_WAIT_MS`], so an exit never cuts a send short (a row not yet sent is sent again by `op
    /// resume` or the next start).
    pub async fn sent(&self, op: String) -> Out {
        let end = std::time::Instant::now() + std::time::Duration::from_millis(SEND_WAIT_MS);
        while let (Some(left), Some(events)) = (
            end.checked_duration_since(std::time::Instant::now()),
            &self.events,
        ) {
            match events.next(left.as_millis() as u64).await {
                Some(scaas_sdk::Event::OpState { op: o, state }) if o == op => {
                    return Out::Json(json!({"op": op, "state": state}))
                }
                Some(_) => continue,
                None => break,
            }
        }
        // review H-16 (2): a retry on the lane of an operation imported with the user profile answers with that one,
        // never sent or read until the user's word
        if let Some(sdk) = &self.sdk {
            let imported = OpState::InFlight {
                detail: InFlight::Imported,
            };
            if sdk
                .op()
                .state(op.clone())
                .await
                .is_ok_and(|s| s == imported)
            {
                return Out::Json(
                    json!({"op": op, "state": imported, "note": "imported with the profile: nothing is sent or read until `op follow-imported --op <op>`"}),
                );
            }
        }
        Out::Json(
            json!({"op": op, "state": "not reported yet: `op state` follows it, `op resume` sends a row not sent"}),
        )
    }

    /// A receive's step as the SDK answers it, its write's send waited for and told as [`Self::sent`] does.
    pub async fn received(&self, did: AnonReceived) -> Out {
        let mut v = json!(did);
        if let Some(op) = did.op {
            if let (Some(v), Value::Object(sent)) =
                (v.as_object_mut(), out_json(self.sent(op).await))
            {
                v.extend(sent);
            }
        }
        Out::Json(v)
    }

    /// [`Self::sent`], then the state the SDK reports of `op` until it ended, was refused by its simulation, or the same wait
    /// is over; `None`: none was read.
    async fn settled(&self, op: &str) -> Option<OpState> {
        let end = std::time::Instant::now() + std::time::Duration::from_millis(SEND_WAIT_MS);
        self.sent(op.to_string()).await;
        loop {
            let now = self.sdk().ok()?.op().state(op.to_string()).await.ok();
            if now
                .as_ref()
                .is_some_and(|s| s.is_terminal() || *s == SIM_REFUSED)
                || std::time::Instant::now() >= end
            {
                return now;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    /// The review of `p` and `quote`, confirmed.
    pub async fn confirm_op(&mut self, p: &Prepared, quote: &SubmitQuote) -> Result<(), Fail> {
        let shown = json!({"review": review_op(p), "quote": quote, "prepared": p.id(), "chain": p.chain(), "entry": p.entry()});
        let of = self.attempts.iter().find(|(id, _)| *id == p.id());
        let Some(op) = of.map(|(_, op)| op.clone()) else {
            return self.confirm(shown);
        };
        // an earlier attempt may still land: a no ends this one alone
        let asked = self.ask(shown, "this next attempt was not signed or sent");
        if asked.is_err() {
            let of = self.withdraw_state(op).await?;
            print_out(&self.g, &json!({ "withdraw": of.state }))?;
        }
        asked
    }

    /// The account that would send `what` itself, shown beside it and asked by itself (ZAP-0059): the address printed is the one
    /// confirmed. `None`: a gateway sends it.
    pub fn confirm_link(
        &mut self,
        payer: Option<&String>,
        what: &str,
    ) -> Result<Option<ConfirmPayerLink>, Fail> {
        let Some(payer) = payer.cloned() else {
            return Ok(None);
        };
        self.ask(
            json!({"sends": what, "payer": payer,
                "link": "this account sends it itself: the chain shows the two together for good"}),
            "it was not signed or sent",
        )?;
        Ok(Some(ConfirmPayerLink { payer }))
    }

    /// The auditor's word on the exposure of its own key of `token`, asked in what that key is exposed to; never given by itself: left
    /// out it is `false`, nothing asked, and the SDK refuses such a token by name.
    pub fn exposure(&mut self, accept: Option<bool>, token: &str) -> Result<bool, Fail> {
        if accept != Some(true) {
            return Ok(false);
        }
        self.ask(
            json!({"accept_token_key_exposure": token,
                "exposed": "where this token has its own key and no opening, its verifier can recover your key of this token, and whoever holds that key reads every amount you read in this token"}),
            "nothing was read",
        )?;
        Ok(true)
    }

    /// The holder's word on the exposure of its own key of the token `accept` names, before a read under that key: asked in what it is
    /// exposed to. Left out nothing is asked, and the SDK refuses such a token by name; an operation shows it in its own review.
    pub fn exposed(
        &mut self,
        accept: Option<&scaas_sdk::confidential::AcceptPqzTokenKeyExposure>,
    ) -> Result<(), Fail> {
        let Some(a) = accept else {
            return Ok(());
        };
        self.ask(
            json!({"accept_token_key_exposure": a,
                "exposed": "where this token has its own key and no opening, its verifier can recover your key of this token, and whoever holds that key reads every amount you hold, receive and send in this token"}),
            "nothing was read",
        )
    }

    /// [`Self::confirm_link`] of the account chosen by a command's `--own-account`, before the command reads or proves. Outside a
    /// session the operation goes by `--path`: a path that does not name that account is `Argument`, nothing asked.
    pub async fn own_link(
        &mut self,
        own: Option<&String>,
        what: &str,
    ) -> Result<Option<ConfirmPayerLink>, Fail> {
        if let (Some(own), false) = (own, self.session) {
            let path = self.path_account().await?;
            if !path.is_some_and(|p| p.eq_ignore_ascii_case(own)) {
                return Err(Fail::cli(
                    "Argument",
                    "--own-account: `--path` names no `SelfRelay` of this account",
                ));
            }
        }
        self.confirm_link(own, what)
    }

    /// [`Self::own_link`] of a PQZ hidden deposit, whose request names the account by its key and the steps it sends. For step 2 alone
    /// the path is step 1's, and that step's own command asks for the account again.
    pub async fn own_steps(
        &mut self,
        payer: Option<&KeyRef>,
        steps: Option<PqzAnonOwnSteps>,
    ) -> Result<Option<ConfirmPayerLink>, Fail> {
        // steps of no account are the SDK's to refuse
        let (Some(payer), Some(steps)) = (payer, steps) else {
            return Ok(None);
        };
        let own = self.address(payer.clone()).await?;
        match steps {
            PqzAnonOwnSteps::One => {
                self.own_link(own.as_ref(), "step 1 of a hidden deposit")
                    .await
            }
            PqzAnonOwnSteps::Two => self.confirm_link(own.as_ref(), "step 2 of a hidden deposit"),
            PqzAnonOwnSteps::Both => {
                self.own_link(own.as_ref(), "both steps of a hidden deposit")
                    .await
            }
        }
    }

    /// Who sends a PQZ withdraw's first spend: [`Self::own_link`] of the user's own account, whose yes alone sets `linked`.
    pub async fn pqz_carrier(
        &mut self,
        by: Option<&mut PqzAnonCarrier>,
        what: &str,
    ) -> Result<(), Fail> {
        match by {
            Some(PqzAnonCarrier::Own {
                account, linked, ..
            }) => self.pqz_linked(account, linked, what).await,
            _ => Ok(()),
        }
    }

    /// The same of what the spend `nf` owes. `Anyone` names no account: it is the one of `--path`, asked again at the submit.
    pub async fn pqz_owed_by(&mut self, by: &mut PqzAnonOwedBy, nf: &str) -> Result<(), Fail> {
        let what = format!("what the spend {nf} owes");
        match by {
            PqzAnonOwedBy::Relayer => Ok(()),
            PqzAnonOwedBy::Own {
                account, linked, ..
            } => self.pqz_linked(account, linked, &what).await,
            PqzAnonOwedBy::Anyone { linked, .. } => {
                let own = self.path_account().await?.ok_or_else(|| {
                    Fail::cli("Argument", "`Anyone`: `--path` names no `SelfRelay`")
                })?;
                self.pqz_linked(&own, linked, &what).await
            }
        }
    }

    async fn pqz_linked(
        &mut self,
        account: &String,
        linked: &mut bool,
        what: &str,
    ) -> Result<(), Fail> {
        if *linked {
            return Err(Fail::cli(
                "Argument",
                "`linked` is the answer at the prompt, never an input",
            ));
        }
        *linked = self.own_link(Some(account), what).await?.is_some();
        Ok(())
    }

    /// `Argument`, nothing asked: `op` is a PQZ withdraw's transaction built for another sender than the account `quote` pays from. The
    /// token takes it from that sender alone (PQP-0026), so no answer could send it.
    pub async fn sendable(&self, op: &str, quote: &SubmitQuote) -> Result<(), Fail> {
        let Some(payer) = &quote.payer else {
            return Ok(());
        };
        let c = self.sdk()?.confidential();
        // no such withdraw, or not read now: the SDK's own answer to the resend stands
        let Ok(s) = c.pqz_anon_withdraw_state(op.to_owned()).await else {
            return Ok(());
        };
        let of = s.attempts.iter().find(|a| a.op == op);
        match of.and_then(|a| a.relayer.as_ref()) {
            Some(by) if !by.eq_ignore_ascii_case(payer) => Err(Fail::cli(
                "Argument",
                "built for another sender: `confidential pqz-anon-withdraw-next`",
            )),
            _ => Ok(()),
        }
    }

    /// The withdraw `op` is an attempt of, over all its attempts, of whichever pool it is.
    pub async fn withdraw_state(&self, op: String) -> Result<WithdrawState, Fail> {
        let c = self.sdk()?.confidential();
        // `Argument`: no withdraw of that pool
        match c.pqz_anon_withdraw_state(op.clone()).await {
            Err(SdkError::Argument) => {}
            s => {
                let s = s?;
                return Ok(WithdrawState {
                    dead: s.dead,
                    state: json!(s),
                    next: "a new withdraw: `confidential pqz-anon-withdraw`",
                });
            }
        }
        let s = c.zether_anon_withdraw_state(op).await?;
        Ok(WithdrawState {
            dead: s.dead,
            state: json!(s),
            next: "a new withdraw: `confidential zether-anon-withdraw` or `-withdraw-hidden`",
        })
    }

    /// The address of the account `--path` names as the sender, for a request that carries the choice (ZAP-0059 "The own account").
    /// `None`: the path names none.
    pub async fn path_account(&self) -> Result<Option<String>, Fail> {
        match self.path()? {
            SubmitPath::SelfRelay { payer } => self.address(payer).await,
            _ => Ok(None),
        }
    }

    /// The address of the native account `key`; `Argument`: another key.
    async fn address(&self, key: KeyRef) -> Result<Option<String>, Fail> {
        let KeyRef::Native {
            seed,
            network,
            index,
        } = key
        else {
            return Err(SdkError::Argument.into());
        };
        let key = scaas_sdk::wallet::NativeKeyRef {
            seed,
            network,
            index,
            change: None,
            coin_type: None,
            path: None,
        };
        Ok(self
            .sdk()?
            .wallet()
            .native_address(key, None)
            .await?
            .address)
    }

    /// [`Self::sent`] of a native transaction, its operation id under `tx` too.
    pub async fn sent_tx(&self, op: String) -> Out {
        let mut v = out_json(self.sent(op.clone()).await);
        set(&mut v, "tx", op.into());
        Out::Json(v)
    }

    /// `--path` (a `SubmitPath`; default `Auto` without a payer).
    fn path(&self) -> Result<SubmitPath, Fail> {
        match &self.g.path {
            None => Ok(SubmitPath::Auto { payer: None }),
            Some(p) => {
                let v = if p.starts_with('{') {
                    serde_json::from_str(p)?
                } else {
                    Value::String(p.clone())
                };
                Ok(serde::Deserialize::deserialize(flex::Flex(v))?)
            }
        }
    }
}

fn terminal() -> Result<std::fs::File, Fail> {
    std::fs::File::open("/dev/tty")
        .map_err(|_| Fail::cli("NoTerminal", "no terminal to confirm on; give --yes"))
}

/// Whether `v` holds a field `salt` at any depth.
fn salted(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.contains_key("salt") || m.values().any(salted),
        Value::Array(a) => a.iter().any(salted),
        _ => false,
    }
}

/// The records of `line` ([`calls::RECORDS`]) from their file form, before anything is opened or read: an inline value that
/// holds a `salt` is `Argument`, the value not echoed; stdin gives one input of one command, whose confirm the terminal or
/// `--yes` answers (`NoTerminal`, before the record is read).
fn records(cx: &mut Cx, line: &mut Line) -> Result<(), Fail> {
    let no = |n: &str, why: &str| Fail::cli("Argument", format!("--{n}: {why}"));
    let names = calls::records(&line.cmd);
    for n in names {
        match line.map.get(*n) {
            Some(v) if salted(v) => return Err(no(n, "holds a salt; give it by its -file form")),
            Some(v) if !v.is_object() => return Err(no(n, "one JSON object of named fields")),
            _ => {}
        }
    }
    for n in names {
        let file = format!("{n}_file");
        let Some(f) = line.map.remove(&file) else {
            continue;
        };
        let (Value::String(f), false) = (f, line.map.contains_key(*n)) else {
            return Err(no(n, "given once, inline or by its -file form"));
        };
        let text = if f == "-" {
            let mut fds = line.fds.iter().chain(&cx.g.fds);
            if cx.session || cx.stdin_record || fds.any(|(_, d)| d.parse() == Ok(0)) {
                return Err(no(n, "stdin gives one input of one command"));
            }
            cx.stdin_record = true;
            if calls::may_ask(&line.cmd, &line.map) && !cx.g.yes {
                terminal()?;
            }
            config::bounded(&mut cx.stdin, config::RECORD_MAX, "stdin")?
        } else {
            config::read_private(&f)?
        };
        let v = serde_json::from_str(&text).map_err(|_| no(n, "the file is not JSON"))?;
        line.map.insert(n.to_string(), v);
    }
    // at the top, or in the one request given as JSON or as a file
    let given = |m: &serde_json::Map<String, Value>, n: &str| m.contains_key(n);
    let inner = line.map.get("req").and_then(Value::as_object);
    for n in calls::own(&line.cmd) {
        if given(&line.map, n) || inner.is_some_and(|m| given(m, n)) {
            return Err(no(n, "not an input: the account that sends is named by its own flag and confirmed at its prompt"));
        }
    }
    Ok(())
}

/// Descriptor 0 as a file of its own (a `dup`: the same offset, no buffer in front of it).
#[cfg(unix)]
fn stdin_file() -> std::io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    Ok(std::io::stdin().as_fd().try_clone_to_owned()?.into())
}

#[cfg(not(unix))]
fn stdin_file() -> std::io::Result<std::fs::File> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// One secret line, at most [`SECRET_MAX`] bytes with its newline (review E-16, G-6 (a)): read one byte at a time into a fixed
/// wiped buffer, so no `BufReader` or reallocation keeps a plain copy, and nothing past the line is taken from the descriptor.
fn read_line(r: &mut impl Read) -> Result<Zeroizing<String>, Fail> {
    let mut buf = Zeroizing::new([0u8; SECRET_MAX + 1]);
    let mut n = 0;
    while let Some(slot) = buf.get_mut(n..=n) {
        match r.read(slot) {
            Ok(0) => break,
            Ok(_) => {
                n += 1;
                if slot == b"\n" {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fail::cli("SecretUnreadable", "the descriptor")),
        }
    }
    if n == 0 || n > SECRET_MAX {
        return Err(Fail::cli(
            "SecretUnreadable",
            "an empty or oversized secret line",
        ));
    }
    let s = buf
        .get(..n)
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| Fail::cli("SecretUnreadable", "not UTF-8"))?;
    let mut line = Zeroizing::new(String::with_capacity(n));
    line.push_str(s);
    Ok(line)
}

/// The review as named rows.
pub fn review(r: &[ReviewField]) -> Value {
    serde_json::to_value(r).unwrap_or(Value::Null)
}

/// A chain transaction as it is confirmed: its quote, with the rows of what it calls where there are any.
fn native_shown(rows: &[ReviewField], q: &scaas_sdk::wallet::NativeQuote) -> Value {
    let mut v = json!({"quote": q});
    if !rows.is_empty() {
        set(&mut v, "review", review(rows));
    }
    v
}

/// The review of `p` without a salt, which a sink of its command's own takes ([`calls::SINKS`]).
pub fn review_op(p: &Prepared) -> Value {
    without_salt(review(&p.review()))
}

/// `v` with every record's `salt` and the value of every reviewed field `reference.salt` left out, each saying so.
pub fn without_salt(mut v: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(m) if m.get("name").is_some_and(|n| n == "reference.salt") => {
                for k in ["value", "display"] {
                    m.insert(k.into(), SALT_HELD.into());
                }
            }
            Value::Object(m) => {
                if let Some(s) = m.get_mut("salt") {
                    *s = SALT_HELD.into();
                }
                m.values_mut().for_each(walk)
            }
            Value::Array(a) => a.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut v);
    v
}

/// Into the output's JSON (`Argument` if the value cannot be written, which no SDK type does).
pub fn js<T: serde::Serialize>(v: T) -> Out {
    Out::Json(serde_json::to_value(v).unwrap_or(Value::Null))
}

/// A registration built and not signed (ZAP-0077): each write's rows and quote, in order, and the payment KEM families left out.
pub fn unsigned(v: &UnsignedRegistration) -> Value {
    let writes: Vec<Value> = v
        .writes()
        .iter()
        .map(|w| json!({"entry": w.entry, "review": review(&w.review), "gas": w.gas, "max_cost": w.max_cost, "signatures": w.signatures}))
        .collect();
    json!({"chain": v.chain(), "ua": v.ua(), "writes": writes, "familiesLeftOut": v.families_left_out()})
}

/// `x` as the field `name` of the object `v`.
pub fn set(v: &mut Value, name: &str, x: Value) {
    if let Some(m) = v.as_object_mut() {
        m.insert(name.into(), x);
    }
}

/// A named result: `{name: value}`.
pub fn named<T: serde::Serialize>(name: &str, v: T) -> Out {
    Out::Json(json!({ name: v }))
}

/// Bytes as `0x` hex under a name.
pub fn hexed(name: &str, b: &[u8]) -> Out {
    Out::Json(json!({ name: hex(b) }))
}

/// `0x` hex.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn out_json(o: Out) -> Value {
    match o {
        Out::Json(v) => v,
        _ => Value::Null,
    }
}

/// An object kept by name, with what may be shown of it.
pub fn handle<T: Send + Sync + 'static>(v: T, shown: Value) -> Out {
    Out::Handle(Arc::new(v), shown)
}

/// A taxed pool payment's review, whole: its salt is for the sink of its command.
pub fn tax_shown(r: &PqzAnonTaxReview) -> Value {
    json!({"review": review(&r.fields()), "one_deposit": r.one_deposit()})
}

/// What the signer of a handed verifier request is shown (PQP-0172), its terms as a record.
pub fn request_shown(r: &PqzAnonRequestReview) -> Result<Value, Fail> {
    let terms: Value = serde_json::from_str(&r.terms)?;
    Ok(
        json!({"verifier_request": {"terms": terms, "learns": r.learns, "expires_at": r.expires_at,
        "verdict_valid_until": r.verdict_valid_until, "handoff_hash": r.handoff_hash}}),
    )
}

pub fn tax_review(r: Arc<PqzAnonTaxReview>) -> Out {
    let shown = tax_shown(&r);
    handle(r, shown)
}

/// Escapes what a terminal could act on: anything outside printable ASCII is drawn as `\u{…}`.
fn plain(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c.to_string()
            } else {
                format!("\\u{{{:x}}}", c as u32)
            }
        })
        .collect()
}

fn table(prefix: &str, v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| table(&join(prefix, k), x, out)),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| table(&join(prefix, &i.to_string()), x, out)),
        Value::String(s) => out.push_str(&format!("{}: {}\n", plain(prefix), plain(s))),
        x => out.push_str(&format!("{}: {x}\n", plain(prefix))),
    }
}

fn join(a: &str, b: &str) -> String {
    if a.is_empty() {
        b.to_string()
    } else {
        format!("{a}.{b}")
    }
}

/// One output: JSON on one line or a table of named rows, at most [`OUTPUT_MAX`].
fn print_out(g: &Globals, v: &Value) -> Result<(), Fail> {
    let text = if g.json {
        let mut t = serde_json::to_string(v).map_err(|_| Fail::cli("Internal", "output"))?;
        t.push('\n');
        t
    } else {
        let mut t = String::new();
        table("", v, &mut t);
        t
    };
    if text.len() > OUTPUT_MAX {
        return Err(Fail::cli("OutputTooLarge", format!("{} bytes", text.len())));
    }
    let mut o = std::io::stdout().lock();
    o.write_all(text.as_bytes())
        .and_then(|()| o.flush())
        .map_err(|_| Fail::cli("Internal", "stdout"))
}

/// An SDK call's warnings, before its review.
pub fn print_warnings(cx: &Cx, w: &[String]) -> Result<(), Fail> {
    print_out(&cx.g, &json!({ "warnings": w }))
}

/// What may be shown of a prepared operation.
fn shown_prepared(p: &Prepared) -> Value {
    json!({"id": p.id(), "chain": p.chain(), "entry": p.entry(), "expires_at": p.expires_at()})
}

/// A reviewed registration once signed (ZAP-0077, CLI-SDK-0030): what a stop at one of its writes says.
pub struct Registration {
    /// each write's id, its entry and how many signatures of the UA were made for it now
    writes: Vec<(String, String, u32)>,
    /// each write that landed or was sent, with its operation and the SDK's state
    sent: Vec<Value>,
}

impl Registration {
    fn of(reviewed: &UnsignedRegistration, ws: &[Arc<RegistryWrite>]) -> Registration {
        let made = reviewed.writes().into_iter().map(|w| w.signatures);
        Registration {
            writes: (ws.iter().zip(made))
                .map(|(w, n)| (w.id(), w.entry(), n))
                .collect(),
            sent: vec![],
        }
    }

    /// The registration's detail at write `id`, which ended `how` ("declined", a refusal's code, the state it was left in).
    fn at(&self, id: &str, how: Value) -> Value {
        // a cache part, the proof and the KEM key's fill carry no signature
        let carries = |e: &str| e.starts_with("register") || e == "setPaymentKemKey";
        let i = self.writes.iter().position(|(w, ..)| w == id).unwrap_or(0);
        let made: u32 = self.writes.iter().map(|(.., n)| n).sum();
        let registers = |(_, e, n): &&(String, String, u32)| *n > 0 && e.starts_with("register");
        let pop = self.writes.iter().filter(registers).count() as u32;
        let records = made.saturating_sub(pop);
        let signed = match (made, records) {
            (0, _) if self.writes.iter().any(|(_, e, _)| carries(e)) => {
                "nothing was signed now: the signatures kept before were taken"
            }
            (0, _) => "nothing was signed",
            (_, 0) => "no payment KEM record was signed",
            _ => "signatures were made; those of the writes not sent stay on this device",
        };
        let entry = self.writes.get(i).map(|(_, e, _)| e.as_str());
        let entry = entry.unwrap_or_default();
        let later = self.writes.iter().skip(i + 1).map(|(_, e, _)| e);
        let mut v = json!({"write": entry, "ended": how, "signed": signed,
            "signatures": {"proof_of_possession": pop, "payment_kem_records": records}, "sent": self.sent,
            "dropped": later.collect::<Vec<_>>(),
            "again": "the same command again takes up what the UA still misses, from the entries and the proof kept"});
        if carries(entry) && v.pointer("/ended/state/InFlight/detail") == Some(&json!("SimRefused"))
        {
            set(
                &mut v,
                "endpoint",
                "the endpoint has seen the signed write".into(),
            );
        }
        v
    }

    /// Prints [`Self::at`] and refuses with `f`.
    fn stop<T>(&self, cx: &Cx, id: &str, how: Value, f: Fail) -> Result<T, Fail> {
        print_out(&cx.g, &json!({"registration": self.at(id, how)}))?;
        Err(f)
    }
}

/// The registration of a session that write `id` is of.
fn registration(cx: &Cx, id: &str) -> Option<usize> {
    let of = |r: &Registration| r.writes.iter().any(|(w, ..)| w == id);
    cx.registrations.iter().position(of)
}

/// What a registry write's confirm shows.
fn write_shown(w: &RegistryWrite, quote: &SubmitQuote) -> Value {
    json!({"review": review(&w.review()), "quote": quote, "write": w.id(), "chain": w.chain(), "entry": w.entry(), "ua": w.ua()})
}

/// `account quote-registry-write`: a refusal at a registration's write says what was signed and sent till then.
pub async fn quote_write(cx: &Cx, w: Arc<RegistryWrite>) -> Result<Option<SubmitQuote>, Fail> {
    let id = w.id();
    match cx.sdk()?.account().quote_registry_write(w).await {
        Ok(q) => Ok(q),
        Err(e) => match registration(cx, &id).and_then(|i| cx.registrations.get(i)) {
            Some(r) => r.stop(cx, &id, e.code().into(), e.into()),
            None => Err(e.into()),
        },
    }
}

/// `account submit-registry-write`: asked, sent, and for a registration's write its refusal as [`quote_write`]'s.
pub async fn submit_write(
    cx: &mut Cx,
    w: Arc<RegistryWrite>,
    quote: SubmitQuote,
) -> Result<Out, Fail> {
    let (id, entry, of) = (w.id(), w.entry(), registration(cx, &w.id()));
    let shown = write_shown(&w, &quote);
    let Some(i) = of else {
        cx.confirm(shown)?;
        let op = cx.sdk()?.account().submit_registry_write(w, quote).await?;
        return Ok(cx.sent(op).await);
    };
    let mut r = cx.registrations.swap_remove(i);
    let sent = send_write(cx, &mut r, w, quote, shown).await;
    let out = sent.map(|(op, state)| {
        let mut v = json!({"op": op, "state": state, "entry": entry});
        if v.pointer("/state/InFlight/detail") == Some(&json!("SimRefused")) {
            let at = r.at(&id, v.clone());
            set(&mut v, "registration", at);
        }
        Out::Json(v)
    });
    cx.registrations.push(r);
    out
}

/// One write of `r` asked and sent: its operation and the state it was left in.
async fn send_write(
    cx: &mut Cx,
    r: &mut Registration,
    w: Arc<RegistryWrite>,
    quote: SubmitQuote,
    shown: Value,
) -> Result<(String, Option<OpState>), Fail> {
    let (id, entry) = (w.id(), w.entry());
    if let Err(f) = cx.ask(shown, &format!("{entry} was not sent")) {
        return r.stop(cx, &id, "declined".into(), f);
    }
    let op = match cx.sdk()?.account().submit_registry_write(w, quote).await {
        Ok(op) => op,
        Err(e) => return r.stop(cx, &id, e.code().into(), e.into()),
    };
    let state = cx.settled(&op).await;
    r.sent
        .push(json!({"entry": entry, "op": op, "state": state}));
    Ok((op, state))
}

/// Whether a call goes on after a write left in `state`: it landed, or it is the `last`, which may land on its own time.
fn goes_on(state: &Option<OpState>, last: bool) -> bool {
    match state {
        Some(OpState::Landed { .. }) => true,
        Some(s) => last && !s.is_terminal() && *s != SIM_REFUSED,
        None => last,
    }
}

/// How the write `op` ended that is not there: its state and, refused by its simulation, why and what is `kept`.
async fn not_landed(
    cx: &Cx,
    op: String,
    state: Option<OpState>,
    kept: &str,
) -> Result<Value, Fail> {
    let mut how = json!({"op": op, "state": state});
    if state == Some(SIM_REFUSED) {
        let refusal = cx.sdk()?.op().refusal(op).await.unwrap_or_default();
        set(&mut how, "refusal", json!(refusal));
        set(&mut how, "kept", kept.into());
    }
    Ok(how)
}

/// A registration's writes in order: each quoted once the one before it landed, shown and asked on its own; a write declined,
/// refused, reverted or still in flight ends it, no later one quoted (ZAP-0077, CLI-SDK-0030).
async fn register(
    cx: &mut Cx,
    ws: Vec<Arc<RegistryWrite>>,
    mut r: Registration,
) -> Result<Value, Fail> {
    let last = ws.len().saturating_sub(1);
    for (i, w) in ws.into_iter().enumerate() {
        let (id, entry) = (w.id(), w.entry());
        let quote = match cx.sdk()?.account().quote_registry_write(w.clone()).await {
            Ok(Some(q)) => q,
            // stored meanwhile: landed, nothing to send
            Ok(None) => {
                r.sent
                    .push(json!({"entry": entry, "ua": w.ua(), "landed": true}));
                continue;
            }
            Err(e) => return r.stop(cx, &id, e.code().into(), e.into()),
        };
        let shown = write_shown(&w, &quote);
        let (op, state) = send_write(cx, &mut r, w, quote, shown).await?;
        if !goes_on(&state, i == last) {
            let how = not_landed(cx, op, state, "nothing of it was sent from this device: the same command again makes the write anew; the one kept goes by `op resend`, whose quote a session holds (`account prepare-register`, `account quote-registry-write`, `op resend`)").await?;
            let f = Fail::cli("WriteNotLanded", entry);
            return r.stop(cx, &id, how, f);
        }
    }
    Ok(json!({"ops": r.sent}))
}

/// The pool a receive is of: the calls its steps go by. A plan is its own pool's.
#[derive(Clone, Copy)]
pub enum Pool {
    Zether,
    Pqz,
}

impl Pool {
    async fn quote(
        self,
        c: &Confidential,
        plan: Arc<AnonReceive>,
    ) -> Result<Option<SubmitQuote>, SdkError> {
        match self {
            Pool::Zether => c.zether_anon_receive_quote(plan).await,
            Pool::Pqz => c.pqz_anon_receive_quote(plan).await,
        }
    }

    async fn submit(
        self,
        c: &Confidential,
        plan: Arc<AnonReceive>,
        quote: Option<SubmitQuote>,
        terms: Vec<AnonReceiveTerm>,
    ) -> Result<AnonReceived, SdkError> {
        match self {
            Pool::Zether => c.zether_anon_receive_submit(plan, quote, terms).await,
            Pool::Pqz => c.pqz_anon_receive_submit(plan, quote, terms).await,
        }
    }

    async fn next(
        self,
        c: &Confidential,
        req: AnonReceiveRequest,
        group: String,
    ) -> Result<Option<Arc<AnonReceive>>, SdkError> {
        match self {
            Pool::Zether => c.zether_anon_receive_next(req, group).await,
            Pool::Pqz => c.pqz_anon_receive_next(req, group).await,
        }
    }

    /// The command that plans a step left owed.
    fn owed_next(self) -> &'static str {
        match self {
            Pool::Zether => "`confidential zether-anon-receive-next` plans the step owed",
            Pool::Pqz => "`confidential pqz-anon-receive-next` plans the step owed",
        }
    }
}

/// A receive planned (`confidential <pool>-anon-publish-kem`, `-request`, `-publish-request`, `-receive-next`), with the request
/// its later steps are planned from.
pub struct Receive {
    pub pool: Pool,
    pub plan: Arc<AnonReceive>,
    pub req: AnonReceiveRequest,
    /// an owed step: its call signed and sent something before
    pub owed: bool,
}

impl Receive {
    fn shown(&self) -> Value {
        let mut v = plan_shown(&self.plan);
        if self.owed {
            set(&mut v, "earlier", "the operation id of the step before is not known here: `wallet history` of the UA lists it under `ops`".into());
        }
        v
    }
}

/// What the user confirms of a planned receive: its steps, its terms, the rows of the write its first step sends.
pub fn plan_shown(p: &AnonReceive) -> Value {
    json!({"call": p.call(), "group": p.group(), "steps": p.steps(), "terms": p.terms(), "review": review(&p.review())})
}

/// ZAP-0077's payment notice among `terms`: what payers by UA use, and a signed request that did not land, `signed` one of this
/// call's.
fn notice(terms: &[AnonReceiveTerm], signed: bool) -> Option<Value> {
    let of = terms.iter().find_map(|t| match t {
        AnonReceiveTerm::Notice(n) => Some(n),
        _ => None,
    });
    let pending = signed || of.is_some_and(|n| n.pending);
    let mut v = match of {
        Some(n) => {
            let by_ua = match n.published {
                Some(v) => format!("payers by UA use the request published under version {v}"),
                None => "payment by UA is unavailable: no request is published".into(),
            };
            json!({"published": n.published, "pending": pending, "by_ua": by_ua})
        }
        None if signed => json!({ "pending": pending }),
        None => return None,
    };
    if pending {
        set(
            &mut v,
            "warning",
            "a signed request did not land: anyone may land it".into(),
        );
    }
    Some(v)
}

/// A receive's steps: the first shown with its terms and its quote, asked, and submitted on the terms shown; the next one
/// planned, shown and asked again once the write before it landed, else it stays owed. A write that did not land refuses the call as
/// a registration's does; the last one may land on its own time.
async fn receive(cx: &mut Cx, mut r: Receive) -> Result<Value, Fail> {
    let c = cx.sdk()?.confidential();
    let mut sent: Vec<Value> = vec![];
    loop {
        let (step, terms) = (r.plan.steps().into_iter().next(), r.plan.terms());
        let stop = |cx: &Cx, sent: &[Value], how: Value| {
            print_out(
                &cx.g,
                &json!({"receive": {"step": step, "ended": how, "sent": sent, "notice": notice(&terms, false)}}),
            )
        };
        let quote = match r.pool.quote(&c, r.plan.clone()).await {
            Ok(q) => q,
            Err(e) => {
                stop(cx, &sent, e.code().into())?;
                return Err(e.into());
            }
        };
        let mut shown = r.shown();
        set(&mut shown, "quote", json!(quote));
        let no = match r.owed || !sent.is_empty() {
            true => "this step was not signed or sent",
            false => "nothing was signed or sent",
        };
        if let Err(f) = cx.ask(shown, no) {
            stop(cx, &sent, "declined".into())?;
            return Err(f);
        }
        let did = (r.pool)
            .submit(&c, r.plan.clone(), quote, terms.clone())
            .await;
        let did = match did {
            Ok(d) => d,
            Err(e) => {
                stop(cx, &sent, e.code().into())?;
                return Err(e.into());
            }
        };
        let mut landed = false;
        if let Some(op) = did.op {
            let state = cx.settled(&op).await;
            landed = matches!(state, Some(OpState::Landed { .. }));
            sent.push(json!({"step": step, "op": op, "state": state}));
            if !goes_on(&state, did.owed.is_none()) {
                let request = matches!(step, Some(AnonReceiveStep::PublishRequest { .. }));
                let seen = state == Some(SIM_REFUSED);
                let mut how = not_landed(cx, op, state, "nothing of it was sent from this device, and this command refuses while it is kept: it goes by `op resend`, whose quote a session holds").await?;
                if seen {
                    set(
                        &mut how,
                        "endpoint",
                        "the endpoint has seen the signed write".into(),
                    );
                }
                let mut v = json!({"step": step, "ended": how, "sent": sent, "notice": notice(&terms, request)});
                if did.owed.is_some() {
                    set(&mut v, "owed", json!(did.owed));
                    set(&mut v, "next", r.pool.owed_next().into());
                }
                print_out(&cx.g, &json!({ "receive": v }))?;
                let entry = match request {
                    true => "setPaymentRequest",
                    false => "setPaymentKemKey",
                };
                return Err(Fail::cli("WriteNotLanded", entry));
            }
        }
        if let (true, Some(group)) = (landed, &did.owed) {
            let next = r.pool.next(&c, r.req.clone(), group.clone());
            match next.await {
                Ok(Some(plan)) => {
                    r.plan = plan;
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    stop(cx, &sent, e.code().into())?;
                    return Err(e.into());
                }
            }
        }
        let mut v = json!({"sent": sent, "request": did.request, "owed": did.owed});
        if did.owed.is_some() {
            set(&mut v, "next", r.pool.owed_next().into());
        }
        return Ok(v);
    }
}

/// The revision of a withdraw as the user named it. Refused where a job of the operation read `dead` (the SDK's own state, never the
/// refusal's code), the withdraw's own command is the way on.
pub async fn revise(
    cx: &mut Cx,
    op: String,
    change: Option<String>,
    payout: Option<String>,
    own_account: Option<String>,
) -> Result<Withdraw, Fail> {
    if own_account.is_some() {
        // a PQZ withdraw takes its sender on its own call: no answer to the account's question could make this attempt
        let c = cx.sdk()?.confidential();
        match c.pqz_anon_withdraw_state(op.clone()).await {
            Err(SdkError::Argument) => {}
            Err(e) => return Err(e.into()),
            Ok(_) => {
                return Err(Fail::cli(
                    "Argument",
                    "PQZ pool: `confidential pqz-anon-withdraw-next --by`",
                ))
            }
        }
    }
    let link = cx.own_link(own_account.as_ref(), &op).await?;
    let of = cx.sdk()?.op();
    match of
        .revise(op.clone(), change, payout, own_account, link)
        .await
    {
        Ok(p) => Ok(Withdraw { p, of: Some(op) }),
        Err(e) => {
            if let Ok(s) = cx.withdraw_state(op).await {
                if s.dead {
                    print_out(&cx.g, &json!({"withdraw": s.state, "next": s.next}))?;
                }
            }
            Err(e.into())
        }
    }
}

/// `p` submitted under `quote`, both confirmed. Where the SDK asks the confirmation of the account that sends, it is asked here and the
/// same operation submitted on it.
async fn submitted(cx: &mut Cx, p: Arc<Prepared>, quote: SubmitQuote) -> Result<Value, Fail> {
    let r = cx.sdk()?.op().submit(p.clone(), quote.clone()).await;
    let op = match r {
        Err(SdkError::ConfirmationMissing) => {
            let link = cx.confirm_link(quote.payer.as_ref(), &p.id())?;
            let link = link.ok_or(SdkError::ConfirmationMissing)?;
            cx.sdk()?.op().submit_linked(p, quote, link).await?
        }
        r => r?,
    };
    Ok(out_json(cx.sent(op).await))
}

/// One command's result: an operation runs to its end (review, quote, confirm, submit); a session keeps objects by name.
async fn finish(cx: &mut Cx, call: &str, out: Out) -> Result<Value, Fail> {
    let name = cx.g.name.clone();
    match (out, cx.session) {
        (Out::Json(v) | Out::State(v), _) => Ok(v),
        (Out::Prepared(p), false) => {
            let quote = cx.sdk()?.op().quote(p.clone(), cx.path()?).await?;
            cx.confirm_op(&p, &quote).await?;
            submitted(cx, p, quote).await
        }
        (Out::Withdraw(w), false) => {
            let p = w.p;
            cx.attempts.extend(w.of.map(|op| (p.id(), op)));
            let quote = cx.sdk()?.op().quote(p.clone(), cx.path()?).await?;
            cx.confirm_op(&p, &quote).await?;
            submitted(cx, p, quote).await
        }
        (Out::Writes(ws), false) => {
            let mut ops = vec![];
            for w in ws {
                let quote = cx.sdk()?.account().quote_registry_write(w.clone()).await?;
                // stored meanwhile: landed, nothing to send
                let Some(quote) = quote else {
                    ops.push(json!({"entry": w.entry(), "ua": w.ua(), "landed": true}));
                    continue;
                };
                cx.confirm(json!({"review": review(&w.review()), "quote": quote, "write": w.id(), "chain": w.chain(), "entry": w.entry(), "ua": w.ua()}))?;
                let op = cx.sdk()?.account().submit_registry_write(w, quote).await?;
                ops.push(out_json(cx.sent(op).await));
            }
            Ok(json!({"ops": ops}))
        }
        (Out::Registration(ws, r), false) => register(cx, ws, r).await,
        (Out::Receive(r), false) => receive(cx, r).await,
        (Out::Order(o), false) => {
            cx.confirm(
                json!({"review": review(&o.review()), "order": o.id(), "chain": o.chain()}),
            )?;
            Ok(json!({"placed": cx.sdk()?.dex().place(o).await?}))
        }
        (Out::Native(r, q), false) => {
            cx.confirm(native_shown(&r, &q))?;
            let tx = cx.sdk()?.wallet().submit_native_send(*q).await?;
            Ok(out_json(cx.sent_tx(tx).await))
        }
        (Out::Seed(s), session) => {
            let info = serde_json::to_value(&s.info).unwrap_or(Value::Null);
            print_out(&cx.g, &json!({"seed": info}))?;
            if cx.typed_reveal() {
                let words = s.backup.reveal()?;
                let mut o = std::io::stdout().lock();
                let r = words.with(|w| {
                    o.write_all(if cx.g.json {
                        b"{\"words\":\""
                    } else {
                        b"words: "
                    })
                    .and_then(|()| o.write_all(w))
                    .and_then(|()| o.write_all(if cx.g.json { b"\"}\n" } else { b"\n" }))
                    .and_then(|()| o.flush())
                });
                r.map_err(|_| Fail::cli("Internal", "stdout"))?;
            }
            if session {
                keep(name.as_deref().unwrap_or(call), Arc::new(s.backup.clone()));
            }
            Ok(
                json!({"backup": if session { name.unwrap_or_else(|| call.to_string()) } else { "closed".into() }}),
            )
        }
        (o @ (Out::Prepared(_) | Out::Withdraw(_)), true) => {
            let p = match o {
                Out::Withdraw(w) => {
                    cx.attempts.extend(w.of.map(|op| (w.p.id(), op)));
                    w.p
                }
                Out::Prepared(p) => p,
                _ => return Err(Fail::cli("Internal", call)),
            };
            let n = name.unwrap_or_else(|| call.to_string());
            let shown = shown_prepared(&p);
            keep(&n, Arc::new(p));
            Ok(json!({"handle": n, "prepared": shown}))
        }
        (Out::Receive(r), true) => {
            let n = name.unwrap_or_else(|| call.to_string());
            let shown = r.shown();
            keep(&n, Arc::new(r.plan));
            Ok(json!({"handle": n, "receive": shown}))
        }
        (o @ (Out::Writes(_) | Out::Registration(..)), true) => {
            let ws = match o {
                Out::Registration(ws, r) => {
                    cx.registrations.push(r);
                    ws
                }
                Out::Writes(ws) => ws,
                _ => vec![],
            };
            let n = name.unwrap_or_else(|| call.to_string());
            let shown: Vec<Value> = ws
                .iter()
                .map(
                    |w| json!({"id": w.id(), "chain": w.chain(), "entry": w.entry(), "ua": w.ua()}),
                )
                .collect();
            for (i, w) in ws.iter().enumerate() {
                keep(&format!("{n}.{i}"), Arc::new(w.clone()));
            }
            keep(&n, Arc::new(ws));
            Ok(json!({"handle": n, "writes": shown}))
        }
        (Out::Order(o), true) => {
            let n = name.unwrap_or_else(|| call.to_string());
            let shown = json!({"id": o.id(), "chain": o.chain()});
            keep(&n, Arc::new(o));
            Ok(json!({"handle": n, "order": shown}))
        }
        (Out::Native(r, q), true) => {
            let n = name.unwrap_or_else(|| call.to_string());
            let mut shown = native_shown(&r, &q);
            set(&mut shown, "handle", json!(n));
            keep(&n, Arc::new(*q));
            Ok(shown)
        }
        (Out::Handle(h, shown), true) => {
            let n = name.unwrap_or_else(|| call.to_string());
            keep(&n, h);
            Ok(json!({"handle": n, "value": shown}))
        }
        (Out::Handle(_, shown), false) => Ok(
            json!({"value": shown, "note": "an object lives in one process: use `scaas session` to pass it on"}),
        ),
    }
}

/// One command's words (`<group> <call> --flags…`), checked before anything is opened (review E-8: an unknown command or a
/// flag's syntax is refused before any prompt).
struct Line {
    cmd: String,
    call: String,
    map: serde_json::Map<String, Value>,
    fds: Vec<(String, String)>,
    sink: Sink,
}

/// Where a command's answer goes ([`calls::SINKS`]).
enum Sink {
    /// printed, as every other answer
    Print,
    /// printed without the salt
    Bare,
    /// to a new file of the user's, and nowhere else
    File(String),
}

/// The sink the flags of `line` name; an existing path is `Argument` here, before anything is asked, read or signed.
fn sink(line: &mut Line) -> Result<(), Fail> {
    let Some((_, needed)) = calls::SINKS.iter().find(|(c, _)| *c == line.cmd) else {
        return Ok(());
    };
    let no = |why: &str| Err(Fail::cli("Argument", why));
    let stdout = match line.map.remove("stdout") {
        None => false,
        Some(v) if v == "true" => true,
        Some(_) => return no("--stdout takes no value"),
    };
    line.sink = match (line.map.remove("out_file"), stdout, *needed) {
        (None, true, _) => Sink::Print,
        (None, false, false) => Sink::Bare,
        (Some(Value::String(f)), false, _) if !config::taken(&f) => Sink::File(f),
        (Some(Value::String(_)), false, _) => return no("--out-file: a new file is asked for"),
        _ => return no("the answer goes where it is told to: --out-file <new file> or --stdout"),
    };
    Ok(())
}

/// Said of words that name no command, which are not quoted: a secret typed without its flag stands where a command does.
const NO_COMMAND: &str = "no such command: `scaas commands` lists them";

/// The user profile's own descriptors: they name and open it, so they go before the command.
const PROFILE_FDS: &[&str] = &["profile-name", "profile-passphrase"];

/// Whether command `cmd` runs inside a user profile (every command but those of [`calls::NO_PROFILE`]).
fn opens_profile(cmd: &str) -> bool {
    !calls::NO_PROFILE.contains(&cmd)
}

/// `words` as a [`Line`]. A descriptor after the command (review E-1, H-6) names one of the command's own secrets, else
/// `Argument`; the user profile's descriptors after a command that opens one are `Argument` ("before the command"): the
/// open has read them, so none is ignored and no command runs on another profile than the one named.
fn parse_line(words: &[String]) -> Result<Line, Fail> {
    let (group, rest) = words
        .split_first()
        .ok_or_else(|| Fail::cli("UnknownCommand", "no command"))?;
    let (call, flags) = rest
        .split_first()
        .ok_or_else(|| Fail::cli("UnknownCommand", NO_COMMAND))?;
    let cmd = format!("{group} {call}");
    if calls::describe(&cmd).is_none() {
        return Err(Fail::cli("UnknownCommand", NO_COMMAND));
    }
    let (map, fds) = flex::flags(flags)?;
    let own = calls::secrets(&cmd);
    for (n, _) in &fds {
        if PROFILE_FDS.contains(&n.as_str()) && opens_profile(&cmd) {
            return Err(Fail::cli(
                "Argument",
                format!("--{n}-fd goes before the command"),
            ));
        }
        if !own.contains(&n.as_str()) {
            return Err(Fail::cli(
                "Argument",
                format!("--{n}-fd: no secret of this command"),
            ));
        }
    }
    Ok(Line {
        cmd,
        call: call.clone(),
        map,
        fds,
        sink: Sink::Print,
    })
}

/// Runs one command inside the open profile (none for [`calls::NO_PROFILE`]); its `Sdk` opened first unless the command is
/// of the `profile` group (review B-3: those use the profile alone, so settings the `Sdk` cannot apply never lock them out).
async fn run_one(cx: &mut Cx, line: Line) -> Result<Value, Fail> {
    let cmd = line.cmd.clone();
    ran(cx, line).await.map_err(|f| ways(&cmd, f))
}

/// The refusals that leave the user another way, by name; this program takes none by itself (ZAP-0059, PQP-0093 "The own account").
/// The user's own account is named as command `cmd` takes it, and beside `NoFreeRelayer` only where it does.
fn ways(cmd: &str, f: Fail) -> Fail {
    const PATH: &str = "`--path` with a `SelfRelay` of it";
    let own = calls::own_input(cmd)
        .map(|i| format!("an account of your own, chosen: {i}, outside a session beside {PATH}"));
    match f {
        Fail::Sdk(e @ SdkError::SubmitPathNone) => {
            let own = own.unwrap_or_else(|| format!("an account of your own, chosen: {PATH}"));
            Fail::Cli(
                e.code(),
                format!("no gateway of the chain profile takes it. Two ways: a gateway that lists the entry, or {own}"),
            )
        }
        Fail::Sdk(SdkError::NoFreeRelayer(at)) => {
            let at = at.map_or(String::new(), |b| {
                format!(" One is free again once block {b} is final.")
            });
            let own = own.map_or(String::new(), |own| format!(" The other way: {own}"));
            Fail::Cli(
                SdkError::NoFreeRelayer(None).code(),
                format!("every relayer of the list was given an attempt that can still land, whatever it answered.{at}{own}"),
            )
        }
        f => f,
    }
}

async fn ran(cx: &mut Cx, line: Line) -> Result<Value, Fail> {
    if opens_profile(&line.cmd) && !line.cmd.starts_with("profile ") {
        open_sdk(cx).await?;
    }
    cx.fds = line.fds;
    let record = !calls::records(&line.cmd).is_empty();
    let out = calls::dispatch(cx, &line.cmd, line.map)
        .await
        .map_err(|f| match f {
            // a type's refusal quotes the value, which may be a record's salt in another field; a field's name may be said, and
            // what the command itself says of a flag
            Fail::Cli("Argument", d)
                if record && !d.starts_with("--") && !d.contains(" field `") =>
            {
                Fail::cli(
                    "Argument",
                    "a value of the record is not of its field's type",
                )
            }
            f => f,
        })?;
    // the review with its salt goes to the sink asked for, before the question; the answer is the operation's
    let mut to = line.sink;
    if let Out::State(_) = &out {
        to = Sink::Print;
    }
    if let Out::Prepared(p) = &out {
        let whole = json!({"review": review(&p.review())});
        match std::mem::replace(&mut to, Sink::Print) {
            Sink::File(f) => written(&f, &whole)?,
            Sink::Print if calls::SINKS.iter().any(|(c, _)| *c == line.cmd) => {
                print_out(&cx.g, &whole)?
            }
            Sink::Print | Sink::Bare => {}
        }
    }
    let v = finish(cx, &line.call, out).await?;
    cx.fds.clear();
    match to {
        Sink::Print => Ok(v),
        Sink::Bare => Ok(without_salt(v)),
        Sink::File(f) => {
            written(&f, &v)?;
            Ok(json!({ "file": f }))
        }
    }
}

/// `v` in the new file `f`, which only its owner opens: an answer that is a text alone, as that text.
fn written(f: &str, v: &Value) -> Result<(), Fail> {
    if let Value::String(s) = v {
        return config::write_new(f, s.as_bytes());
    }
    let text = serde_json::to_vec(v).map_err(|_| Fail::cli("Internal", "output"))?;
    config::write_new(f, &text)
}

/// The options before the command, and the rest.
fn globals(args: &[String]) -> Result<(Globals, Vec<String>), Fail> {
    let mut g = Globals::default();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let Some(opt) = a.strip_prefix("--") else {
            break;
        };
        // what a refusal may say of the word: `--<name>=<value>` is no form of these options, and the value may be a secret
        let named = opt.split_once('=').map_or(opt, |(n, _)| n);
        let mut val = || {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| Fail::cli("Argument", format!("--{opt} takes a value")))
        };
        match opt {
            "data-dir" => g.data_dir = Some(val()?),
            "chain-profiles" => g.chain_profiles = Some(val()?),
            "unlock" => g.unlock.push(val()?),
            "profile" => g.profile = Some(val()?),
            "profile-hidden" => g.profile_hidden = true,
            "profile-hidden-match" => g.hidden_match = Some(val()?),
            // a secret some command reads, else `UnknownFlag` (review E-1: a misspelt descriptor is never dropped)
            o if o.ends_with("-fd") && o.len() > 3 => {
                let n = o.strip_suffix("-fd").unwrap_or(o);
                if !calls::CALLS
                    .iter()
                    .any(|(c, _, _)| calls::secrets(c).contains(&n))
                {
                    return Err(Fail::cli("UnknownFlag", format!("--{named}")));
                }
                let v = val()?;
                g.fds.push((n.to_string(), v));
            }
            "app" => g.app = Some(val()?),
            "path" => g.path = Some(val()?),
            "as" => g.name = Some(val()?),
            "json" => g.json = true,
            "yes" => g.yes = true,
            _ => return Err(Fail::cli("UnknownFlag", format!("--{named}"))),
        }
        i += 1;
    }
    Ok((g, args.get(i..).unwrap_or_default().to_vec()))
}

/// `scaas commands`: every command, its SDK call and its flags.
fn commands() -> Value {
    let list: Vec<Value> = calls::CALLS
        .iter()
        .map(|(cli, sdk, confirm)| {
            let mut flags = calls::describe(cli).unwrap_or_default();
            flags.retain(|f| !calls::own(cli).contains(f));
            let mut flags: Vec<String> = flags.into_iter().map(String::from).collect();
            flags.extend(calls::records(cli).iter().map(|n| format!("{n}_file")));
            if calls::SINKS.iter().any(|(c, _)| c == cli) {
                flags.extend(["out_file", "stdout"].map(String::from));
            }
            let notes: serde_json::Map<String, Value> = calls::payment_flags(cli).map(|f| (f.into(), PROCESS_LIST.into())).collect();
            json!({"command": cli, "sdk": sdk, "confirm": confirm, "asks": calls::asks(cli), "flags": flags, "notes": notes, "secret_fds": calls::secrets(cli)})
        })
        .collect();
    json!({"commands": list, "excluded": calls::EXCLUDED.iter().map(|(s, why)| json!({"sdk": s, "why": why})).collect::<Vec<_>>()})
}

/// The visible profile the options name (spec §13): `--profile <name>`, else the name on `--profile-name-fd`, else "default";
/// never `last`. A name no visible profile has is `ProfileUnknown`, before any prompt; two visible profiles with it (a planted
/// envelope) `ProfileNameTaken`, so none is picked silently.
pub async fn visible(cx: &mut Cx) -> Result<UserProfileInfo, Fail> {
    let name = match (
        &cx.g.profile,
        cx.g.fds.iter().any(|(n, _)| n == "profile-name"),
    ) {
        (Some(n), _) => n.clone(),
        (None, true) => cx
            .secret("profile-name")?
            .with(|b| String::from_utf8_lossy(b).into_owned()),
        (None, false) => "default".into(),
    };
    let mut found = cx
        .profiles
        .list()
        .await?
        .into_iter()
        .filter(|i| same_name(&i.name, &name));
    match (found.next(), found.next()) {
        (Some(i), None) => Ok(i),
        (None, _) => Err(SdkError::ProfileUnknown.into()),
        (Some(_), Some(_)) => Err(SdkError::ProfileNameTaken.into()),
    }
}

/// `--profile-hidden-match`'s JSON (`profile hidden-matches` prints them).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Match {
    index: u32,
    created_ms: u64,
}

/// Opens the profile the options name and says which on stderr (`profile: <name>`, `profile: hidden`, and that an
/// unprotected one has no passphrase) (CLI-UPR-0016, spec §13); then the seeds of `--unlock`.
async fn open_profile(cx: &mut Cx) -> Result<(), Fail> {
    let up = if cx.g.profile_hidden {
        eprintln!("profile: hidden");
        let name = cx.secret("profile-name")?;
        let pass = cx.secret("profile-passphrase")?;
        cx.profile_pass = Some(pass.clone());
        match cx.g.hidden_match.clone() {
            Some(m) => {
                let m: Match = serde_json::from_str(&m)?;
                let choice = HiddenMatch {
                    index: m.index,
                    created_ms: m.created_ms,
                };
                cx.profiles.open_hidden_match(name, pass, choice).await?
            }
            None => cx.profiles.open_hidden(name, pass).await?,
        }
    } else {
        let info = visible(cx).await?;
        let note = if info.protected {
            ""
        } else {
            " (unprotected: no passphrase protects it)"
        };
        eprintln!("profile: {}{note}", plain(&info.name));
        let unlock = match info.protected {
            true => {
                let p = cx.secret("profile-passphrase")?;
                cx.profile_pass = Some(p.clone());
                Some(ProfileUnlock::Passphrase(p))
            }
            false => None,
        };
        cx.profiles.open(info.id, unlock).await?
    };
    cx.profile = Some(up);
    for seed in cx.g.unlock.clone() {
        let p = cx.secret("passphrase")?;
        open_sdk(cx).await?;
        cx.sdk()?
            .vault()
            .unlock(seed, scaas_sdk::vault::Unlock::Passphrase(p))
            .await?;
    }
    Ok(())
}

/// The open profile's `Sdk` with the chain profiles, opened at its first use (review B-3). Settings an unprotected profile
/// cannot apply (`ProfilePassphraseRequired`: an endpoint or a credential, as a migrated overlay's) are named on stderr with
/// the command that protects the user profile (controller call 7).
async fn open_sdk(cx: &mut Cx) -> Result<(), Fail> {
    if cx.sdk.is_some() {
        return Ok(());
    }
    let up = prof_of(cx)?;
    let r = up
        .sdk(ProfileSdkConfig {
            chain_profiles: config::chain_profiles(&cx.g)?,
            rp_id: None,
            runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            clock: None,
            gas_tables: vec![],
            limits: None,
        })
        .await;
    let sdk = match r {
        Err(SdkError::ProfilePassphraseRequired) => {
            eprintln!("{}", protect_hint(cx, &up).await);
            return Err(SdkError::ProfilePassphraseRequired.into());
        }
        r => r?,
    };
    cx.events = Some(sdk.subscribe());
    cx.sdk = Some(sdk);
    Ok(())
}

fn prof_of(cx: &Cx) -> Result<Arc<UserProfile>, Fail> {
    cx.profile
        .clone()
        .ok_or_else(|| Fail::cli("Internal", "no profile open"))
}

/// The line for settings an unprotected profile cannot apply: the setting (a credential's or an endpoint's chain profile and
/// label, escaped) and the exact command that protects the user profile with its settings kept.
async fn protect_hint(cx: &Cx, up: &UserProfile) -> String {
    let s = up.settings().await.ok();
    let setting = s.as_ref().and_then(|s| {
        s.credentials
            .first()
            .map(|c| format!("credential {}/{}", c.chain_profile, c.label))
            .or_else(|| {
                s.chains.iter().find_map(|(k, c)| {
                    c.endpoints
                        .first()
                        .map(|e| format!("endpoint {k}/{}", e.label))
                })
            })
    });
    let migrated = match up.migrated_seeds().await {
        Ok(Some(m)) => format!(" --migrated {}", m.seeds),
        _ => String::new(),
    };
    let mut opts = String::new();
    if let Some(d) = &cx.g.data_dir {
        opts.push_str(&format!(" --data-dir {d}"));
    }
    if let Some(p) = &cx.g.profile {
        opts.push_str(&format!(" --profile {p}"));
    }
    plain(&format!(
        "profile: the setting {} applies only to a protected profile; protect it, its settings kept: scaas{opts} profile set-passphrase --keep-settings true{migrated} --new-profile-passphrase-fd <n>",
        setting.unwrap_or_else(|| "of its settings".into())
    ))
}

async fn main_inner(args: Vec<String>, step: &mut Option<String>) -> Result<(), Fail> {
    let (g, rest) = globals(&args)?;
    config::banner(&g);
    if rest.first().map(String::as_str) == Some("commands") {
        return print_out(&g, &commands());
    }
    let session = rest.first().map(String::as_str) == Some("session");
    // the chain profiles checked before the root is touched
    config::chain_profiles(&g)?;
    let profiles = config::profiles(&g).await?;
    let mut cx = Cx {
        sdk: None,
        events: None,
        profiles,
        profile: None,
        profile_pass: None,
        g,
        app: None,
        session,
        stdin_record: false,
        stdin: std::io::stdin().lock(),
        fds: vec![],
        registrations: vec![],
        attempts: vec![],
        read_fds: HashSet::new(),
    };
    let r = run_all(&mut cx, &rest, step).await;
    // the start's, the open's and the commands' events (a legacy store beside profiles, a rollback, a changed hint), printed
    // in one place, a failed open's too (review E-15): no id, no name
    for e in cx.profiles.events() {
        eprintln!("profile event: {e:?}");
    }
    if let Some(p) = cx.profile.take() {
        cx.sdk = None;
        p.lock().await;
    }
    r
}

/// The command, or a session's commands; the user profile opened before the first command that runs inside one (review
/// E-2: a session of `profile import-preview` and `import` opens none). `step`: the session's command at work, by the
/// table's name alone; `None` for a line that names none, which is the user's text.
async fn run_all(cx: &mut Cx, rest: &[String], step: &mut Option<String>) -> Result<(), Fail> {
    if !cx.session {
        let mut line = parse_line(rest)?;
        sink(&mut line)?;
        records(cx, &mut line)?;
        if opens_profile(&line.cmd) {
            open_profile(cx).await?;
        } else if !cx.g.unlock.is_empty() {
            return Err(Fail::cli(
                "Argument",
                "--unlock: this command opens no user profile",
            ));
        }
        let v = run_one(cx, line).await?;
        return print_out(&cx.g, &v);
    }
    let mut line = String::new();
    loop {
        line.clear();
        *step = None;
        let n = cx
            .stdin
            .read_line(&mut line)
            .map_err(|_| Fail::cli("Internal", "stdin"))?;
        if n == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        // not quoted either: the line is the user's text
        let words: Vec<String> = serde_json::from_str(&line)
            .map_err(|_| Fail::cli("Argument", "a line is one JSON list of words"))?;
        // `--as <name>` before the command names what it returns
        let (name, words) = match words.split_first() {
            Some((a, r)) if a == "--as" => match r.split_first() {
                Some((n, r)) => (Some(n.clone()), r.to_vec()),
                None => return Err(Fail::cli("Argument", "--as takes a name")),
            },
            _ => (None, words),
        };
        cx.g.name = name;
        let named = words.get(..2).map(|w| w.join(" "));
        *step = named.filter(|c| calls::describe(c).is_some());
        let mut line = parse_line(&words)?;
        sink(&mut line)?;
        records(cx, &mut line)?;
        if opens_profile(&line.cmd) && cx.profile.is_none() {
            open_profile(cx).await?;
        }
        let v = run_one(cx, line).await?;
        print_out(&cx.g, &v)?;
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args
        .iter()
        .take_while(|a| a.starts_with("--"))
        .any(|a| a == "--json");
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => std::process::exit(70),
    };
    let mut step = None;
    if let Err(f) = rt.block_on(main_inner(args, &mut step)) {
        let detail = match &f {
            Fail::Cli(_, d) => plain(d),
            Fail::Sdk(SdkError::PayEnvelopeNoKey { ua }) => format!(
                "{ua} has published no payment key: review the payment again once it has, or pay with no envelope to it; a tax account that the seller has replaced since is read anew under a new payment id"
            ),
            Fail::Sdk(SdkError::PayIdPaid(ops)) => format!("already paid or being paid by {}", ops.join(", ")),
            Fail::Sdk(SdkError::SecondAuditorKeyMissing(k)) => format!("{} has not registered {}", k.ua, k.registration),
            Fail::Sdk(SdkError::SecondAuditorPayeesOverCap(c)) => format!(
                "{} payees, this token takes {} in one payment with both auditors: a larger payment is several payments",
                c.payees, c.cap
            ),
            Fail::Sdk(_) => String::new(),
        };
        if json {
            let mut said = json!({"error": f.code(), "detail": detail});
            if let Some(c) = step {
                set(&mut said, "command", json!(c));
            }
            eprintln!("{said}");
        } else {
            eprintln!("error: {} {}", f.code(), detail);
        }
        std::process::exit(
            if matches!(f, Fail::Cli("UnknownCommand" | "UnknownFlag", _)) {
                2
            } else {
                1
            },
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn output_bounded() {
        let g = Globals {
            json: true,
            ..Globals::default()
        };
        assert!(print_out(&g, &json!({"x": 1})).is_ok());
        let big = json!({ "x": "a".repeat(OUTPUT_MAX) });
        assert!(matches!(
            print_out(&g, &big),
            Err(Fail::Cli("OutputTooLarge", _))
        ));
    }

    #[test]
    fn table_escapes_what_a_terminal_acts_on() {
        assert_eq!(plain("ab c-1"), "ab c-1");
        assert_eq!(plain("a\u{202e}b\x1b[2J"), "a\\u{202e}b\\u{1b}[2J");
    }

    #[test]
    fn secret_line_bounded() {
        let mut r = "pass\nnext\n".as_bytes();
        assert_eq!(read_line(&mut r).unwrap().as_str(), "pass\n");
        assert_eq!(r, b"next\n", "nothing past the line taken");
        let long = format!("{}\n", "a".repeat(SECRET_MAX));
        assert!(read_line(&mut long.as_bytes()).is_err());
        let most = format!("{}\n", "a".repeat(SECRET_MAX - 1));
        assert!(read_line(&mut most.as_bytes()).is_ok());
        assert!(read_line(&mut "".as_bytes()).is_err());
    }
}
