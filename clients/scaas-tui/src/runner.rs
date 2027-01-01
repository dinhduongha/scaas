// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner: executes the App's commands against the SDK, each call spawned on the runtime, its result sent back as a
//! [`Msg`] (one per command); the event loop never awaits an SDK call (spec §3). It holds the SDK objects the App names by id:
//! a new seed's `SeedBackup`, until its check passed; a prepared operation's `Prepared`, which `op quote` and `op submit` take
//! as it is (nothing rebuilt; plan T5); a registration's `RegistryWrite`s and a native send's `NativeQuote` the same way, by
//! the SDK's calls for them (plan T7). UNAUDITED.

use crate::app::{Cmd, Msg};
use crate::input::secret::Sec;
use crate::vm::registration::{self, Registration};
use crate::vm::review::Shown;
use crate::vm::send::{Req, Smart};
use scaas_rpc::{FailureKind, RpcError};
use scaas_sdk::account::{RegistryWrite, UnsignedRegistration};
use scaas_sdk::op::{Prepared, ReviewField, Source};
use scaas_sdk::vault::{
    ConfirmRemove, ConfirmRemoveUnbacked, Generate, ImportWords, Remove, SeedBackup, Unlock,
};
use scaas_sdk::wallet::{NativeQuote, NativeSend};
use scaas_sdk::{Sdk, SdkError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::mpsc::UnboundedSender;

type Backups = Arc<Mutex<HashMap<String, Arc<SeedBackup>>>>;
// ponytail: one entry per prepared value until its submit returns an id; a review left unsubmitted stays (it holds no
// secret, and nothing signed but a stopped registration's writes: public signatures); drop them on lock if the count matters
type Prepareds = Arc<Mutex<HashMap<String, Kept>>>;

/// What a review's id names: an operation, a registry write, a native send (its quote the one it was prepared with).
#[derive(Clone)]
enum Kept {
    Op(Arc<Prepared>),
    /// a registration as reviewed, unsigned: signed by `account prepare-register`, never quoted or submitted
    Registration(Arc<UnsignedRegistration>),
    Registry(Arc<RegistryWrite>),
    Native(Box<NativeQuote>),
    /// a trade order (plan T9): signed and placed by `dex place`, never quoted or submitted
    #[cfg(feature = "dex")]
    Order(Arc<scaas_sdk::dex::PreparedOrder>),
    /// a vault write (plan T14 part A, CLI-SDK-0036): its unsigned record, signed by `pqvault confirm`, never `op submit`
    #[cfg(feature = "pqvault")]
    Vault(Arc<VaultKept>),
    /// a topic write (plan T14 part C, CLI-PQC-0021): its unsigned record, signed by `pqchat confirm`, never `op submit`
    #[cfg(feature = "pqchat")]
    Topic(Arc<TopicKept>),
}

/// A topic write kept for its review: its chain and entry, its quote (the payer's path; `None`: relayed or unquoted), what
/// it means (shown again on a second review), and `pqchat-core`'s `Prepared`, taken by the one confirm.
#[cfg(feature = "pqchat")]
struct TopicKept {
    chain: String,
    entry: String,
    quote: Option<scaas_sdk::op::SubmitQuote>,
    extra: Vec<ReviewField>,
    pending: Mutex<Option<crate::topics::Write>>,
}

/// A topic write's review id starts with this (the App's gate reads it: `Review::app`).
pub const TOPIC_ID: &str = "topic-";

/// A relayed topic write's review row: what the confirm does (CLI-PQC-0021).
#[cfg(feature = "pqchat")]
pub const SIGN_THEN_RELAY: &str =
    "Ctrl-Y signs this record and hands it to the chain's gateways on that confirm: fee 0, \
no transaction from you; p: your payer's own transaction instead";

/// A paid topic write's review row (the relayed path is the default).
#[cfg(feature = "pqchat")]
pub const PAID_PATH: &str = "your payer's own transaction (you chose it); p: relayed by the chain's gateways instead, fee 0";

/// A session's creation's review row (plan B2): `createSession` is the payer's own transaction.
#[cfg(feature = "pqchat")]
pub const SESSION_PATH: &str =
    "your payer's own transaction: the epoch's record with the wraps that fit (the rest by its wraps left, once it landed)";

/// A session's removal or leave's review row (plan B2): the payer's own transaction.
#[cfg(feature = "pqchat")]
pub const EXIT_PATH: &str = "your payer's own transaction";
/// plan B2c: a tree commit's path: signed on the confirm, then each of its transactions its own review, sent by the payer
pub const COMMIT_PATH: &str =
    "signed on this confirm; then each of its transactions has its own review, your payer's own transaction";

/// A vault write kept for its review: its chain and entry, its quote from the gas rows (`None`: unquoted), what it means
/// (shown again on a second review), and its unsigned record, taken by the one confirm.
#[cfg(feature = "pqvault")]
struct VaultKept {
    chain: String,
    entry: String,
    quote: Option<scaas_sdk::op::SubmitQuote>,
    extra: Vec<ReviewField>,
    pending: Mutex<Option<crate::vault::Pending>>,
}

/// A vault write's review id starts with this (the App's gate reads it: `Review::app`).
pub const VAULT_ID: &str = "vault-";

/// An app write's review row: what the confirm does (CLI-SDK-0036, CLI-PQV-0018, CLI-PQC-0021).
#[cfg(any(feature = "pqvault", feature = "pqchat"))]
pub const SIGN_THEN_SEND: &str = "Ctrl-Y signs this record; it is sent on that confirm only when the fresh quote is within \
the one below (the same payer, a max cost no higher), else after a second review of the fresh quote";

impl Kept {
    fn chain_entry(&self) -> (String, String) {
        match self {
            Kept::Op(p) => (p.chain(), p.entry()),
            Kept::Registration(v) => (v.chain(), registration::ENTRY.into()),
            Kept::Registry(w) => (w.chain(), w.entry()),
            Kept::Native(q) => (q.chain.clone(), NATIVE_ENTRY.into()),
            #[cfg(feature = "dex")]
            Kept::Order(o) => (o.chain(), crate::vm::dex::ORDER_ENTRY.into()),
            #[cfg(feature = "pqvault")]
            Kept::Vault(k) => (k.chain.clone(), k.entry.clone()),
            #[cfg(feature = "pqchat")]
            Kept::Topic(k) => (k.chain.clone(), k.entry.clone()),
        }
    }
}

/// A trade order kept, and what it shows: every signed field (`minFill` as signed) and the DEX and the pair's tokens with
/// their marks, as the SDK's review gives them; it expires at its `validUntil`.
#[cfg(feature = "dex")]
fn keep_order(
    m: &Prepareds,
    r: Result<Arc<scaas_sdk::dex::PreparedOrder>, &'static str>,
    valid_until: u64,
) -> Result<Shown, &'static str> {
    let o = r?;
    let shown = Shown {
        id: o.id(),
        chain: o.chain(),
        entry: crate::vm::dex::ORDER_ENTRY.into(),
        fields: o.review(),
        signer: o.signer(),
        expires_at: valid_until,
        opaque: false,
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Order(o));
    Ok(shown)
}

/// The native sends' review ids, this process's own (the SDK's `NativeQuote` has none).
static NATIVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A native send's entry as the SDK's row names it.
pub const NATIVE_ENTRY: &str = "transfer";

pub struct Runner {
    sdk: Arc<Sdk>,
    tx: UnboundedSender<Msg>,
    backups: Backups,
    prepared: Prepareds,
    /// plan T14 part A: the PqVault scope and the vaults of this process (`None`: the scope was refused)
    #[cfg(feature = "pqvault")]
    vaults: Option<Arc<crate::vault::Vaults>>,
    /// plan T14 part C: `pqchat-core`'s topics over the SDK (`None`: not set, or its scope refused)
    #[cfg(feature = "pqchat")]
    topics: Option<Arc<crate::topics::Topics>>,
    /// plan T14 part B1: the process's one Matrix client (`None`: not set)
    #[cfg(feature = "pqchat")]
    matrix: Option<Arc<crate::matrix::Matrix>>,
    /// the test hooks' count of operation commands run (prepare, submit)
    #[cfg(feature = "test-hooks")]
    pub ops: Arc<std::sync::atomic::AtomicUsize>,
}

/// What an error says beyond its code (spec §7, §11): a node's own refusal, the endpoints a read's list named as failed.
type Said = (
    Option<(u16, String, Option<String>)>,
    Vec<(usize, FailureKind)>,
);

fn said(e: &SdkError) -> Option<Said> {
    let SdkError::Rpc(e) = e else { return None };
    match e {
        RpcError::NodeRefused {
            status,
            code,
            detail,
            ..
        } => Some((Some((*status, code.clone(), detail.clone())), vec![])),
        RpcError::EndpointAllFailed { last: Some(f), .. } => {
            Some((None, vec![(f.endpoint, f.kind)]))
        }
        RpcError::EndpointNoMajority { failures, .. } => Some((
            None,
            failures.iter().map(|f| (f.endpoint, f.kind)).collect(),
        )),
        _ => None,
    }
}

/// A prepared value kept, and what it shows.
fn keep(m: &Prepareds, r: Result<Arc<Prepared>, &'static str>) -> Result<Shown, &'static str> {
    let p = r?;
    let shown = Shown {
        id: p.id(),
        chain: p.chain(),
        entry: p.entry(),
        fields: p.review(),
        signer: p.signer(),
        expires_at: p.expires_at(),
        opaque: p.opaque(),
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Op(p));
    Ok(shown)
}

/// A reviewed registration kept, and what it shows: the UA, then each write's own rows and quote as the SDK gives them.
fn keep_registration(
    m: &Prepareds,
    signer: scaas_sdk::op::KeyRef,
    v: Arc<UnsignedRegistration>,
) -> Box<Registration> {
    let whole = Shown {
        id: format!(
            "registration-{}",
            NATIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        chain: v.chain(),
        entry: registration::ENTRY.into(),
        fields: vec![ReviewField {
            name: "ua".into(),
            value: v.ua(),
            display: v.ua(),
            source: Source::Derived,
        }],
        signer,
        expires_at: u64::MAX,
        opaque: false,
    };
    let reg = Registration::new(whole, v.writes(), v.families_left_out());
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(reg.whole.id.clone(), Kept::Registration(v));
    Box::new(reg)
}

/// A registry write's quote as the App hears it: none is a write stored on chain already, never a quote of 0.
pub fn registry_quoted(
    id: String,
    serial: u64,
    r: Result<Option<scaas_sdk::op::SubmitQuote>, &'static str>,
) -> Msg {
    match r.transpose() {
        Some(r) => Msg::Quoted { id, serial, r },
        None => Msg::RegistryStored { id, serial },
    }
}

/// A registration's signed writes kept, and what each shows: the registry's review, signed by the payer's transaction.
fn keep_writes(m: &Prepareds, writes: Vec<Arc<RegistryWrite>>) -> Vec<Shown> {
    let mut map = m.lock().unwrap_or_else(PoisonError::into_inner);
    writes
        .into_iter()
        .map(|w| {
            let s = Shown {
                id: w.id(),
                chain: w.chain(),
                entry: w.entry(),
                fields: w.review(),
                signer: w.payer(),
                expires_at: u64::MAX,
                opaque: false,
            };
            map.insert(s.id.clone(), Kept::Registry(w));
            s
        })
        .collect()
}

/// A native send's fields as its review shows them (the transaction's own: to, value, no calldata from this TUI; the sender,
/// and its EIP-7702 mark), kept under a fresh id.
fn keep_native(m: &Prepareds, r: Result<NativeQuote, &'static str>) -> Result<Shown, &'static str> {
    let q = r?;
    let f = |name: &str, v: &str, d: &str, source| ReviewField {
        name: name.into(),
        value: v.into(),
        display: d.into(),
        source,
    };
    let delegated = if q.delegated {
        "yes: the sender's code is an EIP-7702 designator; this is still its own transaction"
    } else {
        "no"
    };
    let data = if q.data == "0x" {
        "none"
    } else {
        q.data.as_str()
    };
    let shown = Shown {
        id: format!(
            "native-{}",
            NATIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        chain: q.chain.clone(),
        entry: NATIVE_ENTRY.into(),
        fields: vec![
            f("from", &q.from, &q.from, Source::Derived),
            f("to", &q.to, &q.to, Source::Signed),
            f(
                "value",
                &q.value,
                &format!("{} wei", q.value),
                Source::Signed,
            ),
            f("data", &q.data, data, Source::Signed),
            f(
                "delegated",
                &q.delegated.to_string(),
                delegated,
                Source::Derived,
            ),
        ],
        signer: q.key.clone(),
        expires_at: u64::MAX,
        opaque: false,
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Native(Box::new(q)));
    Ok(shown)
}

#[cfg(any(feature = "pqvault", feature = "pqchat"))]
fn app_row(name: &str, value: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source,
    }
}

#[cfg(any(feature = "pqvault", feature = "pqchat"))]
/// The second review's rows (CLI-PQV-0018): why it is asked and what the first review showed.
pub fn second_rows(reviewed: &scaas_sdk::app_core::AppQuote) -> Vec<ReviewField> {
    let mut v = vec![app_row(
        "second review",
        "the fresh quote is not within the one you confirmed (a higher cost, another payer, or no quote then): \
         the record is signed, nothing is sent before this confirm",
        Source::Derived,
    )];
    match &reviewed.quote {
        Some(q) => {
            v.push(app_row(
                "reviewed.payer",
                q.payer.as_deref().unwrap_or("none"),
                Source::Derived,
            ));
            v.push(app_row(
                "reviewed.max cost",
                &format!("{} wei", q.max_cost),
                Source::Derived,
            ));
        }
        None => v.push(app_row("reviewed.quote", "unquoted", Source::Derived)),
    }
    v
}

#[cfg(any(feature = "pqvault", feature = "pqchat"))]
/// The review of an app call (spec §6): the payer's transaction (from, to, value, the EIP-7702 mark), every field the SDK's
/// review names (the contract, the entry, each argument of the signed record), then `extra` (what the write means: the item
/// as typed with its secret fields as the placeholder, a merge, an exposure, the affected items).
pub fn review_of(call: &scaas_sdk::app_core::AppCall, extra: Vec<ReviewField>) -> Vec<ReviewField> {
    let q = &call.quote;
    let mut v = vec![
        app_row("from", &q.from, Source::Derived),
        app_row("to", &q.to, Source::Signed),
        ReviewField {
            name: "value".into(),
            value: q.value.clone(),
            display: format!("{} wei", q.value),
            source: Source::Signed,
        },
        app_row(
            "delegated",
            if q.delegated { "yes" } else { "no" },
            Source::Derived,
        ),
    ];
    v.extend(call.review.iter().cloned());
    v.extend(extra);
    v
}

/// An app write's prepared call (a vault's, plan T14 part A; a topic record's, part C) kept as a native send (sent by
/// `submit_native_send` after the confirm), and what its review shows: the payer's transaction, every field of the SDK's
/// review of the call, what the write means.
#[cfg(any(feature = "pqvault", feature = "pqchat"))]
fn keep_app(m: &Prepareds, call: scaas_sdk::app_core::AppCall, extra: Vec<ReviewField>) -> Shown {
    let entry = call
        .review
        .iter()
        .find(|f| f.name == "entry")
        .map_or_else(|| NATIVE_ENTRY.to_string(), |f| f.value.clone());
    let shown = Shown {
        id: format!(
            "native-{}",
            NATIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        chain: call.quote.chain.clone(),
        entry,
        fields: review_of(&call, extra),
        signer: call.quote.key.clone(),
        expires_at: u64::MAX,
        opaque: false,
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Native(Box::new(call.quote)));
    shown
}

/// A vault write built for its review (pqvault-core's unsigned record) kept under a `vault-` id, and what its review shows:
/// the SDK's review of the call with the signature empty, what the write means, what the confirm does.
#[cfg(feature = "pqvault")]
fn keep_vault(m: &Prepareds, b: crate::vault::Built) -> Shown {
    let entry = b
        .review
        .iter()
        .find(|f| f.name == "entry")
        .map_or_else(|| NATIVE_ENTRY.to_string(), |f| f.value.clone());
    let mut fields = b.review;
    fields.extend(b.extra.iter().cloned());
    fields.push(app_row("send", SIGN_THEN_SEND, Source::Derived));
    let shown = Shown {
        id: format!(
            "{VAULT_ID}{}",
            NATIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        chain: b.chain.clone(),
        entry: entry.clone(),
        fields,
        signer: b.signer,
        expires_at: u64::MAX,
        opaque: false,
    };
    let k = VaultKept {
        chain: b.chain,
        entry,
        quote: b.quote,
        extra: b.extra,
        pending: Mutex::new(Some(b.pending)),
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Vault(Arc::new(k)));
    shown
}

/// Every vault write kept for a review dropped (a vault lock: its unsigned records go with it, pqvault-core review B-5).
#[cfg(feature = "pqvault")]
fn drop_vault_writes(m: &Prepareds) {
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|_, k| !matches!(k, Kept::Vault(_)));
}

/// A topic write built for its review (`pqchat-core`'s `Prepared`, nothing signed) kept under a `topic-` id, and what its
/// review shows: the record as it will be signed, what the write means, the path and what the confirm does.
#[cfg(feature = "pqchat")]
fn keep_topic(
    m: &Prepareds,
    w: crate::topics::Write,
    extra: Vec<ReviewField>,
    chain: String,
    signer: scaas_sdk::op::KeyRef,
    entry: &str,
    relayed: bool,
) -> Shown {
    use crate::topics::Write;
    let (mut fields, quote, paid) = match &w {
        Write::Topic(t) => (t.review().to_vec(), t.quote().cloned(), PAID_PATH),
        Write::Session(t, _) => (t.review().to_vec(), t.quote().cloned(), SESSION_PATH),
        Write::Exit(t) => (t.review().to_vec(), t.quote().cloned(), EXIT_PATH),
        Write::Tree(t, _) => (t.review().to_vec(), t.quote().cloned(), SESSION_PATH),
        Write::Commit(t, ..) => (t.review().to_vec(), t.quote().cloned(), COMMIT_PATH),
    };
    fields.extend(extra.iter().cloned());
    if relayed {
        fields.push(app_row("send", SIGN_THEN_RELAY, Source::Derived));
    } else {
        fields.push(app_row("path", paid, Source::Derived));
        fields.push(app_row("send", SIGN_THEN_SEND, Source::Derived));
    }
    let shown = Shown {
        id: format!(
            "{TOPIC_ID}{}",
            NATIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        chain: chain.clone(),
        entry: entry.into(),
        fields,
        signer,
        expires_at: u64::MAX,
        opaque: false,
    };
    let k = TopicKept {
        chain,
        entry: entry.into(),
        quote: quote.and_then(|q| q.quote),
        extra,
        pending: Mutex::new(Some(w)),
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), Kept::Topic(Arc::new(k)));
    shown
}

/// A session row's reference for `pqchat-core`.
#[cfg(feature = "pqchat")]
fn sref(s: &crate::vm::chat::Session) -> pqchat_core::reads::SessionRef {
    pqchat_core::reads::SessionRef {
        chain: s.chain.clone(),
        home: s.home.clone(),
        session_id: s.session.clone(),
    }
}

/// The UA a chat command acts for.
#[cfg(feature = "pqchat")]
fn me(key: scaas_sdk::op::KeyRef, ua: String) -> pqchat_core::session::Me {
    pqchat_core::session::Me { key, ua }
}

/// The wall clock in Unix seconds: when a list was read, drawn beside it.
#[cfg(feature = "pqchat")]
fn unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn held(m: &Prepareds, id: &str) -> Result<Kept, &'static str> {
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(id)
        .cloned()
        .ok_or("PreparedUnknown")
}

/// A new seed's entropy wiped (its lock or removal): its words are not shown again.
fn drop_backup(b: &Backups, seed: &str) {
    b.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(seed);
}

/// Every new seed's entropy wiped (a lock of every seed, a stop, an exit).
fn forget(b: &Backups) {
    b.lock().unwrap_or_else(PoisonError::into_inner).clear();
}

fn backup(b: &Backups, seed: &str) -> Result<Arc<SeedBackup>, &'static str> {
    b.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(seed)
        .cloned()
        .ok_or("Argument")
}

/// An SDK call's future made on the heap, in a frame of its own: a development build keeps every arm's future in the frame of the
/// one `match` below, 2.1 MiB of them at a worker thread's 2 MiB default stack.
#[inline(never)]
fn on_heap<F: std::future::Future>(f: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(f())
}

impl Runner {
    pub fn new(sdk: Arc<Sdk>, tx: UnboundedSender<Msg>) -> Runner {
        #[cfg(feature = "pqvault")]
        let vaults = pqvault_core::PqVault::new(sdk.clone())
            .ok()
            .map(|p| Arc::new(crate::vault::Vaults::new(p)));
        Runner {
            #[cfg(feature = "pqvault")]
            vaults,
            #[cfg(feature = "pqchat")]
            topics: None,
            #[cfg(feature = "pqchat")]
            matrix: None,
            sdk,
            tx,
            backups: Arc::default(),
            prepared: Arc::default(),
            #[cfg(feature = "test-hooks")]
            ops: Arc::default(),
        }
    }

    /// A command other than the event loop's own ([`Cmd::local`]), spawned; its result comes back as one `Msg`.
    pub fn run(&self, mut c: Cmd) {
        if c.local() {
            return;
        }
        let serial = c.serial().copied();
        // plan T14 part A's PTY test: the vault's commands answered without a chain
        #[cfg(all(feature = "test-hooks", feature = "pqvault"))]
        if crate::hooks::fault() == "vault" {
            if let Some(m) = crate::hooks::vault(&c) {
                self.reply(m);
                return;
            }
        }
        // plan T14 part C's PTY test: the topics' reads answered without a chain
        #[cfg(all(feature = "test-hooks", feature = "pqchat"))]
        if crate::hooks::fault() == "topics" {
            if let Some(m) = crate::hooks::topics(&c) {
                self.reply(m);
                return;
            }
        }
        #[cfg(feature = "test-hooks")]
        if matches!(
            c,
            Cmd::WalletPrepareTransfer { .. }
                | Cmd::WalletPreparePay { .. }
                | Cmd::WalletPrepareCancelNonce { .. }
                | Cmd::Prepare { .. }
                | Cmd::OpSubmit { .. }
                | Cmd::OpResend { .. }
        ) || self.dex_write(&c)
            || self.vault_write(&c)
        {
            let n = self.ops.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if let Some(f) = std::env::var_os("SCAAS_TUI_TEST_OPS") {
                let _ = std::fs::write(f, format!("ops={n}\n"));
            }
        }
        let (tx, backups, prepared) =
            (self.tx.clone(), self.backups.clone(), self.prepared.clone());
        let op = self.sdk.op();
        let v = self.sdk.vault();
        let (acc, w) = (self.sdk.account(), self.sdk.wallet());
        #[cfg(any(feature = "zether", feature = "pqz"))]
        let conf = self.sdk.confidential();
        #[cfg(feature = "dex")]
        let dex = self.sdk.dex();
        #[cfg(feature = "admin")]
        let admin = self.sdk.admin();
        #[cfg(feature = "pqvault")]
        let vaults = self.vaults.clone();
        #[cfg(feature = "pqchat")]
        let topics = self.topics.clone();
        #[cfg(feature = "pqchat")]
        let matrix = self.matrix.clone();
        #[cfg(feature = "pqchat")]
        let mtx = self.tx.clone();
        // a read's endpoint failures name endpoints of this chain's RPC list
        let chain = match &c {
            Cmd::AccountMarks { chain, .. }
            | Cmd::WalletTokens { chain, .. }
            | Cmd::WalletBalances { chain, .. }
            | Cmd::WalletHistory { chain, .. } => Some(chain.clone()),
            _ => None,
        };
        tokio::spawn(async move {
            let mut seen = None;
            let mut code = |e: SdkError| {
                if let Some(x) = said(&e) {
                    seen = Some(x);
                }
                e.code()
            };
            let m = match c {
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
                | Cmd::ProfileImport { .. } => return,
                #[cfg(feature = "pqchat")]
                Cmd::OldMatrix { .. } => return,
                Cmd::VaultSeeds => Msg::Seeds(on_heap(|| v.seeds()).await.map_err(&mut code)),
                // the SDK's `SeedLocked` events bring the list up to date
                Cmd::VaultLockAll => {
                    forget(&backups);
                    #[cfg(feature = "pqvault")]
                    if let Some(x) = &vaults {
                        x.lock_all().await;
                        drop_vault_writes(&prepared);
                    }
                    on_heap(|| v.lock_all()).await;
                    Msg::Locked
                }
                Cmd::VaultLock { seed } => {
                    drop_backup(&backups, &seed);
                    on_heap(|| v.lock(seed)).await;
                    Msg::Locked
                }
                Cmd::VaultUnlock { seed, passphrase } => {
                    let r =
                        on_heap(|| v.unlock(seed.clone(), Unlock::Passphrase(passphrase.0))).await;
                    Msg::Unlocked(seed, r.map_err(&mut code))
                }
                Cmd::VaultOpenHidden {
                    seed,
                    passphrase,
                    bip39,
                } => {
                    let r = on_heap(|| {
                        v.open_hidden(seed.clone(), Unlock::Passphrase(passphrase.0), bip39.0)
                    })
                    .await;
                    Msg::Hidden(seed, r.map(|s| s.id).map_err(&mut code))
                }
                Cmd::VaultGenerate { label, passphrase } => {
                    let req = Generate {
                        label,
                        vault_passphrase: passphrase.0,
                    };
                    Msg::Generated(match on_heap(|| v.generate(req)).await {
                        Ok(n) => {
                            backups
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(n.info.id.clone(), n.backup);
                            Ok(n.info)
                        }
                        Err(e) => Err(code(e)),
                    })
                }
                Cmd::VaultImportWords {
                    label,
                    words,
                    passphrase,
                } => {
                    let req = ImportWords {
                        label,
                        words: words.0,
                        vault_passphrase: passphrase.0,
                    };
                    Msg::Imported(on_heap(|| v.import_words(req)).await.map_err(&mut code))
                }
                Cmd::VaultWordInList { field, word } => {
                    Msg::WordInList(field, v.word_in_list(word.0))
                }
                Cmd::VaultConfirmBackup { seed } => {
                    let r = on_heap(|| v.confirm_backup(seed.clone()))
                        .await
                        .map_err(&mut code);
                    if r.is_ok() {
                        drop_backup(&backups, &seed);
                    }
                    Msg::Confirmed(r)
                }
                Cmd::VaultRemove { seed, unbacked } => {
                    // the words of a seed being removed are not needed, whatever the removal answers
                    drop_backup(&backups, &seed);
                    let req = Remove {
                        seed,
                        confirm: ConfirmRemove {},
                        unbacked: unbacked.then_some(ConfirmRemoveUnbacked {}),
                    };
                    Msg::Removed(on_heap(|| v.remove(req)).await.map_err(&mut code))
                }
                Cmd::BackupReveal { seed } => {
                    let r = backup(&backups, &seed)
                        .and_then(|b| b.reveal().map_err(&mut code))
                        .map(Sec);
                    Msg::Revealed(seed, r)
                }
                Cmd::BackupChallenge { seed } => {
                    let r = backup(&backups, &seed).and_then(|b| b.challenge().map_err(&mut code));
                    Msg::Challenge(seed, r)
                }
                Cmd::BackupVerify { seed, answers } => {
                    let r = backup(&backups, &seed)
                        .and_then(|b| b.verify(answers.0).map_err(&mut code));
                    Msg::Verified(seed, r)
                }
                Cmd::AccountAccounts { seed } => Msg::Accounts {
                    r: on_heap(|| acc.accounts(seed.clone()))
                        .await
                        .map_err(&mut code),
                    seed,
                    chain: None,
                },
                Cmd::AccountMarks { seed, chain } => Msg::Accounts {
                    r: on_heap(|| acc.marks(seed.clone(), chain.clone()))
                        .await
                        .map_err(&mut code),
                    seed,
                    chain: Some(chain),
                },
                Cmd::WalletTokens { chain, with_index } => Msg::Tokens {
                    r: on_heap(|| w.tokens(chain.clone(), with_index))
                        .await
                        .map_err(&mut code),
                    chain,
                },
                Cmd::WalletBalances { id, chain } => Msg::Balances {
                    r: on_heap(|| w.balances(id.clone(), chain.clone()))
                        .await
                        .map_err(&mut code),
                    id,
                    chain,
                },
                Cmd::WalletImported { seed } => Msg::ImportedKeys {
                    r: on_heap(|| v.imported_keys(seed.clone()))
                        .await
                        .map_err(&mut code),
                    seed,
                },
                Cmd::WalletPrepareTransfer { seed, req, .. } => Msg::Prepared {
                    r: keep(
                        &prepared,
                        on_heap(|| w.prepare_transfer(*req))
                            .await
                            .map_err(&mut code),
                    ),
                    seed,
                },
                Cmd::WalletPreparePay { seed, req, .. } => Msg::Prepared {
                    r: keep(
                        &prepared,
                        on_heap(|| w.prepare_pay(*req)).await.map_err(&mut code),
                    ),
                    seed,
                },
                Cmd::WalletPrepareCancelNonce { seed, req, .. } => Msg::Prepared {
                    r: keep(
                        &prepared,
                        on_heap(|| w.prepare_cancel_nonce(*req))
                            .await
                            .map_err(&mut code),
                    ),
                    seed,
                },
                Cmd::Prepare { seed, req, .. } => 'm: {
                    let op_r = match *req {
                        Req::Register(r) => {
                            let key = r.key.clone();
                            let r = on_heap(|| acc.review_register(r)).await.map_err(&mut code);
                            break 'm Msg::Registration {
                                r: r.map(|v| keep_registration(&prepared, key, v)),
                                seed,
                            };
                        }
                        Req::Native(n) => {
                            let r = on_heap(|| w.prepare_native_send(n))
                                .await
                                .map_err(&mut code);
                            break 'm Msg::Prepared {
                                r: keep_native(&prepared, r),
                                seed,
                            };
                        }
                        // plan T9: a trade order is kept as the SDK's `PreparedOrder` (placed after its review)
                        #[cfg(feature = "dex")]
                        Req::Trade(t) => {
                            let until = t.valid_until;
                            let r = on_heap(|| dex.prepare_trade_order(t))
                                .await
                                .map_err(&mut code);
                            break 'm Msg::Prepared {
                                r: keep_order(&prepared, r, until),
                                seed,
                            };
                        }
                        // plan T10: a router entry, its SDK struct read from the named fields
                        #[cfg(feature = "admin")]
                        Req::Admin { entry, value } => {
                            on_heap(|| crate::vm::admin::prepare(&admin, entry, value)).await
                        }
                        #[cfg(feature = "dex")]
                        Req::CancelOrder(r) => on_heap(|| dex.prepare_cancel_order(r)).await,
                        #[cfg(feature = "dex")]
                        Req::WrapOrder(r) => on_heap(|| dex.prepare_wrap_order(r)).await,
                        #[cfg(feature = "dex")]
                        Req::CancelWrap(r) => on_heap(|| dex.prepare_cancel_wrap_order(r)).await,
                        // plan T8: a balance read decrypts for the holder; its amount goes to the App only
                        #[cfg(feature = "zether")]
                        Req::ZetherBalance(r) => {
                            let r = on_heap(|| conf.zether_balance(r)).await.map_err(&mut code);
                            break 'm Msg::Decrypted {
                                r: r.map(|b| (b.amount, b.block)),
                                seed,
                            };
                        }
                        #[cfg(feature = "pqz")]
                        Req::PqzBalance(r) => {
                            let r = on_heap(|| conf.pqz_balance(r)).await.map_err(&mut code);
                            break 'm Msg::Decrypted {
                                r: r.map(|b| (b.amount, b.block)),
                                seed,
                            };
                        }
                        #[cfg(feature = "zether")]
                        Req::ZetherShield(r) => on_heap(|| conf.prepare_zether_shield(r)).await,
                        #[cfg(feature = "zether")]
                        Req::ZetherTransfer(r) => on_heap(|| conf.prepare_zether_transfer(r)).await,
                        #[cfg(feature = "zether")]
                        Req::ZetherUnshield(r) => on_heap(|| conf.prepare_zether_unshield(r)).await,
                        #[cfg(feature = "zether")]
                        Req::ZetherRollOver(r) => {
                            on_heap(|| conf.prepare_zether_roll_over(r)).await
                        }
                        #[cfg(feature = "pqz")]
                        Req::PqzShield(r) => on_heap(|| conf.prepare_pqz_shield(r)).await,
                        #[cfg(feature = "pqz")]
                        Req::PqzTransfer(r) => on_heap(|| conf.prepare_pqz_transfer(r)).await,
                        #[cfg(feature = "pqz")]
                        Req::PqzUnshield(r) => on_heap(|| conf.prepare_pqz_unshield(r)).await,
                        #[cfg(feature = "pqz")]
                        Req::PqzRollOver(r) => on_heap(|| conf.prepare_pqz_roll_over(r)).await,
                        Req::Transfer(r) => on_heap(|| w.prepare_transfer(r)).await,
                        Req::Pay(r) => on_heap(|| w.prepare_pay(r)).await,
                        Req::Cancel(r) => on_heap(|| w.prepare_cancel_nonce(r)).await,
                        Req::Burn(r) => on_heap(|| w.prepare_burn(r)).await,
                        Req::Wrap(r) => on_heap(|| w.prepare_wrap(r)).await,
                        Req::WrapLeg(r) => on_heap(|| w.prepare_wrap_leg(r)).await,
                        Req::Unwrap(r) => on_heap(|| w.prepare_unwrap(r)).await,
                        Req::UnwrapLeg(r) => on_heap(|| w.prepare_unwrap_leg(r)).await,
                        Req::AddReserve(r) => on_heap(|| w.prepare_add_reserve(r)).await,
                        Req::WrapToUa(r) => on_heap(|| w.prepare_wrap_to_ua(r)).await,
                        Req::UnwrapToUa(r) => on_heap(|| w.prepare_unwrap_to_ua(r)).await,
                        Req::PayeeFee(r) => on_heap(|| w.prepare_payee_fee(r)).await,
                        Req::PayWithTax(r) => on_heap(|| w.prepare_pay_with_tax(r)).await,
                        Req::RelayFee(r) => on_heap(|| w.prepare_relay_fee(r)).await,
                        Req::SetMandate(r) => on_heap(|| w.prepare_set_mandate(r)).await,
                        Req::SetPayee(r) => on_heap(|| w.prepare_set_payee(r)).await,
                        Req::RevokeMandate(r) => on_heap(|| w.prepare_revoke_mandate(r)).await,
                        Req::DelegateRevoke(r) => on_heap(|| w.prepare_delegate_revoke(r)).await,
                        Req::PayUnderMandate(r) => on_heap(|| w.prepare_pay_under_mandate(r)).await,
                        Req::Execute(r) => on_heap(|| w.prepare_execute(r)).await,
                        Req::Smart(o, s) => match s {
                            Smart::AddKey(k) => on_heap(|| acc.prepare_smart_add_key(o, k)).await,
                            Smart::RemoveKey(i) => {
                                on_heap(|| acc.prepare_smart_remove_key(o, i)).await
                            }
                            Smart::RotateKey(i, k) => {
                                on_heap(|| acc.prepare_smart_rotate_key(o, i, k)).await
                            }
                            Smart::SetGuardian(g) => {
                                on_heap(|| acc.prepare_smart_set_guardian(o, g)).await
                            }
                            Smart::CancelRecovery => {
                                on_heap(|| acc.prepare_smart_cancel_recovery(o)).await
                            }
                            Smart::CancelNonce(l) => {
                                on_heap(|| acc.prepare_smart_cancel_nonce(o, l)).await
                            }
                            Smart::Execute(c) => on_heap(|| acc.prepare_smart_execute(o, c)).await,
                            Smart::InitiateRecovery(a, k) => {
                                on_heap(|| acc.prepare_initiate_recovery(o, a, k)).await
                            }
                        },
                    };
                    Msg::Prepared {
                        r: keep(&prepared, op_r.map_err(&mut code)),
                        seed,
                    }
                }
                Cmd::OpResume => Msg::Resumed(on_heap(|| op.resume()).await.map_err(&mut code)),
                Cmd::OpState { op: id } => Msg::OpRead {
                    r: on_heap(|| op.state(id.clone())).await.map_err(&mut code),
                    op: id,
                },
                // the first page's operations only (`ops`): one item of the logs is the least `limit`
                Cmd::WalletHistory { account, chain } => Msg::History {
                    r: on_heap(|| w.history(account.clone(), chain.clone(), None, 1))
                        .await
                        .map(|p| p.ops)
                        .map_err(&mut code),
                    account,
                    chain,
                },
                Cmd::OpResend { op: id, quote } => Msg::Resent {
                    r: on_heap(|| op.resend(id.clone(), *quote))
                        .await
                        .map_err(&mut code),
                    op: id,
                },
                // the confirm of the whole review: exactly the reviewed value signed, nothing sent
                Cmd::RegisterSign { id } => {
                    let r = match held(&prepared, &id) {
                        Ok(Kept::Registration(v)) => {
                            on_heap(|| acc.prepare_register(v)).await.map_err(&mut code)
                        }
                        Ok(_) => Err("Argument"),
                        Err(c) => Err(c),
                    };
                    Msg::RegisterSigned {
                        r: r.map(|w| {
                            prepared
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remove(&id);
                            keep_writes(&prepared, w)
                        }),
                        id,
                    }
                }
                Cmd::OpQuote { id, path, serial } => 'm: {
                    let r = match held(&prepared, &id) {
                        Ok(Kept::Op(p)) => on_heap(|| op.quote(p, path)).await.map_err(&mut code),
                        #[cfg(feature = "dex")]
                        Ok(Kept::Order(_)) => Err("Argument"),
                        // the quote built with the record, before its signature (the review's; none: unquoted)
                        #[cfg(feature = "pqvault")]
                        Ok(Kept::Vault(k)) => k.quote.clone().ok_or("GasUnquoted"),
                        #[cfg(feature = "pqchat")]
                        Ok(Kept::Topic(k)) => k.quote.clone().ok_or("GasUnquoted"),
                        Ok(Kept::Registration(_)) => Err("Argument"),
                        Ok(Kept::Registry(wr)) => {
                            let r = on_heap(|| acc.quote_registry_write(wr))
                                .await
                                .map_err(&mut code);
                            break 'm registry_quoted(id, serial, r);
                        }
                        // a native send's quote is its prepare's: the same request quoted again, kept as the new one
                        Ok(Kept::Native(q)) => {
                            let again = NativeSend {
                                key: q.key.clone(),
                                chain: q.chain.clone(),
                                to: q.to.clone(),
                                value: q.value.clone(),
                                data: (q.data != "0x").then(|| q.data.clone()),
                                tx_type: None,
                            };
                            match on_heap(|| w.prepare_native_send(again)).await {
                                Ok(n) => {
                                    let quote = n.quote.clone();
                                    prepared
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .insert(id.clone(), Kept::Native(Box::new(n)));
                                    Ok(quote)
                                }
                                Err(e) => Err(code(e)),
                            }
                        }
                        Err(c) => Err(c),
                    };
                    Msg::Quoted { id, serial, r }
                }
                Cmd::OpSubmit { id, quote } => {
                    let (chain, entry, r) = match held(&prepared, &id) {
                        Ok(k) => {
                            let (chain, entry) = k.chain_entry();
                            let r = match k {
                                Kept::Op(p) => on_heap(|| op.submit(p, *quote)).await,
                                #[cfg(feature = "dex")]
                                Kept::Order(_) => Err(SdkError::Argument),
                                // signed and sent only by `pqvault confirm`
                                #[cfg(feature = "pqvault")]
                                Kept::Vault(_) => Err(SdkError::Argument),
                                // signed and sent only by `pqchat confirm`
                                #[cfg(feature = "pqchat")]
                                Kept::Topic(_) => Err(SdkError::Argument),
                                // signed only by `account prepare-register`
                                Kept::Registration(_) => Err(SdkError::Argument),
                                Kept::Registry(wr) => {
                                    on_heap(|| acc.submit_registry_write(wr, *quote)).await
                                }
                                // the quote as shown, with the request it was quoted for
                                Kept::Native(q) => {
                                    let q = NativeQuote {
                                        quote: *quote,
                                        ..*q
                                    };
                                    on_heap(|| w.submit_native_send(q)).await
                                }
                            };
                            (chain, entry, r.map_err(&mut code))
                        }
                        Err(c) => (String::new(), String::new(), Err(c)),
                    };
                    if r.is_ok() {
                        prepared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&id);
                    }
                    Msg::Submitted {
                        id,
                        chain,
                        entry,
                        r,
                    }
                }
                #[cfg(feature = "dex")]
                Cmd::DexRead {
                    chain,
                    read,
                    market,
                    maker,
                } => {
                    use crate::vm::dex::Read;
                    let c = chain.clone();
                    let m = market.unwrap_or_default();
                    let r = match read {
                        Read::Markets => on_heap(|| dex.markets(c)).await,
                        Read::Ticker => on_heap(|| dex.ticker(c, m)).await,
                        Read::Depth => on_heap(|| dex.depth(c, m, None)).await,
                        Read::Trades => on_heap(|| dex.trades(c, m)).await,
                        Read::Orders => {
                            let m = maker.clone().unwrap_or_default();
                            on_heap(|| dex.orders(c, m)).await
                        }
                    };
                    Msg::DexRead {
                        r: r.map_err(&mut code),
                        chain,
                        read,
                        market,
                        maker,
                    }
                }
                #[cfg(feature = "admin")]
                Cmd::AdminCreate3 {
                    id,
                    factory,
                    creator,
                    class,
                    kind,
                    salt,
                } => Msg::Create3 {
                    r: admin
                        .create3_address(factory, creator, class, kind, salt)
                        .map(|p| [p.s, p.proxy, p.instance])
                        .map_err(&mut code),
                    id,
                },
                // the order as reviewed: the SDK signs it under its check and places it at the first gateway that answers
                #[cfg(feature = "dex")]
                Cmd::DexPlace { id } => {
                    let r = match held(&prepared, &id) {
                        Ok(Kept::Order(o)) => on_heap(|| dex.place(o)).await.map_err(&mut code),
                        Ok(_) => Err("Argument"),
                        Err(c) => Err(c),
                    };
                    if r.is_ok() {
                        prepared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&id);
                    }
                    Msg::Placed { id, r }
                }
                #[cfg(feature = "pqvault")]
                Cmd::VaultInstance { chain, cfg } => Msg::VaultAt {
                    r: match &vaults {
                        Some(v) => on_heap(|| v.instance(&chain, &cfg)).await,
                        None => Err("AppLabelRefused"),
                    },
                    chain,
                },
                #[cfg(feature = "pqvault")]
                Cmd::VaultList { account, at } => Msg::VaultRows {
                    r: match &vaults {
                        Some(v) => on_heap(|| v.list(&account, &at)).await,
                        None => Err("AppLabelRefused"),
                    },
                    account,
                },
                #[cfg(feature = "pqvault")]
                Cmd::VaultKinds { chain, uas } => {
                    let mut r = Vec::with_capacity(uas.len());
                    for ua in uas {
                        let k = on_heap(|| acc.ua_line(chain.clone(), ua.clone())).await;
                        r.push((ua, k.map(|l| l.kind).map_err(|e| e.code())));
                    }
                    Msg::VaultKinds { chain, r }
                }
                #[cfg(feature = "pqvault")]
                Cmd::VaultOpen { vault, pass } => Msg::VaultItems {
                    r: match &vaults {
                        Some(v) => on_heap(|| v.unlock(vault, pass)).await,
                        None => Err("AppLabelRefused"),
                    },
                    vault,
                },
                #[cfg(feature = "pqvault")]
                Cmd::VaultWrite {
                    seed, req, payer, ..
                } => Msg::Prepared {
                    r: match &vaults {
                        Some(v) => on_heap(|| v.write(*req, payer))
                            .await
                            .map(|b| keep_vault(&prepared, b)),
                        None => Err("AppLabelRefused"),
                    },
                    seed,
                },
                // CLI-SDK-0036, CLI-PQV-0018: signed now; sent on this confirm only within the reviewed quote, else a second review
                #[cfg(feature = "pqvault")]
                Cmd::VaultConfirm { id } => {
                    let k = match held(&prepared, &id) {
                        Ok(Kept::Vault(k)) => Ok(k),
                        Ok(_) => Err("Argument"),
                        Err(c) => Err(c),
                    };
                    prepared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&id);
                    let k = k.and_then(|k| {
                        let p = k
                            .pending
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        p.map(|p| (k, p)).ok_or("PreparedUnknown")
                    });
                    let next = match (&vaults, k) {
                        (Some(v), Ok((k, p))) => on_heap(|| v.confirm(p)).await.map(|n| (k, n)),
                        (None, _) => Err("AppLabelRefused"),
                        (_, Err(c)) => Err(c),
                    };
                    use crate::vault::Next;
                    match next {
                        // nothing was signed
                        Err(c) => Msg::Submitted {
                            id,
                            chain: String::new(),
                            entry: String::new(),
                            r: Err(c),
                        },
                        Ok((k, Next::Send(call))) => Msg::Submitted {
                            r: on_heap(|| w.submit_native_send(call.quote))
                                .await
                                .map_err(&mut code),
                            id,
                            chain: k.chain.clone(),
                            entry: k.entry.clone(),
                        },
                        // what changed first, then the fresh call's review and what the write means
                        Ok((k, Next::Second(call, why))) => {
                            let mut shown = keep_app(&prepared, call, k.extra.clone());
                            shown.fields.splice(0..0, why);
                            Msg::VaultAgain { id, r: Ok(shown) }
                        }
                        Ok((_, Next::Merge(b))) => Msg::VaultAgain {
                            id,
                            r: Ok(keep_vault(&prepared, *b)),
                        },
                        Ok((_, Next::NotSent(c))) => Msg::VaultAgain { id, r: Err(c) },
                    }
                }
                #[cfg(feature = "pqvault")]
                Cmd::VaultsLock => {
                    if let Some(v) = &vaults {
                        on_heap(|| v.lock_all()).await;
                    }
                    drop_vault_writes(&prepared);
                    Msg::Locked
                }
                #[cfg(feature = "pqchat")]
                Cmd::TopicRead { at, read } => Msg::TopicRead {
                    r: match &topics {
                        Some(t) => on_heap(|| t.read(&at, read.clone())).await,
                        None => Err("AppLabelRefused"),
                    },
                    at,
                    read,
                },
                #[cfg(feature = "pqchat")]
                Cmd::TopicWrite {
                    seed,
                    at,
                    key,
                    ua,
                    req,
                    path,
                    ..
                } => Msg::Prepared {
                    r: match &topics {
                        Some(t) => {
                            let (chain, entry) = (at.chain.clone(), req.item());
                            let relayed = path == pqchat_core::confirm::Path::Relayed;
                            let me = pqchat_core::session::Me {
                                key: key.clone(),
                                ua,
                            };
                            on_heap(|| t.write(&at, &me, *req, &path))
                                .await
                                .map(|(w, extra)| {
                                    let w = crate::topics::Write::Topic(Box::new(w));
                                    keep_topic(&prepared, w, extra, chain, key, entry, relayed)
                                })
                        }
                        None => Err("AppLabelRefused"),
                    },
                    seed,
                },
                // plan T14 part B1: the Matrix client's calls (each the crate's; an error crosses as its code)
                #[cfg(feature = "pqchat")]
                Cmd::MatrixOpen { seed, ua, login } => {
                    let r = match &matrix {
                        Some(m) => {
                            let pq = topics.as_ref().map(|t| t.pq.clone());
                            let login = login.map(|l| (l.homeserver, l.user, l.password));
                            let out = mtx.clone();
                            m.open(&ua, login, pq.as_deref(), move |u| {
                                let _ = out.send(Msg::MatrixUpdate(Box::new(u)));
                            })
                            .await
                        }
                        None => Err("MatrixUnavailable"),
                    };
                    Msg::MatrixOpened { seed, ua, r }
                }
                #[cfg(feature = "pqchat")]
                Cmd::MatrixRooms => Msg::MatrixRooms {
                    r: match &matrix {
                        Some(m) => m.rooms().await,
                        None => Err("MatrixUnavailable"),
                    },
                    at: unix(),
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatSessions { key, ua } => Msg::ChatSessions {
                    r: crate::matrix::sessions(
                        topics.as_ref().map(|t| &*t.pq),
                        &me(key, ua.clone()),
                    )
                    .await,
                    at: unix(),
                    ua,
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixMessages { room, before } => Msg::MatrixPage {
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => c
                            .messages(&room, before, crate::vm::chat::PAGE)
                            .await
                            .map(|p| (p.items, p.before))
                            .map_err(crate::matrix::c),
                        Err(e) => Err(e),
                    },
                    room,
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixMarkRead { room, event } => Msg::MatrixDone {
                    op: crate::vm::chat::ChatOp::View,
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => c.mark_read(&room, &event).await.map_err(crate::matrix::c),
                        Err(e) => Err(e),
                    },
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixSend { room, text } => Msg::MatrixDone {
                    op: crate::vm::chat::ChatOp::Compose,
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => c
                            .send_text(&room, &text)
                            .await
                            .map(|_| ())
                            .map_err(crate::matrix::c),
                        Err(e) => Err(e),
                    },
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixAccept { room } => Msg::MatrixDone {
                    op: crate::vm::chat::ChatOp::AcceptInvite,
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => c.accept_invite(&room).await.map_err(crate::matrix::c),
                        Err(e) => Err(e),
                    },
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixRecover { key } => Msg::MatrixDone {
                    op: crate::vm::chat::ChatOp::Recover,
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => {
                            let k = key.0.with(|b| {
                                zeroize::Zeroizing::new(String::from_utf8_lossy(b).into_owned())
                            });
                            c.recover(&k).await.map_err(crate::matrix::c)
                        }
                        Err(e) => Err(e),
                    },
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixSas { flow, op } => Msg::MatrixSas {
                    r: match crate::matrix::client(&matrix) {
                        Ok(c) => crate::matrix::sas(&c, &flow, op).await,
                        Err(e) => Err(e),
                    },
                    flow,
                },
                // plan B2: a PqChat session's preview, consent, timeline, message and creation (each `pqchat-core`'s)
                #[cfg(feature = "pqchat")]
                Cmd::ChatPreview { s, key, ua } => Msg::ChatPreview {
                    r: match &topics {
                        Some(t) => t.preview(&sref(&s), &me(key, ua), s.tree).await,
                        None => Err("AppLabelRefused"),
                    },
                    session: s.session,
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatConsent {
                    s,
                    accept,
                    chain_spend,
                } => Msg::MatrixDone {
                    op: match (accept, s.accepted) {
                        (true, true) => crate::vm::chat::ChatOp::SessionSpend,
                        (true, false) => crate::vm::chat::ChatOp::SessionAccept,
                        _ => crate::vm::chat::ChatOp::SessionDecline,
                    },
                    r: match &topics {
                        // an accepted session: only its answer on the gas
                        Some(t) if accept && s.accepted => t.spend(&s.session, chain_spend).await,
                        Some(t) => t.consent(&sref(&s), accept, chain_spend).await,
                        None => Err("AppLabelRefused"),
                    },
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatOpen { s, key, ua } => Msg::ChatTimeline {
                    r: match &topics {
                        Some(t) => t.open(&sref(&s), &me(key, ua), s.tree).await,
                        None => Err("AppLabelRefused"),
                    },
                    session: s.session,
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatStores { s, read } => Msg::ChatStores {
                    r: match &topics {
                        Some(t) => t.confirm_stores(&s.session, read).await,
                        None => Err("AppLabelRefused"),
                    },
                    session: s.session,
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatSend {
                    s,
                    key,
                    ua,
                    text,
                    payer,
                } => Msg::ChatSent {
                    r: match &topics {
                        Some(t) => t.send(&sref(&s), &me(key, ua), text, payer).await,
                        None => Err("AppLabelRefused"),
                    },
                    session: s.session,
                },
                #[cfg(feature = "pqchat")]
                Cmd::ChatCreate {
                    seed,
                    chain,
                    key,
                    ua,
                    members,
                    name,
                    topic,
                    chain_spend,
                    payer,
                    pair,
                    tree,
                    ..
                } => Msg::Prepared {
                    r: match &topics {
                        Some(t) => t
                            .create(
                                &chain,
                                pair,
                                &me(key.clone(), ua),
                                members,
                                (name, topic),
                                payer,
                                tree,
                                chain_spend,
                            )
                            .await
                            .map(|(w, extra)| {
                                let entry = "IPqChat.createSession";
                                keep_topic(&prepared, w, extra, chain, key, entry, false)
                            }),
                        None => Err("AppLabelRefused"),
                    },
                    seed,
                },
                // plan B2: a rekey, removal or leave kept for its review as a topic write (signed by `pqchat confirm`), the
                // next wraps as the payer's call (sent by `op submit`)
                #[cfg(feature = "pqchat")]
                Cmd::ChatExit {
                    seed,
                    s,
                    key,
                    ua,
                    exit,
                    payer,
                    ..
                } => Msg::Prepared {
                    r: match &topics {
                        Some(t) => t
                            .exit(&sref(&s), &me(key.clone(), ua), &exit, payer, s.tree)
                            .await
                            .map(|x| {
                                use crate::topics::{Change, Write};
                                let home = vec![app_row("home", &s.home, Source::Derived)];
                                let (chain, item) = (s.chain.clone(), exit.item_of(s.tree));
                                match x {
                                    Change::Epoch(w) => keep_topic(
                                        &prepared,
                                        Write::Session(w, None),
                                        home,
                                        chain,
                                        key,
                                        item,
                                        false,
                                    ),
                                    Change::Record(w) => keep_topic(
                                        &prepared,
                                        Write::Exit(w),
                                        home,
                                        chain,
                                        key,
                                        item,
                                        false,
                                    ),
                                    Change::Call(call) => keep_app(&prepared, *call, home),
                                    Change::Commit(w, sr, payer) => {
                                        let mut extra = home;
                                        extra.extend(crate::topics::commit_rows(&w));
                                        keep_topic(
                                            &prepared,
                                            Write::Commit(w, sr, payer),
                                            extra,
                                            chain,
                                            key,
                                            item,
                                            false,
                                        )
                                    }
                                }
                            }),
                        None => Err("AppLabelRefused"),
                    },
                    seed,
                },
                #[cfg(feature = "pqchat")]
                Cmd::MatrixClose => {
                    if let Some(m) = &matrix {
                        let pq = topics.as_ref().map(|t| t.pq.clone());
                        m.close(pq.as_deref()).await;
                    }
                    Msg::MatrixClosed
                }
                // CLI-PQC-0021: signed now; relayed on this confirm, or the payer's call sent within the reviewed quote, else a
                // second review
                #[cfg(feature = "pqchat")]
                Cmd::TopicConfirm { id } => {
                    let k = match held(&prepared, &id) {
                        Ok(Kept::Topic(k)) => Ok(k),
                        Ok(_) => Err("Argument"),
                        Err(c) => Err(c),
                    };
                    prepared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&id);
                    let k = k.and_then(|k| {
                        let p = k
                            .pending
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        p.map(|p| (k, p)).ok_or("PreparedUnknown")
                    });
                    let next = match (&topics, k) {
                        (Some(t), Ok((k, p))) => on_heap(|| t.confirm(p)).await.map(|n| (k, n)),
                        (None, _) => Err("AppLabelRefused"),
                        (_, Err(c)) => Err(c),
                    };
                    use crate::topics::Next;
                    match next {
                        // nothing was signed
                        Err(c) => Msg::Submitted {
                            id,
                            chain: String::new(),
                            entry: String::new(),
                            r: Err(c),
                        },
                        Ok((_, Next::Relayed(r))) => Msg::TopicRelayed { id, r },
                        Ok((k, Next::Send(call))) => Msg::Submitted {
                            r: on_heap(|| w.submit_native_send(call.quote))
                                .await
                                .map_err(&mut code),
                            id,
                            chain: k.chain.clone(),
                            entry: k.entry.clone(),
                        },
                        // what changed first, then the fresh call's review and what the write means
                        Ok((k, Next::Second(call, reviewed))) => {
                            let mut shown = keep_app(&prepared, *call, k.extra.clone());
                            shown.fields.splice(0..0, second_rows(&reviewed));
                            Msg::TopicAgain { id, r: Ok(shown) }
                        }
                        Ok((_, Next::NotSent(c))) => Msg::TopicAgain { id, r: Err(c) },
                    }
                }
            };
            if let Some((node, failed)) = seen {
                let _ = tx.send(Msg::Seen {
                    chain,
                    node,
                    failed,
                });
            }
            let _ = tx.send(match serial {
                Some(n) => Msg::Asked(n, Box::new(m)),
                None => m,
            });
        });
    }

    /// Whether `c` is a DEX write (the test hooks count it with the operations).
    #[cfg(feature = "test-hooks")]
    fn dex_write(&self, c: &Cmd) -> bool {
        #[cfg(feature = "dex")]
        if matches!(c, Cmd::DexPlace { .. }) {
            return true;
        }
        let _ = c;
        false
    }

    /// Whether `c` is a vault write's confirm (the test hooks count it with the operations: it signs, and may send).
    #[cfg(feature = "test-hooks")]
    fn vault_write(&self, c: &Cmd) -> bool {
        #[cfg(feature = "pqvault")]
        if matches!(c, Cmd::VaultConfirm { .. }) {
            return true;
        }
        #[cfg(feature = "pqchat")]
        if matches!(c, Cmd::TopicConfirm { .. }) {
            return true;
        }
        let _ = c;
        false
    }

    /// Every seed locked (before any exit, at `SIGTSTP`); the Matrix client closed (`pqchat-core` detached first).
    pub async fn lock_all(&self) {
        #[cfg(feature = "pqchat")]
        if let Some(m) = &self.matrix {
            let pq = self.topics.as_ref().map(|t| t.pq.clone());
            m.close(pq.as_deref()).await;
        }
        #[cfg(feature = "pqvault")]
        if let Some(v) = &self.vaults {
            v.lock_all().await;
            drop_vault_writes(&self.prepared);
        }
        forget(&self.backups);
        self.sdk.vault().lock_all().await;
    }

    /// A Runner over a vault holder built elsewhere (a test's, over a seam).
    #[cfg(feature = "pqvault")]
    pub fn with_vaults(
        sdk: Arc<Sdk>,
        tx: UnboundedSender<Msg>,
        vaults: Arc<crate::vault::Vaults>,
    ) -> Runner {
        let mut r = Runner::new(sdk, tx);
        r.vaults = Some(vaults);
        r
    }

    /// This Runner with `pqchat-core`'s topics (lib.rs, over the chain profiles; a test's, over a seam).
    #[cfg(feature = "pqchat")]
    pub fn with_topics(mut self, topics: Arc<crate::topics::Topics>) -> Runner {
        self.topics = Some(topics);
        self
    }

    /// This Runner with the Matrix client holder (lib.rs, over the data directory; a test's, over a temporary one).
    #[cfg(feature = "pqchat")]
    pub fn with_matrix(mut self, m: Arc<crate::matrix::Matrix>) -> Runner {
        self.matrix = Some(m);
        self
    }

    /// How many seeds are unlocked now (the test hooks' report).
    pub async fn unlocked(&self) -> usize {
        let seeds = self.sdk.vault().seeds().await.unwrap_or_default();
        seeds.iter().filter(|s| s.unlocked).count()
    }

    /// A result sent back to the App (a test hook's fake `Internal` comes this way).
    pub fn reply(&self, m: Msg) {
        let _ = self.tx.send(m);
    }
}
