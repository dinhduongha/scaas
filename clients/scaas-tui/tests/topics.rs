// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public topics (plan T14 part C; spec §5.10; CLI-TUI-0031, CLI-TUI-0005, CLI-TUI-0008, CLI-TUI-0016; topics spec P33-P46): the
//! view models and screens with fixed data, and the App and Runner over a real `Sdk` (a memory store, the repository seed)
//! and `pqchat-core`'s `PqChat` over a seam of its chain port that plays the instance (the factory's listing, the topic views
//! answered from a table, every prepared write recorded and answered with a call that is never sent). Each record is signed
//! by `ua-rs` through the SDK as in a real run. Only in a build with `pqchat`.
#![cfg(feature = "pqchat")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use async_trait::async_trait;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use pqchat_core::confirm::Path;
use pqchat_core::model::{hex, ZERO32};
use pqchat_core::net::{Net, Signature, Unsigned};
use pqchat_core::session::Me;
use pqchat_core::topics::{At, Entry, List, Page, RefFault, RefState, Topic, Version, PAGE_MAX};
use pqchat_core::{ChainConf, PqChat, PqChatConfig, PqChatError};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::app_core::{AppCall, AppQuote, AppRelay, SecretBytes};
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath, SubmitQuote};
use scaas_sdk::pqchat_records::PqEntryRef;
use scaas_sdk::vault::ImportWords;
use scaas_sdk::wallet::NativeQuote;
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::{Action, Mode};
use scaas_tui::runner::Runner;
use scaas_tui::topics::{TopicReq, Topics as Chat};
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::topics::{Answer, Level, Read, Score, TopicOp, Topics, PAGE, PUBLIC};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const LOOK: Look = Look {
    colour: false,
    ascii: false,
};
const CHAIN: &str = "local";
const INSTANCE: &str = "0x5ca00000000000000000000000000000000000c1";
const FACTORY: &str = "0x5ca00000000000000000000000000000000000f1";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";
const PAYER: &str = "0x00000000000000000000000000000000000000a1";
const KIND: u16 = 0x0131;
/// The block time an entry was posted (2025-11-28T00:00:00Z); each later version a minute after the one before.
const POSTED: u64 = 1_764_288_000;

/// When version `n` was edited (0 for the original).
fn edited(n: u64) -> u64 {
    if n <= 1 {
        0
    } else {
        POSTED + 60 * (n - 1)
    }
}

/// Version `n` of an entry as `pqchat-core` reads it.
fn ver(n: u64, body: &[u8]) -> Version {
    Version {
        media_type: "text/markdown".into(),
        body: body.to_vec(),
        nonce: n,
        posted_at: POSTED,
        edited_at: edited(n),
    }
}
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
/// ESC sequences, U+202E, an OSC 52 sequence and a link, in Markdown
const BAD: &str =
    "# head **bold** a\u{202e}b \u{1b}[2J\u{1b}]52;c;Zm9v\u{7} [x](https://x.example)";

/// One live PqChat scope at a time (the SDK refuses overlapping live label prefixes); the scrypt of the import.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn uid(n: u8) -> String {
    hex(&[n; 32])
}

/// A 32-byte id: `tag` first, `n` last.
fn id(tag: u8, n: u8) -> String {
    format!("0x{tag:02x}{:060x}{n:02x}", 0)
}

fn other() -> String {
    id(0xee, 1)
}

// ------------------------------------------------------------------ the instance's seam

#[derive(Clone)]
struct E {
    topic: String,
    author: String,
    parent: String,
    depth: u64,
    r: Option<PqEntryRef>,
    versions: Vec<Vec<u8>>,
}

#[derive(Default)]
struct St {
    topics: Vec<String>,
    /// id -> (admin, name, about, openReplies, seq)
    topic: BTreeMap<String, (String, String, Vec<u8>, bool, u64)>,
    entries: BTreeMap<String, E>,
    posts: BTreeMap<String, Vec<String>>,
    replies: BTreeMap<String, Vec<String>>,
    writers: BTreeMap<String, Vec<String>>,
    by_author: BTreeMap<String, Vec<String>>,
    score: BTreeMap<String, (u64, u64)>,
    votes: BTreeMap<(String, String), (i8, u64)>,
    reads: Vec<(String, Value)>,
    /// the payer's calls prepared (a dispatch on the payer's path)
    writes: Vec<(String, Value)>,
    /// the signing calls (`Net::sign`: one per confirm, CLI-PQC-0021)
    signs: usize,
    /// the records relayed to the gateways
    relays: Vec<(String, Value)>,
    /// the gateways queue nothing
    not_queued: bool,
    /// this many of them gave no answer
    unreachable: u32,
    /// the payer's fresh quote's max cost at the dispatch (default the reviewed 100000)
    fresh: Option<&'static str>,
}

#[derive(Default)]
struct Seam {
    st: Mutex<St>,
}

impl St {
    fn add_topic(&mut self, tid: &str, admin: &str, name: &str) {
        self.topics.push(tid.into());
        self.topic.insert(
            tid.into(),
            (admin.into(), name.into(), b"about".to_vec(), true, 0),
        );
    }

    fn add_entry(&mut self, eid: &str, topic: &str, author: &str, parent: Option<&str>, n: usize) {
        let depth = parent.map_or(0, |p| self.entries[p].depth + 1);
        let versions = (1..=n).map(|i| format!("body {i}").into_bytes()).collect();
        self.entries.insert(
            eid.into(),
            E {
                topic: topic.into(),
                author: author.into(),
                parent: parent.unwrap_or(ZERO32).into(),
                depth,
                r: None,
                versions,
            },
        );
        match parent {
            None => self.posts.entry(topic.into()).or_default().push(eid.into()),
            Some(p) => self.replies.entry(p.into()).or_default().push(eid.into()),
        }
        self.by_author
            .entry(author.into())
            .or_default()
            .push(eid.into());
    }
}

fn arg(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn paged(ids: &[String], args: &Value) -> Value {
    let start: usize = arg(args, "start").parse().unwrap();
    let count: usize = arg(args, "count").parse().unwrap();
    let page: Vec<&String> = ids.iter().skip(start).take(count).collect();
    json!({"ids": page, "total": ids.len().to_string()})
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<ReviewField>) {
    match v {
        Value::Object(o) => o
            .iter()
            .for_each(|(k, x)| flatten(&format!("{prefix}.{k}"), x, out)),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| flatten(&format!("{prefix}.{i}"), x, out)),
        Value::String(t) => out.push(field(prefix, t)),
        o => out.push(field(prefix, &o.to_string())),
    }
}

fn field(name: &str, value: &str) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source: Source::Derived,
    }
}

fn submit_quote(payer: &KeyRef) -> SubmitQuote {
    cost_quote(payer, "100000")
}

fn cost_quote(payer: &KeyRef, max_cost: &str) -> SubmitQuote {
    SubmitQuote {
        path: SubmitPath::SelfRelay {
            payer: payer.clone(),
        },
        payer: Some(PAYER.into()),
        gas_limit: 100_000,
        regular_gas: 100_000,
        gas: Some(100_000),
        gas_from: None,
        max_fee_per_gas: "1".into(),
        max_priority_fee_per_gas: "1".into(),
        max_cost: max_cost.into(),
        fee_to_relayer: "0".into(),
        gateways: vec![],
        tx_nonce: 0,
        tx_type: 2,
    }
}

#[async_trait]
impl Net for Seam {
    async fn read(
        &self,
        _chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        pqchat_core::net::trust(item)?;
        let mut st = self.st.lock().unwrap();
        st.reads.push((item.into(), args.clone()));
        let none = PqEntryRef {
            chain_uid: ZERO32.into(),
            pqchat: hex(&[0; 20]),
            entry_id: ZERO32.into(),
            content_hash: ZERO32.into(),
        };
        let v = match item {
            "IOpenFactory.contractsPage" => {
                json!({"page": [{"addr": INSTANCE, "contractClass": "3",
                "version": "1"}], "total": "1"})
            }
            "IOpenFactory.infoOf" => {
                let listed = arg(&args, "c").eq_ignore_ascii_case(INSTANCE);
                json!({"0": {"addr": arg(&args, "c"), "contractClass": if listed { "3" } else { "4" },
                    "version": "1"}})
            }
            _ if !contract.eq_ignore_ascii_case(INSTANCE) => return Err(PqChatError::Internal),
            "IPqChat.topics" => paged(&st.topics, &args),
            "IPqChat.topicsByAdmin" => {
                let a = arg(&args, "admin_");
                let ids: Vec<String> = st
                    .topics
                    .iter()
                    .filter(|t| st.topic[*t].0 == a)
                    .cloned()
                    .collect();
                paged(&ids, &args)
            }
            "IPqChat.posts" => paged(
                st.posts.get(&arg(&args, "topicId")).unwrap_or(&vec![]),
                &args,
            ),
            "IPqChat.replies" => paged(
                st.replies.get(&arg(&args, "parentId")).unwrap_or(&vec![]),
                &args,
            ),
            "IPqChat.writersOf" => paged(
                st.writers.get(&arg(&args, "topicId")).unwrap_or(&vec![]),
                &args,
            ),
            "IPqChat.byAuthor" => paged(
                st.by_author.get(&arg(&args, "author")).unwrap_or(&vec![]),
                &args,
            ),
            "IPqChat.topicOf" => {
                let (a, n, ab, o, q) = st
                    .topic
                    .get(&arg(&args, "topicId"))
                    .ok_or(PqChatError::Internal)?;
                json!({"t": {"admin": a, "nonce": "1", "homeChain": uid(7), "homeChatContract": INSTANCE,
                    "name": n, "about": hex(ab), "openReplies": o}, "seq": q.to_string()})
            }
            "IPqChat.entryOf" => {
                let e = st
                    .entries
                    .get(&arg(&args, "entryId"))
                    .ok_or(PqChatError::Internal)?;
                let r = e.r.clone().unwrap_or(none);
                json!({"0": {"topicId": e.topic, "author": e.author, "parentId": e.parent,
                    "depth": e.depth.to_string(),
                    "ref": {"chainUid": r.chain_uid, "pqchat": r.pqchat, "entryId": r.entry_id,
                        "contentHash": r.content_hash},
                    "mediaType": "text/markdown", "body": hex(e.versions.last().unwrap()),
                    "sigHash": ZERO32, "versionCount": e.versions.len().to_string(),
                    "postedAt": POSTED.to_string(), "editedAt": edited(e.versions.len() as u64).to_string(),
                    "nonce": e.versions.len().to_string()}})
            }
            "IPqChat.versionAt" => {
                let e = &st.entries[&arg(&args, "entryId")];
                let n: usize = arg(&args, "version").parse().unwrap();
                json!({"mediaType": "text/markdown", "body": hex(&e.versions[n - 1]),
                    "nonce": n.to_string(), "postedAt": POSTED.to_string(),
                    "editedAt": edited(n as u64).to_string()})
            }
            "IPqChat.scoreOf" => {
                let (u, d) = st
                    .score
                    .get(&arg(&args, "entryId"))
                    .copied()
                    .unwrap_or_default();
                json!({"up": u.to_string(), "down": d.to_string()})
            }
            "IPqChat.voteOf" => {
                let k = (arg(&args, "entryId"), arg(&args, "ua"));
                let (v, q) = st.votes.get(&k).copied().unwrap_or_default();
                json!({"value": v.to_string(), "seq": q.to_string()})
            }
            "IPqChat.writerOf" => json!({"granted": false, "seq": "0"}),
            _ => return Err(PqChatError::Internal),
        };
        Ok(v)
    }

    async fn prepare(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        _signer: Option<&KeyRef>,
    ) -> Result<AppCall, PqChatError> {
        let fresh = {
            let mut st = self.st.lock().unwrap();
            st.writes.push((item.into(), args.clone()));
            st.fresh.unwrap_or("100000")
        };
        let mut review = vec![field("contract", contract), field("entry", item)];
        flatten("args", &args, &mut review);
        Ok(AppCall {
            review,
            quote: NativeQuote {
                key: payer.clone(),
                chain: chain.into(),
                from: PAYER.into(),
                to: contract.into(),
                value: "0".into(),
                data: "0x".into(),
                quote: cost_quote(payer, fresh),
                delegated: false,
            },
        })
    }

    async fn submit(&self, _call: AppCall) -> Result<String, PqChatError> {
        Err(PqChatError::Internal)
    }

    async fn quote(
        &self,
        _chain: &str,
        _contract: &str,
        _item: &'static str,
        _args: Value,
        payer: &KeyRef,
        _signer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        Ok(AppQuote {
            review: vec![],
            quote: Some(submit_quote(payer)),
        })
    }

    async fn sign(&self, u: Unsigned) -> Result<Signature, PqChatError> {
        self.st.lock().unwrap().signs += 1;
        pqchat_core::net::sign_now(u).await
    }

    async fn relay(
        &self,
        _chain: &str,
        _contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<AppRelay, PqChatError> {
        let mut st = self.st.lock().unwrap();
        st.relays.push((item.into(), args));
        Ok(AppRelay {
            queued: !st.not_queued,
            refused: vec![],
            unreachable: st.unreachable,
        })
    }
}

// ------------------------------------------------------------------ the world

struct World {
    sdk: Arc<Sdk>,
    seed: String,
    seam: Arc<Seam>,
    chat: Arc<Chat>,
    /// the main UA row's UA
    me: String,
}

fn sec(b: &[u8]) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(b.to_vec())).unwrap())
}

async fn world() -> World {
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "full".into(),
            words: sec(REPO.as_bytes()),
            vault_passphrase: sec(b"river-otter-7 canary"),
        })
        .await
        .unwrap()
        .id;
    let scope = pqchat_core::scope(&sdk).unwrap();
    let seam = Arc::new(Seam::default());
    let conf = PqChatConfig {
        chains: vec![ChainConf {
            chain: CHAIN.into(),
            chain_uid: uid(7),
            registry: REGISTRY.into(),
            factory: FACTORY.into(),
            tree_gas: None,
            chainstore_code_hash: None,
            chainstore_address: None,
        }],
        ..PqChatConfig::default()
    };
    let pq = PqChat::with_net(
        scope,
        seam.clone(),
        Arc::new(pqchat_core::MemoryStore::new()),
        conf,
    );
    let wl = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "").unwrap();
    let me = hex(&wl.ua_key(KIND, 0, 0).unwrap().ua().unwrap());
    World {
        sdk,
        seed,
        seam,
        chat: Arc::new(Chat::with(pq)),
        me,
    }
}

fn press(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn account(id: &str, seed: &str, shape: &str, network: Option<&str>, id_text: &str) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: seed.into(),
        name: id.into(),
        shape: shape.into(),
        kind: (shape == "ua").then_some(KIND),
        account: Some(0),
        index: Some(0),
        network: network.map(Into::into),
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

fn text(b: &Buffer) -> String {
    let mut s = String::new();
    for y in 0..b.area.height {
        for x in 0..b.area.width {
            s.push_str(b[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

/// The App and Runner over the world: the accounts screen of the seed, its main UA row and a native EVM payer row.
struct D {
    app: App,
    r: Runner,
    rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
    sent: Vec<Cmd>,
    /// every result fed back, by its `Debug` (variant and code only)
    got: Vec<String>,
    w: World,
    ms: u64,
    t0: Instant,
}

impl D {
    async fn new(w: World) -> D {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let r = Runner::new(w.sdk.clone(), tx).with_topics(w.chat.clone());
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.alt_confirmed = true;
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        let mut d = D {
            app,
            r,
            rx,
            sent: vec![],
            got: vec![],
            w,
            ms: 0,
            t0: Instant::now(),
        };
        d.feed().await;
        d.key(KeyCode::Tab).await;
        d.feed().await;
        d
    }

    async fn feed(&mut self) {
        let seeds = self.w.sdk.vault().seeds().await.unwrap();
        self.app.msg(Msg::Seeds(Ok(seeds)));
        let seed = self.w.seed.clone();
        let me = self.w.me.clone();
        self.app.msg(Msg::Accounts {
            seed: seed.clone(),
            chain: None,
            r: Ok(vec![
                account("main", &seed, "ua", None, &me),
                account("pay", &seed, "native", Some("evm"), PAYER),
            ]),
        });
    }

    fn st(&self) -> std::sync::MutexGuard<'_, St> {
        self.w.seam.st.lock().unwrap()
    }

    /// Runs the commands, every result fed back, until nothing is pending.
    async fn go(&mut self, cmds: Vec<Cmd>) -> Vec<Cmd> {
        let mut all = vec![];
        let (mut q, mut pending) = (cmds, 0usize);
        loop {
            for c in std::mem::take(&mut q) {
                self.sent.push(c.clone());
                all.push(c.clone());
                if c.local() {
                    continue;
                }
                pending += 1;
                self.r.run(c);
            }
            if pending == 0 {
                return all;
            }
            let m = tokio::time::timeout(Duration::from_secs(120), self.rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(m, Msg::Seen { .. }) {
                pending -= 1;
            }
            self.got.push(format!("{m:?}"));
            q = self.app.msg(m);
        }
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    async fn input(&mut self, batch: &[Event]) -> Vec<Cmd> {
        self.ms += 10;
        let c = self.app.input(batch, self.now());
        self.go(c).await
    }

    async fn key(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.input(&[press(c)]).await
    }

    async fn typed(&mut self, s: &str) {
        for ch in s.chars() {
            self.key(KeyCode::Char(ch)).await;
        }
    }

    fn frame(&mut self, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut d = None;
        t.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        text(t.backend().buffer())
    }

    fn view(&self) -> &Topics {
        match &self.app.accounts.view {
            View::Topics(t) => t,
            v => panic!("not the topics view: {v:?}"),
        }
    }

    fn ids(&self) -> Vec<String> {
        self.view().nodes().into_iter().map(|n| n.id).collect()
    }

    /// The topics view of the main row: its instance from the factory's listing, the first page read.
    async fn open_view(&mut self) {
        self.app.dialog = Some(Dialog::Ops {
            seed: self.w.seed.clone(),
            account: "main".into(),
            chain: CHAIN.into(),
            ops: vec![Op::Topics(TopicOp::View)],
            sel: 0,
        });
        self.key(KeyCode::Enter).await;
        let at = self.view().at.clone().unwrap().unwrap();
        assert_eq!(at.instance, INSTANCE.to_ascii_lowercase(), "the factory's");
    }

    /// The row `id` selected (by moves).
    async fn select(&mut self, id: &str) {
        for _ in 0..64 {
            if self.view().selected().as_deref() == Some(id) {
                return;
            }
            self.key(KeyCode::Down).await;
        }
        panic!("{id} not reached: {:?}", self.ids());
    }

    /// `o`, the operation chosen, Enter: its form (a list op acts at once).
    async fn op(&mut self, op: TopicOp) {
        self.key(KeyCode::Char('o')).await;
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list: {:?}", self.app.dialog)
        };
        let at = ops
            .iter()
            .position(|o| *o == Op::Topics(op))
            .unwrap_or_else(|| panic!("{op:?} not offered: {ops:?}"));
        for _ in 0..at {
            self.key(KeyCode::Down).await;
        }
        self.key(KeyCode::Enter).await;
    }

    /// The open form's fields set, then Enter on its last field: what it emitted.
    async fn submit(&mut self, values: &[(&str, &str)]) -> Vec<Cmd> {
        let Some(Dialog::Form(f)) = &mut self.app.dialog else {
            panic!("no form")
        };
        for (name, v) in values {
            let x = f.fields.iter_mut().find(|x| x.name == *name).unwrap();
            x.clear();
            v.chars().for_each(|c| {
                x.push(c);
            });
        }
        f.focus = f.fields.len() - 1;
        self.key(KeyCode::Enter).await
    }

    fn field(&self, name: &str) -> String {
        let Some(Dialog::Form(f)) = &self.app.dialog else {
            panic!("no form")
        };
        f.fields
            .iter()
            .find(|x| x.name == name)
            .unwrap()
            .text_value()
            .to_string()
    }

    fn note(&self) -> Option<&'static str> {
        match &self.app.dialog {
            Some(Dialog::Form(f)) => f.note,
            _ => None,
        }
    }

    fn review(&self) -> Vec<ReviewField> {
        self.app.review().expect("a review").prepared.fields.clone()
    }

    /// The review read whole (a tall frame, then 600 ms), then Ctrl-Y.
    async fn confirm(&mut self) -> Vec<Cmd> {
        self.frame(120, 400);
        self.ms += 600;
        self.frame(120, 400);
        self.ms += 600;
        let y = Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL));
        let c = self.app.input(&[y], self.now());
        self.go(c).await
    }

    /// The topic writes built (one `TopicWrite` each) in `cmds`.
    fn built(cmds: &[Cmd]) -> Vec<Path> {
        cmds.iter()
            .filter_map(|c| match c {
                Cmd::TopicWrite { path, .. } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }
}

fn writes(cmds: &[Cmd]) -> usize {
    cmds.iter()
        .filter(|c| {
            matches!(
                c,
                Cmd::TopicWrite { .. }
                    | Cmd::TopicConfirm { .. }
                    | Cmd::OpSubmit { .. }
                    | Cmd::OpResend { .. }
                    | Cmd::Prepare { .. }
            )
        })
        .count()
}

fn value_of<'a>(f: &'a [ReviewField], name: &str) -> Option<&'a str> {
    f.iter()
        .find(|x| x.name == name)
        .map(|x| x.display.as_str())
}

/// A topic `T` of the user with posts `p1` (three versions) and `p2`, `p1`'s replies `r1` and `r2`, `r1`'s reply `rr1`.
fn thread(st: &mut St, me: &str) -> [String; 6] {
    let (t, p1, p2, r1, r2, rr1) = (
        id(0x70, 1),
        id(0xe0, 1),
        id(0xe0, 2),
        id(0xe1, 1),
        id(0xe1, 2),
        id(0xe2, 1),
    );
    st.add_topic(&t, me, "rust");
    st.add_entry(&p1, &t, me, None, 3);
    st.add_entry(&p2, &t, &other(), None, 1);
    st.add_entry(&r1, &t, &other(), Some(&p1), 1);
    st.add_entry(&r2, &t, me, Some(&p1), 1);
    st.add_entry(&rr1, &t, &other(), Some(&r1), 2);
    [t, p1, p2, r1, r2, rr1]
}

// ------------------------------------------------------------------ the view models and screens alone

fn at() -> At {
    At {
        chain: CHAIN.into(),
        instance: INSTANCE.into(),
    }
}

fn ua_key() -> KeyRef {
    KeyRef::Ua {
        seed: "s".into(),
        kind: KIND,
        account: 0,
        index: 0,
    }
}

fn topic(tid: &str, name: &str, about: &[u8]) -> Topic {
    Topic {
        id: tid.into(),
        admin: id(0xad, 1),
        home_chain: uid(7),
        home_chat_contract: INSTANCE.into(),
        name: name.into(),
        about: about.to_vec(),
        open_replies: true,
        seq: 0,
    }
}

fn entry(eid: &str, tid: &str, body: &[u8], r: Option<PqEntryRef>, versions: u64) -> Entry {
    Entry {
        id: eid.into(),
        topic_id: tid.into(),
        author: id(0xa0, 1),
        parent_id: ZERO32.into(),
        depth: 0,
        ref_state: r.as_ref().map(|_| RefState::Unresolved),
        entry_ref: r,
        media_type: "text/markdown".into(),
        body: body.to_vec(),
        version_count: versions,
        posted_at: POSTED,
        edited_at: edited(versions),
        nonce: versions,
    }
}

fn page(ids: Vec<String>) -> Answer {
    let total = ids.len() as u64;
    Answer::Page(Page { ids, total })
}

/// A view on `at` with the topics `tids` listed (each named `name <n>`).
fn listed(tids: &[String]) -> Topics {
    let mut t = Topics::new("main", "s", ua_key(), &id(0xa0, 1), CHAIN);
    t.at = Some(Ok(at()));
    t.set(
        Read::Page {
            list: List::Topics,
            start: 0,
        },
        Ok(page(tids.to_vec())),
    );
    for (i, x) in tids.iter().enumerate() {
        t.set(
            Read::Topic(x.clone()),
            Ok(Answer::Topic(topic(x, &format!("name {i}"), b"a"))),
        );
    }
    t
}

fn draw_view(t: &mut Topics, w: u16, h: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut r = (0..0, 0);
    term.draw(|f| r = scaas_tui::ui::topics::draw(f, f.area(), t, LOOK))
        .unwrap();
    t.set_top(r.0.start);
    text(term.backend().buffer())
}

/// A VT parser's OSC and DCS dispatches over a byte stream.
#[derive(Default)]
struct Scan {
    osc: usize,
}
impl vte::Perform for Scan {
    fn osc_dispatch(&mut self, _: &[&[u8]], _: bool) {
        self.osc += 1;
    }
    fn hook(&mut self, _: &vte::Params, _: &[u8], _: bool, _: char) {
        self.osc += 1;
    }
}

fn osc(bytes: &[u8]) -> usize {
    let mut p = vte::Parser::new();
    let mut scan = Scan::default();
    p.advance(&mut scan, bytes);
    scan.osc
}

/// The frame's bytes as a terminal gets them (a crossterm backend).
fn bytes_of(t: &Topics) -> Vec<u8> {
    let mut out: Vec<u8> = vec![];
    {
        let backend = ratatui::backend::CrosstermBackend::new(&mut out);
        let mut term = Terminal::with_options(
            backend,
            ratatui::TerminalOptions {
                viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 100, 40)),
            },
        )
        .unwrap();
        term.draw(|f| {
            scaas_tui::ui::topics::draw(f, f.area(), t, LOOK);
        })
        .unwrap();
    }
    out
}

fn inert(s: &str) {
    assert!(
        !s.contains('\u{202e}') && !s.contains('\u{1b}') && !s.contains('\u{7}'),
        "{s}"
    );
    assert!(!s.contains("://"), "no link: {s}");
    assert!(
        s.contains("202E") || s.contains("202e"),
        "the escape is drawn: {s}"
    );
}

/// CLI-TUI-0005: a topic's name and about, and a Markdown body holding ESC sequences, U+202E, an OSC 52 sequence and a link,
/// drawn escaped on the list, the thread and the entry view: no control byte, no `://`, the escapes drawn, the Markdown as
/// its text (`**bold**` and `# head` as typed, never rendered); the frames' bytes hold no OSC. The control: the raw text
/// holds one.
#[test]
fn body_is_inert() {
    let tid = id(0x70, 1);
    let eid = id(0xe0, 1);
    let mut t = listed(std::slice::from_ref(&tid));
    t.set(
        Read::Topic(tid.clone()),
        Ok(Answer::Topic(topic(&tid, BAD, BAD.as_bytes()))),
    );
    let s = draw_view(&mut t, 100, 40);
    inert(&s);
    assert!(s.contains("# head **bold**"), "the name as its text: {s}");
    assert_eq!(osc(&bytes_of(&t)), 0);
    t.open();
    t.set(
        Read::Page {
            list: List::Posts(tid.clone()),
            start: 0,
        },
        Ok(page(vec![eid.clone()])),
    );
    t.set(
        Read::Entry(eid.clone()),
        Ok(Answer::Entry(entry(&eid, &tid, BAD.as_bytes(), None, 1))),
    );
    let s = draw_view(&mut t, 100, 40);
    inert(&s);
    assert!(s.contains("# head **bold**"), "Markdown shown as text: {s}");
    assert_eq!(osc(&bytes_of(&t)), 0);
    t.open();
    t.set(
        Read::Version {
            entry: eid.clone(),
            n: 1,
        },
        Ok(Answer::Version(ver(1, BAD.as_bytes()))),
    );
    let s = draw_view(&mut t, 100, 40);
    inert(&s);
    assert!(s.contains("version 1 (the original)"), "{s}");
    assert_eq!(osc(&bytes_of(&t)), 0, "no OSC in the frames' bytes");
    assert_eq!(
        osc(BAD.as_bytes()),
        1,
        "the control: the raw text holds one"
    );
    assert!(s.lines().next().unwrap().starts_with(PUBLIC));
}

/// P35, P46: a cross-chain `ref` is drawn unverified until `resolve_ref` answered; its fault by name after (`HashUnchecked`);
/// verified only on that answer. The thread row says the same. The App half (`ref_resolved_by_the_crate`) has the crate
/// answer.
#[test]
fn ref_unverified_until_resolved() {
    let (tid, eid) = (id(0x70, 1), id(0xe0, 1));
    let r = PqEntryRef {
        chain_uid: uid(8),
        pqchat: hex(&[0xbb; 20]),
        entry_id: id(0xe9, 9),
        content_hash: id(0x11, 1),
    };
    let mut t = listed(std::slice::from_ref(&tid));
    t.open();
    t.set(
        Read::Page {
            list: List::Posts(tid.clone()),
            start: 0,
        },
        Ok(page(vec![eid.clone()])),
    );
    t.set(
        Read::Entry(eid.clone()),
        Ok(Answer::Entry(entry(&eid, &tid, b"b", Some(r.clone()), 1))),
    );
    assert_eq!(t.ref_state(&eid), Some(RefState::Unresolved));
    let s = draw_view(&mut t, 100, 40);
    assert!(s.contains("ref unverified: not resolved yet"), "{s}");
    assert!(
        !s.contains("verified,") && !s.contains("ref verified"),
        "{s}"
    );
    // the entry view asks `resolve_ref` (a read) and draws it unverified until it answers
    let reads = t.open();
    let reads: Vec<Read> = reads
        .into_iter()
        .chain(t.set(
            Read::Entry(eid.clone()),
            Ok(Answer::Entry(entry(&eid, &tid, b"b", Some(r.clone()), 1))),
        ))
        .collect();
    assert!(
        reads
            .iter()
            .any(|x| matches!(x, Read::Ref { r: rr, .. } if *rr == r)),
        "{reads:?}"
    );
    let s = draw_view(&mut t, 100, 50);
    assert!(s.contains("ref     unverified: not resolved yet"), "{s}");
    t.set(
        Read::Ref {
            entry: eid.clone(),
            r: r.clone(),
        },
        Ok(Answer::Ref(RefState::Unverified(RefFault::HashUnchecked))),
    );
    let s = draw_view(&mut t, 100, 50);
    assert!(s.contains("ref     unverified: HashUnchecked"), "{s}");
    t.set(
        Read::Ref {
            entry: eid.clone(),
            r: r.clone(),
        },
        Ok(Answer::Ref(RefState::Verified)),
    );
    let s = draw_view(&mut t, 100, 50);
    assert!(s.contains("ref     verified"), "the control: {s}");
}

/// Every list of part C scrolls: the selected row (the last of a list longer than the view) is on the frame; a page key
/// moves the view and keeps the selection (by id); the next move brings the selection back on the frame.
fn scrolls(t: &mut Topics, last: &str, mark: &str) {
    t.move_by(1000);
    assert_eq!(t.selected().as_deref(), Some(last));
    let s = draw_view(t, 80, 24);
    assert!(s.contains(mark), "the selection on the frame: {s}");
    t.scroll(-1000);
    let s = draw_view(t, 80, 24);
    assert!(!s.contains(mark), "the view moved: {s}");
    assert_eq!(t.selected().as_deref(), Some(last), "the selection kept");
    t.move_by(0);
    assert!(draw_view(t, 80, 24).contains(mark));
}

#[test]
fn topic_list_scrolls() {
    let tids: Vec<String> = (1..=16).map(|n| id(0x70, n)).collect();
    let mut t = listed(&tids);
    scrolls(&mut t, &tids[15], "name 15");
}

#[test]
fn thread_scrolls() {
    let tid = id(0x70, 1);
    let eids: Vec<String> = (1..=16).map(|n| id(0xe0, n)).collect();
    let mut t = listed(std::slice::from_ref(&tid));
    t.open();
    t.set(
        Read::Page {
            list: List::Posts(tid.clone()),
            start: 0,
        },
        Ok(page(eids.clone())),
    );
    for (i, e) in eids.iter().enumerate() {
        let b = format!("post number {i}");
        t.set(
            Read::Entry(e.clone()),
            Ok(Answer::Entry(entry(e, &tid, b.as_bytes(), None, 1))),
        );
    }
    scrolls(&mut t, &eids[15], "post number 15");
}

#[test]
fn versions_scroll() {
    let (tid, eid) = (id(0x70, 1), id(0xe0, 1));
    let mut t = listed(std::slice::from_ref(&tid));
    t.open();
    t.set(
        Read::Page {
            list: List::Posts(tid.clone()),
            start: 0,
        },
        Ok(page(vec![eid.clone()])),
    );
    t.set(
        Read::Entry(eid.clone()),
        Ok(Answer::Entry(entry(&eid, &tid, b"b", None, 12))),
    );
    t.open();
    for n in 1..=12 {
        let b = format!("version text {n}");
        t.set(
            Read::Version {
                entry: eid.clone(),
                n,
            },
            Ok(Answer::Version(ver(n, b.as_bytes()))),
        );
    }
    scrolls(&mut t, "12", "version text 12");
}

/// G1 (CTR-CHAT-0029): an entry's times drawn in UTC as ISO 8601 (never localised), and an `edited` mark on an edited entry
/// (its thread row, its entry view with the latest edit's time) and on each version after the original (with that version's
/// edit time); an entry never edited carries no mark. The formatter against known instants (a leap day, the year 9999).
#[test]
fn times_and_edited_marks() {
    use scaas_tui::ui::topics::utc;
    for (t, s) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (POSTED, "2025-11-28T00:00:00Z"),
        (4_102_444_799, "2099-12-31T23:59:59Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
    ] {
        assert_eq!(utc(t), s);
    }
    let tid = id(0x70, 1);
    let (plain, edit) = (id(0xe0, 1), id(0xe0, 2));
    let mut t = listed(std::slice::from_ref(&tid));
    t.open();
    t.set(
        Read::Page {
            list: List::Posts(tid.clone()),
            start: 0,
        },
        Ok(page(vec![plain.clone(), edit.clone()])),
    );
    t.set(
        Read::Entry(plain.clone()),
        Ok(Answer::Entry(entry(
            &plain,
            &tid,
            b"never touched",
            None,
            1,
        ))),
    );
    t.set(
        Read::Entry(edit.clone()),
        Ok(Answer::Entry(entry(&edit, &tid, b"changed later", None, 2))),
    );
    let s = draw_view(&mut t, 100, 40);
    let rows: Vec<&str> = s.lines().collect();
    let at = |text: &str| rows.iter().position(|l| l.contains(text)).unwrap();
    let (p, e) = (at("never touched"), at("changed later"));
    let head = |i: usize| {
        rows[..i]
            .iter()
            .rev()
            .find(|l| l.contains("post, depth"))
            .unwrap()
    };
    assert!(!head(p).contains("edited"), "{s}");
    assert!(head(e).contains("2 versions, edited"), "{s}");
    assert!(
        s.contains("posted 2025-11-28T00:00:00Z, edited 2025-11-28T00:01:00Z"),
        "{s}"
    );
    let when = |i: usize| {
        rows[..i]
            .iter()
            .rev()
            .find(|l| l.contains("posted "))
            .unwrap()
    };
    assert!(
        when(p).contains("posted 2025-11-28T00:00:00Z") && !when(p).contains("edited"),
        "{s}"
    );
    // the edited entry's view and its versions
    t.move_by(1);
    t.open();
    for n in 1..=2 {
        t.set(
            Read::Version {
                entry: edit.clone(),
                n,
            },
            Ok(Answer::Version(ver(n, format!("text {n}").as_bytes()))),
        );
    }
    let s = draw_view(&mut t, 100, 40);
    assert!(s.contains("posted  2025-11-28T00:00:00Z"), "{s}");
    assert!(
        s.contains("edited  2025-11-28T00:01:00Z (the latest edit)"),
        "{s}"
    );
    assert!(
        s.contains("version 1 (the original), posted 2025-11-28T00:00:00Z"),
        "{s}"
    );
    assert!(
        s.contains("version 2 (edited), edited 2025-11-28T00:01:00Z"),
        "{s}"
    );
}

#[test]
fn writers_scroll() {
    let tid = id(0x70, 1);
    let ws: Vec<String> = (1..=30).map(|n| id(0x77, n)).collect();
    let mut t = listed(std::slice::from_ref(&tid));
    t.push(Level::List(scaas_tui::vm::topics::Paged::new(
        List::Writers(tid.clone()),
    )));
    t.set(
        Read::Page {
            list: List::Writers(tid.clone()),
            start: 0,
        },
        Ok(page(ws.clone())),
    );
    scrolls(&mut t, &ws[29], &ws[29][50..]);
}

// ------------------------------------------------------------------ the App and Runner over pqchat-core

/// The crate's paged lists: every topic, an owner's, an author's entries, a topic's writers; a page at most `PAGE` ids (below
/// the crate's `PAGE_MAX`); next and previous by the crate's cursor (`start`), offered only where there is one; the selection
/// by id across a page change (back on its page, the same topic).
async fn topics_paged_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let tids: Vec<String> = (1..=40).map(|n| id(0x70, n)).collect();
    {
        let mut st = d.st();
        for (i, t) in tids.iter().enumerate() {
            let admin = if i % 2 == 0 { me.clone() } else { other() };
            st.add_topic(t, &admin, &format!("topic {i}"));
        }
        st.add_entry(&id(0xe0, 1), &tids[0], &me, None, 1);
        st.add_entry(&id(0xe0, 2), &tids[1], &me, None, 1);
        st.writers
            .insert(tids[0].clone(), vec![other(), id(0x77, 2)]);
    }
    d.open_view().await;
    assert_eq!(d.ids(), tids[..16].to_vec());
    let counts: Vec<String> = d
        .st()
        .reads
        .iter()
        .filter(|(i, _)| i.starts_with("IPqChat.") && i != "IPqChat.topicOf")
        .map(|(_, a)| arg(a, "count"))
        .collect();
    assert!(
        counts
            .iter()
            .all(|c| c.parse::<u64>().unwrap() == PAGE && PAGE <= PAGE_MAX),
        "{counts:?}"
    );
    assert!(d.frame(80, 24).contains("topics 1-16 of 40  ] next"));
    d.select(&tids[5]).await;
    let a = d.view().actions();
    assert!(
        a.contains(&Action::NextPage) && !a.contains(&Action::PrevPage),
        "{a:?}"
    );
    d.key(KeyCode::Char(']')).await;
    assert_eq!(d.ids(), tids[16..32].to_vec());
    assert_eq!(d.view().selected(), Some(tids[16].clone()));
    d.key(KeyCode::Char('[')).await;
    assert_eq!(d.ids(), tids[..16].to_vec());
    assert_eq!(
        d.view().selected(),
        Some(tids[5].clone()),
        "selection by id across the page change"
    );
    d.key(KeyCode::Char(']')).await;
    d.key(KeyCode::Char(']')).await;
    assert_eq!(d.ids(), tids[32..].to_vec());
    assert!(!d.view().actions().contains(&Action::NextPage), "the end");
    let starts: Vec<String> = d
        .st()
        .reads
        .iter()
        .filter(|(i, _)| i == "IPqChat.topics")
        .map(|(_, a)| arg(a, "start"))
        .collect();
    assert_eq!(starts, ["0", "16", "0", "16", "32"], "the crate's cursor");
    // by owner (the user's UA prefilled), by author, the writers of a topic
    d.op(TopicOp::ByOwner).await;
    assert_eq!(d.field("owner"), me);
    d.submit(&[]).await;
    let mine: Vec<String> = tids.iter().step_by(2).take(16).cloned().collect();
    assert_eq!(d.ids(), mine);
    assert!(d.frame(80, 24).contains("topics 1-16 of 20"));
    d.op(TopicOp::ByAuthor).await;
    d.submit(&[]).await;
    assert_eq!(d.ids(), [id(0xe0, 1), id(0xe0, 2)]);
    d.op(TopicOp::All).await;
    assert_eq!(d.ids(), tids[..16].to_vec());
    d.op(TopicOp::Writers).await;
    assert_eq!(d.ids(), [other(), id(0x77, 2)]);
    // the control: a UA that does not parse is refused on the form, nothing read
    d.key(KeyCode::Esc).await;
    d.op(TopicOp::ByOwner).await;
    let n = d.st().reads.len();
    d.submit(&[("owner", "0x12")]).await;
    assert_eq!(d.note(), Some(scaas_tui::vm::topics::UA_NOTE));
    assert_eq!(d.st().reads.len(), n);
}

/// Posts, replies and replies to replies drawn as the crate's tree (each reply under its parent), each with its author, its
/// depth as the contract keeps it and its version count; a reordered page keeps the selection on the same id (CLI-TUI-0008
/// (7)).
async fn thread_depth_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [_, p1, p2, r1, r2, rr1] = thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    assert_eq!(d.ids(), [p1.clone(), p2.clone()]);
    let s = d.frame(100, 40);
    assert!(s.contains("> post, depth 0, 3 versions"), "{s}");
    assert!(s.contains(&format!("by {me}")), "{s}");
    d.key(KeyCode::Char('t')).await;
    assert_eq!(d.ids(), [p1.clone(), r1.clone(), r2.clone(), p2.clone()]);
    d.select(&r1).await;
    d.key(KeyCode::Char('t')).await;
    let nodes = d.view().nodes();
    let tree: Vec<(String, usize)> = nodes.into_iter().map(|n| (n.id, n.level)).collect();
    assert_eq!(
        tree,
        [
            (p1.clone(), 0),
            (r1.clone(), 1),
            (rr1.clone(), 2),
            (r2.clone(), 1),
            (p2.clone(), 0)
        ]
    );
    let s = d.frame(100, 60);
    assert!(s.contains("reply, depth 1, 1 version"), "{s}");
    assert!(s.contains("reply, depth 2, 2 versions"), "{s}");
    assert!(
        s.contains("replies 1-2 of 2") && s.contains("replies 1-1 of 1"),
        "{s}"
    );
    // the same rows reordered on the chain, read again (back from an entry): the selection stays on `r2`
    d.select(&r2).await;
    {
        let mut st = d.st();
        st.replies.insert(p1.clone(), vec![r2.clone(), r1.clone()]);
        st.posts.values_mut().for_each(|v| v.reverse());
    }
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Esc).await;
    assert_eq!(
        d.ids(),
        [p2.clone(), p1.clone(), r2.clone(), r1.clone(), rr1.clone()]
    );
    assert_eq!(d.view().selected(), Some(r2.clone()), "selection by id");
}

/// P38: an entry's versions each by number, the original first, nothing removed; an edit that lands is drawn as a new version
/// beside the earlier ones; more than a page by the crate's cursor.
async fn versions_listed_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [_, p1, ..] = thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Enter).await;
    assert_eq!(d.ids(), ["1", "2", "3"]);
    let s = d.frame(100, 50);
    assert!(s.contains("Versions 1-3 of 3"), "{s}");
    for (n, b) in [(1, "body 1"), (2, "body 2"), (3, "body 3")] {
        assert!(s.contains(&format!("version {n}")) && s.contains(b), "{s}");
    }
    assert!(s.contains("version 1 (the original)"));
    d.st()
        .entries
        .get_mut(&p1)
        .unwrap()
        .versions
        .push(b"body 4".to_vec());
    d.key(KeyCode::Esc).await;
    d.key(KeyCode::Enter).await;
    assert_eq!(d.ids(), ["1", "2", "3", "4"]);
    let s = d.frame(100, 50);
    assert!(
        s.contains("body 1") && s.contains("body 4"),
        "none removed: {s}"
    );
    for n in 5..=20 {
        d.st()
            .entries
            .get_mut(&p1)
            .unwrap()
            .versions
            .push(format!("body {n}").into_bytes());
    }
    d.key(KeyCode::Esc).await;
    d.key(KeyCode::Enter).await;
    assert_eq!(d.ids().len(), 16);
    assert!(d.frame(100, 30).contains("Versions 1-16 of 20"));
    d.key(KeyCode::Char(']')).await;
    assert_eq!(d.ids(), ["17", "18", "19", "20"]);
    let asked: Vec<String> = d
        .st()
        .reads
        .iter()
        .filter(|(i, _)| i == "IPqChat.versionAt")
        .map(|(_, a)| arg(a, "version"))
        .collect();
    let mut last: Vec<String> = asked[asked.len() - 4..].to_vec();
    last.sort();
    assert_eq!(last, ["17", "18", "19", "20"], "the next page's versions");
}

/// P40: the up and down counts and the user's own vote, as the crate reads them; never a combined score.
async fn score_shown_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [_, p1, ..] = thread(&mut d.st(), &me);
    {
        let mut st = d.st();
        st.score.insert(p1.clone(), (5, 2));
        st.votes.insert((p1.clone(), me.clone()), (-1, 3));
    }
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Enter).await;
    assert_eq!(
        d.view().scores.get(&p1),
        Some(&Ok(Score {
            up: 5,
            down: 2,
            vote: -1,
            seq: 3
        }))
    );
    let s = d.frame(100, 40);
    assert!(s.contains("score   up 5, down 2"), "{s}");
    assert!(s.contains("your vote  down (record 3)"), "{s}");
    assert!(
        !s.contains("score   3") && !s.contains("+3"),
        "never combined: {s}"
    );
    // the control: another vote read again
    d.st().votes.insert((p1.clone(), me.clone()), (1, 4));
    d.key(KeyCode::Esc).await;
    d.key(KeyCode::Enter).await;
    assert!(d.frame(100, 40).contains("your vote  up (record 4)"));
}

/// The crate's `resolve_ref` through the Runner (CLI-PQC-0021: a pinned `contentHash` is checked against the entry's
/// versions): a pinned hash no version has is `HashMismatch` by name; the hash of version 2 is `VerifiedVersion(2)`, drawn
/// with its number; a chain the app does not serve `ChainNotServed`; the control, an unpinned ref there, verified.
async fn ref_resolved_by_the_crate_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [_, p1, p2, ..] = thread(&mut d.st(), &me);
    let target = id(0xe2, 1);
    let mk = |uid_: String, hash: &str| PqEntryRef {
        chain_uid: uid_,
        pqchat: INSTANCE.into(),
        entry_id: target.clone(),
        content_hash: hash.into(),
    };
    {
        let mut st = d.st();
        st.entries.get_mut(&p1).unwrap().r = Some(mk(uid(7), &id(0x11, 1)));
        st.entries.get_mut(&p2).unwrap().r = Some(mk(uid(9), ZERO32));
    }
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Enter).await;
    assert!(d
        .frame(100, 50)
        .contains("ref     unverified: HashMismatch"));
    // the hash of the target's version 2, as the crate rebuilds it: that version named
    let h =
        d.w.chat
            .pq
            .content_hash_at(&at(), &target, 2)
            .await
            .unwrap();
    d.st().entries.get_mut(&p1).unwrap().r = Some(mk(uid(7), &h));
    d.key(KeyCode::Esc).await;
    d.view_mut_refs_clear(&p1);
    d.key(KeyCode::Enter).await;
    let s = d.frame(100, 50);
    assert!(
        s.contains("ref     verified: the pinned content is version 2"),
        "{s}"
    );
    d.key(KeyCode::Esc).await;
    d.select(&p2).await;
    d.key(KeyCode::Enter).await;
    assert!(d
        .frame(100, 50)
        .contains("ref     unverified: ChainNotServed"));
    d.st().entries.get_mut(&p2).unwrap().r = Some(mk(uid(7), ZERO32));
    d.key(KeyCode::Esc).await;
    d.view_mut_refs_clear(&p2);
    d.key(KeyCode::Enter).await;
    let s = d.frame(100, 50);
    assert!(
        s.contains("ref     verified") && !s.contains("pinned"),
        "the control: {s}"
    );
    assert_eq!(writes(&d.sent), 0, "reads only");
}

impl D {
    fn view_mut_refs_clear(&mut self, entry: &str) {
        if let View::Topics(t) = &mut self.app.accounts.view {
            t.refs.remove(entry);
        }
    }
}

/// Create and update a topic, set a writer, post, reply, edit, vote up, down and withdraw: each the crate's `Prepared`
/// (CLI-PQC-0021), built on the relayed path by default and reviewed under spec §6 with every field of the record as the SDK
/// will sign it (the body as text, the no-deadline notice), never a digest, nothing signed, relayed or sent before the
/// confirm; the relayed review draws fee 0 and no quote is asked. A record that replaces a value at `stored + 1` (the
/// update's `seq`, the edit's `version`). An `msig` author: `MsigAuthorPlanned` by code. The control: a form without a payer
/// still builds the relayed write, and `p` on its review then changes nothing.
async fn writes_reviewed_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [t, p1, ..] = thread(&mut d.st(), &me);
    d.st().topic.get_mut(&t).unwrap().4 = 4;
    d.open_view().await;
    let other_ = other();
    type Case<'a> = (
        Option<TopicOp>,
        char,
        Vec<(&'a str, &'a str)>,
        &'a str,
        Vec<(&'a str, String)>,
    );
    let cases: Vec<Case> = vec![
        (
            Some(TopicOp::Create),
            ' ',
            vec![("name", "zig"), ("about", "a lang")],
            "IPqChat.createTopic",
            vec![
                ("message.name", "zig".into()),
                ("message.openReplies", "true".into()),
            ],
        ),
        (
            Some(TopicOp::Update),
            ' ',
            vec![("name", "rust 2"), ("open replies", "no")],
            "IPqChat.updateTopic",
            vec![
                ("message.seq", "5".into()),
                ("message.openReplies", "false".into()),
            ],
        ),
        (
            Some(TopicOp::SetWriter),
            ' ',
            vec![("writer", &other_[..]), ("granted", "yes")],
            "IPqChat.setTopicWriter",
            vec![("message.writer", other()), ("message.seq", "1".into())],
        ),
        (
            Some(TopicOp::Post),
            ' ',
            vec![("body", "hello **md**")],
            "IPqChat.postEntry",
            vec![
                ("message.parentId", ZERO32.into()),
                ("body as text", "hello **md**".into()),
            ],
        ),
        (
            Some(TopicOp::Reply),
            ' ',
            vec![("body", "re")],
            "IPqChat.postEntry",
            vec![
                ("message.parentId", p1.clone()),
                ("message.author", me.clone()),
            ],
        ),
        (
            Some(TopicOp::Edit),
            ' ',
            vec![("body", "edited")],
            "IPqChat.editEntry",
            vec![
                ("message.version", "4".into()),
                ("body as text", "edited".into()),
            ],
        ),
        (
            None,
            '+',
            vec![],
            "IPqChat.voteEntry",
            vec![("message.value", "1".into())],
        ),
        (
            None,
            '-',
            vec![],
            "IPqChat.voteEntry",
            vec![("message.value", "-1".into())],
        ),
        (
            None,
            '0',
            vec![],
            "IPqChat.voteEntry",
            vec![("message.value", "0".into())],
        ),
    ];
    // the other values are leaves of each signed record
    let leaves = |f: &[ReviewField]| f.iter().filter(|x| x.name.starts_with("message.")).count();
    for (i, (op, key, values, item, expect)) in cases.into_iter().enumerate() {
        d.app.dialog = None;
        if i == 1 {
            d.key(KeyCode::Enter).await; // into the topic `rust`
        }
        let before = d.sent.len();
        let out = match op {
            Some(op) => {
                d.op(op).await;
                d.submit(&values).await
            }
            None => d.key(KeyCode::Char(key)).await,
        };
        assert_eq!(
            D::built(&out),
            [Path::Relayed],
            "{item}: relayed by default: {:?}",
            d.note()
        );
        assert!(
            matches!(d.app.dialog, Some(Dialog::Review { .. })),
            "{item}: reviewed: {:?}",
            d.note()
        );
        let f = d.review();
        assert_eq!(value_of(&f, "instance"), Some(INSTANCE));
        assert_eq!(
            value_of(&f, "send"),
            Some(scaas_tui::runner::SIGN_THEN_RELAY)
        );
        assert!(
            value_of(&f, "noDeadline").is_some(),
            "{item}: no deadline said"
        );
        assert!(leaves(&f) >= 4, "{item}: every field of the record");
        for (k, v) in expect {
            assert_eq!(value_of(&f, k), Some(v.as_str()), "{item}: {k}");
        }
        assert!(f.iter().all(|x| x.name != "digest"), "never a digest");
        assert!(
            !d.sent[before..].iter().any(|c| matches!(
                c,
                Cmd::OpSubmit { .. } | Cmd::TopicConfirm { .. } | Cmd::OpQuote { .. }
            )),
            "nothing quoted or sent before the confirm"
        );
        assert_eq!(d.st().signs, 0, "{item}: nothing signed before the confirm");
        assert!(d.st().relays.is_empty());
    }
    assert_eq!(d.st().writes.len(), 0, "no payer's call prepared");
    // the relayed review: fee 0 and no transaction said, the gate open without a quote
    let s = d.frame(120, 400);
    assert!(s.contains("fee 0, no transaction from you"), "{s}");
    assert!(s.contains(scaas_tui::ui::review::RELAY_PROMPT), "{s}");
    // the control: no payer on the form, still built relayed; `p` then changes nothing
    d.app.dialog = None;
    d.op(TopicOp::Post).await;
    let out = d.submit(&[("body", "x"), ("payer", "")]).await;
    assert_eq!(D::built(&out), [Path::Relayed]);
    d.frame(120, 400); // keys before the review's first frame are drained
    let out = d.key(KeyCode::Char('p')).await;
    assert!(D::built(&out).is_empty(), "no payer: no other path");
    assert!(d.app.review().is_some());
    // a payer that names no account of the seed: said, nothing built
    d.app.dialog = None;
    d.op(TopicOp::Post).await;
    d.submit(&[("body", "x"), ("payer", PAYER)]).await;
    d.frame(120, 400);
    for h in d.app.held.values_mut() {
        let f = h.review.as_mut().and_then(|r| r.form.as_mut());
        f.unwrap().op.as_mut().unwrap().payers.clear();
    }
    let out = d.key(KeyCode::Char('p')).await;
    assert!(D::built(&out).is_empty(), "{out:?}");
    let s = d.frame(120, 400);
    assert!(s.contains(scaas_tui::vm::send::PAYER_NOTE), "{s}");
    assert!(!s.contains(scaas_tui::ui::review::RELAY_PROMPT), "{s}");
    let n = d.st().writes.len();
    // an msig author: refused by code before any record
    let msig = Me {
        key: KeyRef::Msig {
            ua: me.clone(),
            slots: vec![],
        },
        ua: me.clone(),
    };
    let r =
        d.w.chat
            .write(
                &at(),
                &msig,
                TopicReq::Vote {
                    entry: p1.clone(),
                    vote: pqchat_core::topics::Vote::Up,
                },
                &Path::Relayed,
            )
            .await;
    assert_eq!(r.err(), Some("MsigAuthorPlanned"));
    assert!(scaas_tui::ui::messages::message("MsigAuthorPlanned").is_some());
    assert_eq!(d.st().writes.len(), n);
}

/// A post `hello` from its form: what it emitted.
async fn post_hello(d: &mut D) -> Vec<Cmd> {
    d.app.dialog = None;
    d.op(TopicOp::Post).await;
    d.submit(&[("body", "hello")]).await
}

/// CLI-PQC-0021 through the TUI: the confirm signs once and relays the record (fee 0; a queue said as no landing, no queue
/// said too); `p` on the review builds the write again for the payer's own transaction (its quote asked, the path drawn),
/// whose call is sent on that confirm only within the reviewed quote; a higher fresh cost opens a second review of the fresh
/// call with what was reviewed, nothing sent before its own confirm. The payer's path is never taken unless chosen.
async fn topic_writes_confirmed_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    // relayed (the default): one signature at the confirm, one relay, the review closed, the queue said
    let out = post_hello(&mut d).await;
    assert_eq!(D::built(&out), [Path::Relayed]);
    {
        let st = d.st();
        assert_eq!((st.signs, st.relays.len()), (0, 0));
    }
    let c = d.confirm().await;
    assert!(
        c.iter().any(|c| matches!(c, Cmd::TopicConfirm { .. })),
        "{c:?}"
    );
    assert_eq!(d.st().signs, 1);
    let relays: Vec<String> = d.st().relays.iter().map(|(i, _)| i.clone()).collect();
    assert_eq!(relays, ["IPqChat.postEntry"]);
    assert!(
        d.st().relays[0].1["sig"].is_object(),
        "the signed record relayed"
    );
    assert!(d.app.review().is_none(), "closed");
    assert_eq!(d.view().note, Some(scaas_tui::vm::topics::RELAYED));
    assert_eq!(d.st().writes.len(), 0, "no payer's call");
    // no gateway queued it: said
    d.st().not_queued = true;
    post_hello(&mut d).await;
    d.confirm().await;
    assert_eq!(d.view().note, Some(scaas_tui::vm::topics::NOT_QUEUED));
    d.frame(80, 24);
    d.key(KeyCode::PageDown).await;
    assert_eq!(
        d.view().note,
        Some(scaas_tui::vm::topics::NOT_QUEUED),
        "a page key moves the text only"
    );
    // B-4: a gateway that gave no answer may hold it
    d.st().unreachable = 1;
    post_hello(&mut d).await;
    d.confirm().await;
    assert_eq!(
        d.view().note,
        Some(scaas_tui::vm::topics::MAYBE_QUEUED),
        "a gateway gave no answer"
    );
    d.st().unreachable = 0;
    let relayed = d.st().relays.len();
    d.st().not_queued = false;
    // the payer's path, chosen by `p`: built again, its quote asked, the path drawn; within the review: sent on the confirm
    post_hello(&mut d).await;
    d.frame(120, 400); // keys before the review's first frame are drained
    let out = d.key(KeyCode::Char('p')).await;
    assert!(
        matches!(D::built(&out).as_slice(), [Path::Payer(_)]),
        "{out:?}"
    );
    let rv = d.app.review().expect("the payer's review");
    assert!(rv.prepared.id.starts_with(scaas_tui::runner::TOPIC_ID) && !rv.relayed);
    assert!(rv.quote.is_some(), "its quote");
    assert_eq!(
        value_of(&rv.prepared.fields, "path"),
        Some(scaas_tui::runner::PAID_PATH)
    );
    let (got, signs) = (d.got.len(), d.st().signs);
    d.confirm().await;
    let new = d.got[got..].to_vec();
    assert_eq!(d.st().signs, signs + 1);
    assert!(new.iter().any(|m| m.starts_with("Submitted")), "{new:?}");
    assert!(!new.iter().any(|m| m.starts_with("TopicAgain")), "{new:?}");
    assert_eq!(d.st().writes.len(), 1, "the payer's call prepared");
    assert_eq!(d.st().relays.len(), relayed, "not relayed");
    // a higher fresh cost: a second review of the fresh call, nothing sent
    d.st().fresh = Some("200000");
    post_hello(&mut d).await;
    d.frame(120, 400);
    d.key(KeyCode::Char('p')).await;
    let got = d.got.len();
    let sent = d.sent.len();
    d.confirm().await;
    let new = d.got[got..].to_vec();
    assert!(new.iter().any(|m| m.starts_with("TopicAgain")), "{new:?}");
    assert!(!new.iter().any(|m| m.starts_with("Submitted")), "{new:?}");
    assert!(!d.sent[sent..]
        .iter()
        .any(|c| matches!(c, Cmd::OpSubmit { .. })));
    let rv = d.app.review().expect("a second review");
    assert!(rv.prepared.id.starts_with("native-") && !rv.app);
    let f = &rv.prepared.fields;
    assert!(value_of(f, "second review").is_some());
    assert_eq!(value_of(f, "reviewed.max cost"), Some("100000 wei"));
    assert_eq!(
        value_of(f, "body as text"),
        Some("hello"),
        "what the write means, again"
    );
}

/// The body is a text field: the footer names the mode, every printable key is input (`q` does not quit), a paste (newlines
/// in it) is text and never submits, one prepare per `Enter` on the last field, none while it runs, none in a burst.
async fn compose_is_a_field_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.op(TopicOp::Post).await;
    assert_eq!(d.app.mode(), Mode::Field);
    assert!(d.frame(100, 40).contains("[field]"));
    d.typed("q?L").await;
    assert_eq!(d.field("body"), "q?L");
    assert!(!d.sent.iter().any(|c| matches!(c, Cmd::Exit(_))));
    let out = d
        .input(&[Event::Paste("\none\ntwo\r\nthree\n".into())])
        .await;
    assert_eq!(writes(&out), 0, "a paste never submits");
    assert_eq!(d.field("body"), "q?L\none\ntwo\r\nthree\n");
    assert!(matches!(d.app.dialog, Some(Dialog::Form(_))));
    // Enter on the last field: one prepare; a second Enter while it runs: nothing
    if let Some(Dialog::Form(f)) = &mut d.app.dialog {
        f.focus = f.fields.len() - 1;
    }
    let c = d.app.input(&[press(KeyCode::Enter)], d.now());
    assert_eq!(
        c.iter()
            .filter(|c| matches!(c, Cmd::TopicWrite { .. }))
            .count(),
        1
    );
    let c2 = d.app.input(&[press(KeyCode::Enter)], d.now());
    assert_eq!(writes(&c2), 0, "busy: nothing");
    let all = d.go(c).await;
    assert_eq!(D::built(&all).len(), 1);
    assert!(d.app.review().is_some(), "one write built, reviewed");
    // a burst (more than 8 keys in one batch) never submits
    d.app.dialog = None;
    d.op(TopicOp::Post).await;
    if let Some(Dialog::Form(f)) = &mut d.app.dialog {
        f.focus = f.fields.len() - 1;
    }
    if let Some(Dialog::Form(f)) = &mut d.app.dialog {
        "burst body".chars().for_each(|c| {
            f.fields[0].push(c);
        });
    }
    // nine keys no field takes (each counts toward the burst), then Enter, in one batch
    let mut burst: Vec<Event> = (0..9).map(|_| press(KeyCode::Left)).collect();
    burst.push(press(KeyCode::Enter));
    let out = d.input(&burst).await;
    assert_eq!(writes(&out), 0, "a burst never submits");
    // the control: the same Enter alone does
    let out = d.key(KeyCode::Enter).await;
    assert_eq!(
        out.iter()
            .filter(|c| matches!(c, Cmd::TopicWrite { .. }))
            .count(),
        1
    );
}

/// CLI-TUI-0016: after `SeedLocked` no draft and no prepared record is held: the compose form closed, the review dropped, the
/// view closed with the seed's rows.
async fn topics_forgotten_at_lock_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let seed = w.seed.clone();
    let mut d = D::new(w).await;
    thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.op(TopicOp::Post).await;
    d.typed("draft-canary-Qw7").await;
    assert!(d.frame(100, 40).contains("draft-canary-Qw7"), "the control");
    let c = d
        .app
        .event(&scaas_sdk::Event::SeedLocked { seed: seed.clone() });
    d.go(c).await;
    assert!(d.app.dialog.is_none(), "the draft dropped");
    assert_eq!(d.app.accounts.view, View::List);
    assert!(!d.frame(100, 40).contains("draft-canary-Qw7"));
    // a prepared record under review (the seed's rows read again)
    d.feed().await;
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.op(TopicOp::Post).await;
    d.submit(&[("body", "prepared-canary")]).await;
    assert!(d.app.review().is_some(), "the control: reviewed");
    let c = d.app.event(&scaas_sdk::Event::SeedLocked { seed });
    d.go(c).await;
    assert!(d.app.review().is_none() && d.app.dialog.is_none());
    assert!(!d.frame(100, 40).contains("prepared-canary"));
}

/// No write comes from a tick, an event or a read: the view read whole, a minute of ticks, the SDK's events and answers fed
/// again emit no topic write, prepare, submit or resend; the review open meanwhile is not confirmed by them.
async fn nothing_without_a_key_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let seed = w.seed.clone();
    let mut d = D::new(w).await;
    let [_, p1, ..] = thread(&mut d.st(), &me);
    d.open_view().await;
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Char('t')).await;
    d.key(KeyCode::Enter).await;
    assert_eq!(writes(&d.sent), 0, "reads only");
    let mut out = vec![];
    for s in 1..=60u64 {
        out.extend(d.app.tick(Duration::from_secs(s)));
    }
    for e in [
        scaas_sdk::Event::Lagged { missed: 3 },
        scaas_sdk::Event::SeedUnlocked { seed: seed.clone() },
    ] {
        out.extend(d.app.event(&e));
    }
    let at = d.view().at.clone().unwrap().unwrap();
    out.extend(d.app.msg(Msg::TopicRead {
        at: at.clone(),
        read: Read::Entry(p1.clone()),
        r: Ok(Answer::Entry(entry(&p1, &id(0x70, 1), b"x", None, 1))),
    }));
    out.extend(d.app.msg(Msg::TopicRead {
        at,
        read: Read::Score {
            entry: p1.clone(),
            ua: me.clone(),
        },
        r: Ok(Answer::Score(Score {
            up: 1,
            down: 0,
            vote: 0,
            seq: 0,
        })),
    }));
    assert_eq!(writes(&out), 0, "{out:?}");
    // with a review open: still nothing sent by them
    d.key(KeyCode::Char('+')).await;
    assert!(d.app.review().is_some());
    let mut out = vec![];
    for s in 61..=120u64 {
        out.extend(d.app.tick(Duration::from_secs(s)));
    }
    out.extend(d.app.event(&scaas_sdk::Event::Lagged { missed: 1 }));
    assert!(
        !out.iter()
            .any(|c| matches!(c, Cmd::OpSubmit { .. } | Cmd::TopicWrite { .. })),
        "{out:?}"
    );
    assert_eq!(D::built(&d.sent).len(), 1, "the one the key built");
    assert_eq!(d.st().signs, 0, "nothing signed");
}

#[test]
fn topics_paged() {
    run(topics_paged_())
}

#[test]
fn thread_depth() {
    run(thread_depth_())
}

#[test]
fn versions_listed() {
    run(versions_listed_())
}

#[test]
fn score_shown() {
    run(score_shown_())
}

#[test]
fn ref_resolved_by_the_crate() {
    run(ref_resolved_by_the_crate_())
}

#[test]
fn writes_reviewed() {
    run(writes_reviewed_())
}

#[test]
fn topic_writes_confirmed() {
    run(topic_writes_confirmed_())
}

#[test]
fn compose_is_a_field() {
    run(compose_is_a_field_())
}

#[test]
fn topics_forgotten_at_lock() {
    run(topics_forgotten_at_lock_())
}

#[test]
fn nothing_without_a_key() {
    run(nothing_without_a_key_())
}

#[test]
fn topics_goldens() {
    run(topics_goldens_())
}

// ------------------------------------------------------------------ the goldens

#[path = "support/golden.rs"]
mod golden;

const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};
const MONO_ASCII: Look = Look {
    colour: false,
    ascii: true,
};

/// The frames `name` at each size in colour, then at 80 × 24 in monochrome ASCII.
fn shots(d: &mut D, name: &str, sizes: &[(u16, u16)], out: &mut Vec<(String, String)>) {
    let mut shot = |d: &mut D, look: Look, w: u16, h: u16, tag: &str| {
        d.app.look = look;
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut drawn = None;
        t.draw(|f| drawn = Some(d.app.render(f))).unwrap();
        d.app.frame_done(drawn.unwrap(), d.now());
        out.push((
            format!("{name}-{w}x{h}{tag}"),
            golden::frame(t.backend().buffer()),
        ));
    };
    for (w, h) in sizes {
        shot(d, COLOUR, *w, *h, "");
    }
    shot(d, MONO_ASCII, 80, 24, "-mono-ascii");
    d.app.look = LOOK;
}

/// The topics view's goldens (CLI-TUI-0007, spec §14): the topic list (80 × 24 and 120 × 40), a thread with a post's replies
/// open, an entry's versions and score, the compose field and the review of a post (its first view, relayed by default: the
/// record as it will be signed, its fresh nonce and the id it gives masked); each also in monochrome ASCII.
async fn topics_goldens_() {
    let _one = ONE.lock().await;
    let w = world().await;
    let me = w.me.clone();
    let mut d = D::new(w).await;
    let [_, p1, ..] = thread(&mut d.st(), &me);
    {
        let mut st = d.st();
        st.add_topic(&id(0x70, 2), &other(), "zig");
        st.score.insert(p1.clone(), (5, 2));
        st.votes.insert((p1.clone(), me.clone()), (1, 2));
    }
    let mut frames = vec![];
    d.open_view().await;
    shots(&mut d, "topics-list", &[(80, 24), (120, 40)], &mut frames);
    d.key(KeyCode::Enter).await;
    d.key(KeyCode::Char('t')).await;
    shots(&mut d, "topics-thread", &[(80, 24)], &mut frames);
    d.key(KeyCode::Enter).await;
    shots(&mut d, "topics-entry", &[(80, 24)], &mut frames);
    d.key(KeyCode::Esc).await;
    d.op(TopicOp::Post).await;
    d.typed("hello **md**").await;
    shots(&mut d, "topics-compose", &[(80, 24)], &mut frames);
    d.submit(&[("body", "hello **md**")]).await;
    assert!(d.app.review().is_some(), "reviewed");
    let at = frames.len();
    shots(&mut d, "topics-review-post", &[(80, 24)], &mut frames);
    // the record's nonce is random (P36), and its id hashes it: drawn masked
    let f = d.review();
    let masks: Vec<(String, String)> = ["id", "message.nonce"]
        .iter()
        .map(|k| {
            // a nonce has 1 to 20 digits: masked with the padding after it, to a fixed width
            let v = value_of(&f, k).unwrap().to_string();
            let w = v.len().max(20);
            (format!("{v}{}", " ".repeat(w - v.len())), "x".repeat(w))
        })
        .collect();
    for (_, fr) in frames.iter_mut().skip(at) {
        for (v, m) in &masks {
            *fr = fr.replace(v.as_str(), m);
        }
    }
    let errs: Vec<String> = frames
        .iter()
        .filter_map(|(n, f)| golden::check(n, f).err())
        .collect();
    assert!(errs.is_empty(), "{}", errs.join("\n"));
}

/// A page key down from the top moves the view (the selection, the first row, off the frame) and keeps the selection.
#[test]
fn page_down_moves_the_view() {
    let tids: Vec<String> = (0..16).map(|n| id(0x70, n)).collect();
    let mut t = listed(&tids);
    assert!(
        draw_view(&mut t, 80, 24).contains("> topic name 0 "),
        "the control"
    );
    t.scroll(20);
    let s = draw_view(&mut t, 80, 24);
    assert!(
        !s.contains("topic name 0 ") && s.contains("topic name 9 "),
        "the view moved: {s}"
    );
    assert_eq!(
        t.selected().as_deref(),
        Some(tids[0].as_str()),
        "the selection kept"
    );
}

/// What became of a write is on the frame whatever is selected below it, under the view's label.
#[test]
fn a_topics_note_is_on_the_frame() {
    let tids: Vec<String> = (1..=20).map(|n| id(0x70, n)).collect();
    let mut t = listed(&tids);
    t.note = Some(scaas_tui::vm::topics::NOT_QUEUED);
    t.move_by(100);
    let s = draw_view(&mut t, 80, 20);
    assert!(s.contains("name 19"), "the control: the selection\n{s}");
    assert!(s.contains("relayed: no gateway queued"), "{s}");
    assert!(s.contains(scaas_tui::vm::topics::PUBLIC), "{s}");
}
