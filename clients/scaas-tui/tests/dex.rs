// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The DEX (plan T9; spec §5.7; CLI-TUI-0002, CLI-TUI-0005, CLI-TUI-0008 (8), CLI-SGN-0035): the App driven headless; the SDK's calls
//! made by the Runner over a real `Sdk` on the SDK's fake chain and gateways (`clients/scaas-sdk/tests/common/fake_chain.rs`,
//! `fake_http.rs`, by `#[path]`; local only), set up as the SDK's own DEX tests do (`clients/scaas-sdk/tests/dex.rs`: the
//! vector rows' contracts, a factory cataloguing the SCaaS token, both DEXes listed, the rows' key imported). Only in a build
//! with `dex`.
#![cfg(feature = "dex")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../scaas-sdk/tests/common/fake_chain.rs"]
mod fake_chain;
#[path = "../../scaas-sdk/tests/common/fake_http.rs"]
mod fake_http;
#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use fake_chain::{fake, keccak_hex, serve, Fake, CHAIN_ID};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, ReviewField, Source};
use scaas_sdk::vault::{ImportKey, ImportWords, MemoryStore, SeedInfo};
use scaas_sdk::wallet::TokenInfo;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, GasRows, Limits, ListedDex, ListedToken,
    RuntimeChoice, Sdk, SdkConfig,
};
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::runner::Runner;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::dex::{Read, LISTED, UNLISTED};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::review::Shown;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::send::{set, Req};
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
const CHAIN: &str = "local";
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
/// the SDK's DEX tests' contracts: the SCaaS token (listed `VND`), the trade order's DEX, the outside order's DEX, the
/// receive token (unlisted), the factory, a DEX off the list
const TOKEN: &str = "0x5ca00000000000000000000000000000000000a1";
const DEX: &str = "0x5ca00000000000000000000000000000000000b4";
const DEX_OUT: &str = "0x5ca00000000000000000000000000000000000a6";
const RECEIVE: &str = "0x5ca00000000000000000000000000000000000b3";
const FACTORY: &str = "0x5ca000000000000000000000000000000000f0f0";
const UNLISTED_DEX: &str = "0x5ca00000000000000000000000000000000000dd";
const RELAYER: &str = "0x000000000000000000000000000000000000beef";
const KINDS: [(&str, &str); 3] = [
    ("token", "SCaaS MetaToken"),
    ("zether", "SCaaS ZetherToken"),
    ("pqz", "SCaaS PqzToken"),
];

// ---- the App, headless ----

fn seed(id: &str) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: "daily".into(),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        warnings: vec![],
        backup: "verified".into(),
        unlocked: true,
        verified: true,
    }
}

fn ua_row() -> AccountInfo {
    AccountInfo {
        id: "a1".into(),
        seed: "s1".into(),
        name: "a1".into(),
        shape: "ua".into(),
        kind: Some(0x0101),
        account: Some(0),
        index: Some(0),
        network: None,
        id_text: UA.into(),
        verified: true,
        delegated: false,
    }
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn row_text(buf: &Buffer, y: u16) -> String {
    (0..buf.area.width)
        .map(|x| buf[(x, y)].symbol().to_string())
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '│')
        .collect()
}

struct T {
    app: App,
    t0: Instant,
    ms: u64,
    w: u16,
    h: u16,
    /// the review's document lines as drawn, by index
    doc: BTreeMap<usize, String>,
}

impl T {
    /// The accounts screen of one unlocked seed with a UA row, on chain [`CHAIN`].
    fn new() -> T {
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.limits = Limits::default();
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        app.msg(Msg::Seeds(Ok(vec![seed("s1")])));
        let mut t = T {
            app,
            t0: Instant::now(),
            ms: 0,
            w: 120,
            h: 40,
            doc: BTreeMap::new(),
        };
        t.press(KeyCode::Tab);
        t.app.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: None,
            r: Ok(vec![ua_row()]),
        });
        t.draw();
        t
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.ms)
    }

    fn press(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.ms += 10;
        let now = self.now();
        self.app.input(&[key(c)], now)
    }

    fn draw(&mut self) -> Buffer {
        let mut term = Terminal::new(TestBackend::new(self.w, self.h)).unwrap();
        let mut d = None;
        term.draw(|f| d = Some(self.app.render(f))).unwrap();
        let d = d.unwrap();
        let buf = term.backend().buffer().clone();
        if self.app.review().is_some() && !d.too_small && !d.covered {
            for (k, i) in d.lines.clone().enumerate() {
                self.doc.insert(i, row_text(&buf, 2 + k as u16));
            }
        }
        self.app.frame_done(d, self.now());
        buf
    }

    fn text(&mut self) -> String {
        let b = self.draw();
        (0..b.area.height)
            .map(|y| row_text(&b, y))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The DEX's view of the row (its operations list's entry, Enter): the reads it asked.
    fn view(&mut self) -> Vec<Cmd> {
        self.app.dialog = Some(Dialog::Ops {
            seed: "s1".into(),
            account: "a1".into(),
            chain: CHAIN.into(),
            ops: vec![Op::Dex],
            sel: 0,
        });
        let out = self.press(KeyCode::Enter);
        assert!(
            matches!(&self.app.accounts.view, View::Dex(_)),
            "{:?}",
            self.app.accounts.view
        );
        self.draw();
        out
    }

    /// From the view: `o`, the operation chosen by Down, Enter: its form.
    fn op_form(&mut self, op: Op) {
        self.press(KeyCode::Char('o'));
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list")
        };
        let at = ops.iter().position(|o| *o == op).unwrap();
        for _ in 0..at {
            self.press(KeyCode::Down);
        }
        self.press(KeyCode::Enter);
        assert!(matches!(&self.app.dialog, Some(Dialog::Form(_))));
    }

    /// The open form's fields set, then Enter on its last field: what it emitted.
    fn submit(&mut self, values: &[(&str, &str)]) -> Vec<Cmd> {
        let Some(Dialog::Form(f)) = &mut self.app.dialog else {
            panic!("no form")
        };
        for (n, v) in values {
            assert!(f.fields.iter().any(|x| x.name == *n), "no field {n}");
            set(f, n, v);
        }
        f.focus = f.fields.len() - 1;
        self.press(KeyCode::Enter)
    }

    fn read_to_end(&mut self) {
        self.draw();
        for _ in 0..1000 {
            if self.app.last.as_ref().is_some_and(|(d, _)| d.prompt) {
                return;
            }
            self.ms += 10;
            self.press(KeyCode::PageDown);
            self.draw();
        }
        panic!("no prompt in 1000 pages: {}", self.text());
    }

    /// The review's lines, squashed, in order.
    fn doc(&self) -> Vec<String> {
        self.doc.values().map(|l| squash(l)).collect()
    }
}

/// A venue read's answer as scaas-node writes it: `tests/data/dex_answers.json`, whose names `b3_dex` holds to the node's own.
fn answer_of(read: &str) -> Value {
    let all: Value = serde_json::from_str(include_str!("data/dex_answers.json")).unwrap();
    all[read].clone()
}

/// The orders answer holding one order of each `(hash, nonce)`, a short hash filled up to its 32 bytes.
fn orders_of(each: &[(&str, &str)]) -> Value {
    let one = &answer_of("orders")["orders"][0];
    let rows = each.iter().map(|(hash, nonce)| {
        let mut o = one.clone();
        o["order_hash"] = json!(format!("0x{}", word(hash)));
        o["order"]["nonce"] = json!(nonce);
        o
    });
    json!({ "orders": rows.collect::<Vec<_>>() })
}

/// The trade order's fields as typed (the market's tokens and DEX first).
fn trade(dex: &str, min_fill: &str) -> Vec<(&'static str, String)> {
    vec![
        ("sell token", TOKEN.into()),
        ("dex", dex.into()),
        ("receive token", RECEIVE.into()),
        ("amount", "1000".into()),
        ("receive amount", "2000".into()),
        ("min fill", min_fill.into()),
        ("fee", "3000".into()),
        ("relayer", RELAYER.into()),
        ("destination", "".into()),
        ("flags", "0".into()),
        ("order lane", "7".into()),
        ("nonce", "".into()),
        ("valid until", "1800000300".into()),
    ]
}

fn prepares(c: &[Cmd]) -> Vec<(String, Req)> {
    c.iter()
        .filter_map(|c| match c {
            Cmd::Prepare { seed, req, .. } => Some((seed.clone(), (**req).clone())),
            _ => None,
        })
        .collect()
}

// ---- the SDK, on the fake chain ----

fn load() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/typed/typed_ops.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn sec(b: &[u8]) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(b.to_vec())).unwrap())
}

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

fn word(hex: &str) -> String {
    format!("{:0>64}", hex.trim_start_matches("0x"))
}

fn sel(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}

struct S {
    runner: Runner,
    rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
    chain: Fake,
    signer: KeyRef,
}

impl S {
    /// The Runner's answer to `c` (the `Seen` lines before it skipped).
    async fn run(&mut self, c: Cmd) -> Msg {
        self.runner.run(c);
        loop {
            let m = tokio::time::timeout(Duration::from_secs(60), self.rx.recv())
                .await
                .unwrap()
                .unwrap();
            if !matches!(m, Msg::Seen { .. }) {
                return m;
            }
        }
    }

    fn requests(&self) -> usize {
        self.chain.lock().unwrap().requests.len()
    }

    /// The App's prepare run here, signed by the rows' imported key (the App's UA row is not in this vault).
    async fn prepare(&mut self, serial: u64, seed: String, mut req: Req) -> Msg {
        match &mut req {
            Req::Trade(t) => t.signer = self.signer.clone(),
            Req::CancelOrder(c) => c.signer = self.signer.clone(),
            _ => {}
        }
        self.run(Cmd::Prepare {
            serial,
            seed,
            req: Box::new(req),
        })
        .await
    }
}

/// An SDK over the fake chain as the SDK's DEX tests set it up; the gateway list: `dead` refusing connections, then the fake
/// chain's own gateway (`live` of them), then `extra`.
async fn setup(dead: usize, live: usize, extra: &[String]) -> S {
    let v = load();
    // the word block 0 derives (NET-ALL-0022): the vectors give the addresses here, no digest
    let salt = fake_chain::uid();
    let chain = fake();
    {
        let mut c = chain.lock().unwrap();
        for (k, name) in KINDS {
            let at = v["ops"]["CancelUAOrder"]["domains"][k]["domain"]["verifyingContract"]
                .as_str()
                .unwrap();
            c.domains.insert(at.into(), (name.into(), salt.clone()));
            c.answers.push((
                FACTORY.into(),
                format!("{}{}", sel("versionOf(address)"), word(at)),
                format!("0x{}{}", word("1"), word("1")),
            ));
            c.answers.push((
                at.into(),
                sel("minNonce(bytes32,uint256)"),
                format!("0x{}", word("5")),
            ));
        }
        for d in [DEX, DEX_OUT] {
            c.domains
                .insert(d.into(), ("SCaaS Dex".into(), salt.clone()));
            c.answers
                .push((d.into(), sel("factory()"), format!("0x{}", word(FACTORY))));
            c.answers.push((
                d.into(),
                sel("minNonce(address,uint256)"),
                format!("0x{}", word("9")),
            ));
        }
        c.answers.push((
            FACTORY.into(),
            sel("versionOf(address)"),
            format!("0x{}{}", word("0"), word("0")),
        ));
    }
    let url = serve(chain.clone()).await;
    let mut gws = vec![];
    for _ in 0..dead {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        gws.push(endpoint(&format!("http://{}", l.local_addr().unwrap())));
    }
    for _ in 0..live {
        gws.push(endpoint(&serve(chain.clone()).await));
    }
    gws.extend(extra.iter().map(|u| endpoint(u)));
    let chain_profile = ChainProfile {
        key: CHAIN.into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: salt,
        rpc: vec![endpoint(&url)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: gws,
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: TOKEN.into(),
            symbol: "VND".into(),
            decimals: 0,
        }],
        gas: GasRows::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        gas_opt_in: vec![],
        dexes: [DEX, DEX_OUT]
            .iter()
            .map(|d| ListedDex {
                address: (*d).into(),
                liquidity: false,
                position_readers: vec![],
            })
            .collect(),
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: Some(Arc::new(|| 1_800_000_000)),
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO.as_bytes()),
            vault_passphrase: sec(PASS.as_bytes()),
        })
        .await
        .unwrap()
        .id;
    let private = alloy::hex::decode(&v["key"]["private"].as_str().unwrap()[2..]).unwrap();
    let k = sdk
        .vault()
        .import_key(ImportKey {
            seed: seed.clone(),
            network: "evm".into(),
            secret: sec(&private),
            key_passphrase: None,
            vault_passphrase: sec(PASS.as_bytes()),
        })
        .await
        .unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    S {
        runner: Runner::new(sdk, tx),
        rx,
        chain,
        signer: KeyRef::Imported {
            seed,
            network: "evm".into(),
            index: k.index,
        },
    }
}

/// The trade order's form filled and sent through the SDK: the prepare's answer fed to the App.
async fn trade_through(t: &mut T, s: &mut S, dex: &str, min_fill: &str) -> Vec<Cmd> {
    t.view();
    t.op_form(Op::DexTrade);
    let values = trade(dex, min_fill);
    let v: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let out = t.submit(&v);
    let mut p = prepares(&out);
    assert_eq!(p.len(), 1, "{out:?}");
    let (seed, req) = p.remove(0);
    let m = s.prepare(t.app.asked, seed, req).await;
    t.app.msg(m)
}

/// Plan T9: the order's `minFill` is drawn on its review as the SDK signs it: the value typed is the request's, the
/// review's field `minFill` is `signed` with that value, and the review is drawn under the gate with no quote (the venue
/// places it). Control: another value typed is another value drawn.
#[tokio::test(flavor = "multi_thread")]
async fn min_fill_as_signed() {
    let mut s = setup(0, 1, &[]).await;
    for typed in ["250", "251"] {
        let mut t = T::new();
        let out = trade_through(&mut t, &mut s, DEX, typed).await;
        assert!(out.is_empty(), "an order asks no quote: {out:?}");
        let rv = t.app.review().expect("the order's review");
        assert!(rv.order && rv.quote.is_none());
        let f = rv
            .prepared
            .fields
            .iter()
            .find(|f| f.name == "minFill")
            .unwrap();
        assert_eq!((f.value.as_str(), f.source), (typed, Source::Signed));
        t.read_to_end();
        let doc = t.doc();
        let at = doc
            .iter()
            .position(|l| l == "signedminFill")
            .unwrap_or_else(|| panic!("minFill not drawn: {doc:?}"));
        assert_eq!(doc[at + 1], typed);
        assert!(doc.iter().any(|l| l.contains("Noquote")), "{doc:?}");
        assert!(t.app.last.as_ref().unwrap().0.prompt);
        // the gate opens without a quote: a confirm after the settle interval places the order
        t.ms += 600;
        t.draw();
        t.ms += 600;
        let now = t.now();
        let c = t.app.input(
            &[Event::Key(KeyEvent::new(
                KeyCode::Char('y'),
                KeyModifiers::CONTROL,
            ))],
            now,
        );
        assert!(
            matches!(c.as_slice(), [Cmd::DexPlace { id }] if *id == t.app.review().unwrap().prepared.id),
            "{c:?}"
        );
    }
}

/// CLI-SGN-0035: a DEX off the chain profile's list is the SDK's `DexNotListed`, before anything is read; the form shows it by code
/// and no review opens. Control: the listed DEX opens the review.
#[tokio::test(flavor = "multi_thread")]
async fn unlisted_dex_refused_by_code() {
    let mut s = setup(0, 1, &[]).await;
    let mut t = T::new();
    let before = s.requests();
    trade_through(&mut t, &mut s, UNLISTED_DEX, "250").await;
    assert_eq!(s.requests(), before, "nothing read before the list check");
    assert!(t.app.review().is_none());
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("the form stays")
    };
    assert_eq!(f.note, Some("DexNotListed"));
    let text = t.text();
    assert!(text.contains("DexNotListed"), "{text}");
    // control: the listed DEX
    let mut t = T::new();
    trade_through(&mut t, &mut s, DEX, "250").await;
    assert!(t.app.review().is_some());
}

/// CLI-TUI-0008 (8): the review shows the DEX and the pair's tokens each with its address whole and its mark (`listed VND`
/// for the chain profile's token, `unlisted` for the other), as the SDK's review gives them.
#[tokio::test(flavor = "multi_thread")]
async fn pair_marked_on_review() {
    let mut s = setup(0, 1, &[]).await;
    let mut t = T::new();
    trade_through(&mut t, &mut s, DEX, "250").await;
    t.read_to_end();
    let doc = t.doc();
    let shows = |name: &str, mark: &str, addr: &str| {
        doc.windows(3).any(|w| {
            w[0] == format!("derived{name}")
                && w[1] == squash(mark)
                && w[2] == format!("assigned:{addr}")
        })
    };
    assert!(shows("sellToken", "listed VND", TOKEN), "{doc:?}");
    assert!(shows("receiveToken", "unlisted", RECEIVE), "{doc:?}");
    assert!(
        doc.windows(3)
            .any(|w| w[0] == "deriveddex" && w[1] == "listed" && w[2] == format!("assigned:{DEX}")),
        "{doc:?}"
    );
    // control: the marks are the SDK's, not a word the TUI adds (the receive token is not drawn listed)
    assert!(!shows("receiveToken", "listed VND", RECEIVE));
}

/// The view's pairs: each token's address whole and its mark, `listed` only on the chain profile's list (`wallet tokens`); before
/// that list came, every token `unlisted` (fail closed).
#[test]
fn pair_marked_in_view() {
    let mut t = T::new();
    let out = t.view();
    assert!(out
        .iter()
        .any(|c| matches!(c, Cmd::WalletTokens { chain, .. } if chain == CHAIN)));
    let markets = answer_of("markets").to_string();
    let reads = t.app.msg(Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Markets,
        market: None,
        maker: None,
        r: Ok(markets),
    });
    // the first market's reads asked
    let asked: Vec<(Read, Option<i64>)> = reads
        .iter()
        .filter_map(|c| match c {
            Cmd::DexRead { read, market, .. } => Some((*read, *market)),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked,
        vec![
            (Read::Ticker, Some(3)),
            (Read::Depth, Some(3)),
            (Read::Trades, Some(3))
        ]
    );
    let text = squash(&t.text());
    assert!(text.contains(&format!("base:{TOKEN}{UNLISTED}")), "{text}");
    assert!(
        text.contains(&format!("quote:{RECEIVE}{UNLISTED}")),
        "{text}"
    );
    let info = |a: &str, listed| TokenInfo {
        address: a.into(),
        name: "n".into(),
        symbol: "S".into(),
        decimals: 0,
        listed,
        display: "S".into(),
    };
    t.app.msg(Msg::Tokens {
        chain: CHAIN.into(),
        r: Ok(vec![info(TOKEN, true), info(RECEIVE, false)]),
    });
    let text = squash(&t.text());
    assert!(text.contains(&format!("base:{TOKEN}{LISTED}")), "{text}");
    assert!(
        text.contains(&format!("quote:{RECEIVE}{UNLISTED}")),
        "{text}"
    );
}

/// The reads go through the SDK's gateway list, failed over: with the first gateway down the next answers; with every one
/// down the read fails by code and the view says so (nothing else drawn as an answer).
#[tokio::test(flavor = "multi_thread")]
async fn reads_fail_over() {
    let mut s = setup(1, 1, &[]).await;
    let read = |read, market| Cmd::DexRead {
        chain: CHAIN.into(),
        read,
        market,
        maker: Some(UA.into()),
    };
    let mut t = T::new();
    t.view();
    for (r, m, route) in [
        (Read::Markets, None, "/v1/dex/markets"),
        (Read::Orders, None, "/v1/dex/orders"),
        (Read::Ticker, Some(3), "/v1/dex/ticker"),
    ] {
        let msg = s.run(read(r, m)).await;
        let Msg::DexRead { r: Ok(text), .. } = &msg else {
            panic!("{msg:?}")
        };
        assert!(text.contains(route), "{text}");
        t.app.msg(msg);
    }
    assert!(squash(&t.text()).contains("route:/v1/dex/markets"));
    // control: every gateway down
    let mut s = setup(2, 0, &[]).await;
    let msg = s.run(read(Read::Markets, None)).await;
    assert_eq!(msg.code(), Some("EndpointAllFailed"), "{msg:?}");
    let mut t = T::new();
    t.view();
    t.app.msg(msg);
    let text = squash(&t.text());
    assert!(text.contains("notread:EndpointAllFailed"), "{text}");
}

/// CLI-TUI-0005: a venue's answer is drawn through the filters: an escape, a look-alike letter and `https://` in a market's
/// name from a gateway are drawn as escapes and a broken scheme, never as the characters. Control: the plain part is drawn.
#[tokio::test(flavor = "multi_thread")]
async fn dex_read_text_inert() {
    let name = "x\u{1b}[2J\u{0430}https://evil.example";
    let mut markets = answer_of("markets");
    markets["markets"][0]["name"] = json!(name);
    let (gw, _) = fake_http::serve(Arc::new(move |_: &str, p: &str, _: &[u8]| {
        if p.starts_with("/v1/dex/markets") {
            (200, markets.to_string().into_bytes())
        } else {
            (200, b"{}".to_vec())
        }
    }))
    .await;
    let mut s = setup(0, 0, &[gw]).await;
    let msg = s
        .run(Cmd::DexRead {
            chain: CHAIN.into(),
            read: Read::Markets,
            market: None,
            maker: None,
        })
        .await;
    let mut t = T::new();
    t.view();
    t.app.msg(msg);
    let b = t.draw();
    let all: String = (0..b.area.height).map(|y| row_text(&b, y)).collect();
    assert!(
        !all.contains('\u{1b}') && !all.contains('\u{0430}'),
        "{all:?}"
    );
    assert!(!all.contains("https://"), "{all:?}");
    assert!(
        all.contains("x\\u{001B}[2J\\u{0430}https:\u{2044}\u{2044}evil.example"),
        "{all:?}"
    );
}

/// The cancel of one order is an operation (spec §5.7): its form takes the selected open order's terms, its prepare's value
/// opens a review whose quote is asked, and nothing is submitted before the confirm. The SDK's `cancel_all` signs with no
/// review: the DEX's list does not offer it (decisions §42, plan T9).
#[test]
fn cancel_is_reviewed() {
    let mut t = T::new();
    t.view();
    let order = answer_of("orders");
    t.app.msg(Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(order.to_string()),
    });
    // the order row selected (no market listed)
    t.press(KeyCode::Char('o'));
    let Some(Dialog::Ops { ops, .. }) = &t.app.dialog else {
        panic!("no operations list")
    };
    assert_eq!(ops, &scaas_tui::vm::dex::OPS.to_vec());
    let text = t.text();
    assert!(!text.to_lowercase().contains("cancel all"), "{text}");
    t.press(KeyCode::Esc);
    t.op_form(Op::DexCancel);
    let out = t.submit(&[]);
    let p = prepares(&out);
    let [(seed, Req::CancelOrder(c))] = p.as_slice() else {
        panic!("{out:?}")
    };
    assert_eq!(seed, "s1");
    assert_eq!(c.sell_token, TOKEN);
    assert_eq!(
        (
            c.order.from.as_str(),
            c.order.min_fill.as_str(),
            c.order.nonce.as_str(),
            c.order.flags
        ),
        (UA, "250", "5", 0)
    );
    assert!(!out.iter().any(|c| matches!(c, Cmd::OpSubmit { .. })));
    // the prepared value, the order it closes among its fields: a review with its quote asked, nothing submitted
    let hash = order["orders"][0]["order_hash"].as_str().unwrap();
    let field = |name: &str, v: &str, source| ReviewField {
        name: name.into(),
        value: v.into(),
        display: v.into(),
        source,
    };
    let shown = Shown {
        id: "0xcancel".into(),
        chain: CHAIN.into(),
        entry: "mtxCancelOrder".into(),
        fields: vec![
            field("order.minFill", "250", Source::Signed),
            field("cancels.order", hash, Source::Derived),
        ],
        signer: KeyRef::Ua {
            seed: "s1".into(),
            kind: 0x0101,
            account: 0,
            index: 0,
        },
        expires_at: 1_800_000_300,
        opaque: false,
    };
    let out = t.app.msg(Msg::Prepared {
        seed: "s1".into(),
        r: Ok(shown),
    });
    assert!(
        matches!(out.as_slice(), [Cmd::OpQuote { id, .. }] if id == "0xcancel"),
        "{out:?}"
    );
    let rv = t.app.review().expect("a review");
    assert!(!rv.order);
    // a confirm at once does nothing (nothing seen, no quote)
    let now = t.now();
    let c = t.app.input(
        &[Event::Key(KeyEvent::new(
            KeyCode::Char('y'),
            KeyModifiers::CONTROL,
        ))],
        now,
    );
    assert!(c.is_empty(), "{c:?}");
}

/// The DEX's view (a market with its reads, an open order) and a trade order's review at 80x24: goldens.
#[tokio::test(flavor = "multi_thread")]
async fn dex_goldens() {
    let mut t = T::new();
    (t.w, t.h) = (80, 24);
    t.view();
    let answer = |read, market, v: Value| Msg::DexRead {
        chain: CHAIN.into(),
        read,
        market,
        maker: None,
        r: Ok(v.to_string()),
    };
    t.app.msg(answer(Read::Markets, None, answer_of("markets")));
    t.app
        .msg(answer(Read::Ticker, Some(3), answer_of("ticker")));
    t.app.msg(Msg::Tokens {
        chain: CHAIN.into(),
        r: Ok(vec![TokenInfo {
            address: TOKEN.into(),
            name: "n".into(),
            symbol: "VND".into(),
            decimals: 0,
            listed: true,
            display: "VND".into(),
        }]),
    });
    golden::check("dex-view-80x24", &golden::frame(&t.draw())).unwrap();
    let mut s = setup(0, 1, &[]).await;
    let mut t = T::new();
    (t.w, t.h) = (80, 24);
    trade_through(&mut t, &mut s, DEX, "250").await;
    golden::check("dex-order-review-80x24", &golden::frame(&t.draw())).unwrap();
}

/// C-7 and C-8 of the review of 2026-12-31: another account's late orders are never listed as this one's; an answer that is not
/// JSON is a failed read, never an empty list. The control: this account's own orders are listed.
#[test]
fn only_this_makers_orders_and_only_json() {
    let mut t = T::new();
    t.view();
    let answer = |maker: &str, r: &str| Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(maker.into()),
        r: Ok(r.into()),
    };
    let orders = |t: &T| match &t.app.accounts.view {
        View::Dex(d) => (d.open.len(), d.orders.clone()),
        v => panic!("{v:?}"),
    };
    let one = answer_of("orders").to_string();
    t.app.msg(answer("0x00", &one));
    assert_eq!(orders(&t), (0, None), "another account's");
    t.app.msg(answer(UA, "<html>"));
    assert!(matches!(orders(&t), (0, Some(Err(_)))), "{:?}", orders(&t));
    t.app.msg(answer(UA, &one));
    assert_eq!(orders(&t).0, 1);
}

/// C-12 of the review of 2026-12-31: an answer of more rows than the cap lists the cap and says how many it left out (the view is
/// built again each frame); the control: an answer of the cap says nothing.
#[test]
fn a_long_answer_is_capped_and_said() {
    use scaas_tui::vm::dex::ROWS_MAX;
    for over in [0, 7] {
        let mut t = T::new();
        t.view();
        let n = ROWS_MAX + over;
        let ms: Vec<Value> = (0..n)
            .map(|i| {
                let mut m = answer_of("markets")["markets"][0].clone();
                m["id"] = json!(i);
                m
            })
            .collect();
        let one = answer_of("orders")["orders"][0].clone();
        for (read, r) in [
            (Read::Markets, json!({"dex": DEX, "markets": ms})),
            (Read::Orders, json!({"orders": vec![one; n]})),
        ] {
            t.app.msg(Msg::DexRead {
                chain: CHAIN.into(),
                read,
                market: None,
                maker: Some(UA.into()),
                r: Ok(r.to_string()),
            });
        }
        let View::Dex(d) = &t.app.accounts.view else {
            panic!("not the DEX view")
        };
        assert_eq!((d.rows(), d.more), (2 * ROWS_MAX, (over, over)));
        let mut all = Terminal::new(TestBackend::new(120, 25_000)).unwrap();
        all.draw(|f| {
            scaas_tui::ui::dex::draw(f, f.area(), d, t.app.look);
        })
        .unwrap();
        let b = all.backend().buffer();
        let doc: Vec<String> = (0..b.area.height).map(|y| row_text(b, y)).collect();
        let doc = doc.join("\n");
        for what in ["markets", "orders"] {
            let said = doc.contains(&format!("... {over} more {what}, not listed"));
            assert_eq!(said, over > 0, "{what}");
        }
    }
}

/// B-1: a cancel's form takes the terms of the order its list was opened on, whatever the orders read again put there; gone,
/// it is refused by name.
#[test]
fn a_cancel_is_of_the_order_its_list_named() {
    let answer = |v: &[(&str, &str)]| Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(orders_of(v).to_string()),
    };
    for still_there in [true, false] {
        let mut t = T::new();
        t.view();
        t.app.msg(answer(&[("0xa5", "5")]));
        t.press(KeyCode::Char('o'));
        let Some(Dialog::Ops { ops, .. }) = &t.app.dialog else {
            panic!("no list")
        };
        let at = ops.iter().position(|o| *o == Op::DexCancel).unwrap();
        // a newer order is listed first now
        t.app.msg(answer(match still_there {
            true => &[("0xa6", "6"), ("0xa5", "5")][..],
            false => &[("0xa6", "6")],
        }));
        for _ in 0..at {
            t.press(KeyCode::Down);
        }
        t.press(KeyCode::Enter);
        match (&t.app.dialog, still_there) {
            (Some(Dialog::Form(f)), true) => {
                let n = f.fields.iter().find(|x| x.name == "nonce").unwrap();
                assert_eq!(n.text_value(), "5");
            }
            (None, false) => {}
            (d, _) => panic!("{still_there}: {d:?}"),
        }
    }
}

/// An open order is known by its hash: a partial fill, and a newer order listed before it, keep the selection, and the cancel's
/// form takes every term of it, the sell token among them. A row of no hash is no target: its cancel is refused by name,
/// whatever the orders read again put there. The control: the same row with its hash.
#[test]
fn an_order_is_known_by_its_hash() {
    let answer = |v: &Value| Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(v.to_string()),
    };
    let nonce = |t: &T| match &t.app.accounts.view {
        View::Dex(d) => d.order().unwrap()["order"]["nonce"].clone(),
        v => panic!("{v:?}"),
    };
    let mut t = T::new();
    t.view();
    t.app
        .msg(answer(&orders_of(&[("0xa4", "4"), ("0xa5", "5")])));
    t.press(KeyCode::Down);
    assert_eq!(nonce(&t), "5");
    let mut filled = orders_of(&[("0xa6", "6"), ("0xa4", "4"), ("0xa5", "5")]);
    filled["orders"][2]["remaining"] = json!("400");
    filled["orders"][2]["state"] = json!("partial");
    t.app.msg(answer(&filled));
    assert_eq!(nonce(&t), "5", "the selection left the filled order");
    t.op_form(Op::DexCancel);
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("no form")
    };
    let empty: Vec<&str> = f
        .fields
        .iter()
        .filter(|x| x.text_value().is_empty())
        .map(|x| x.name)
        .collect();
    assert_eq!(empty, [""; 0], "every term is the order's own");
    t.press(KeyCode::Esc);
    // no hash: refused, at once and when the orders read again put a known one there
    let mut none = orders_of(&[("0xa5", "5")]);
    none["orders"][0]
        .as_object_mut()
        .unwrap()
        .remove("order_hash");
    for again in [false, true] {
        let mut t = T::new();
        t.view();
        t.app.msg(answer(&none));
        t.press(KeyCode::Char('o'));
        let Some(Dialog::Ops { ops, .. }) = &t.app.dialog else {
            panic!("no list")
        };
        let at = ops.iter().position(|o| *o == Op::DexCancel).unwrap();
        if again {
            t.app.msg(answer(&orders_of(&[("0xa5", "5")])));
        }
        for _ in 0..at {
            t.press(KeyCode::Down);
        }
        t.press(KeyCode::Enter);
        assert!(t.app.dialog.is_none(), "{again}: {:?}", t.app.dialog);
        let text = t.text();
        assert!(
            squash(&text).contains(&squash(scaas_tui::vm::target::ORDER_UNNAMED)),
            "{text}"
        );
    }
}

/// The venue lists trade orders only, so a wrap order's cancel takes the signer from the view and no term of a trade order.
#[test]
fn a_wrap_cancel_takes_no_trade_terms() {
    let mut t = T::new();
    t.view();
    t.app.msg(Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(answer_of("orders").to_string()),
    });
    t.op_form(Op::DexCancelWrap);
    let Some(Dialog::Form(f)) = &t.app.dialog else {
        panic!("no form")
    };
    let held: Vec<&str> = f
        .fields
        .iter()
        .filter(|x| !x.text_value().is_empty())
        .map(|x| x.name)
        .collect();
    assert_eq!(held, ["from"], "a trade order's terms");
}

/// The orders answer in the 80 x 24 view, the last of its orders selected.
fn last_order(orders: &Value) -> T {
    let mut t = T::new();
    (t.w, t.h) = (80, 24);
    t.view();
    t.app.msg(Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(orders.to_string()),
    });
    for _ in 1..orders["orders"].as_array().unwrap().len() {
        t.press(KeyCode::Down);
    }
    t
}

/// A selected order longer than the view starts on the frame, and the page keys reach its end.
#[test]
fn a_long_order_starts_on_the_frame() {
    let mut t = last_order(&orders_of(&[("0xa5", "5"), ("0xa6", "6")]));
    let text = t.text();
    assert!(text.contains("> order 2"), "its start: {text}");
    assert!(
        !text.contains("state: open"),
        "the control: a tall row\n{text}"
    );
    for _ in 0..4 {
        t.press(KeyCode::PageDown);
        t.draw();
    }
    let text = t.text();
    assert!(text.contains("state: open"), "{text}");
}

/// What the last operation came to is on the frame whatever is selected below it, and after a page key.
#[test]
fn a_dex_note_is_on_the_frame() {
    let mut orders = orders_of(&[("0xa5", "5"), ("0xa6", "6")]);
    orders["orders"][1]
        .as_object_mut()
        .unwrap()
        .remove("order_hash");
    let mut t = last_order(&orders);
    let View::Dex(d) = &mut t.app.accounts.view else {
        panic!()
    };
    d.note = Some(scaas_tui::ui::text::inert_value("placed: order 0xbeef"));
    let text = t.text();
    assert!(text.contains("> order 2"), "the control: {text}");
    assert!(text.contains("placed: order 0xbeef"), "the note: {text}");
    t.press(KeyCode::PageDown);
    let text = t.text();
    assert!(!text.contains("> order 2"), "the control: {text}");
    assert!(text.contains("placed: order 0xbeef"), "the note: {text}");
}

/// A dialog over the view draws its own lines: closed, the view is where it was.
#[test]
fn a_dialog_leaves_the_view_on_the_frame() {
    let mut t = last_order(&orders_of(&[("0xa5", "5")]));
    t.draw();
    t.press(KeyCode::PageDown);
    let before = t.text();
    assert!(
        !before.contains("chain: anvil"),
        "the control: scrolled\n{before}"
    );
    t.press(KeyCode::Char('o'));
    assert_ne!(t.text(), before, "the control: the list is drawn");
    t.press(KeyCode::Esc);
    assert_eq!(t.text(), before);
}

/// An order of the vectors' key as the venue lists it under its true hash (the order's typed digest), from the cancel `row` of
/// the typed vectors: a UA's under the sell token's domain, an address's under the DEX's.
fn listed_order(row: &str) -> Value {
    let op = load()["ops"][row].clone();
    let m = &op["message"];
    let (ty, domain, sell, order) = match row {
        "CancelUAOrder" => ("UATradeOrder", KINDS[0].1, json!(TOKEN), &m["order"]),
        _ => (
            "DexOrder",
            "SCaaS Dex",
            m["order"]["sellToken"].clone(),
            &m["order"]["order"],
        ),
    };
    let at = if row == "CancelUAOrder" {
        TOKEN
    } else {
        DEX_OUT
    };
    let at: [u8; 20] = alloy::hex::decode(at).unwrap().try_into().unwrap();
    let uid = alloy::hex::decode(fake_chain::uid()).unwrap();
    let uid: [u8; 32] = uid.try_into().unwrap();
    let signed = &m["order"];
    let td = scaas_ua::wallet::scaas_typed_data(ty, Some(domain), &at, CHAIN_ID, &uid, signed);
    let hash = alloy::hex::encode_prefixed(td.unwrap().digest().unwrap());
    json!({"order_hash": hash, "sell_token": sell, "order": order, "remaining": "1000", "state": "open"})
}

/// The cancel of the venue's one listed `order` by its form, nothing typed, prepared by the SDK: what came of it, the
/// review or the form's note.
async fn cancel_listed(s: &mut S, order: &Value) -> Result<T, String> {
    let mut t = T::new();
    t.view();
    t.app.msg(Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(json!({ "orders": [order] }).to_string()),
    });
    t.op_form(Op::DexCancel);
    let out = t.submit(&[]);
    let (seed, req) = prepares(&out).pop().unwrap_or_else(|| panic!("{out:?}"));
    let m = s.prepare(t.app.asked, seed, req).await;
    let out = t.app.msg(m);
    if t.app.review().is_some() {
        return Ok(t);
    }
    assert!(out.is_empty(), "nothing asked beside a refusal: {out:?}");
    match &t.app.dialog {
        Some(Dialog::Form(f)) => Err(f.note.expect("a refusal is said").into()),
        d => panic!("{d:?}"),
    }
}

/// B-1 (review of 2027-01-02): a venue that lists an order under its true hash with one term moved gets no cancel: the
/// signature would close another hash and leave the placed order open. Each of the 14 terms, one at a time, on both forms of
/// an order; the control: the terms as placed open the review, which names the order it closes by its hash.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_closes_the_order_listed() {
    let mut s = setup(0, 1, &[]).await;
    for row in ["CancelUAOrder", "CancelDexOrder"] {
        let good = listed_order(row);
        let hash = good["order_hash"].as_str().unwrap();
        let mut t = cancel_listed(&mut s, &good)
            .await
            .unwrap_or_else(|n| panic!("{row}, the control: {n}"));
        // its whole text (no quote is answered here, so no prompt ends it)
        for _ in 0..8 {
            t.draw();
            t.press(KeyCode::PageDown);
        }
        let doc = t.doc().concat();
        assert!(doc.contains(hash), "{row}: the order it closes\n{doc}");
        assert!(
            doc.contains("anorderofanyotherhashstaysopen"),
            "{row}: {doc}"
        );
        // the venue's hash in capitals is the same 32 bytes
        let mut capitals = good.clone();
        capitals["order_hash"] = json!(format!("0x{}", hash[2..].to_uppercase()));
        assert!(
            cancel_listed(&mut s, &capitals).await.is_ok(),
            "{row}: bytes"
        );
        let terms: Vec<String> = good["order"].as_object().unwrap().keys().cloned().collect();
        assert_eq!(terms.len(), 13, "and the sell token");
        for term in terms.iter().map(String::as_str).chain(["sell_token"]) {
            let mut bad = good.clone();
            let v = match term {
                "sell_token" => &mut bad["sell_token"],
                k => &mut bad["order"][k],
            };
            *v = match &*v {
                Value::Number(n) => json!(n.as_u64().unwrap() + 1),
                Value::String(x) if x.starts_with("0x") => {
                    let (head, last) = x.split_at(x.len() - 1);
                    let last = u8::from_str_radix(last, 16).unwrap();
                    json!(format!("{head}{:x}", (last + 1) % 16))
                }
                Value::String(x) => json!((x.parse::<u128>().unwrap() + 1).to_string()),
                v => panic!("{term}: {v}"),
            };
            let note = match cancel_listed(&mut s, &bad).await {
                Ok(_) => panic!("{row}: {term} moved by one and reviewed"),
                Err(n) => n,
            };
            // the SDK's own refusals come first: another signer's order, a DEX off the list
            let want = match (row, term) {
                (_, "from") => "Argument",
                ("CancelDexOrder", "dex") => "DexNotListed",
                _ => scaas_tui::vm::target::ORDER_OTHER,
            };
            assert_eq!(note, want, "{row}: {term}");
        }
    }
}

/// B-1: the row of a cancel names the order it closed.
#[test]
fn a_cancels_row_names_its_order() {
    let hash = format!("0x{}", word("0xa5"));
    let mut t = T::new();
    let derived = ReviewField {
        name: "cancels.order".into(),
        value: hash.clone(),
        display: hash.clone(),
        source: Source::Derived,
    };
    let shown = Shown {
        id: "0xcancel".into(),
        chain: CHAIN.into(),
        entry: "mtxCancelOrder".into(),
        fields: vec![derived],
        signer: KeyRef::Ua {
            seed: "s1".into(),
            kind: 0x0101,
            account: 0,
            index: 0,
        },
        expires_at: 1_800_000_300,
        opaque: false,
    };
    for (op, shown) in [("0xcancel", Some(shown)), ("0xother", None)] {
        let entry = "mtxCancelOrder".to_string();
        t.app
            .activity
            .add(op.into(), CHAIN.into(), entry, shown, None);
        let landed = scaas_sdk::OpState::Landed {
            block: 7,
            hash: "0xbeef".into(),
        };
        t.app.activity.state(op, &landed, true);
    }
    t.press(KeyCode::Tab);
    let text = squash(&t.text());
    assert!(text.contains("landed"), "the control: {text}");
    let said = text.matches(&format!("cancelsorder{hash}")).count();
    assert_eq!(said, 1, "the row it is known of: {text}");
}

/// B-2: a hash the venue gives two orders names neither: the selection stays where it is when the orders are read again, and
/// no cancel is opened. The control: the order beside them, whose hash is its own.
#[test]
fn a_hash_listed_twice_is_no_orders_own() {
    let orders = orders_of(&[("0xa5", "4"), ("0xA5", "5"), ("0xa6", "6")]);
    let mut t = last_order(&orders);
    let View::Dex(d) = &t.app.accounts.view else {
        panic!()
    };
    assert!(d.key().is_some(), "the control");
    t.press(KeyCode::Up);
    let answer = Msg::DexRead {
        chain: CHAIN.into(),
        read: Read::Orders,
        market: None,
        maker: Some(UA.into()),
        r: Ok(orders.to_string()),
    };
    t.app.msg(answer);
    let View::Dex(d) = &t.app.accounts.view else {
        panic!()
    };
    assert_eq!(
        d.order().unwrap()["order"]["nonce"],
        "5",
        "the selection moved"
    );
    assert_eq!(d.key(), None, "named by a hash of two orders");
    // its cancel: refused by name
    t.press(KeyCode::Char('o'));
    let Some(Dialog::Ops { ops, .. }) = &t.app.dialog else {
        panic!("no list")
    };
    for _ in 0..ops.iter().position(|o| *o == Op::DexCancel).unwrap() {
        t.press(KeyCode::Down);
    }
    t.press(KeyCode::Enter);
    assert!(t.app.dialog.is_none(), "{:?}", t.app.dialog);
    let text = squash(&t.text());
    assert!(
        text.contains(&squash(scaas_tui::vm::target::ORDER_UNNAMED)),
        "{text}"
    );
}

/// B-3: what the last operation came to is said until the next key that is no page key.
#[test]
fn a_dex_note_ends_with_the_next_key() {
    for k in [
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Enter,
        KeyCode::Char('o'),
    ] {
        let mut t = last_order(&orders_of(&[("0xa5", "5"), ("0xa6", "6")]));
        let View::Dex(d) = &mut t.app.accounts.view else {
            panic!()
        };
        d.note = Some(scaas_tui::ui::text::inert_value("placed: order 0xbeef"));
        t.press(KeyCode::PageDown);
        assert!(t.text().contains("placed: order 0xbeef"), "the control");
        t.press(k);
        let View::Dex(d) = &t.app.accounts.view else {
            panic!()
        };
        assert!(d.note.is_none(), "{k:?}: {:?}", d.note);
    }
}
