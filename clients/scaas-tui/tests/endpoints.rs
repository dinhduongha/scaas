// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Endpoints and settings (plan T6; spec §7, §10; CLI-TUI-0006, CLI-TUI-0012, CLI-TUI-0014, CLI-RPC-0004, CLI-RPC-0005, CLI-RPC-0011): the
//! overlay adds named endpoints only, appended unless `first`; no URL in a frame or a `Debug`; the policy and what it
//! tolerates; an endpoint's failure as the SDK's error names it; the settings screen; the clipboard's public values only.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_rpc::{FailureKind, Policy};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::vault::SeedInfo;
use scaas_sdk::ChainProfile;
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::chain_profiles;
use scaas_tui::config::{apply_overlay, parse_tui, Added, Keymap, List};
use scaas_tui::ui::Look;
use scaas_tui::vm::endpoints::{gateway_labels, tolerance, Endpoints};
use scaas_tui::vm::settings::Settings;
use scaas_tui::vm::{Public, Screen};
use std::time::Instant;

const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};

/// One chain profile: two pinned RPC endpoints (`a` default, `b` named) and one gateway.
fn profile_json(policy: &str) -> String {
    format!(
        r#"{{"chain_profiles":[{{"key":"local","family":"Evm","chain_id":31337,"chain_uid":"0x0000000000000000000000000000000000000000000000000000000000000001","rpc":[{{"url":"http://127.0.0.1:1","class":"default","label":"a"}},{{"url":"http://127.0.0.2:1","label":"b"}}],"rpc_policy":"{policy}","gateways":[{{"url":"http://127.0.0.3:1","label":"gw0"}}],"finality":"Finalized","tx_gas_cap":null,"registry":null,"factory":null,"router":null,"max_valid_secs":null}}]}}"#
    )
}

fn chain_profiles(policy: &str) -> Vec<ChainProfile> {
    chain_profiles::parse(&profile_json(policy)).unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, scaas_tui::Refused>) -> &'static str {
    match r {
        Ok(_) => "Ok",
        Err(e) => e.code,
    }
}

fn labels(l: &[scaas_sdk::EndpointConfig]) -> Vec<&str> {
    l.iter()
        .map(|e| e.label.as_deref().unwrap_or("-"))
        .collect()
}

/// A frame row's text, inside the border, ends with ` <label>`.
fn ends(row: &str, label: &str) -> bool {
    row.trim_end()
        .trim_end_matches('│')
        .trim_end()
        .ends_with(&format!(" {label}"))
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn press(app: &mut App, c: KeyCode) -> Vec<Cmd> {
    app.input(&[key(c)], Instant::now())
}

fn text(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(app.render(f))).unwrap();
    app.frame_done(d.unwrap(), Instant::now());
    golden::frame(t.backend().buffer())
}

/// The endpoints screen's App over `p` as the overlay left it.
fn screen(p: &[ChainProfile], added: &[Added]) -> App {
    let mut a = App::new(vec![], COLOUR, Keymap::Basic);
    a.endpoints = Endpoints::of(p, added);
    a.screen = Screen::Endpoints;
    a
}

/// Every frame of the screen at `w` x `h`, paged to the end.
fn frames(a: &mut App, w: u16, h: u16) -> Vec<String> {
    let mut out = vec![text(a, w, h)];
    for _ in 0..20 {
        press(a, KeyCode::PageDown);
        let t = text(a, w, h);
        if out.last() == Some(&t) {
            break;
        }
        out.push(t);
    }
    out
}

/// An overlay may add named endpoints and strengthen a policy; it cannot change a `chain_uid`, add a token, a DEX or a
/// verifier, remove or reclass a pinned endpoint, or weaken `strict_majority`. The controls: a named endpoint added, a
/// policy strengthened, an empty list leaving the pinned ones.
#[test]
fn overlay_adds_named_only() {
    let ov = |s: &str| code(apply_overlay(s, &mut chain_profiles("failover")));
    // the controls
    let mut p = chain_profiles("failover");
    let ok = "[chain_profiles.local]\nrpc_policy = \"strict_majority\"\n[[chain_profiles.local.rpc]]\nurl = \"https://rpc.example\"\nlabel = \"mine\"\n";
    assert_eq!(code(apply_overlay(ok, &mut p)), "Ok");
    assert_eq!(labels(&p[0].rpc), ["a", "b", "mine"]);
    assert_eq!(p[0].rpc[2].class, scaas_rpc::Class::Named);
    assert_eq!(p[0].rpc_policy, Policy::StrictMajority);
    let mut p = chain_profiles("failover");
    assert_eq!(
        code(apply_overlay(
            "[chain_profiles.local]\nrpc = []\ngateways = []\n",
            &mut p
        )),
        "Ok"
    );
    assert_eq!(
        (labels(&p[0].rpc), labels(&p[0].gateways)),
        (vec!["a", "b"], vec!["gw0"])
    );
    // refused: what an overlay may not hold
    for bad in [
        "[chain_profiles.local]\nchain_uid = \"0x02\"\n",
        "[chain_profiles.local]\ntokens = [{ address = \"0x01\" }]\n",
        "[chain_profiles.local]\ndexes = []\n",
        "[chain_profiles.local]\nverifiers = [{ url = \"https://v.example\" }]\n",
        "[chain_profiles.local]\nregistry = \"0x01\"\n",
        "[chain_profiles.local]\nremove = [0]\n",
        "[chain_profiles.local]\nrpc_remove = [\"a\"]\n",
        "[[chain_profiles.local.rpc]]\nurl = \"https://rpc.example\"\nlabel = \"x\"\nclass = \"default\"\n",
    ] {
        assert_eq!(ov(bad), "OverlayRefused", "{bad}");
    }
    // a policy weakened
    assert_eq!(
        code(apply_overlay(
            "[chain_profiles.local]\nrpc_policy = \"failover\"\n",
            &mut chain_profiles("strict_majority")
        )),
        "PolicyWeakened"
    );
    let mut sm = chain_profiles("strict_majority");
    assert_eq!(
        code(apply_overlay(
            "[chain_profiles.local]\nrpc_policy = \"strict_majority\"\n",
            &mut sm
        )),
        "Ok"
    );
    assert_eq!(sm[0].rpc_policy, Policy::StrictMajority);
}

/// An added endpoint lands after the chain profile's own; one marked `first` goes in front and is the one the screen marks
/// "decides" (Fable U13); the RPC and gateway lists take their own entries only.
#[test]
fn overlay_appends_unless_first() {
    let o = "[[chain_profiles.local.rpc]]\nurl = \"https://r1.example\"\nlabel = \"r1\"\n\
             [[chain_profiles.local.rpc]]\nurl = \"https://r2.example\"\nlabel = \"r2\"\nfirst = true\n\
             [[chain_profiles.local.rpc]]\nurl = \"https://r3.example\"\nlabel = \"r3\"\n\
             [[chain_profiles.local.gateways]]\nurl = \"https://g1.example\"\nlabel = \"g1\"\n";
    let mut p = chain_profiles("failover");
    let added = apply_overlay(o, &mut p).unwrap();
    assert_eq!(labels(&p[0].rpc), ["r2", "a", "b", "r1", "r3"]);
    assert_eq!(labels(&p[0].gateways), ["gw0", "g1"]);
    // where the overlay says it put them
    let at: Vec<(List, usize, &str)> = added
        .iter()
        .map(|a| (a.list, a.index, a.label.as_str()))
        .collect();
    assert_eq!(
        at,
        [
            (List::Rpc, 3, "r1"),
            (List::Rpc, 0, "r2"),
            (List::Rpc, 4, "r3"),
            (List::Gateways, 1, "g1")
        ]
    );
    for a in &added {
        let list = if a.list == List::Rpc {
            &p[0].rpc
        } else {
            &p[0].gateways
        };
        assert_eq!(list[a.index].label.as_deref(), Some(a.label.as_str()));
    }
    // on screen: r2 decides the RPC list, gw0 still the gateway list; the lists drawn apart
    let mut s = screen(&p, &added);
    let t = text(&mut s, 120, 40);
    let line = |label: &str| {
        t.lines()
            .find(|l| ends(l, label) && l.contains('#'))
            .unwrap_or_else(|| panic!("{label} not drawn:\n{t}"))
            .to_string()
    };
    assert!(
        line("r2").contains("#0") && line("r2").contains("decides"),
        "{t}"
    );
    assert!(line("gw0").contains("decides"), "{t}");
    for l in ["a", "b", "r1", "r3", "g1"] {
        assert!(!line(l).contains("decides"), "{l}: {t}");
    }
    let gw = t.find("gateways:").unwrap();
    assert!(
        t.find(" r3").unwrap() < gw && t.find(" g1").unwrap() > gw,
        "{t}"
    );
    // the control: without `first` the chain profile's own first endpoint decides
    let mut q = chain_profiles("failover");
    let added = apply_overlay(&o.replace("first = true\n", ""), &mut q).unwrap();
    assert_eq!(labels(&q[0].rpc), ["a", "b", "r1", "r2", "r3"]);
    let t = text(&mut screen(&q, &added), 120, 40);
    assert!(
        t.lines()
            .any(|l| l.contains("#0") && l.contains("decides") && ends(l, "a")),
        "{t}"
    );
}

/// The fan-out to gateways is the chain profile's: no overlay field sets it, and the quote names the chain profile's gateways, the
/// overlay's added one among them.
#[test]
fn fanout_is_the_profiles() {
    for bad in [
        "[chain_profiles.local]\nfanout = \"first\"\n",
        "[chain_profiles.local]\ngateway_fanout = \"all\"\n",
        "[[chain_profiles.local.gateways]]\nurl = \"https://g1.example\"\nlabel = \"g1\"\nfanout = \"first\"\n",
    ] {
        assert_eq!(code(apply_overlay(bad, &mut chain_profiles("failover"))), "OverlayRefused", "{bad}");
    }
    let mut p = chain_profiles("failover");
    apply_overlay(
        "[[chain_profiles.local.gateways]]\nurl = \"https://g1.example\"\nlabel = \"g1\"\n",
        &mut p,
    )
    .unwrap();
    let g = gateway_labels(&p);
    let names: Vec<&str> = g["local"].iter().map(|l| l.text(false)).collect();
    assert_eq!(names, ["gw0", "g1"]);
    let t = text(&mut screen(&p, &[]), 120, 40);
    assert!(t.contains(scaas_tui::ui::endpoints::FANOUT), "{t}");
}

/// No full URL anywhere: an endpoint with userinfo, a port, a path and a query holding a token is drawn by its host (an
/// IDN as punycode) and label; `show = "label"` draws the label only; no `Debug` of the App or its models holds any part.
#[test]
fn no_full_url_drawn() {
    let o = "[[chain_profiles.local.rpc]]\nurl = \"https://alice:hunter2@b\u{fc}cher.example:8545/v1/key-abc123?token=sekret42\"\nlabel = \"mine\"\n\
             [[chain_profiles.local.gateways]]\nurl = \"https://k3yinsub.provider.example/x?api=k3y\"\nlabel = \"provider\"\nshow = \"label\"\n";
    let mut p = chain_profiles("failover");
    let added = apply_overlay(o, &mut p).unwrap();
    let mut a = screen(&p, &added);
    let mut all = String::new();
    for (w, h) in [(80, 24), (120, 40)] {
        a.endpoints.top = 0;
        for f in frames(&mut a, w, h) {
            all.push_str(&f);
        }
    }
    for want in ["xn--bcher-kva.example", "mine", "provider", "127.0.0.1"] {
        assert!(all.contains(want), "{want} not drawn:\n{all}");
    }
    let debug = format!("{a:?} {:?} {added:?}", a.endpoints);
    for secret in [
        "alice",
        "hunter2",
        "8545",
        "key-abc123",
        "token",
        "sekret42",
        "b\u{fc}cher",
        "k3yinsub",
        "api=",
        "/v1",
    ] {
        assert!(!all.contains(secret), "{secret} drawn:\n{all}");
        assert!(!debug.contains(secret), "{secret} in a Debug: {debug}");
    }
    assert!(
        all.contains("host not shown: shown by its label only"),
        "{all}"
    );
    // the control: the scan sees a URL part where one is drawn
    let planted = all.clone() + "hunter2";
    assert!(planted.contains("hunter2"));
}

/// Under `strict_majority` the screen states what `n` tolerates (CLI-RPC-0005): `n = 2` detects one liar and tolerates no
/// failure; `n = 3` tolerates one. Failover says one endpoint answers each read.
#[test]
fn strict_majority_tolerance_stated() {
    let two = tolerance(Policy::StrictMajority, 2);
    assert!(
        two.contains("detects one liar")
            && two.contains("tolerates no failure")
            && two.contains("n >= 3"),
        "{two}"
    );
    let three = tolerance(Policy::StrictMajority, 3);
    assert!(
        three.contains("on 2 equal answers") && three.contains("tolerates 1 endpoint(s)"),
        "{three}"
    );
    assert!(tolerance(Policy::StrictMajority, 4).contains("an even n adds nothing"));
    assert!(tolerance(Policy::Failover, 2).starts_with("failover"));
    let mut errs = vec![];
    let mut p2 = chain_profiles("strict_majority");
    let t = text(&mut screen(&p2, &[]), 80, 24);
    assert!(
        t.contains("strict_majority, n = 2") && !t.contains("tolerates 1"),
        "{t}"
    );
    if let Err(e) = golden::check("endpoints-strict-n2-80x24", &t) {
        errs.push(e);
    }
    apply_overlay(
        "[[chain_profiles.local.rpc]]\nurl = \"https://rpc.example\"\nlabel = \"mine\"\n",
        &mut p2,
    )
    .unwrap();
    let t = text(&mut screen(&p2, &[]), 80, 24);
    assert!(t.contains("strict_majority, n = 3"), "{t}");
    if let Err(e) = golden::check("endpoints-strict-n3-80x24", &t) {
        errs.push(e);
    }
    let t = text(&mut screen(&chain_profiles("failover"), &[]), 120, 40);
    if let Err(e) = golden::check("endpoints-failover-120x40", &t) {
        errs.push(e);
    }
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// An endpoint the SDK's error named as failed shows it on its own row, by index and label; another chain's or an
/// unknown index changes nothing. The control: before, every row says no failure was seen.
#[test]
fn endpoint_dropped_shown() {
    let mut a = screen(&chain_profiles("failover"), &[]);
    let before = text(&mut a, 120, 40);
    assert_eq!(
        before.matches("health: no failure seen").count(),
        2,
        "{before}"
    );
    for (chain, i) in [("other", 1), ("local", 7)] {
        a.msg(Msg::Seen {
            chain: Some(chain.into()),
            node: None,
            failed: vec![(i, FailureKind::WrongChain)],
        });
        assert_eq!(text(&mut a, 120, 40), before);
    }
    assert_eq!(
        a.msg(Msg::Seen {
            chain: Some("local".into()),
            node: None,
            failed: vec![(1, FailureKind::WrongChain)],
        }),
        vec![]
    );
    let t = text(&mut a, 120, 40);
    let lines: Vec<&str> = t.lines().collect();
    let row = lines
        .iter()
        .position(|l| l.contains("#1") && ends(l, "b"))
        .unwrap();
    assert!(
        lines[row + 2].contains("health: last failure: another chain: dropped"),
        "{t}"
    );
    assert_eq!(t.matches("health: no failure seen").count(), 1, "{t}");
    assert_eq!(a.screen, Screen::Endpoints);
}

/// The Runner over a real `Sdk` with a chain profile whose one endpoint refuses connections: the read's failure reaches the App
/// as the endpoint's index before the result's code.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn read_failure_names_the_endpoint() {
    let json = profile_json("failover").replace(
        r#"[{"url":"http://127.0.0.1:1","class":"default","label":"a"},{"url":"http://127.0.0.2:1","label":"b"}]"#,
        r#"[{"url":"http://127.0.0.1:1","label":"a"}]"#,
    );
    let sdk = scaas_sdk::Sdk::open(scaas_sdk::SdkConfig {
        chain_profiles: chain_profiles::parse(&json).unwrap(),
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: scaas_sdk::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let r = scaas_tui::runner::Runner::new(sdk, tx);
    r.run(Cmd::WalletBalances {
        id: "0x00112233445566778899aabbccddeeff00112233".into(),
        chain: "local".into(),
    });
    let first = rx.recv().await.unwrap();
    assert_eq!(
        first,
        Msg::Seen {
            chain: Some("local".into()),
            node: None,
            // the first read of a list is its chain identity; a refused connection leaves it unread
            failed: vec![(0, FailureKind::IdentityUnread)],
        }
    );
    assert_eq!(rx.recv().await.unwrap().code(), Some("EndpointAllFailed"));
}

/// The settings screen: the session's values in words, the caps in force beside the build's.
#[test]
fn settings_shown() {
    let c = parse_tui("idle_secs = 120\nkeymap = \"vim\"\nclipboard = true\ndefault_chain_profile = \"local\"\n[caps]\nmax_gas = 1000000\n").unwrap();
    let mut caps = scaas_sdk::Limits::default();
    scaas_tui::config::apply_caps(&c.caps, &scaas_sdk::Limits::default(), &mut caps).unwrap();
    let mut a = App::new(vec![], COLOUR, Keymap::Vim);
    a.settings = Settings::of(&c, COLOUR, &caps);
    a.screen = Screen::Settings;
    let t = text(&mut a, 80, 24);
    for want in [
        "every seed locked after 120 s",
        "key map           vim",
        "clipboard         on",
        "chain profile     local",
        "max_gas         1000000  (lowered from the chain's block gas limit)",
        "max_regular_gas the chain profile's cap of a transaction, where it",
    ] {
        assert!(t.contains(want), "{want}:\n{t}");
    }
    let mut errs = vec![];
    if let Err(e) = golden::check("settings-80x24", &t) {
        errs.push(e);
    }
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

fn seed(id: &str, unlocked: bool) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: "daily".into(),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        warnings: vec![],
        backup: "verified".into(),
        unlocked,
        verified: unlocked,
    }
}

/// CLI-TUI-0014: with the clipboard on, `y` copies the selected account's id (a public value) and nothing else; off, `y`
/// does nothing and the footer does not list it; in a secret field `y` is input and nothing is copied; the reveal copies
/// nothing.
#[test]
fn secret_never_copied() {
    const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";
    let accounts = |clipboard: bool| {
        let mut a = App::new(vec![], COLOUR, Keymap::Basic);
        a.settings.clipboard = clipboard;
        a.msg(Msg::Seeds(Ok(vec![seed("s1", false)])));
        a.screen = Screen::Accounts;
        a.msg(Msg::Accounts {
            seed: "s1".into(),
            chain: None,
            r: Ok(vec![AccountInfo {
                id: "a1".into(),
                seed: "s1".into(),
                name: "daily".into(),
                shape: "ua".into(),
                kind: Some(0x0101),
                account: Some(0),
                index: Some(0),
                network: None,
                id_text: UA.into(),
                verified: true,
                delegated: false,
            }]),
        });
        a.accounts.keep(&a.seeds);
        a
    };
    // on: the row's id
    let mut on = accounts(true);
    assert!(text(&mut on, 80, 24).contains("y copy"));
    let cmds = press(&mut on, KeyCode::Char('y'));
    assert!(
        matches!(&cmds[..], [Cmd::Copy(p)] if p.text() == UA),
        "{cmds:?}"
    );
    // off: nothing, and not in the footer
    let mut off = accounts(false);
    assert!(!text(&mut off, 80, 24).contains("y copy"));
    assert_eq!(press(&mut off, KeyCode::Char('y')), vec![]);
    // a secret field: `y` is input; nothing copied
    let mut f = accounts(true);
    f.screen = Screen::Seeds;
    press(&mut f, KeyCode::Enter);
    assert!(f.dialog.is_some());
    for c in "my passphrase y".chars() {
        assert!(!press(&mut f, KeyCode::Char(c))
            .iter()
            .any(|c| matches!(c, Cmd::Copy(_))));
    }
    // the reveal: nothing copied
    let mut r = accounts(true);
    r.dialog = Some(scaas_tui::vm::seeds::Dialog::Reveal {
        seed: "s1".into(),
        words: scaas_tui::input::secret::Sec(std::sync::Arc::new(
            scaas_sdk::SecretBytes::from_zeroizing(zeroize::Zeroizing::new(b"abandon".to_vec()))
                .unwrap(),
        )),
    });
    assert_eq!(press(&mut r, KeyCode::Char('y')), vec![]);
    // the one builder of a copied value from an account row is its id
    let p = Public::account(&on.accounts.all(&on.seeds)[0].info);
    assert_eq!(p.text(), UA);
}
