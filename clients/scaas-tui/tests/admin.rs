// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The admin forms (plan T10, feature `admin`; spec §5.8, Q-T4 (a); CLI-TUI-0002): the TUI's entry table held to the SDK's
//! `router_ops!` list (read from `clients/scaas-sdk/src/admin.rs` at test time), to `scaas-ua`'s `gov_router` rows and to the
//! CLI's names, both ways; each type class of field read into the SDK's struct as typed; a creation's CREATE3 preview drawn
//! whole, the gate shut until it came. The App is driven headless; the preview is the Runner's over a real `Sdk` with no
//! chain profile (it is pure). Only in a build with `admin`.
#![cfg(feature = "admin")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, ReviewField, Source};
use scaas_sdk::vault::{MemoryStore, SeedInfo};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::runner::Runner;
use scaas_tui::ui::Look;
use scaas_tui::vm::accounts::Chain;
use scaas_tui::vm::admin::{self, ENTRIES};
use scaas_tui::vm::ops::{self, Op};
use scaas_tui::vm::review::Shown;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::send::{set, Req};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
const CHAIN: &str = "local-evm";
const UA: &str = "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234";

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A row: (struct, entry point, row, [(field, class)]).
type Row = (String, String, String, Vec<(String, String)>);

/// The SDK's `router_ops!` rows as written.
fn sdk_rows() -> Vec<Row> {
    let s = std::fs::read_to_string(root().join("clients/scaas-sdk/src/admin.rs")).unwrap();
    let start = s.find("router_ops! {").unwrap() + "router_ops! {".len();
    let body = &s[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    body.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (head, rest) = l.trim().split_once(" { ").unwrap();
            let h: Vec<&str> = head.split(", ").collect();
            let fields = rest
                .trim_end_matches(" }")
                .split(", ")
                .filter(|x| !x.is_empty())
                .map(|x| {
                    let (name, k) = x.split_once(": ").unwrap();
                    let class = k.split(" => ").next().unwrap();
                    (name.to_string(), class.to_string())
                })
                .collect();
            (
                h[0].to_string(),
                h[1].to_string(),
                h[2].trim_matches('"').to_string(),
                fields,
            )
        })
        .collect()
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

/// Plan T10, Q-T4 (a): every entry of the SDK's `admin` module has its form and every form is an SDK entry: the table equals
/// the SDK's `router_ops!` list (struct, entry point, row, each field and its class, in order), the rows are `scaas-ua`'s
/// `gov_router` rows, each CLI name is the CLI's for that entry point, and each entry's form holds a field per struct field.
#[test]
fn every_admin_entry_has_a_form() {
    let sdk = sdk_rows();
    assert!(sdk.len() > 50, "the SDK's list read: {}", sdk.len());
    let mine: Vec<Row> = ENTRIES
        .iter()
        .map(|e| {
            (
                e.strukt.to_string(),
                e.call.to_string(),
                e.name.to_string(),
                e.fields
                    .iter()
                    .map(|(f, k)| (f.to_string(), k.to_string()))
                    .collect(),
            )
        })
        .collect();
    for r in &sdk {
        assert!(mine.contains(r), "the SDK's {r:?} has no form");
    }
    for r in &mine {
        assert!(sdk.contains(r), "the form {r:?} is no SDK entry");
    }
    // the rows are the router's
    let rows: Vec<&'static str> = scaas_ua::wallet::entries::entry_rows()
        .into_iter()
        .filter(|r| r.kinds.contains(&"gov_router"))
        .map(|r| r.name)
        .collect();
    let names = admin::offered_names();
    // the rows the SDK's list does not hold: no entry point yet, or the pool's own path (`review_complete_both_ways` says why)
    let no_call = [
        "UAEnrolAuditorUA",
        "UASetRoleHolderLevel",
        "UAZetherPoolExclude",
        "UAPqzPoolExclude",
    ];
    for r in &rows {
        assert!(
            names.contains(r) != no_call.contains(r),
            "the router row {r} has no form, or one and no SDK call"
        );
    }
    for n in &names {
        assert!(rows.contains(n), "{n} is no router row");
    }
    // the CLI's names
    let calls = std::fs::read_to_string(root().join("clients/scaas-cli/src/calls.rs")).unwrap();
    for e in ENTRIES {
        assert!(
            calls.contains(&format!("\"{}\" \"Admin::{}\"", e.cli, e.call)),
            "{} is not the CLI's name of {}",
            e.cli,
            e.call
        );
    }
    // a form per entry, a field per struct field
    let row = ua_row();
    for (i, e) in ENTRIES.iter().enumerate() {
        let f = ops::form(Op::AdminEntry(i), &row, CHAIN, std::slice::from_ref(&row))
            .unwrap_or_else(|| panic!("{} has no form", e.name));
        for (name, _) in e.fields {
            assert!(
                f.fields.iter().any(|x| x.name == admin::label(name)),
                "{}: no field {name}",
                e.name
            );
        }
    }
    // the admin list is offered to a signing row of this build
    assert!(ops::offered(&row).contains(&Op::Admin));
}

/// A typed value per class.
fn typed(name: &str, class: &str) -> Value {
    match class {
        "b" => json!(true),
        "v" => json!([format!("0x{name}1"), format!("0x{name}2")]),
        "n" => json!(format!("{}", name.len() + 7)),
        "j" | "xj" => json!(format!("{{\"{name}\":1}}")),
        _ => json!(format!("0x{:0>64}", name.len())),
    }
}

fn form_text(v: &Value) -> String {
    match v {
        Value::Bool(true) => "yes".into(),
        Value::Bool(false) => "no".into(),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
            .join(","),
        Value::String(s) => s.clone(),
        x => x.to_string(),
    }
}

/// The App on the accounts screen with one UA row, the admin entry `name`'s form filled with a typed value per field: the
/// request it emitted.
fn request_of(name: &str) -> (usize, Value) {
    request_with(name, &[])
}

/// [`request_of`] with the fields `over` typed instead of their class's value.
fn request_with(name: &str, over: &[(&str, &str)]) -> (usize, Value) {
    let i = ENTRIES.iter().position(|e| e.name == name).unwrap();
    let e = ENTRIES[i];
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.accounts.chains = vec![Chain {
        key: CHAIN.into(),
        index: false,
    }];
    app.accounts.chain = Some(CHAIN.into());
    app.msg(Msg::Seeds(Ok(vec![seed()])));
    app.msg(Msg::Accounts {
        seed: "s1".into(),
        chain: None,
        r: Ok(vec![ua_row()]),
    });
    app.dialog = Some(Dialog::Ops {
        seed: "s1".into(),
        account: "a1".into(),
        chain: CHAIN.into(),
        ops: vec![Op::Admin],
        sel: 0,
    });
    let t = Instant::now();
    let key = |c| Event::Key(KeyEvent::new(c, KeyModifiers::NONE));
    // the admin entry opens the router's list; the entry chosen
    app.input(&[key(KeyCode::Enter)], t);
    let Some(Dialog::Ops { ops, sel, .. }) = &mut app.dialog else {
        panic!("no admin list")
    };
    assert_eq!(ops.len(), ENTRIES.len());
    *sel = i;
    app.input(&[key(KeyCode::Enter)], t + Duration::from_millis(10));
    let Some(Dialog::Form(f)) = &mut app.dialog else {
        panic!("no form")
    };
    for (n, class) in e.fields {
        set(f, admin::label(n), &form_text(&typed(n, class)));
    }
    for (n, v) in over {
        set(f, n, v);
    }
    for (n, v) in [
        ("lane", "3"),
        ("valid until", "1800000300"),
        ("fee mode", "0"),
        ("fee", "0"),
    ] {
        set(f, n, v);
    }
    f.focus = f.fields.len() - 1;
    let out = app.input(&[key(KeyCode::Enter)], t + Duration::from_millis(20));
    let reqs: Vec<&Req> = out
        .iter()
        .filter_map(|c| match c {
            Cmd::Prepare { req, .. } => Some(req.as_ref()),
            _ => None,
        })
        .collect();
    let [Req::Admin { entry, value }] = reqs.as_slice() else {
        panic!("{name}: {out:?}")
    };
    assert_eq!(*entry, i);
    (i, value.clone())
}

/// One entry of class `class`'s review completeness: the request is the SDK's struct (its `Deserialize` reads it), every typed
/// value is its field's, as typed (a bool, a list, a struct's text), and every field of the struct is a typed one or the
/// request's own (signer, chain, lane, chain word, envelope); a control: a missing field is refused by the struct.
fn complete<T: serde::de::DeserializeOwned + serde::Serialize>(name: &str, class: &str) {
    let (i, v) = request_of(name);
    let e = ENTRIES[i];
    assert!(
        e.fields.iter().any(|(_, k)| *k == class),
        "{name} has no {class} field"
    );
    let s: T = serde_json::from_value(v.clone()).unwrap();
    let back = serde_json::to_value(&s).unwrap();
    for (n, k) in e.fields {
        assert_eq!(back[*n], typed(n, k), "{name}.{n}");
    }
    let own = ["signer", "chain", "batch", "chain_uid", "envelope"];
    for k in back.as_object().unwrap().keys() {
        assert!(
            own.contains(&k.as_str()) || e.fields.iter().any(|(n, _)| n == k),
            "{name}: {k} not typed"
        );
    }
    assert_eq!(back["batch"], json!("3"));
    assert_eq!(back["envelope"]["fee"], json!("0"));
    // control: the struct refuses a request missing a field
    let mut short = v.clone();
    short
        .as_object_mut()
        .unwrap()
        .remove(e.fields[0].0)
        .unwrap();
    assert!(!admin::reads(i, &short), "{name}: a missing field read");
}

#[test]
fn review_complete_admin_scalar_and_uint() {
    complete::<scaas_sdk::admin::UaGrantRole>("UAGrantRole", "s");
    complete::<scaas_sdk::admin::UaGrantRole>("UAGrantRole", "n");
}

#[test]
fn review_complete_admin_bool() {
    complete::<scaas_sdk::admin::UaSetMarket>("UASetMarket", "b");
}

#[test]
fn review_complete_admin_list() {
    complete::<scaas_sdk::admin::UaSetAllowed>("UASetAllowed", "v");
}

#[test]
fn review_complete_admin_struct_text() {
    complete::<scaas_sdk::admin::UaSetGrant>("UASetGrant", "j");
}

#[test]
fn review_complete_admin_unsigned() {
    complete::<scaas_sdk::admin::UaSetAuditorKey>("UASetAuditorKey", "x");
}

#[test]
fn review_complete_admin_unsigned_struct() {
    complete::<scaas_sdk::admin::UaCreateToken>("UACreateToken", "xj");
}

/// Plan B3 (CLI-TUI-0032 (9)): a creation's whole config fits its field. A real `TokenConfig` as named-field JSON (the vector
/// `smartcontracts/vectors/factory/create_config.json`'s token row, 1.5 KB) reaches the SDK's struct as typed, never cut at a
/// scalar field's bound; a struct field holds at most 16 KiB, as a payer key's does.
#[test]
fn creation_takes_a_whole_config() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("smartcontracts/vectors/factory/create_config.json"))
            .unwrap(),
    )
    .unwrap();
    let config = v["token"]["config"].to_string();
    assert!(
        config.len() > 1024,
        "the control: a config above a scalar field's bound"
    );
    let (_, req) = request_with("UACreateToken", &[("config", &config)]);
    assert_eq!(req["config"], json!(config), "the config cut");
}

/// An optional field: typed, it reaches the SDK's struct as typed; left empty, it is not given (null), never a value of the
/// TUI's.
#[test]
fn review_complete_admin_optional() {
    complete::<scaas_sdk::admin::UaRecordOrder>("UARecordOrder", "o");
    complete::<scaas_sdk::admin::UaCreateToken>("UACreateToken", "po");
    for (name, field) in [
        ("UARecordOrder", "document_hash"),
        ("UACreateToken", "pool"),
    ] {
        let (i, v) = request_with(name, &[(admin::label(field), "")]);
        assert_eq!(v[field], Value::Null, "{name}.{field}");
        assert!(admin::reads(i, &v), "{name} without its {field}");
    }
}

/// Every class of the SDK's list has its test above.
#[test]
fn every_class_tested() {
    let mut classes: Vec<&str> = ENTRIES
        .iter()
        .flat_map(|e| e.fields.iter().map(|(_, k)| *k))
        .collect();
    classes.sort_unstable();
    classes.dedup();
    assert_eq!(classes, ["b", "j", "n", "o", "po", "s", "v", "x", "xj"]);
}

fn seed() -> SeedInfo {
    SeedInfo {
        id: "s1".into(),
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

/// Spec §5.8: a creation's review draws its CREATE3 preview (the salt word, the proxy, the instance) whole, as the SDK
/// computes it from the creation's factory (`target`), creator (the signed `from`), class, kind and salt (the factory's KAT
/// row); the gate stays shut until the preview came. Control: with the preview, the same review's gate opens.
#[tokio::test(flavor = "multi_thread")]
async fn create3_preview_drawn_whole() {
    let kat: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("smartcontracts/vectors/factory/create3_kat.json"))
            .unwrap(),
    )
    .unwrap();
    let r = kat["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["contractClass"] == 1 && r["kind"] != 0)
        .unwrap()
        .clone();
    let s = |v: &Value| v.as_str().unwrap().to_string();
    let i = ENTRIES
        .iter()
        .position(|e| e.name == "UACreateToken")
        .unwrap();
    let row = ua_row();
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.accounts.chains = vec![Chain {
        key: CHAIN.into(),
        index: false,
    }];
    app.accounts.chain = Some(CHAIN.into());
    app.msg(Msg::Seeds(Ok(vec![seed()])));
    let form = ops::form(Op::AdminEntry(i), &row, CHAIN, std::slice::from_ref(&row)).unwrap();
    let f = |name: &str, v: String| ReviewField {
        name: name.into(),
        value: v.clone(),
        display: v,
        source: Source::Signed,
    };
    let shown = Shown {
        id: "0xcreate".into(),
        chain: CHAIN.into(),
        entry: "mtxCreateToken".into(),
        fields: vec![
            f("from", s(&r["creatorId"])),
            f("target", s(&kat["factory"])),
            f("kind", r["kind"].to_string()),
            f("version", "1".into()),
            f("salt", s(&r["salt"])),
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
    let out = app.open_review("s1", shown, scaas_sdk::op::SubmitPath::Gateway, Some(form));
    let create3 = out
        .iter()
        .find(|c| matches!(c, Cmd::AdminCreate3 { .. }))
        .unwrap()
        .clone();
    let Cmd::AdminCreate3 {
        factory,
        creator,
        class,
        kind,
        salt,
        ..
    } = &create3
    else {
        unreachable!()
    };
    assert_eq!(
        (
            factory.as_str(),
            creator.as_str(),
            *class,
            u64::from(*kind),
            salt.as_str()
        ),
        (
            s(&kat["factory"]).as_str(),
            s(&r["creatorId"]).as_str(),
            1,
            r["kind"].as_u64().unwrap(),
            s(&r["salt"]).as_str()
        )
    );
    // the quote came, the preview not yet: every line read, the gate shut
    let q = scaas_sdk::op::SubmitQuote {
        path: scaas_sdk::op::SubmitPath::Gateway,
        payer: None,
        gas_limit: 1,
        regular_gas: 1,
        gas: None,
        gas_from: None,
        max_fee_per_gas: "1".into(),
        max_priority_fee_per_gas: "1".into(),
        max_cost: "1".into(),
        fee_to_relayer: "0".into(),
        gateways: vec![0],
        tx_nonce: 0,
        tx_type: 2,
    };
    app.msg(Msg::Quoted {
        id: "0xcreate".into(),
        serial: app.review().unwrap().serial,
        r: Ok(q),
    });
    let mut doc = BTreeMap::new();
    let mut ms = 0u64;
    let t0 = Instant::now();
    let mut read = |app: &mut App, doc: &mut BTreeMap<usize, String>| {
        // from the document's top, page by page to its prompt
        for _ in 0..40 {
            ms += 10;
            let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
            let mut d = None;
            term.draw(|fr| d = Some(app.render(fr))).unwrap();
            let d = d.unwrap();
            let top = d.lines.start == 0;
            app.frame_done(d, t0 + Duration::from_millis(ms));
            if top {
                break;
            }
            app.input(
                &[Event::Key(KeyEvent::new(
                    KeyCode::PageUp,
                    KeyModifiers::NONE,
                ))],
                t0 + Duration::from_millis(ms + 1),
            );
        }
        for _ in 0..40 {
            ms += 600;
            let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
            let mut d = None;
            term.draw(|fr| d = Some(app.render(fr))).unwrap();
            let d = d.unwrap();
            let buf = term.backend().buffer().clone();
            for (k, l) in d.lines.clone().enumerate() {
                doc.insert(l, squash(&row_text(&buf, 2 + k as u16)));
            }
            let end = d.prompt;
            app.frame_done(d, t0 + Duration::from_millis(ms));
            if end {
                break;
            }
            app.input(
                &[Event::Key(KeyEvent::new(
                    KeyCode::PageDown,
                    KeyModifiers::NONE,
                ))],
                t0 + Duration::from_millis(ms + 1),
            );
        }
        ms += 600;
        app.input(
            &[Event::Key(KeyEvent::new(
                KeyCode::Char('y'),
                KeyModifiers::CONTROL,
            ))],
            t0 + Duration::from_millis(ms),
        )
    };
    let c = read(&mut app, &mut doc);
    assert!(c.is_empty(), "the gate is shut without the preview: {c:?}");
    assert!(doc.values().any(|l| l == "reading"), "{doc:?}");
    // the preview, the SDK's (pure: an Sdk with no chain profile)
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    Runner::new(sdk, tx).run(create3);
    let m = rx.recv().await.unwrap();
    let Msg::Create3 { r: Ok(p), .. } = &m else {
        panic!("{m:?}")
    };
    assert_eq!(p[0], s(&r["s"]));
    assert_eq!(p[2], s(&r["instance"]).to_ascii_lowercase());
    app.msg(m.clone());
    let mut doc = BTreeMap::new();
    let c = read(&mut app, &mut doc);
    let lines: Vec<&String> = doc.values().collect();
    for (key, v) in [
        ("saltwords", s(&r["s"])),
        ("proxy", s(&r["proxy"]).to_ascii_lowercase()),
        ("instance", s(&r["instance"]).to_ascii_lowercase()),
    ] {
        assert!(
            lines.iter().any(|l| **l == format!("{key}{v}")),
            "{key} {v} not drawn whole: {lines:?}"
        );
    }
    // control: with the preview the gate opens
    assert!(
        matches!(c.as_slice(), [Cmd::OpSubmit { id, .. }] if id == "0xcreate"),
        "{c:?}"
    );
}
