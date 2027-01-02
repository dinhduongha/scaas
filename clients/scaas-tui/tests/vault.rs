// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault screens (plan T14 part A; spec §5.10; CLI-PQV-0004, CLI-PQV-0005, CLI-PQV-0006, CLI-PQV-0008, CLI-PQV-0011, CLI-TUI-0005,
//! CLI-TUI-0014, CLI-TUI-0016): the view models and render functions over `pqvault-core`'s types with fixed data, and the App and
//! Runner over a real `Sdk` (a memory store, the repository seed) and `pqvault-core` through a seam that plays the chain: the
//! catalogue, the registry's KEM keys of the repository seed's vault UAs (as `pqvault-core`'s tests/devices.rs), every
//! signature accepted, and the instance's item records kept as its calls write them (no transaction: `call` stands for the
//! landed write). The vault states are built from `pqvault-core`'s own `create_vault` records (the listing, `recover`, is
//! `pqvault-core`'s and tested there: the App gets its rows as a `Msg`). Only in a build with `pqvault`.
#![cfg(feature = "pqvault")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use pqvault_core::records::{
    hex, item_id, vault_id, Addr, Bytes, MemberKey, Num, Signed, UaSig, VaultCreate, Wrap, B32,
};
use pqvault_core::{
    content, EpochState, Instance, Item as PvItem, ItemVersion, Mode, Net, Passphrase, PqVault,
    VaultInfo, VaultState,
};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::app_core::{
    AppCall, AppCore, AppKey, AppPath, AppQuote, AppSigned, AppWrap, SecretBytes,
};
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath, SubmitQuote};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::NativeQuote;
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig, SdkError};
use scaas_tui::app::{App, Cmd, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::secret::PLACEHOLDER;
use scaas_tui::input::Action;
use scaas_tui::runner::Runner;
use scaas_tui::ui::Look;
use scaas_tui::vault::Vaults;
use scaas_tui::vm::accounts::{Chain, View};
use scaas_tui::vm::ops::Op;
use scaas_tui::vm::seeds::Dialog;
use scaas_tui::vm::vault::{
    offers, At, Item, Offer, Row, VaultChain, VaultOp, BYTES_STAY, FROM_CATALOGUE, FROM_CONFIG,
    HAD_LEFT, LEFT_OUT, NEW_PASSPHRASE, REMOVE_NEXT, REVEAL, UNAUDITED,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LOOK: Look = Look {
    colour: false,
    ascii: false,
};
/// high-entropy canaries: an item's secret values, the vault passphrase
const PASSWORD: &str = "cnry-pw-7Qx2Lm9Vt4Rk";
const TOTP: &str = "CNRYTOTPJBSWY3DPEHPK3PXP";
const SSH: &str = "cnry-ssh-AAAAC3NzaC1lZDI1";
const CARD: &str = "4111999988887777";
const PASS: &str = "cnry-vault-pass-Zt81QmW4";
const CHAIN: &str = "anvil";
const FACTORY: &str = "0xfac0000000000000000000000000000000000001";
const INSTANCE: [u8; 20] = [0xaa; 20];
const UID: B32 = B32([1; 32]);
const PAYER: &str = "0x00000000000000000000000000000000000000a1";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const TWELVE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A runtime with 8 MiB worker stacks, as the binary's (src/lib.rs, plan T11): the Runner's futures overflow the default
/// 2 MiB at opt-level 0.
fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

// ------------------------------------------------------------------ fixed data

fn at() -> Instance {
    Instance {
        chain: CHAIN.into(),
        chain_id: 31337,
        contract: Addr(INSTANCE),
    }
}

fn synthetic(pending: bool) -> VaultState {
    let creator = B32([0x11; 32]);
    let me = B32([0x22; 32]);
    VaultState {
        at: at(),
        chain_uid: UID,
        vault_id: B32([0x33; 32]),
        create: VaultCreate {
            creator,
            nonce: Num(1),
            mode: Num(0),
            home_chain: UID,
            home_vault_contract: Addr(INSTANCE),
            admins: vec![creator],
            members: vec![key(creator, 0), key(me, 3)],
            wrap_hashes: vec![],
            pass_kdf: Num(0),
            pass_salt: B32::default(),
            sealed_info: Bytes(vec![]),
            group_mode: Num(0),
        },
        epochs: vec![],
        me,
        verified: true,
        pending,
    }
}

fn key(ua: B32, k: u64) -> MemberKey {
    MemberKey {
        ua,
        key_id: Num(k),
        via: B32::default(),
    }
}

/// The item of a test's JSON (its canonical bytes read by `pqvault-core`'s item layer, as a decrypted version is).
fn as_item(v: &Value) -> PvItem {
    PvItem::from_canonical(content::canonical(v).unwrap().as_bytes()).unwrap()
}

fn version(n: u8, v: Value) -> ItemVersion {
    ItemVersion {
        item_id: B32([n; 32]),
        version: 1,
        version_count: 1,
        epoch_id: B32([9; 32]),
        author: B32([0x22; 32]),
        value: Ok(as_item(&v)),
    }
}

fn items() -> Vec<Item> {
    [
        json!({"type": "login", "title": "mail", "username": "ann", "password": PASSWORD}),
        json!({"type": "totp", "title": "otp", "secret": TOTP, "digits": 6}),
        json!({"type": "sshKey", "title": "host", "privateKey": SSH, "publicKey": "ssh-ed25519 pub"}),
        json!({"type": "card", "title": "visa", "number": CARD}),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, v)| Item::of(&version(i as u8 + 1, v)))
    .collect()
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

fn draw(f: impl FnOnce(&mut ratatui::Frame)) -> String {
    let mut t = Terminal::new(TestBackend::new(80, 40)).unwrap();
    t.draw(f).unwrap();
    text(t.backend().buffer())
}

fn list_of(rows: &[Row], at: Option<&At>) -> String {
    draw(|f| {
        scaas_tui::ui::vault::list(f, f.area(), rows, Some(0), at, LOOK);
    })
}

fn item_of(it: &Item) -> String {
    draw(|f| {
        scaas_tui::ui::vault::item(f, f.area(), it, None, None, LOOK);
    })
}

fn first_secret(it: &Item) -> usize {
    it.fields.iter().position(|f| f.secret()).unwrap()
}

fn ua_key(seed: &str) -> KeyRef {
    KeyRef::Ua {
        seed: seed.into(),
        kind: pqvault_core::FNDSA512,
        account: 0,
        index: 0,
    }
}

// ------------------------------------------------------------------ the view models and screens

/// CLI-PQV-0011: a vault the user did not create and has not accepted is drawn with its creator, admins and members (each
/// member's key id) and offers accept and decline only: never an unlock (so never its items). The control: the same vault
/// accepted offers the unlock and no accept.
#[test]
fn pending_vault_shown_only() {
    let r = Row::of(&synthetic(true));
    assert_eq!(offers(&r), &[Offer::Accept, Offer::Decline]);
    let s = list_of(std::slice::from_ref(&r), None);
    assert!(s.contains("pending vault"), "{s}");
    for who in [hex(&[0x11; 32]), hex(&[0x22; 32])] {
        assert!(
            s.replace(['\n', ' '], "").contains(&who),
            "{who} drawn whole"
        );
    }
    assert!(s.contains("creator") && s.contains("admin") && s.contains("member"));
    assert!(s.contains("key id 3"));
    assert!(
        s.contains("offers    accept, decline") && !s.contains("unlock"),
        "{s}"
    );
    let ok = Row::of(&synthetic(false));
    assert_eq!(offers(&ok), &[Offer::Unlock], "the control");
    let s = list_of(&[ok], None);
    assert!(
        !s.contains("pending") && s.contains("offers    unlock"),
        "{s}"
    );
    // the view: a pending row offers no Enter (no unlock) and its operations are accept and decline only
    let mut v = scaas_tui::vm::vault::Vault::new("a1", "s1", ua_key("s1"), CHAIN);
    v.rows = Some(Ok(vec![Row::of(&synthetic(true))]));
    assert!(!v.actions().contains(&Action::Open), "{:?}", v.actions());
    assert_eq!(
        v.ops(),
        vec![Op::Vault(VaultOp::Accept), Op::Vault(VaultOp::Decline)]
    );
    v.rows = Some(Ok(vec![Row::of(&synthetic(false))]));
    assert!(v.actions().contains(&Action::Open), "the control");
    assert!(v.ops().is_empty());
}

/// CLI-PQV-0008: the label first on the list, an item and an empty list; the instance and where it came from on each
/// (owner 2026-11-27): the catalogue, or `tui.toml` said as such.
#[test]
fn unaudited_label() {
    let first = |s: &str| s.lines().next().unwrap_or_default().trim_end().to_string();
    assert_eq!(
        first(&list_of(&[Row::of(&synthetic(false))], None)),
        UNAUDITED
    );
    assert_eq!(first(&list_of(&[], None)), UNAUDITED);
    for it in items() {
        assert_eq!(first(&item_of(&it)), UNAUDITED);
    }
    assert!(UNAUDITED.contains("UNAUDITED"));
    for (from_config, word) in [(false, FROM_CATALOGUE), (true, FROM_CONFIG)] {
        let a = At {
            chain: CHAIN.into(),
            chain_id: 31337,
            contract: hex(&INSTANCE),
            from_config,
        };
        let s = list_of(&[], Some(&a));
        assert_eq!(first(&s), UNAUDITED);
        assert!(s.contains(word) && s.contains(&hex(&INSTANCE)), "{s}");
    }
    assert!(FROM_CONFIG.contains("tui.toml") && FROM_CONFIG.contains("not the factory catalogue"));
}

/// CLI-PQV-0004: a login's `password`, a `totp`'s `secret`, an `sshKey`'s `privateKey`, a card's number: drawn as the fixed
/// placeholder until revealed; the public fields drawn as they are. `Debug` of an item names none of them. The control: the
/// revealed field's canary is on the frame (the check can see it).
#[test]
fn item_secret_fields_hidden() {
    let canaries = [PASSWORD, TOTP, SSH, CARD];
    for (it, canary) in items().iter_mut().zip(canaries) {
        let s = item_of(it);
        assert!(!s.contains(canary), "hidden before its reveal");
        assert!(s.contains(PLACEHOLDER), "{s}");
        assert!(!format!("{it:?}").contains(canary));
        let i = first_secret(it);
        assert!(it.reveal(i));
        assert!(item_of(it).contains(canary), "the control: revealed");
    }
    let s = item_of(&items()[0]);
    assert!(s.contains("ann"), "a login's username is public");
    let s = item_of(&items()[2]);
    assert!(s.contains("ssh-ed25519 pub"), "a public key is public");
}

/// CLI-PQV-0016 (review D-10): each field drawn by the kind `pqvault-core` gives it, with no secret table in the TUI: a
/// `Secret` (here the custom field that declares itself secret) as the placeholder until its reveal; a `Plain` one (a custom
/// field that does not, a note's body) as it is; an `Opaque` one (a field this client does not know) as the opaque mark,
/// never decoded, never revealed. The controls: the secret custom field's canary appears on its reveal, the plain ones at
/// once.
#[test]
fn field_kinds_drawn() {
    let mut it = Item::of(&version(
        1,
        json!({"type": "login", "title": "t", "username": "ann", "zzzUnknown": "cnry-opaque-4Rt",
            "fields": [{"name": "pin", "secret": true, "value": "cnry-cust-9Wq"},
                       {"name": "site", "secret": false, "value": "plain-site"}]}),
    ));
    let at = |name: &str, it: &Item| {
        it.fields
            .iter()
            .position(|f| f.name.text(false) == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let (pin, site, opq) = (
        at("fields.pin", &it),
        at("fields.site", &it),
        at("zzzUnknown", &it),
    );
    assert!(it.fields[pin].secret() && !it.fields[site].secret());
    assert!(it.fields[opq].opaque());
    let s = item_of(&it);
    assert!(s.contains("plain-site") && s.contains("ann"), "plain: {s}");
    assert!(
        !s.contains("cnry-cust") && !s.contains("cnry-opaque"),
        "{s}"
    );
    assert!(s.contains("(opaque: not supported by this client"), "{s}");
    assert!(!it.reveal(opq), "an opaque field has no reveal");
    assert!(it.reveal(pin));
    let s = item_of(&it);
    assert!(s.contains("cnry-cust-9Wq"), "the control: revealed");
    assert!(!s.contains("cnry-opaque"), "never decoded");
    assert!(!format!("{it:?}").contains("cnry"));
}

/// CLI-PQV-0004, CLI-TUI-0016: the reveal key shows that one field; a public field is never "revealed"; the clock starts at the
/// first tick and hides it at 30 s (and `tick` says so, for the overwrite); `hide` (a lock, a screen change, leaving) does
/// the same. The App half is `reveal_hidden_by_the_app`.
#[test]
fn reveal_one_field_30s() {
    let mut it = Item::of(&version(
        1,
        json!({"type": "login", "title": "t", "password": PASSWORD, "totp": TOTP, "username": "ann"}),
    ));
    let idx = |name: &str, it: &Item| {
        it.fields
            .iter()
            .position(|f| f.name.text(false) == name)
            .unwrap()
    };
    let (pw, otp, user) = (idx("password", &it), idx("totp", &it), idx("username", &it));
    assert!(!it.reveal(user), "a public field has no reveal");
    let t0 = Duration::from_secs(100);
    assert!(it.reveal(pw));
    assert!(!it.tick(t0), "the clock starts");
    let s = item_of(&it);
    assert!(s.contains(PASSWORD) && !s.contains(TOTP), "that field only");
    assert!(!it.tick(t0 + REVEAL - Duration::from_millis(1)));
    assert!(item_of(&it).contains(PASSWORD));
    assert!(it.tick(t0 + REVEAL), "hidden at 30 s");
    assert!(!item_of(&it).contains(PASSWORD));
    assert!(!it.tick(t0 + REVEAL * 2), "once");
    assert!(it.reveal(otp));
    assert!(it.hide(), "a lock, a screen change, leaving");
    assert!(!item_of(&it).contains(TOTP));
    assert!(!it.hide());
}

/// The view drawn at 80 x 24 as the App draws it (from its top, following the selection), the top kept as `frame_done` does.
fn view_frame(v: &mut scaas_tui::vm::vault::Vault) -> String {
    let mut t = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let mut r = 0..0;
    t.draw(|f| r = scaas_tui::ui::vault::draw(f, f.area(), v, LOOK).0)
        .unwrap();
    v.top = r.start;
    text(t.backend().buffer())
}

fn nth_vault(n: u8) -> Row {
    let mut s = synthetic(false);
    s.vault_id = B32([n; 32]);
    Row::of(&s)
}

/// The vault list longer than the view: the selected row (the last) is on the frame; a page key moves the view and keeps the
/// selection; the listing read again in another order keeps the selection on the same vault (by id); the next move brings it
/// back on the frame.
#[test]
fn vault_list_scrolls() {
    let mut v = scaas_tui::vm::vault::Vault::new("a1", "s1", ua_key("s1"), CHAIN);
    let rows: Vec<Row> = (1..=12).map(nth_vault).collect();
    v.set_rows(Ok(rows.clone()));
    v.step(100);
    let last = hex(&[12; 32]);
    let flat = |s: &str| s.replace(['\n', ' ', '│'], "");
    assert!(
        flat(&view_frame(&mut v)).contains(&last),
        "the selection on the frame"
    );
    v.page(-1000);
    assert!(!flat(&view_frame(&mut v)).contains(&last), "the view moved");
    assert_eq!(
        v.row().map(|r| r.vault),
        Some(B32([12; 32])),
        "the selection kept"
    );
    let mut again = rows;
    again.reverse();
    v.set_rows(Ok(again));
    assert_eq!(v.sel, 0, "the same vault, now first");
    assert_eq!(v.row().map(|r| r.vault), Some(B32([12; 32])));
    v.step(11);
    v.step(-11);
    assert!(flat(&view_frame(&mut v)).contains(&last));
}

/// An unlocked vault's items longer than the view: the selected item (the last) on the frame; a page key moves the view and
/// keeps it; the items opened again in another order keep the selection on the same item (by id).
#[test]
fn vault_items_scroll() {
    let mut v = scaas_tui::vm::vault::Vault::new("a1", "s1", ua_key("s1"), CHAIN);
    v.set_rows(Ok(vec![nth_vault(1)]));
    let items: Vec<Item> = (1..=30u8)
        .map(|n| {
            Item::of(&version(
                n,
                json!({"type": "note", "title": format!("item-{n:02}")}),
            ))
        })
        .collect();
    v.set_items(B32([1; 32]), items.clone());
    v.step(100);
    assert!(
        view_frame(&mut v).contains("item-30"),
        "the selection on the frame"
    );
    v.page(-1000);
    let s = view_frame(&mut v);
    assert!(
        !s.contains("item-30") && s.contains("item-01"),
        "the view moved: {s}"
    );
    let mut again = items;
    again.reverse();
    v.set_items(B32([1; 32]), again);
    let o = v.open.as_ref().unwrap();
    assert_eq!(o.items[o.sel].item, B32([30; 32]), "the same item, by id");
    v.step(0);
    assert!(view_frame(&mut v).contains("item-30"));
}

/// A VT parser's OSC and DCS dispatches over a byte stream (the frame as a terminal gets it).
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

/// CLI-TUI-0005: a title and a note holding U+202E, an OSC 52 sequence and `https://` are drawn escaped: no control byte on
/// the frame, no `://`; the frame's bytes as a terminal gets them hold no OSC (a VT parser over a crossterm backend's
/// output). The control: the same text raw holds one.
#[test]
fn item_text_is_inert() {
    let bad = "a\u{202e}b\u{1b}]52;c;Zm9v\u{7}https://x.example";
    let it = Item::of(&version(
        1,
        json!({"type": "note", "title": bad, "mediaType": "text/plain", "body": bad}),
    ));
    let s = item_of(&it);
    assert!(
        !s.contains('\u{202e}') && !s.contains('\u{1b}') && !s.contains('\u{7}'),
        "{s}"
    );
    assert!(!s.contains("://"), "{s}");
    assert!(
        s.contains("202E") || s.contains("202e"),
        "the escape is drawn: {s}"
    );
    let osc = |bytes: &[u8]| {
        let mut p = vte::Parser::new();
        let mut scan = Scan::default();
        p.advance(&mut scan, bytes);
        scan.osc
    };
    let mut out: Vec<u8> = vec![];
    {
        let backend = ratatui::backend::CrosstermBackend::new(&mut out);
        let mut t = Terminal::with_options(
            backend,
            ratatui::TerminalOptions {
                viewport: ratatui::Viewport::Fixed(ratatui::layout::Rect::new(0, 0, 80, 30)),
            },
        )
        .unwrap();
        t.draw(|f| {
            scaas_tui::ui::vault::item(f, f.area(), &it, None, None, LOOK);
        })
        .unwrap();
    }
    assert_eq!(osc(&out), 0, "no OSC in the frame's bytes");
    assert_eq!(
        osc(bad.as_bytes()),
        1,
        "the control: the raw text holds one"
    );
}

/// An item of a type `pqvault-core` does not write: drawn as unsupported with its type and title, no field drawn, nothing
/// offered on it; an unreadable version said so.
#[test]
fn unsupported_type_shown() {
    let it = Item::of(&version(
        1,
        json!({"type": "wifi", "title": "home", "psk": "cnry-psk-91"}),
    ));
    assert!(it.kind.is_none() && it.fields.is_empty());
    let s = item_of(&it);
    assert!(
        s.contains("unsupported item type") && s.contains("wifi") && !s.contains("cnry-psk-91"),
        "{s}"
    );
    let mut v = scaas_tui::vm::vault::Vault::new("a1", "s1", ua_key("s1"), CHAIN);
    v.rows = Some(Ok(vec![Row::of(&synthetic(false))]));
    v.open = Some(scaas_tui::vm::vault::Open {
        vault: B32([0x33; 32]),
        items: vec![it],
        sel: 0,
        item: Some(0),
        field: 0,
    });
    assert!(v.ops().is_empty(), "never acted on: {:?}", v.ops());
    assert!(!v.actions().contains(&Action::Reveal));
    let mut bad = version(2, json!({"type": "note", "title": "x"}));
    bad.value = Err(pqvault_core::Error::Unreadable);
    assert!(item_of(&Item::of(&bad)).contains("cannot be read on this device"));
}

/// Every `pqvault-core` code the vault holder returns has its line in the TUI's table (spec §11), and the TUI's own.
#[test]
fn vault_codes_have_messages() {
    use pqvault_core::Error as V;
    for e in [
        V::SeedNotPqRooted,
        V::UaKindNotPq,
        V::PassphraseWrong,
        V::PassphraseRequired,
        V::PassphraseTooShort,
        V::PassphraseReused,
        V::PassphraseInvalid,
        V::PassKdfUnknown,
        V::EpochUnopenable {
            epoch: 1,
            author: B32::default(),
        },
        V::ChainUnverified,
        V::Pending,
        V::Unreadable,
        V::Rollback,
        V::Shape,
        V::NotAdmin,
        V::NotMember,
        V::NotHome {
            home_chain: UID,
            home: Addr(INSTANCE),
        },
        V::OtherEpoch,
        V::MemberRemoved,
        V::Conflict(pqvault_core::Merge::Clean(PvItem::new("note"))),
        V::Sdk(scaas_sdk::SdkError::Argument),
    ] {
        let c = scaas_tui::vault::code(&e);
        assert!(scaas_tui::ui::messages::message(c).is_some(), "{c}");
    }
    for c in [
        "PqVaultNoInstance",
        "PqVaultNoIndex",
        "PqVaultInstanceInvalid",
    ] {
        assert!(scaas_tui::ui::messages::message(c).is_some(), "{c}");
    }
}

/// CLI-TUI-0004: an item reaches no log line and no `Debug`: the `--log` line of a `VaultItems` result and an item's `Debug`
/// name no title or value. The control: the item's frame does draw its title.
#[test]
fn vault_item_not_logged() {
    let it = Item::of(&version(
        1,
        json!({"type": "note", "title": "cnry-title-8Hd2", "mediaType": "text/plain", "body": "cnry-body-0Xa9"}),
    ));
    let m = Msg::VaultItems {
        vault: B32([3; 32]),
        r: Ok(vec![it.clone()]),
    };
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("tui.log");
    let mut log = scaas_tui::log::Log::open(&f).unwrap();
    log.msg(&m);
    drop(log);
    let logged = std::fs::read_to_string(&f).unwrap();
    for t in [format!("{m:?}"), format!("{it:?}"), logged] {
        assert!(!t.contains("cnry-title") && !t.contains("cnry-body"), "{t}");
    }
    assert!(item_of(&it).contains("cnry-title-8Hd2"), "the control");
}

// ------------------------------------------------------------------ the world: an Sdk, pqvault-core over a seam, the App

fn sec(b: &[u8]) -> Arc<SecretBytes> {
    let s = SecretBytes::new(b.len()).unwrap();
    s.with_mut(|m| m.copy_from_slice(b));
    Arc::new(s)
}

/// One item version as the instance keeps it.
#[derive(Clone)]
struct Ver {
    epoch: B32,
    author: B32,
    nonce: u64,
    ct: Vec<u8>,
}

#[derive(Default)]
struct Chainstate {
    /// item -> (vault, versions)
    items: BTreeMap<B32, (B32, Vec<Ver>)>,
    order: Vec<B32>,
    /// the entries of every call prepared (`createItem`, `editItem`, `rekeyVault`, ...)
    calls: Vec<String>,
    /// signatures asked
    signs: usize,
    catalogue: Vec<Addr>,
    /// the quote before the signature has no gas row (CLI-SDK-0036: `None`)
    unquoted: bool,
    /// the UAs flagged in the newest epoch, by the view that says so (`leftIn`, `removedIn`)
    flags: Vec<(&'static str, B32)>,
    /// the fresh call's `max_cost` (wei; `None`: the reviewed one, 100000)
    fresh: Option<&'static str>,
}

/// The chain's side: the catalogue, `factoryInfo`, the registry's KEM keys (the repository seed's vault UAs 1 to 3 at key
/// versions 1 to 3), every signature accepted with a dummy signer, the item records kept as their calls write them; an
/// `editItem` of a version already written is refused (`PqVaultVersion` on chain).
struct Seam {
    core: Arc<AppCore>,
    kem: Vec<(B32, u64, Vec<u8>)>,
    st: Mutex<Chainstate>,
}

fn arg<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&Value::Null)
}

fn b32(v: &Value) -> B32 {
    serde_json::from_value(v.clone()).unwrap()
}

fn num(v: &Value) -> u64 {
    serde_json::from_value::<Num>(v.clone()).unwrap().0
}

fn entry_of(sig: &str) -> String {
    sig.strip_prefix("function ")
        .and_then(|s| s.split('(').next())
        .unwrap_or_default()
        .to_string()
}

#[async_trait::async_trait]
impl Net for Seam {
    async fn read(&self, _: &str, _: Addr, sig: &str, args: Value) -> Result<Value, SdkError> {
        let st = self.st.lock().unwrap();
        Ok(match entry_of(sig).as_str() {
            "factoryInfo" => json!({"info": {"chainUid": UID}}),
            "contractsPage" => {
                let page: Vec<Value> = st
                    .catalogue
                    .iter()
                    .map(|a| {
                        json!({"addr": a, "creatorId": B32::default(), "contractClass": "4", "kind": "0",
                        "version": "1", "createdBlock": "1", "createdAt": "1"})
                    })
                    .collect();
                json!({"page": page, "total": st.catalogue.len().to_string()})
            }
            "chainEnv" => json!({"env": {"chainUid": UID, "registry": Addr([0xbb; 20]),
                "govRouter": Addr::default(), "smartKeyAccountImpl": Addr::default(), "hedera": false,
                "deps": [], "params": []}}),
            "kemKeyOf" => {
                json!({"version": "1", "kem": {"scheme": "1", "mlkemEk": "0x", "x25519": B32::default()},
                "sig": "0x"})
            }
            view @ ("leftIn" | "removedIn") => {
                let ua = b32(arg(&args, "member"));
                json!({"flagged": st.flags.iter().any(|(v, u)| *v == view && *u == ua)})
            }
            "itemCount" => {
                let v = b32(arg(&args, "vaultId"));
                let n = st.items.values().filter(|(x, _)| *x == v).count();
                json!({"n": n.to_string()})
            }
            "latestRange" => {
                let v = b32(arg(&args, "vaultId"));
                let off = num(arg(&args, "offset")) as usize;
                let items: Vec<Value> = st
                    .order
                    .iter()
                    .filter_map(|i| st.items.get(i).map(|x| (i, x)))
                    .filter(|(_, (x, _))| *x == v)
                    .skip(off)
                    .map(|(i, (_, vs))| {
                        let l = vs.last().unwrap();
                        json!({"itemId": i, "versionCount": vs.len().to_string(), "epochId": l.epoch,
                            "author": l.author, "ciphertext": Bytes(l.ct.clone())})
                    })
                    .collect();
                json!({ "items": items })
            }
            "itemOf" => {
                let i = b32(arg(&args, "itemId"));
                let (v, vs) = st.items.get(&i).unwrap();
                json!({"item": {"vaultId": v, "versionCount": vs.len().to_string(), "batchId": B32::default()}})
            }
            "versionAt" => {
                let i = b32(arg(&args, "itemId"));
                let n = num(arg(&args, "version")) as usize;
                let x = &st.items.get(&i).unwrap().1[n - 1];
                json!({"v": {"epochId": x.epoch, "author": x.author, "nonce": x.nonce.to_string(),
                    "version": n.to_string(), "ciphertext": Bytes(x.ct.clone()), "sigHash": B32::default()}})
            }
            other => panic!("unexpected read {other}"),
        })
    }
    async fn sign(
        &self,
        _: &str,
        _: &KeyRef,
        _: AppPath,
        _: String,
    ) -> Result<AppSigned, SdkError> {
        self.st.lock().unwrap().signs += 1;
        Ok(AppSigned {
            key_data: vec![],
            signature: vec![1],
            members: vec![],
            digest: String::new(),
            review: vec![],
        })
    }
    async fn verify(
        &self,
        _: &str,
        _: B32,
        _: AppPath,
        _: String,
        _: UaSig,
    ) -> Result<Option<Vec<scaas_sdk::app_core::MsigVersion>>, SdkError> {
        Ok(Some(vec![]))
    }
    async fn kem_wrap(
        &self,
        _: &str,
        ua: B32,
        version: u64,
        key: Arc<AppKey>,
        label: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<AppWrap, SdkError> {
        let pk = self
            .kem
            .iter()
            .find(|(u, v, _)| *u == ua && *v == version)
            .map(|(_, _, pk)| pk.clone())
            .ok_or(SdkError::Argument)?;
        self.core.kem_wrap_to_key(pk, key, label, aad)
    }
    async fn call(
        &self,
        chain: &str,
        contract: Addr,
        sig: &str,
        args: Value,
        payer: KeyRef,
        _signer: Option<KeyRef>,
    ) -> Result<AppCall, SdkError> {
        let entry = entry_of(sig);
        let mut st = self.st.lock().unwrap();
        match entry.as_str() {
            "createItem" => {
                let it = arg(&args, "it");
                let (vault, author) = (b32(arg(it, "vaultId")), b32(arg(it, "author")));
                let nonce = num(arg(it, "nonce"));
                let ct: Bytes = serde_json::from_value(arg(it, "ciphertext").clone()).unwrap();
                let id = item_id(vault, author, nonce);
                st.order.push(id);
                let v = Ver {
                    epoch: b32(arg(it, "epochId")),
                    author,
                    nonce,
                    ct: ct.0,
                };
                st.items.insert(id, (vault, vec![v]));
            }
            "editItem" => {
                let d = arg(&args, "d");
                let id = b32(arg(d, "itemId"));
                let n = num(arg(d, "version")) as usize;
                let ct: Bytes = serde_json::from_value(arg(d, "ciphertext").clone()).unwrap();
                let v = Ver {
                    epoch: b32(arg(d, "epochId")),
                    author: b32(arg(d, "author")),
                    nonce: num(arg(d, "nonce")),
                    ct: ct.0,
                };
                let (_, vs) = st.items.get_mut(&id).ok_or(SdkError::Argument)?;
                if n != vs.len() + 1 {
                    // the contract's PqVaultVersion, as the SDK's quote meets it
                    st.calls.push("editItem refused".into());
                    return Err(SdkError::Argument);
                }
                vs.push(v);
            }
            _ => {}
        }
        st.calls.push(entry.clone());
        let mut review = vec![field("contract", &hex(&contract.0)), field("entry", &entry)];
        if let Some(o) = args.as_object() {
            for (k, v) in o {
                review.push(field(&format!("args.{k}"), &v.to_string()));
            }
        }
        Ok(AppCall {
            review,
            quote: NativeQuote {
                key: payer,
                chain: chain.into(),
                from: PAYER.into(),
                to: hex(&contract.0),
                value: "0".into(),
                data: "0x00".into(),
                quote: submit_quote(st.fresh.unwrap_or(COST)),
                delegated: false,
            },
        })
    }
    /// The quote before the signature: the call's review (its record's signature empty), the payer's figures from the gas
    /// rows (none when `unquoted`); never a signature or a call.
    async fn quote(
        &self,
        _: &str,
        contract: Addr,
        sig: &str,
        args: Value,
        _: KeyRef,
        _: KeyRef,
    ) -> Result<AppQuote, SdkError> {
        let st = self.st.lock().unwrap();
        let mut review = vec![
            field("contract", &hex(&contract.0)),
            field("entry", &entry_of(sig)),
        ];
        if let Some(o) = args.as_object() {
            for (k, v) in o {
                review.push(field(&format!("args.{k}"), &v.to_string()));
            }
        }
        Ok(AppQuote {
            review,
            quote: (!st.unquoted).then(|| submit_quote(COST)),
        })
    }
}

/// The reviewed quote's `max_cost` (wei).
const COST: &str = "100000";

fn field(name: &str, value: &str) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source: Source::Derived,
    }
}

fn submit_quote(max_cost: &str) -> SubmitQuote {
    SubmitQuote {
        path: SubmitPath::SelfRelay {
            payer: KeyRef::Native {
                seed: "s".into(),
                network: "evm".into(),
                index: 0,
            },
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

struct World {
    sdk: Arc<Sdk>,
    seed: String,
    seam: Arc<Seam>,
    vaults: Arc<Vaults>,
    /// the user's per-vault UA 1 (`a`) and its key; `b` and `c` the seed's per-vault UAs 2 and 3 (other members)
    k1: KeyRef,
    a: B32,
    b: B32,
    c: B32,
    payer: KeyRef,
}

async fn world() -> World {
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
    let core = PqVault::scope(&sdk).unwrap();
    let wl = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "").unwrap();
    let mut kem = vec![];
    let mut uas = vec![];
    for index in 1..=3 {
        let k = wl
            .ua_key(pqvault_core::FNDSA512, pqvault_core::PQV_ACCOUNT, index)
            .unwrap();
        let ua = B32(k.ua().unwrap());
        for v in 1..=3 {
            kem.push((ua, v, k.kem_key(v).unwrap().kem_pk()));
        }
        uas.push(ua);
    }
    let seam = Arc::new(Seam {
        core: core.clone(),
        kem,
        st: Mutex::new(Chainstate {
            catalogue: vec![Addr([0x99; 20]), Addr(INSTANCE)],
            ..Chainstate::default()
        }),
    });
    let pv = PqVault::with_net(sdk.clone(), core, seam.clone());
    let k1 = PqVault::vault_key(&seed, 1);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    World {
        sdk,
        seed,
        seam,
        vaults: Arc::new(Vaults::new(pv)),
        k1,
        a: uas[0],
        b: uas[1],
        c: uas[2],
        payer,
    }
}

/// The state a node would answer for `s` (epoch 0 only), the user's own wraps by member index.
fn state_of(s: &Signed<VaultCreate>, wraps: &[Wrap], me: B32) -> VaultState {
    let c = &s.record;
    let vid = vault_id(c.creator, c.nonce.0, 0, c.home_chain, c.home_vault_contract);
    VaultState {
        at: at(),
        chain_uid: UID,
        vault_id: vid,
        create: c.clone(),
        epochs: vec![EpochState {
            id: vid,
            number: 0,
            parent: B32::default(),
            author: c.creator,
            admins: c.admins.clone(),
            members: c.members.clone(),
            wrap_hashes: c.wrap_hashes.clone(),
            pass_kdf: u16::try_from(c.pass_kdf.0).unwrap(),
            pass_salt: c.pass_salt,
            sealed_info: c.sealed_info.0.clone(),
            nonce: c.nonce.0,
            sig: s.sig.clone(),
            removals: vec![],
            own_wraps: c
                .members
                .iter()
                .enumerate()
                .filter(|(_, m)| m.ua == me)
                .map(|(i, _)| (i, wraps[i].clone()))
                .collect(),
        }],
        me,
        verified: true,
        pending: false,
    }
}

impl World {
    /// A vault of the user's per-vault UA 1 (`a`, its admin) with `others` beside it, the passphrase `PASS`; kept for the
    /// holder; its items written through pqvault-core's own records (the seam keeps them).
    async fn vault(&self, others: &[B32], items: &[Value]) -> VaultState {
        let pv = &self.vaults.pv;
        let mut m = vec![key(self.a, 1)];
        m.extend(others.iter().map(|u| key(*u, 1)));
        let info = VaultInfo {
            name: "shared".into(),
            shared: true,
            icon: None,
            settings: None,
        };
        let pass = Passphrase::On(sec(PASS.as_bytes()));
        let p = pv
            .create_vault(
                &self.k1,
                &info,
                &m,
                &at(),
                Mode::Portable,
                &pass,
                self.payer.clone(),
            )
            .await
            .unwrap();
        let c = pv.confirm(p).await.unwrap();
        let st = state_of(&c.signed, &c.wraps, self.a);
        let u = pv
            .unlock(
                &self.k1,
                st.clone(),
                &Passphrase::Given(sec(PASS.as_bytes())),
            )
            .await
            .unwrap();
        for v in items {
            let p = pv
                .create_item(&u, &as_item(v), self.payer.clone())
                .await
                .unwrap();
            pv.confirm(p).await.unwrap().call.unwrap();
        }
        pv.lock(u);
        self.vaults.keep(&self.k1, st.clone()).await;
        st
    }

    /// The newest landed version of `item`, opened.
    async fn latest(&self, st: &VaultState, item: B32) -> pqvault_core::item::Item {
        let pv = &self.vaults.pv;
        let pass = Passphrase::Given(sec(PASS.as_bytes()));
        let u = pv.unlock(&self.k1, st.clone(), &pass).await.unwrap();
        let all = pv.open_latest(&u).await.unwrap();
        pv.lock(u);
        let it = all.into_iter().find(|v| v.item_id == item).unwrap();
        it.value.unwrap()
    }

    /// Another device's edit of `item` to `value`, landed (the seam keeps it).
    async fn theirs(&self, st: &VaultState, item: B32, value: &Value) {
        let pv = &self.vaults.pv;
        let u = pv
            .unlock(
                &self.k1,
                st.clone(),
                &Passphrase::Given(sec(PASS.as_bytes())),
            )
            .await
            .unwrap();
        let base = pv
            .open_latest(&u)
            .await
            .unwrap()
            .into_iter()
            .find(|v| v.item_id == item)
            .unwrap();
        let p = pv
            .edit_item(&u, &base, &as_item(value), self.payer.clone())
            .await
            .unwrap();
        pv.confirm(p).await.unwrap().call.unwrap();
        pv.lock(u);
    }

    fn calls(&self) -> Vec<String> {
        self.seam.st.lock().unwrap().calls.clone()
    }
}

fn login(title: &str, pw: &str) -> Value {
    json!({"type": "login", "title": title, "username": "ann", "password": pw})
}

fn press(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn account(
    id: &str,
    seed: &str,
    shape: &str,
    kind: Option<u16>,
    network: Option<&str>,
    id_text: &str,
) -> AccountInfo {
    AccountInfo {
        id: id.into(),
        seed: seed.into(),
        name: id.into(),
        shape: shape.into(),
        kind,
        account: Some(0),
        index: Some(0),
        network: network.map(Into::into),
        id_text: id_text.into(),
        verified: true,
        delegated: false,
    }
}

/// The App and Runner over the world: the accounts screen of the seed, its main UA row and a native EVM payer row, the
/// chain profile's PqVault inputs (the catalogue's instance).
struct D {
    app: App,
    r: Runner,
    rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
    /// every command the App emitted
    sent: Vec<Cmd>,
    /// every result the Runner sent back, by its `Debug` (the variant and a code)
    got: Vec<String>,
    /// the rows the listing answers (pqvault-core's `recover` is tested there)
    rows: Vec<Row>,
    w: World,
    ms: u64,
    t0: Instant,
}

impl D {
    async fn new(w: World) -> D {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let r = Runner::with_vaults(w.sdk.clone(), tx, w.vaults.clone());
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.alt_confirmed = true;
        app.accounts.chains = vec![Chain {
            key: CHAIN.into(),
            index: false,
        }];
        app.accounts.chain = Some(CHAIN.into());
        app.vault_chains.insert(
            CHAIN.into(),
            VaultChain {
                chain_id: 31337,
                factory: Some(FACTORY.into()),
                contract: None,
            },
        );
        let mut d = D {
            app,
            r,
            rx,
            sent: vec![],
            got: vec![],
            rows: vec![],
            w,
            ms: 0,
            t0: Instant::now(),
        };
        d.feed().await;
        d.key(KeyCode::Tab).await;
        d.feed().await;
        d
    }

    /// The seed list and the seed's rows as the SDK and the account read give them.
    async fn feed(&mut self) {
        let seeds = self.w.sdk.vault().seeds().await.unwrap();
        self.app.msg(Msg::Seeds(Ok(seeds)));
        let d = self;
        let main_ua = hex(&d.w.vaults.pv.ua(&ua_key(&d.w.seed)).unwrap().0);
        let seed = d.w.seed.clone();
        d.app.msg(Msg::Accounts {
            seed: seed.clone(),
            chain: None,
            r: Ok(vec![
                account(
                    "main",
                    &seed,
                    "ua",
                    Some(pqvault_core::FNDSA512),
                    None,
                    &main_ua,
                ),
                account("pay", &seed, "native", None, Some("evm"), PAYER),
            ]),
        });
    }

    /// Runs the commands, a vault listing answered with `rows`, every result fed back, until nothing is pending.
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
                if let Cmd::VaultList { account, .. } = &c {
                    let m = Msg::VaultRows {
                        account: account.clone(),
                        r: Ok(self.rows.clone()),
                    };
                    q.extend(self.app.msg(m));
                    continue;
                }
                pending += 1;
                self.r.run(c);
            }
            if !q.is_empty() {
                continue;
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

    async fn key(&mut self, c: KeyCode) -> Vec<Cmd> {
        self.ms += 10;
        let c = self.app.input(&[press(c)], self.now());
        self.go(c).await
    }

    async fn typed(&mut self, s: &str) {
        for ch in s.chars() {
            self.key(KeyCode::Char(ch)).await;
        }
    }

    fn buffer(&mut self, w: u16, h: u16) -> Buffer {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut d = None;
        t.draw(|f| d = Some(self.app.render(f))).unwrap();
        self.app.frame_done(d.unwrap(), self.now());
        t.backend().buffer().clone()
    }

    fn frame(&mut self, w: u16, h: u16) -> String {
        text(&self.buffer(w, h))
    }

    fn view(&self) -> &scaas_tui::vm::vault::Vault {
        match &self.app.accounts.view {
            View::Vault(v) => v,
            v => panic!("not the vault view: {v:?}"),
        }
    }

    /// The vault view of the main row, its instance from the catalogue, the rows `rows` listed.
    async fn open_view(&mut self, rows: Vec<Row>) {
        self.rows = rows;
        self.app.dialog = Some(Dialog::Ops {
            seed: self.w.seed.clone(),
            account: "main".into(),
            chain: CHAIN.into(),
            ops: vec![Op::Vault(VaultOp::View)],
            sel: 0,
        });
        self.key(KeyCode::Enter).await;
        let v = self.view();
        let at = v.at.clone().unwrap().unwrap();
        assert_eq!(at.contract, hex(&INSTANCE), "the newest class-4 contract");
        assert!(!at.from_config);
        assert!(v.rows.is_some());
    }

    /// Enter on the selected row, the passphrase typed, Enter: the items.
    async fn unlock(&mut self, pass: &str) -> Vec<Cmd> {
        self.key(KeyCode::Enter).await;
        assert!(
            matches!(&self.app.dialog, Some(Dialog::Form(_))),
            "the unlock form"
        );
        self.typed(pass).await;
        self.key(KeyCode::Enter).await
    }

    /// The selected field moved to the first secret one of the item shown.
    async fn select_secret(&mut self) {
        for _ in 0..16 {
            let v = self.view();
            let f = v.open.as_ref().unwrap().field;
            if v.item().unwrap().fields[f].secret() {
                return;
            }
            self.key(KeyCode::Down).await;
        }
        panic!("no secret field");
    }

    /// `o`, the operation `op` chosen, Enter: its form.
    async fn op_form(&mut self, op: VaultOp) {
        self.key(KeyCode::Char('o')).await;
        let Some(Dialog::Ops { ops, .. }) = &self.app.dialog else {
            panic!("no operations list: {:?}", self.app.dialog)
        };
        let at = ops
            .iter()
            .position(|o| *o == Op::Vault(op))
            .unwrap_or_else(|| panic!("{op:?} not offered: {ops:?}"));
        for _ in 0..at {
            self.key(KeyCode::Down).await;
        }
        self.key(KeyCode::Enter).await;
        assert!(matches!(&self.app.dialog, Some(Dialog::Form(_))));
    }

    /// The open form's fields set (cleared, typed), then Enter on its last field: what it emitted.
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

    /// The review read whole (one tall frame, again 600 ms later), then `Ctrl-Y` 600 ms after: what it emitted, run to the
    /// end.
    async fn confirm(&mut self) -> Vec<Cmd> {
        self.buffer(120, 400);
        self.ms += 600;
        self.buffer(120, 400);
        self.ms += 600;
        let y = Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL));
        let c = self.app.input(&[y], self.now());
        self.go(c).await
    }

    fn signs(&self) -> usize {
        self.w.seam.st.lock().unwrap().signs
    }

    /// The review's fields (the prepared value shown).
    fn review(&self) -> Vec<ReviewField> {
        self.app.review().expect("a review").prepared.fields.clone()
    }

    fn note(&self) -> Option<&'static str> {
        match &self.app.dialog {
            Some(Dialog::Form(f)) => f.note,
            _ => None,
        }
    }
}

fn value_of<'a>(f: &'a [ReviewField], name: &str) -> Option<&'a str> {
    f.iter()
        .find(|x| x.name == name)
        .map(|x| x.display.as_str())
}

// ------------------------------------------------------------------ the App and Runner

/// CLI-PQV-0006 through the TUI's vault holder: a 12-word seed set and a native key are `SeedNotPqRooted`, a classical kind
/// `UaKindNotPq`, before any call (pqvault-core's P1; its own tests prove no SDK call). A pending vault is refused by the TUI
/// (`Pending`) before `unlock` is called; the control, the same state accepted, reaches pqvault-core (which refuses a vault
/// with no epoch, `ChainUnverified`). `lock_all` leaves nothing unlocked.
async fn classical_seed_refused_() {
    let _h = HEAVY.lock().await;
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
    let mut ids = vec![];
    for (label, w) in [("full", REPO), ("twelve", TWELVE)] {
        ids.push(
            sdk.vault()
                .import_words(ImportWords {
                    label: label.into(),
                    words: sec(w.as_bytes()),
                    vault_passphrase: sec(b"river-otter-7 canary"),
                })
                .await
                .unwrap()
                .id,
        );
    }
    let v = Vaults::new(PqVault::new(sdk).unwrap());
    let at = At {
        chain: CHAIN.into(),
        chain_id: 31337,
        contract: hex(&INSTANCE),
        from_config: false,
    };
    let per = |s: &str, kind| KeyRef::Ua {
        seed: s.into(),
        kind,
        account: pqvault_core::PQV_ACCOUNT,
        index: 1,
    };
    for (k, want) in [
        (per(&ids[1], pqvault_core::FNDSA512), "SeedNotPqRooted"),
        (
            KeyRef::Native {
                seed: ids[0].clone(),
                network: "evm".into(),
                index: 0,
            },
            "SeedNotPqRooted",
        ),
        (per(&ids[0], 0x0108), "UaKindNotPq"),
    ] {
        assert_eq!(v.list(&k, &at).await.err(), Some(want));
    }
    let k = per(&ids[0], pqvault_core::FNDSA512);
    let mut s = synthetic(true);
    s.me = v.pv.ua(&k).unwrap();
    v.keep(&k, s.clone()).await;
    assert_eq!(v.unlock(s.vault_id, None).await.err(), Some("Pending"));
    s.pending = false;
    v.keep(&k, s.clone()).await;
    assert_eq!(
        v.unlock(s.vault_id, None).await.err(),
        Some("ChainUnverified"),
        "the control reaches pqvault-core"
    );
    assert_eq!(
        v.unlock(B32([0x77; 32]), None).await.err(),
        Some("Argument")
    );
    v.lock_all().await;
    assert!(v.unlocked().await.is_empty());
}

/// The instance (owner 2026-11-27): the newest class-4 contract of the chain profile's factory catalogue; `tui.toml`'s
/// instance in its place, marked as such; none in either is `PqVaultNoInstance` by code.
async fn instance_from_the_catalogue_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let cat = VaultChain {
        chain_id: 31337,
        factory: Some(FACTORY.into()),
        contract: None,
    };
    let a = w.vaults.instance(CHAIN, &cat).await.unwrap();
    assert_eq!(a.contract, hex(&INSTANCE));
    assert!(!a.from_config && a.source() == FROM_CATALOGUE);
    let own = VaultChain {
        contract: Some("0x00000000000000000000000000000000000000Cc".into()),
        ..cat.clone()
    };
    let a = w.vaults.instance(CHAIN, &own).await.unwrap();
    assert!(a.from_config && a.source() == FROM_CONFIG);
    assert_eq!(a.contract, "0x00000000000000000000000000000000000000cc");
    w.seam.st.lock().unwrap().catalogue.clear();
    assert_eq!(
        w.vaults.instance(CHAIN, &cat).await.err(),
        Some("PqVaultNoInstance")
    );
    let none = VaultChain {
        factory: None,
        ..cat
    };
    assert_eq!(
        w.vaults.instance(CHAIN, &none).await.err(),
        Some("PqVaultNoInstance")
    );
}

/// CLI-TUI-0016, CLI-PQV-0005: the vault passphrase in a secret field, the frame the same after 1 and 40 characters; a wrong one
/// is `PassphraseWrong` by code on the form and nothing is sent (no call prepared, no signature, no write command); the
/// right one lists the items by type and title.
async fn vault_unlock_secret_field_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let before = w.calls();
    let signs = w.seam.st.lock().unwrap().signs;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.key(KeyCode::Enter).await;
    assert!(matches!(&d.app.dialog, Some(Dialog::Form(_))));
    d.typed("x").await;
    let one = d.frame(80, 24);
    d.typed(&"y".repeat(39)).await;
    let forty = d.frame(80, 24);
    assert_eq!(one, forty, "the field's frame never changes with input");
    assert!(one.contains("(filled)"));
    let out = d.key(KeyCode::Enter).await;
    assert!(out.iter().any(|c| matches!(c, Cmd::VaultOpen { .. })));
    assert_eq!(d.note(), Some("PassphraseWrong"));
    assert!(d.frame(100, 30).contains("PassphraseWrong"));
    assert_eq!(d.w.calls(), before, "nothing sent on a wrong passphrase");
    assert_eq!(d.w.seam.st.lock().unwrap().signs, signs, "nothing signed");
    assert!(!d
        .sent
        .iter()
        .any(|c| matches!(c, Cmd::VaultWrite { .. } | Cmd::OpSubmit { .. })));
    let Some(Dialog::Form(f)) = &mut d.app.dialog else {
        panic!("the form stays")
    };
    f.fields[0].clear();
    d.typed(PASS).await;
    d.key(KeyCode::Enter).await;
    assert!(d.app.dialog.is_none(), "{:?}", d.app.dialog);
    let s = d.frame(80, 24);
    assert!(s.contains("login") && s.contains("mail"), "{s}");
    assert!(!s.contains(PASS) && !s.contains(PASSWORD));
}

/// CLI-PQV-0004, CLI-TUI-0016 in the App: the reveal key `v` on the item's password shows it; the 30 s tick, another key of the
/// view, leaving the item, a screen change and the seed's lock each hide it with the cells overwritten; the lock closes the
/// view.
async fn reveal_hidden_by_the_app_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.key(KeyCode::Enter).await;
    let s = d.frame(80, 30);
    assert!(s.contains(PLACEHOLDER) && !s.contains(PASSWORD), "{s}");
    d.select_secret().await;
    assert!(d.app.actions(false).contains(&Action::Reveal));
    d.key(KeyCode::Char('v')).await;
    assert!(d.frame(80, 30).contains(PASSWORD), "revealed");
    // the clock: started at the tick, hidden at 30 s with the overwrite
    let t = Duration::from_secs(1000);
    d.app.tick(t);
    assert!(!d
        .app
        .tick(t + REVEAL - Duration::from_millis(1))
        .contains(&Cmd::Overwrite));
    assert!(d.frame(80, 30).contains(PASSWORD));
    assert!(d.app.tick(t + REVEAL).contains(&Cmd::Overwrite));
    assert!(!d.frame(80, 30).contains(PASSWORD), "hidden at 30 s");
    // another key of the view
    d.key(KeyCode::Char('v')).await;
    assert!(d.key(KeyCode::Up).await.contains(&Cmd::Overwrite));
    assert!(!d.frame(80, 30).contains(PASSWORD));
    // leaving the item
    d.select_secret().await;
    d.key(KeyCode::Char('v')).await;
    assert!(d.key(KeyCode::Esc).await.contains(&Cmd::Overwrite));
    assert!(!d.frame(80, 30).contains(PASSWORD));
    // a screen change
    d.key(KeyCode::Enter).await;
    d.select_secret().await;
    d.key(KeyCode::Char('v')).await;
    assert!(d.key(KeyCode::Tab).await.contains(&Cmd::Overwrite));
    d.key(KeyCode::BackTab).await;
    assert!(!d.frame(80, 30).contains(PASSWORD));
    // the seed's lock
    d.key(KeyCode::Char('v')).await;
    assert!(d.frame(80, 30).contains(PASSWORD));
    let out = d.app.event(&scaas_sdk::Event::SeedLocked {
        seed: d.w.seed.clone(),
    });
    assert!(
        out.contains(&Cmd::Overwrite) && out.contains(&Cmd::VaultsLock),
        "{out:?}"
    );
    assert!(matches!(d.app.accounts.view, View::List));
}

/// CLI-TUI-0014: no key copies an item's field, with the clipboard on or off (the copy key is not offered on the items or an
/// item, even with a field revealed, and does nothing there); a public value, the vault id, copies only with the clipboard
/// on.
async fn no_copy_of_a_secret_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    for clip in [true, false] {
        d.app.settings.clipboard = clip;
        d.app.accounts.view = View::List;
        d.open_view(vec![Row::of(&st)]).await;
        let copy = d.app.actions(false).contains(&Action::Copy);
        assert_eq!(
            copy, clip,
            "the vault id offered with the clipboard on only"
        );
        let out = d.key(KeyCode::Char('y')).await;
        let copied: Vec<String> = out
            .iter()
            .filter_map(|c| match c {
                Cmd::Copy(p) => Some(p.text().to_string()),
                _ => None,
            })
            .collect();
        if clip {
            assert_eq!(copied, vec![hex(&st.vault_id.0)]);
        } else {
            assert!(copied.is_empty());
        }
        d.unlock(PASS).await;
        assert!(
            !d.app.actions(false).contains(&Action::Copy),
            "not on the items"
        );
        d.key(KeyCode::Enter).await;
        d.select_secret().await;
        d.key(KeyCode::Char('v')).await;
        assert!(
            !d.app.actions(false).contains(&Action::Copy),
            "never on an item"
        );
        let out = d.key(KeyCode::Char('y')).await;
        assert!(!out.iter().any(|c| matches!(c, Cmd::Copy(_))), "{out:?}");
    }
}

/// `PqVaultVersion` (another device wrote the item meanwhile): the edit is reviewed and signed on its confirm; its call is
/// refused, nothing is sent, and pqvault-core's merge against the latest is built (unsigned) for its own review with the
/// merge result (the fields both sides changed, every merged field, secret ones as the placeholder); the merge is signed and
/// called only on that review's confirm.
async fn save_conflict_merge_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.key(KeyCode::Enter).await;
    let item = d.view().item().unwrap().item;
    // another device changes the username and the notes first
    let mut theirs = login("mail", PASSWORD);
    theirs["username"] = json!("bob");
    theirs["notes"] = json!("theirs");
    d.w.theirs(&st, item, &theirs).await;
    d.op_form(VaultOp::Edit).await;
    let out = d
        .submit(&[("notes", "ours"), ("password", "cnry-pw2-Vh62")])
        .await;
    assert!(
        out.iter().any(|c| matches!(c, Cmd::VaultWrite { .. })),
        "{:?}",
        d.note()
    );
    let signs = d.signs();
    let out = d.confirm().await;
    assert!(
        out.iter().any(|c| matches!(c, Cmd::VaultConfirm { .. })),
        "{out:?}"
    );
    assert_eq!(d.signs(), signs + 1, "ours signed on its confirm");
    let f = d.review();
    assert!(
        value_of(&f, "merge").unwrap().starts_with("conflict"),
        "{f:?}"
    );
    let both: Vec<&str> = f
        .iter()
        .filter(|x| x.name == "merge.both changed")
        .map(|x| x.display.as_str())
        .collect();
    assert_eq!(both, vec!["notes"], "{f:?}");
    assert_eq!(value_of(&f, "merged.notes"), Some("ours"));
    assert_eq!(value_of(&f, "merged.username"), Some("bob"), "theirs kept");
    assert_eq!(value_of(&f, "merged.password"), Some(PLACEHOLDER));
    assert!(!f.iter().any(|x| x.display.contains("cnry-pw2")));
    assert_eq!(
        d.signs(),
        signs + 1,
        "the merge not signed before its confirm"
    );
    let calls = d.w.calls();
    assert_eq!(
        calls.iter().filter(|c| *c == "editItem refused").count(),
        1,
        "ours refused: {calls:?}"
    );
    assert_eq!(
        calls.iter().filter(|c| *c == "editItem").count(),
        1,
        "theirs only: {calls:?}"
    );
    assert!(
        !d.got.iter().any(|m| m.starts_with("Submitted")),
        "nothing sent: {:?}",
        d.got
    );
    // the merge's own confirm: signed, called (within its quote: sent)
    d.confirm().await;
    assert_eq!(d.signs(), signs + 2);
    let calls = d.w.calls();
    assert_eq!(
        calls.iter().filter(|c| *c == "editItem").count(),
        2,
        "theirs and the merge: {calls:?}"
    );
    assert!(
        d.got.iter().any(|m| m.starts_with("Submitted")),
        "{:?}",
        d.got
    );
}

/// CLI-PQV-0018: after the confirm, a vault write is sent on that confirm only when the fresh quote is within the reviewed one
/// (`Confirmed::within_review()`); a fresh `max_cost` above the reviewed one, or a review with no quote, opens a second
/// review of the fresh call (what changed said, the reviewed figure beside it, its own quote asked) and nothing is sent
/// before its own confirm (tests/e2e_vault.rs sends one on anvil). The control: the same cost is sent at once, with no
/// second review.
async fn sent_only_within_review_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[]).await;
    let mut d = D::new(w).await;
    for (fresh, unquoted, second) in [
        (None, false, false),
        (Some("200000"), false, true),
        (None, true, true),
    ] {
        {
            let mut s = d.w.seam.st.lock().unwrap();
            s.fresh = fresh;
            s.unquoted = unquoted;
        }
        d.app.dialog = None;
        d.app.accounts.view = View::List;
        d.open_view(vec![Row::of(&st)]).await;
        d.unlock(PASS).await;
        d.op_form(VaultOp::NewNote).await;
        d.submit(&[("title", "n"), ("body", "b")]).await;
        if unquoted {
            let doc = d.frame(120, 400);
            assert!(doc.contains("unquoted: no gas row"), "{doc}");
        }
        let (got, sent) = (d.got.len(), d.sent.len());
        d.confirm().await;
        let new = &d.got[got..];
        let ops = d.sent[sent..]
            .iter()
            .filter(|c| matches!(c, Cmd::OpSubmit { .. }))
            .count();
        let case = format!("fresh {fresh:?}, unquoted {unquoted}: {new:?}");
        assert!(
            new.iter().any(|m| m.starts_with("VaultAgain")) == second,
            "{case}"
        );
        assert!(
            new.iter().any(|m| m.starts_with("Submitted")) != second,
            "{case}"
        );
        assert_eq!(ops, 0, "{case}");
        if !second {
            continue;
        }
        // the second review: the fresh call's (an ordinary native send), what changed said
        let rv = d.app.review().expect("a second review");
        assert!(!rv.app && rv.prepared.id.starts_with("native-"), "{case}");
        let f = &rv.prepared.fields;
        assert!(value_of(f, "second review").is_some(), "{case}");
        match unquoted {
            true => assert_eq!(value_of(f, "reviewed.quote"), Some("unquoted")),
            false => assert_eq!(value_of(f, "reviewed.max cost"), Some("100000 wei")),
        }
        assert_eq!(
            value_of(f, "item.title"),
            Some("n"),
            "what the write means, again"
        );
        // its own quote asked (the native send's: this test's SDK has no chain, so its send is the anvil e2e's)
        let id = rv.prepared.id.clone();
        assert!(
            d.sent
                .iter()
                .any(|c| matches!(c, Cmd::OpQuote { id: x, .. } if *x == id)),
            "{case}"
        );
    }
}

/// Delete is a tombstone version whose review says the bytes stay.
async fn delete_says_bytes_stay_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.key(KeyCode::Enter).await;
    d.op_form(VaultOp::Delete).await;
    d.submit(&[]).await;
    let f = d.review();
    assert_eq!(value_of(&f, "deleted"), Some(BYTES_STAY));
    assert!(BYTES_STAY.contains("bytes stay"));
    assert_eq!(value_of(&f, "entry"), Some("editItem"));
}

/// Share (a member added: a new epoch) shows its exposure; remove shows the affected items and offers the passphrase change
/// next; leave is not offered to the only member (the control: offered with two).
async fn share_remove_lists_exposure_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let (b, c) = (w.b, w.c);
    let alone = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let two = w.vault(&[b], &[login("shared", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&alone), Row::of(&two)]).await;
    d.unlock(PASS).await;
    let ops = d.view().ops();
    assert!(
        !ops.contains(&Op::Vault(VaultOp::Leave)),
        "the only member: {ops:?}"
    );
    d.op_form(VaultOp::Share).await;
    d.submit(&[("member", &hex(&c.0))]).await;
    let f = d.review();
    assert!(
        value_of(&f, "exposure.weaker").unwrap().starts_with("yes"),
        "{f:?}"
    );
    assert!(value_of(&f, "exposure.items").is_some());
    assert!(value_of(&f, "exposure.versions").is_some());
    assert_eq!(value_of(&f, "entry"), Some("rekeyVault"));
    // the two-member vault: leave offered; remove lists the affected items and the next step
    d.app.dialog = None;
    d.app.accounts.view = View::List;
    d.open_view(vec![Row::of(&alone), Row::of(&two)]).await;
    d.key(KeyCode::Down).await;
    d.unlock(PASS).await;
    let ops = d.view().ops();
    assert!(
        ops.contains(&Op::Vault(VaultOp::Leave)),
        "the control: {ops:?}"
    );
    d.op_form(VaultOp::Remove).await;
    d.submit(&[("member", &hex(&b.0))]).await;
    let f = d.review();
    assert_eq!(value_of(&f, "affected items"), Some("1"), "{f:?}");
    assert!(f.iter().any(|x| x.name == "affected"));
    assert_eq!(value_of(&f, "next"), Some(REMOVE_NEXT));
    assert!(REMOVE_NEXT.contains("change the passphrase"));
}

/// A re-key keeps nobody who left the epoch or was removed from it, as the contract flags them now (the vault was unlocked
/// before the exit): the passphrase change's record names the user alone, its twin without a flag both. A share with the UA
/// just removed is refused by its name, nothing signed; with the one that left it is built. Each review names every UA that
/// had left: in the new epoch again (the one shared with), or not in it.
async fn a_rekey_keeps_nobody_who_went_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let (b, other) = (w.b, hex(&w.c.0));
    let st = w.vault(&[b], &[]).await;
    let mut d = D::new(w).await;
    let signs = d.signs();
    let new = "cnry-new-pass-16chars";
    let members = |f: &[ReviewField]| -> Vec<String> {
        let all = f.iter().filter(|x| x.name == "member");
        all.map(|x| x.value.clone()).collect()
    };
    let out = format!("{} {LEFT_OUT}", hex(&b.0));
    for flag in [None, Some("leftIn"), Some("removedIn")] {
        d.w.seam.st.lock().unwrap().flags = flag.map(|v| (v, b)).into_iter().collect();
        for op in [VaultOp::Passphrase, VaultOp::Share] {
            d.app.dialog = None;
            d.app.accounts.view = View::List;
            d.open_view(vec![Row::of(&st)]).await;
            d.unlock(PASS).await;
            d.op_form(op).await;
            let who = hex(&b.0);
            if op == VaultOp::Share {
                d.submit(&[("member", &who)]).await;
            } else {
                d.submit(&[(NEW_PASSPHRASE, new), ("again", new)]).await;
            }
            if (op, flag) == (VaultOp::Share, Some("removedIn")) {
                assert_eq!(d.note(), Some("MemberRemoved"));
                continue;
            }
            let f = d.review();
            assert_eq!(value_of(&f, "entry"), Some("rekeyVault"), "{op:?} {flag:?}");
            let kept = value_of(&f, "args.e").unwrap().contains(&who);
            let want = op == VaultOp::Share || flag.is_none();
            assert_eq!(kept, want, "{op:?} {flag:?}: the member kept");
            let said = match (op, flag) {
                (VaultOp::Share, Some("leftIn")) => vec![HAD_LEFT.to_string()],
                (_, Some("leftIn")) => vec![out.clone()],
                _ => vec![],
            };
            assert_eq!(members(&f), said, "{op:?} {flag:?}: who had left");
        }
    }
    // a share with another UA while `b` has left: `b` is not in the new epoch, said so
    d.w.seam.st.lock().unwrap().flags = vec![("leftIn", b)];
    d.app.dialog = None;
    d.app.accounts.view = View::List;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.op_form(VaultOp::Share).await;
    d.submit(&[("member", &other)]).await;
    assert_eq!(members(&d.review()), [out], "a share with another UA");
    assert_eq!(d.signs(), signs, "nothing signed");
}

/// A vault read at a copy (another contract on this chain, or its home on another chain): the list names its home, it is
/// unlocked and read, and each write is refused before its form opens, by a note that names the home, drawn under an open
/// item too. The control: the vault at its home, whose forms open.
async fn a_copy_names_its_home_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let b = w.b;
    let home = w.vault(&[b], &[login("mail", PASSWORD)]).await;
    let mut copy = home.clone();
    copy.at.contract = Addr([0xab; 20]);
    let mut far = copy.clone();
    far.chain_uid = B32([0xcd; 32]);
    let mut d = D::new(w).await;
    let (here, its) = (hex(&INSTANCE), "a copy: changes are made at its home");
    let on = [
        format!("{here} on {CHAIN}"),
        format!("{here} on the chain {}", hex(&UID.0)),
    ];
    let flat = |s: &str| s.split_whitespace().collect::<String>();
    for (st, at) in [(home, None), (copy, Some(&on[0])), (far, Some(&on[1]))] {
        let account = d.w.k1.clone();
        d.w.vaults.keep(&account, st.clone()).await;
        d.app.dialog = None;
        d.app.accounts.view = View::List;
        d.open_view(vec![Row::of(&st)]).await;
        let f = flat(&d.frame(200, 60));
        assert_eq!(f.contains(&flat(its)), at.is_some(), "{f}");
        if let Some(x) = at {
            assert!(f.contains(&flat(x)), "{x}: {f}");
        }
        d.unlock(PASS).await;
        assert_eq!(d.view().open.as_ref().unwrap().items.len(), 1);
        for item in [false, true] {
            if item {
                d.key(KeyCode::Enter).await;
            }
            for op in d.view().ops() {
                let sel = d.view().ops().iter().position(|o| *o == op).unwrap();
                d.key(KeyCode::Char('o')).await;
                for _ in 0..sel {
                    d.key(KeyCode::Down).await;
                }
                d.key(KeyCode::Enter).await;
                let form = matches!(&d.app.dialog, Some(Dialog::Form(_)));
                assert_eq!(form, at.is_none(), "{op:?}");
                d.app.dialog = None;
                let f = flat(&d.frame(200, 60));
                let note = flat(scaas_tui::ui::messages::message("NotHome").unwrap());
                assert_eq!(f.contains(&note), at.is_some(), "{op:?}: {f}");
                if let Some(x) = at {
                    assert!(f.contains(&flat(x)), "{op:?}: {x}: {f}");
                }
            }
        }
    }
}

/// An unlocked vault without a passphrase, opened again after a new epoch was listed: unlocked anew, so its next write names the
/// new epoch. The control, opened again in the same state: the epoch it has.
async fn a_vault_listed_anew_is_unlocked_anew_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let (pv, off, pay) = (&w.vaults.pv, Passphrase::Off, || w.payer.clone());
    let m = [key(w.a, 1)];
    let info = VaultInfo {
        name: "open".into(),
        shared: true,
        icon: None,
        settings: None,
    };
    let here = at();
    let p = pv.create_vault(&w.k1, &info, &m, &here, Mode::Portable, &off, pay());
    let c = pv.confirm(p.await.unwrap()).await.unwrap();
    let mut st = state_of(&c.signed, &c.wraps, w.a);
    let vault = st.vault_id;
    let named = || async {
        w.vaults.unlock(vault, None).await.unwrap();
        let value = as_item(&login("mail", PASSWORD));
        let b = w
            .vaults
            .write(scaas_tui::vault::VaultReq::Item { vault, value }, pay());
        value_of(&b.await.unwrap().review, "args.it")
            .unwrap()
            .to_owned()
    };
    w.vaults.keep(&w.k1, st.clone()).await;
    w.vaults.unlock(vault, None).await.unwrap();
    let old = format!("\"epochId\":\"{}\"", hex(&vault.0));
    assert!(named().await.contains(&old), "the control: the same state");
    // another device's re-key, landed and listed
    let u = pv.unlock(&w.k1, st.clone(), &off).await.unwrap();
    let k = pv.kept(&u, &[]).await.unwrap();
    let p = pv
        .rekey(&u, &k, None, pqvault_core::Link::Prev, pay())
        .await;
    let c = pv.confirm(p.unwrap().0).await.unwrap();
    let e = c.signed.record;
    let id = pqvault_core::records::epoch_id(vault, w.a, e.nonce.0);
    st.epochs.push(EpochState {
        id,
        number: 1,
        parent: vault,
        author: w.a,
        admins: e.admins,
        members: e.members,
        wrap_hashes: e.wrap_hashes,
        pass_kdf: 0,
        pass_salt: B32::default(),
        sealed_info: e.sealed_info.0,
        nonce: e.nonce.0,
        sig: c.signed.sig,
        removals: vec![],
        own_wraps: vec![(0, c.wraps[0].clone())],
    });
    w.vaults.keep(&w.k1, st).await;
    let new = format!("\"epochId\":\"{}\"", hex(&id.0));
    assert!(
        named().await.contains(&new),
        "the write names the new epoch"
    );
}

/// Spec §6 for every vault write the TUI offers (an item, an edit, a delete, share, remove, leave, a passphrase change):
/// pqvault-core's record, then the SDK's prepared call reviewed with every field of its review (the contract, the entry,
/// each argument), never a digest alone; nothing submitted before the confirm; a secret value only as the placeholder.
/// Batches (`create_items`) and a new vault are not offered (decisions §42 T14a).
async fn vault_records_reviewed_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let (b, c) = (w.b, w.c);
    let st = w.vault(&[b], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    let new_pass = "cnry-new-pass-16chars";
    // (the operation, its typed fields, the entry of its call, on the item shown)
    type Case<'a> = (VaultOp, Vec<(&'a str, String)>, &'a str, bool);
    let cases: Vec<Case> = vec![
        (
            VaultOp::NewLogin,
            vec![("title", "new".into()), ("password", "cnry-new-pw".into())],
            "createItem",
            false,
        ),
        (
            VaultOp::NewNote,
            vec![("title", "n".into()), ("body", "b".into())],
            "createItem",
            false,
        ),
        (VaultOp::Edit, vec![("notes", "x".into())], "editItem", true),
        (VaultOp::Delete, vec![], "editItem", true),
        (
            VaultOp::Share,
            vec![("member", hex(&c.0))],
            "rekeyVault",
            false,
        ),
        (
            VaultOp::Remove,
            vec![("member", hex(&b.0))],
            "removeVaultMembers",
            false,
        ),
        (VaultOp::Leave, vec![], "leaveVault", false),
        (
            VaultOp::Passphrase,
            vec![
                (NEW_PASSPHRASE, new_pass.into()),
                ("again", new_pass.into()),
            ],
            "rekeyVault",
            false,
        ),
    ];
    let signs = d.signs();
    for (op, values, entry, on_item) in cases {
        d.app.dialog = None;
        d.app.accounts.view = View::List;
        d.open_view(vec![Row::of(&st)]).await;
        d.unlock(PASS).await;
        if on_item {
            d.key(KeyCode::Enter).await;
        }
        d.op_form(op).await;
        let v: Vec<(&str, &str)> = values.iter().map(|(n, x)| (*n, x.as_str())).collect();
        let out = d.submit(&v).await;
        assert!(
            out.iter().any(|c| matches!(c, Cmd::VaultWrite { .. })),
            "{op:?}: {:?}",
            d.note()
        );
        assert!(
            matches!(d.app.dialog, Some(Dialog::Review { .. })),
            "{op:?}: reviewed: {:?}",
            d.note()
        );
        let f = d.review();
        assert_eq!(value_of(&f, "entry"), Some(entry), "{op:?}");
        assert!(value_of(&f, "contract").is_some());
        assert!(
            f.iter().any(|x| x.name.starts_with("args.")),
            "{op:?}: every argument"
        );
        assert!(f.iter().all(|x| x.name != "digest"), "never a digest");
        assert!(!d
            .sent
            .iter()
            .any(|c| matches!(c, Cmd::OpSubmit { .. } | Cmd::VaultConfirm { .. })));
        assert_eq!(
            d.signs(),
            signs,
            "{op:?}: nothing signed before the confirm"
        );
        assert!(
            !f.iter().any(|x| x.display.contains("cnry-new")),
            "{op:?}: a secret only as the placeholder"
        );
    }
}

/// CLI-TUI-0016: the seed's lock, the idle deadline, hang-up (the exit's lock) and suspend leave no view model holding an
/// item value, a decrypted title or the passphrase, and the holder holds no unlocked vault and no opened version.
async fn vault_locks_with_seed_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("cnry-title-Qa71", PASSWORD)]).await;
    let mut d = D::new(w).await;
    let holds = |d: &D| {
        let s = format!("{:?}", d.app);
        s.contains(PASSWORD) || s.contains("cnry-title") || s.contains(PASS)
    };
    let open = |d: &D| matches!(&d.app.accounts.view, View::Vault(v) if v.open.is_some());
    for how in ["seed", "idle", "exit", "suspend"] {
        d.app.accounts.view = View::List;
        d.app.screen = scaas_tui::vm::Screen::Accounts;
        d.open_view(vec![Row::of(&st)]).await;
        d.unlock(PASS).await;
        d.key(KeyCode::Enter).await;
        assert!(open(&d));
        assert!(d.w.vaults.holds_items().await);
        assert!(!d.w.vaults.unlocked().await.is_empty());
        let it = d.view().item().unwrap();
        assert!(it.title.text(false).contains("cnry-title"), "the control");
        match how {
            "seed" => {
                let out = d.app.event(&scaas_sdk::Event::SeedLocked {
                    seed: d.w.seed.clone(),
                });
                assert!(out.contains(&Cmd::VaultsLock));
                d.go(out).await;
            }
            "idle" => {
                d.app.idle = scaas_tui::idle::Idle::new(1);
                d.app.tick(Duration::from_secs(1));
                let out = d.app.tick(Duration::from_secs(10_000));
                assert!(out.contains(&Cmd::VaultLockAll), "{out:?}");
                d.r.lock_all().await;
            }
            "exit" => {
                d.r.lock_all().await;
                d.app.suspend();
            }
            _ => {
                d.app.suspend();
                d.r.lock_all().await;
            }
        }
        assert!(!open(&d), "{how}: the view closed");
        assert!(!holds(&d), "{how}: nothing held by the App");
        assert!(d.w.vaults.unlocked().await.is_empty(), "{how}");
        assert!(!d.w.vaults.holds_items().await, "{how}");
        // the seed unlocked again for the next case
        let s = d.w.seed.clone();
        let _ =
            d.w.sdk
                .vault()
                .unlock(
                    s,
                    scaas_sdk::vault::Unlock::Passphrase(sec(b"river-otter-7 canary")),
                )
                .await;
        d.feed().await;
    }
}

/// The vault screens' goldens: the list (a pending vault and an accepted one), the items, an item with its secret hidden.
async fn vault_goldens_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&synthetic(true)), Row::of(&st)])
        .await;
    // the UAs' kinds as the registry line gives them (one read refused, by its code)
    let main = hex(&st.create.creator.0);
    d.app.msg(Msg::VaultKinds {
        chain: CHAIN.into(),
        r: vec![
            (hex(&[0x11; 32]), Ok(0x0132)),
            (hex(&[0x22; 32]), Err("UaUnregistered")),
            (main, Ok(0x0132)),
        ],
    });
    let mut frames = vec![("vault-list-80x40", golden::frame(&d.buffer(80, 40)))];
    d.key(KeyCode::Down).await;
    d.unlock(PASS).await;
    frames.push(("vault-items-80x24", golden::frame(&d.buffer(80, 24))));
    d.key(KeyCode::Enter).await;
    let item = golden::frame(&d.buffer(80, 24));
    assert!(!item.contains(PASSWORD));
    frames.push(("vault-item-80x24", item));
    for (n, f) in frames {
        // the vault's id is random (its nonce): drawn masked
        let masked = f.replace(&hex(&st.vault_id.0), &format!("0x{}", "v".repeat(64)));
        golden::check(n, &masked).unwrap();
    }
}

// ------------------------------------------------------------------ the async tests, each on its own runtime

#[test]
fn classical_seed_refused() {
    run(classical_seed_refused_())
}

#[test]
fn instance_from_the_catalogue() {
    run(instance_from_the_catalogue_())
}

#[test]
fn vault_unlock_secret_field() {
    run(vault_unlock_secret_field_())
}

#[test]
fn reveal_hidden_by_the_app() {
    run(reveal_hidden_by_the_app_())
}

#[test]
fn no_copy_of_a_secret() {
    run(no_copy_of_a_secret_())
}

#[test]
fn a_vault_listed_anew_is_unlocked_anew() {
    run(a_vault_listed_anew_is_unlocked_anew_())
}

#[test]
fn a_copy_names_its_home() {
    run(a_copy_names_its_home_());
}

#[test]
fn a_rekey_keeps_nobody_who_went() {
    run(a_rekey_keeps_nobody_who_went_())
}

#[test]
fn save_conflict_merge() {
    run(save_conflict_merge_())
}

#[test]
fn sent_only_within_review() {
    run(sent_only_within_review_())
}

#[test]
fn delete_says_bytes_stay() {
    run(delete_says_bytes_stay_())
}

#[test]
fn share_remove_lists_exposure() {
    run(share_remove_lists_exposure_())
}

#[test]
fn vault_records_reviewed() {
    run(vault_records_reviewed_())
}

#[test]
fn vault_locks_with_seed() {
    run(vault_locks_with_seed_())
}

#[test]
fn vault_goldens() {
    run(vault_goldens_())
}

/// Each UA a vault row names (the creator, the admins, the members) drawn with its registry kind: one `account ua-line` read
/// of the distinct UAs on the view's chain, through the Runner (here a chain the SDK has no chain profile for: the read's code
/// drawn); the kind, or the code of its read, under each UA; "reading" before an answer; an answer for another chain kept
/// nowhere.
async fn member_kinds_drawn_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&synthetic(true))]).await;
    let (a, b) = (hex(&[0x11; 32]), hex(&[0x22; 32]));
    let asked: Vec<(String, Vec<String>)> = d
        .sent
        .iter()
        .filter_map(|c| match c {
            Cmd::VaultKinds { chain, uas } => Some((chain.clone(), uas.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked,
        [(CHAIN.to_string(), vec![a.clone(), b.clone()])],
        "one read, each UA once"
    );
    let flat = |s: &str| s.replace(['\n', ' ', '│'], "");
    assert!(
        flat(&d.frame(80, 60)).contains(&format!("creator{a}kindnotread:")),
        "the Runner's answer drawn"
    );
    let kinds = |chain: &str, r: Vec<(String, Result<u16, &'static str>)>| Msg::VaultKinds {
        chain: chain.into(),
        r,
    };
    d.app.msg(kinds(
        CHAIN,
        vec![(a.clone(), Ok(0x0132)), (b.clone(), Err("UaUnregistered"))],
    ));
    d.app.msg(kinds("other", vec![(a.clone(), Ok(0x0101))]));
    let s = flat(&d.frame(80, 60));
    for want in [
        format!("creator{a}kind0x0132"),
        format!("admin{a}kind0x0132"),
        format!("member{a}kind0x0132keyid0"),
        format!("member{b}kindnotread:UaUnregisteredkeyid3"),
    ] {
        assert!(s.contains(&want), "{want}: {s}");
    }
    assert!(!s.contains("kind0x0101"), "another chain's answer");
    // before an answer: reading
    let s = flat(&list_of(&[Row::of(&synthetic(false))], None));
    assert!(s.contains(&format!("creator{a}kind:reading")), "{s}");
}

#[test]
fn member_kinds_drawn() {
    run(member_kinds_drawn_())
}

fn edit_of(out: &[Cmd]) -> (B32, Vec<String>) {
    let req = out.iter().find_map(|c| match c {
        Cmd::VaultWrite { req, .. } => Some(req),
        _ => None,
    });
    match req.map(|r| &**r) {
        Some(scaas_tui::vault::VaultReq::Edit { item, changes, .. }) => {
            (*item, changes.iter().map(|(n, _)| n.clone()).collect())
        }
        r => panic!("not an edit: {r:?} in {out:?}"),
    }
}

/// B-2 of the review of 2026-12-31: a stored value the edit form cannot hold is named with its size and never edited; an edit
/// of the title alone keeps it whole. The control: one as long as the field holds is there to edit.
async fn a_long_value_is_never_cut_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let (fits, long) = ("a".repeat(4096), "b".repeat(4097));
    let mut kept = login("long", PASSWORD);
    kept["notes"] = json!(long);
    let mut held = login("fits", PASSWORD);
    held["notes"] = json!(fits);
    let st = w.vault(&[], &[kept, held]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    let n = d.view().open.as_ref().unwrap().items.len();
    for _ in 0..n {
        d.key(KeyCode::Enter).await;
        let title = d.view().item().unwrap().title_text();
        d.op_form(VaultOp::Edit).await;
        let Some(Dialog::Form(f)) = &d.app.dialog else {
            panic!()
        };
        let notes = f.fields.iter().find(|x| x.name == "notes").unwrap();
        let (kept, size) = (notes.kept, notes.text_value().len());
        let frame = d.frame(120, 60);
        if title == "long" {
            assert_eq!((kept, size), (Some(4097), 0));
            assert!(frame.contains("kept as stored: 4097 bytes"), "{frame}");
        } else {
            assert_eq!((kept, size), (None, 4096));
            assert!(!frame.contains("kept as stored"), "{frame}");
        }
        let out = d.submit(&[("title", "renamed")]).await;
        let (_, changes) = edit_of(&out);
        assert_eq!(
            changes.contains(&"notes".to_string()),
            title != "long",
            "{title}: {changes:?}"
        );
        d.app.dialog = None;
        d.key(KeyCode::Esc).await;
        d.key(KeyCode::Down).await;
    }
}

#[test]
fn a_long_value_is_never_cut() {
    run(a_long_value_is_never_cut_())
}

/// B-1: an edit is of the item its form was opened on, whatever is selected at Enter; an item gone is refused by name.
async fn an_edit_is_of_the_item_its_form_named_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w
        .vault(&[], &[login("mail", PASSWORD), login("bank", PASSWORD)])
        .await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.key(KeyCode::Enter).await;
    let (item, title) = {
        let i = d.view().item().unwrap();
        (i.item, i.title_text())
    };
    d.op_form(VaultOp::Edit).await;
    assert!(d.frame(120, 60).contains(&title), "named on the form");
    fn open(d: &mut D) -> &mut scaas_tui::vm::vault::Open {
        match &mut d.app.accounts.view {
            View::Vault(v) => v.open.as_mut().unwrap(),
            _ => panic!(),
        }
    }
    // the list read again in another order: the same indexes now show the other item
    open(&mut d).items.reverse();
    assert_ne!(d.view().item().unwrap().item, item);
    let out = d.submit(&[("username", "bob")]).await;
    assert_eq!(edit_of(&out).0, item);
    d.app.dialog = None;
    // gone
    d.op_form(VaultOp::Edit).await;
    open(&mut d).items.clear();
    let out = d.submit(&[("username", "eve")]).await;
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(d.note(), Some(scaas_tui::vm::target::ITEM_GONE));
    // the view's own note: a page key moves the text only
    d.app.dialog = None;
    let View::Vault(v) = &mut d.app.accounts.view else {
        panic!()
    };
    v.note = Some(scaas_tui::vm::target::ITEM_GONE);
    d.frame(80, 24);
    d.key(KeyCode::PageDown).await;
    assert_eq!(d.view().note, Some(scaas_tui::vm::target::ITEM_GONE));
}

#[test]
fn an_edit_is_of_the_item_its_form_named() {
    run(an_edit_is_of_the_item_its_form_named_())
}

/// S9A-1 in an edit: its stored password is never added to, and never erased by a form that comes back. Typed: the new one
/// alone. Left empty, also after Esc from a review that held another: as it is stored, out of the changes. Backspace on the
/// empty field: erased, which the review names; Esc or typing takes that back. The field says each of these in a word.
async fn an_edit_replaces_keeps_or_erases_a_secret_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[login("mail", PASSWORD)]).await;
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.key(KeyCode::Enter).await;
    async fn to(d: &mut D, name: &str) {
        for _ in 0..8 {
            let Some(Dialog::Form(f)) = &d.app.dialog else {
                panic!("no form")
            };
            if f.fields[f.focus].name == name {
                return;
            }
            d.key(KeyCode::Tab).await;
        }
        panic!("no field {name}")
    }
    /// The password among the changes: `None` not named, `Some("")` erased.
    fn password(out: &[Cmd]) -> Option<String> {
        let req = out.iter().find_map(|c| match c {
            Cmd::VaultWrite { req, .. } => Some(req),
            _ => None,
        });
        let Some(scaas_tui::vault::VaultReq::Edit { changes, .. }) = req.map(|r| &**r) else {
            panic!("not an edit: {out:?}")
        };
        let (_, v) = changes.iter().find(|(n, _)| n == "password")?;
        Some(match v {
            pqvault_core::item::Field::Secret(b) => {
                b.with(|b| String::from_utf8(b.to_vec()).unwrap())
            }
            pqvault_core::item::Field::Plain(Value::Null) => String::new(),
            _ => panic!("the password in the clear"),
        })
    }
    /// The password's field as the form draws it.
    fn drawn(d: &mut D) -> String {
        let t = d.frame(120, 40);
        let l = t.lines().find(|l| l.contains("> password"));
        let l = l.unwrap_or_else(|| panic!("{t}"));
        l[l.find('(').unwrap()..=l.find(')').unwrap()].to_string()
    }
    d.op_form(VaultOp::Edit).await;
    to(&mut d, "password").await;
    assert_eq!(drawn(&mut d), "(unchanged)");
    d.typed("new-pw-one").await;
    assert_eq!(drawn(&mut d), "(replaced)");
    to(&mut d, "payer").await;
    let out = d.key(KeyCode::Enter).await;
    assert_eq!(password(&out).as_deref(), Some("new-pw-one"), "typed");
    // back from its review: another field edited, the password not typed again
    d.frame(120, 400);
    d.key(KeyCode::Esc).await;
    to(&mut d, "username").await;
    d.typed("x").await;
    to(&mut d, "payer").await;
    let out = d.key(KeyCode::Enter).await;
    assert_eq!(password(&out), None, "left empty: as it is stored");
    assert!(edit_of(&out).1.contains(&"username".to_string()));
    // typed again after Esc: that one alone
    d.frame(120, 400);
    d.key(KeyCode::Esc).await;
    to(&mut d, "password").await;
    d.typed("new-pw-two").await;
    to(&mut d, "payer").await;
    let out = d.key(KeyCode::Enter).await;
    assert_eq!(password(&out).as_deref(), Some("new-pw-two"), "typed again");
    d.frame(120, 400);
    d.key(KeyCode::Esc).await;
    to(&mut d, "password").await;
    assert_eq!(drawn(&mut d), "(unchanged)");
    // erased, taken back by Esc (the form stays) and by typing
    d.key(KeyCode::Backspace).await;
    assert_eq!(drawn(&mut d), "(will be erased)");
    d.key(KeyCode::Esc).await;
    assert_eq!(drawn(&mut d), "(unchanged)");
    d.key(KeyCode::Backspace).await;
    d.typed("z").await;
    assert_eq!(drawn(&mut d), "(replaced)");
    d.key(KeyCode::Backspace).await;
    assert_eq!(drawn(&mut d), "(unchanged)");
    d.key(KeyCode::Backspace).await;
    to(&mut d, "payer").await;
    let out = d.key(KeyCode::Enter).await;
    assert_eq!(password(&out).as_deref(), Some(""), "erased by the user");
    assert_eq!(
        value_of(&d.review(), "item.password"),
        Some(scaas_tui::vault::ERASED)
    );
}

/// An edit of the title alone keeps the stored password byte for byte in the version that lands. The control: the same edit
/// with a password typed lands that one.
async fn a_title_edit_keeps_the_password_() {
    const ODD: &str = " cnry \"\\\u{1}\n\u{e9}e\u{301}\u{1f511} ";
    let _h = HEAVY.lock().await;
    for (typed, want) in [(None, ODD), (Some("new-pw"), "new-pw")] {
        let w = world().await;
        let st = w.vault(&[], &[login("mail", ODD)]).await;
        let mut d = D::new(w).await;
        d.open_view(vec![Row::of(&st)]).await;
        d.unlock(PASS).await;
        d.key(KeyCode::Enter).await;
        let item = d.view().item().unwrap().item;
        d.op_form(VaultOp::Edit).await;
        let mut v = vec![("title", "renamed")];
        v.extend(typed.map(|t| ("password", t)));
        d.submit(&v).await;
        d.confirm().await;
        let it = d.w.latest(&st, item).await;
        assert_eq!(it.plain("title"), Some(&json!("renamed")));
        let Some(pqvault_core::item::Field::Secret(b)) = it.fields.get("password") else {
            panic!("no secret password")
        };
        assert!(b.with(|b| b == want.as_bytes()), "{typed:?}");
    }
}

#[test]
fn a_title_edit_keeps_the_password() {
    run(a_title_edit_keeps_the_password_())
}

#[test]
fn an_edit_replaces_keeps_or_erases_a_secret() {
    run(an_edit_replaces_keeps_or_erases_a_secret_())
}

/// A second review left with Esc gives its form back with what was typed: a form emptied by its copy would write empty fields.
async fn a_second_review_gives_the_form_back_() {
    let _h = HEAVY.lock().await;
    let w = world().await;
    let st = w.vault(&[], &[]).await;
    w.seam.st.lock().unwrap().fresh = Some("200000");
    let mut d = D::new(w).await;
    d.open_view(vec![Row::of(&st)]).await;
    d.unlock(PASS).await;
    d.op_form(VaultOp::NewNote).await;
    d.submit(&[("title", "n"), ("body", "typed text")]).await;
    d.confirm().await;
    assert!(d.app.review().is_some(), "a second review");
    // keys before its first frame are drained
    d.frame(120, 400);
    d.key(KeyCode::Esc).await;
    let Some(Dialog::Form(f)) = &d.app.dialog else {
        panic!("no form: {:?}", d.app.dialog)
    };
    let body = f.fields.iter().find(|x| x.name == "body").unwrap();
    assert_eq!(body.text_value(), "typed text");
}

#[test]
fn a_second_review_gives_the_form_back() {
    run(a_second_review_gives_the_form_back_())
}

/// What became of an operation is on the frame whatever is selected below it, under the UNAUDITED label.
#[test]
fn a_vault_note_is_on_the_frame() {
    let mut v = scaas_tui::vm::vault::Vault::new("a1", "s1", ua_key("s1"), CHAIN);
    v.set_rows(Ok((1..=12).map(nth_vault).collect()));
    v.note = Some(scaas_tui::vm::target::ITEM_GONE);
    v.step(100);
    let s = view_frame(&mut v);
    let flat = s.replace(['\n', ' ', '│'], "");
    assert!(
        flat.contains(&hex(&[12; 32])),
        "the control: the selection\n{s}"
    );
    assert!(s.contains(scaas_tui::vm::target::ITEM_GONE), "{s}");
    assert!(s.contains(scaas_tui::vm::vault::UNAUDITED), "{s}");
}
