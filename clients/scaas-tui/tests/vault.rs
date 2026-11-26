// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault screens (plan T14 part A; spec §5.10; CLI-PQV-04, CLI-PQV-08, CLI-PQV-11, CLI-TUI-05, CLI-TUI-16): the view
//! models and render functions over `pqvault-core`'s types, with fixed data (a `VaultState` as its own tests build one, item
//! versions as `open_latest` returns them). Only in a build with `pqvault`.
#![cfg(feature = "pqvault")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use pqvault_core::records::{hex, Addr, Bytes, MemberKey, Num, VaultCreate, B32};
use pqvault_core::{Instance, ItemVersion, VaultState};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use scaas_tui::input::secret::PLACEHOLDER;
use scaas_tui::ui::Look;
use scaas_tui::vm::vault::{offers, Item, Offer, Row, REVEAL, UNAUDITED};
use serde_json::json;
use std::time::Duration;

const LOOK: Look = Look {
    colour: false,
    ascii: false,
};
/// high-entropy canaries: an item's secret values
const PASSWORD: &str = "cnry-pw-7Qx2Lm9Vt4Rk";
const TOTP: &str = "CNRYTOTPJBSWY3DPEHPK3PXP";
const SSH: &str = "cnry-ssh-AAAAC3NzaC1lZDI1";
const CARD: &str = "4111999988887777";

fn state(pending: bool) -> VaultState {
    let creator = B32([0x11; 32]);
    let me = B32([0x22; 32]);
    VaultState {
        at: Instance {
            chain: "anvil".into(),
            chain_id: 31337,
            contract: Addr([0xaa; 20]),
        },
        chain_uid: B32([1; 32]),
        vault_id: B32([0x33; 32]),
        create: VaultCreate {
            creator,
            nonce: Num(1),
            mode: Num(0),
            home_chain: B32([1; 32]),
            home_vault_contract: Addr([0xaa; 20]),
            admins: vec![creator],
            members: vec![
                MemberKey {
                    ua: creator,
                    key_id: Num(0),
                    via: B32::default(),
                },
                MemberKey {
                    ua: me,
                    key_id: Num(3),
                    via: B32::default(),
                },
            ],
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

fn version(n: u8, v: serde_json::Value) -> ItemVersion {
    ItemVersion {
        item_id: B32([n; 32]),
        version: 1,
        version_count: 1,
        epoch_id: B32([9; 32]),
        author: B32([0x22; 32]),
        value: Ok(v),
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

fn list_of(rows: &[Row]) -> String {
    draw(|f| {
        scaas_tui::ui::vault::list(f, f.area(), rows, Some(0), LOOK);
    })
}

fn item_of(it: &Item) -> String {
    draw(|f| {
        scaas_tui::ui::vault::item(f, f.area(), it, None, LOOK);
    })
}

/// CLI-PQV-11: a vault the user did not create and has not accepted is drawn with its creator, admins and members (each
/// member's key id) and offers accept and decline only: never an unlock (so never its items). The control: the same vault
/// accepted offers the unlock and no accept.
#[test]
fn pending_vault_shown_only() {
    let r = Row::of(&state(true));
    assert_eq!(offers(&r), &[Offer::Accept, Offer::Decline]);
    let s = list_of(std::slice::from_ref(&r));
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
    let ok = Row::of(&state(false));
    assert_eq!(offers(&ok), &[Offer::Unlock], "the control");
    let s = list_of(&[ok]);
    assert!(
        !s.contains("pending") && s.contains("offers    unlock"),
        "{s}"
    );
}

/// CLI-PQV-08: the label first on the list, an item and an empty list.
#[test]
fn unaudited_label() {
    let first = |s: &str| s.lines().next().unwrap_or_default().trim_end().to_string();
    assert_eq!(first(&list_of(&[Row::of(&state(false))])), UNAUDITED);
    assert_eq!(first(&list_of(&[])), UNAUDITED);
    for it in items() {
        assert_eq!(first(&item_of(&it)), UNAUDITED);
    }
    assert!(UNAUDITED.contains("UNAUDITED"));
}

/// CLI-PQV-04: a login's `password`, a `totp`'s `secret`, an `sshKey`'s `privateKey`, a card's number: drawn as the fixed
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
        let i = it
            .fields
            .iter()
            .position(|f| f.secret())
            .expect("a secret field");
        assert!(it.reveal(i, Duration::ZERO));
        assert!(item_of(it).contains(canary), "the control: revealed");
    }
    let s = item_of(&items()[0]);
    assert!(s.contains("ann"), "a login's username is public");
    let s = item_of(&items()[2]);
    assert!(s.contains("ssh-ed25519 pub"), "a public key is public");
}

/// CLI-PQV-04, CLI-TUI-16: the reveal key shows that one field; a public field is never "revealed"; after 30 s of the clock it
/// is hidden (and `tick` says so, for the overwrite and two frames); `hide` (a lock, a screen change, leaving) does the same.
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
    assert!(
        !it.reveal(user, Duration::ZERO),
        "a public field has no reveal"
    );
    let t0 = Duration::from_secs(100);
    assert!(it.reveal(pw, t0));
    let s = item_of(&it);
    assert!(s.contains(PASSWORD) && !s.contains(TOTP), "that field only");
    assert!(!it.tick(t0 + REVEAL - Duration::from_millis(1)));
    assert!(item_of(&it).contains(PASSWORD));
    assert!(it.tick(t0 + REVEAL), "hidden at 30 s");
    assert!(!item_of(&it).contains(PASSWORD));
    assert!(!it.tick(t0 + REVEAL * 2), "once");
    assert!(it.reveal(otp, t0));
    assert!(it.hide(), "a lock, a screen change, leaving");
    assert!(!item_of(&it).contains(TOTP));
    assert!(!it.hide());
}

/// CLI-TUI-05: a title and a note holding U+202E, an OSC 52 sequence and `https://` are drawn escaped: no control byte on
/// the frame, no `://`.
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
}

/// An item of a type `pqvault-core` does not write: drawn as unsupported with its type and title, no field drawn.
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
    let mut bad = version(2, json!(null));
    bad.value = Err(pqvault_core::Error::Unreadable);
    assert!(item_of(&Item::of(&bad)).contains("cannot be read on this device"));
}

const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const TWELVE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn sec(b: &[u8]) -> std::sync::Arc<scaas_sdk::app_core::SecretBytes> {
    let s = scaas_sdk::app_core::SecretBytes::new(b.len()).unwrap();
    s.with_mut(|m| m.copy_from_slice(b));
    std::sync::Arc::new(s)
}

fn ua_key(seed: &str, kind: u16) -> scaas_sdk::op::KeyRef {
    scaas_sdk::op::KeyRef::Ua {
        seed: seed.into(),
        kind,
        account: pqvault_core::PQV_ACCOUNT,
        index: 1,
    }
}

/// CLI-PQV-06 through the TUI's vault holder: a 12-word seed set and a native key are `SeedNotPqRooted`, a classical kind
/// `UaKindNotPq`, before any call (pqvault-core's P1; its own tests prove no SDK call). A pending vault is refused by the TUI
/// (`Pending`) before `unlock` is called; the control, the same state accepted, reaches pqvault-core (which refuses a vault
/// with no epoch, `ChainUnverified`). `lock_all` leaves nothing unlocked.
#[tokio::test(flavor = "multi_thread")]
async fn classical_seed_refused() {
    use scaas_sdk::vault::{ImportWords, MemoryStore};
    use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
    let sdk = Sdk::open(SdkConfig {
        profiles: vec![],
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
    let v = scaas_tui::vault::Vaults::new(pqvault_core::PqVault::new(sdk).unwrap());
    let at = state(false).at;
    for (k, want) in [
        (ua_key(&ids[1], pqvault_core::FNDSA512), "SeedNotPqRooted"),
        (
            scaas_sdk::op::KeyRef::Native {
                seed: ids[0].clone(),
                network: "evm".into(),
                index: 0,
            },
            "SeedNotPqRooted",
        ),
        (ua_key(&ids[0], 0x0108), "UaKindNotPq"),
    ] {
        assert_eq!(v.list(&k, &at).await.err(), Some(want));
    }
    let k = ua_key(&ids[0], pqvault_core::FNDSA512);
    let mut s = state(true);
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

/// Every `pqvault-core` code the vault holder returns has its line in the TUI's table (spec §11).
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
        V::Conflict(pqvault_core::Merge::Clean(json!({}))),
        V::Sdk(scaas_sdk::SdkError::Argument),
    ] {
        let c = scaas_tui::vault::code(&e);
        assert!(scaas_tui::ui::messages::message(c).is_some(), "{c}");
    }
}
