// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault end to end on `anvil` through the real SDK and `pqvault-core` (gate `tui-e2e-vault`, ignored by default: needs
//! `anvil`, `forge` and `cast` in PATH and `smartcontracts/evm/lib`; a `pqvault`, `dev-chain-profiles` and `test-hooks` build). The
//! chain is the SDK e2e's (`clients/scaas-sdk/tests/common/anvil.rs`): the contracts' own `script/Deploy.s.sol` with
//! `DEPLOY_PQVAULT` (PqVault on the factory's generic path, class 4, and one instance, `NOTICE_PERIOD` 0), as PqVault's own e2e
//! deploys it. Before the binary starts, the fixture works through the SDK and `pqvault-core` on the run's data directory: the
//! repository seed imported under a random canary passphrase, its EVM key 0 funded (the payer), its main UA (FN-DSA-512) and
//! per-vault UAs 0 and 1 registered with their KEM keys, the index vault and a personal vault (a random canary passphrase)
//! created and the personal one accepted into the index (decisions §42 T14a (i): the TUI offers no new vault, its per-vault
//! UA is registered first). Then the real binary on a pseudo-terminal: the seed unlocked, the vault view of the main UA row
//! (the instance from the factory catalogue), the personal vault unlocked by its passphrase, a `login` item created (its
//! password a third canary) through the review and the confirm, landed, the items read again, the item opened, its password
//! revealed, the item left, lock all, quit. The byte scan: neither passphrase anywhere, the password only between its reveal
//! and the overwrite that leaving the item writes, nothing outside the allow-list (no OSC, DCS, APC, PM). Local only.
#![cfg(all(
    feature = "dev-chain-profiles",
    feature = "test-hooks",
    feature = "pqvault"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../scaas-sdk/tests/common/anvil.rs"]
mod anvil_chain;
#[path = "support/pty.rs"]
mod pty;

use anvil_chain::{anvil, chain_uid_at, deploy, funded_holder, REPO};
use pqvault_core::records::{hex, unhex, Addr, MemberKey, Num, B32};
use pqvault_core::{Instance, Mode, Passphrase, PqVault, VaultInfo, VaultState, FNDSA512};
use pty::{contains, dirs, foreign_sequences, screen, Pty};
use scaas_sdk::account::{AddNative, AddUa, PaymentKemAttrs, Register, RegisterAttrs};
use scaas_sdk::app_core::AppCall;
use scaas_sdk::op::{KeyRef, OpState};
use scaas_sdk::vault::{FileStore, ImportWords};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// 128 random bits from the standard library's hasher keys, as hex, after `tag`.
fn canary(tag: &str) -> String {
    use std::hash::BuildHasher;
    let r = std::hash::RandomState::new();
    format!(
        "{tag}{:016x}{:016x}",
        r.hash_one(std::process::id()),
        r.hash_one(std::time::SystemTime::now())
    )
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

fn rows_of(s: &vt100::Screen) -> Vec<String> {
    s.rows(0, s.size().1.get()).collect()
}

fn text(p: &Pty) -> String {
    rows_of(&screen(&p.bytes())).join("\n")
}

fn marks(b: &[u8]) -> usize {
    b.windows(scaas_tui::INPUT_MARK.len())
        .filter(|w| *w == scaas_tui::INPUT_MARK)
        .count()
}

/// `bytes` written as one piece, then the frame the TUI drew after taking it: the screen's rows.
fn key(p: &mut Pty, bytes: &[u8]) -> Vec<String> {
    let n = marks(&p.bytes());
    p.write(bytes);
    assert!(
        p.wait_until(pty::DEADLINE, |b| marks(b) > n),
        "no frame after a key"
    );
    rows_of(&screen(&p.bytes()))
}

fn shows(p: &Pty, d: Duration, what: &str) -> bool {
    p.wait_until(d, |b| rows_of(&screen(b)).join("\n").contains(what))
}

fn wait(p: &Pty, d: Duration, what: &str) {
    assert!(shows(p, d, what), "never shown: {what:?}\n{}", text(p));
}

/// Whether the screen replayed from `b` showed `what` at an input mark in `from..=to` (or at the end, when `to` is it).
fn on_screen(b: &[u8], from: usize, to: usize, what: &str) -> bool {
    let nz = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    let mut v = vt100::Parser::new(nz(24), nz(80), 0);
    let mark = scaas_tui::INPUT_MARK;
    let mut at = 0;
    for (i, w) in b.windows(mark.len()).enumerate() {
        if w == mark {
            v.process(&b[at..i]);
            at = i;
            if (from..=to).contains(&i) && v.screen().contents().contains(what) {
                return true;
            }
        }
    }
    v.process(&b[at..]);
    to >= b.len() && v.screen().contents().contains(what)
}

/// Down until the selected line (`> `) holds `what`.
fn select(p: &mut Pty, what: &str) {
    for _ in 0..64 {
        let rows = rows_of(&screen(&p.bytes()));
        if rows.iter().any(|r| r.contains("> ") && r.contains(what)) {
            return;
        }
        key(p, b"\x1b[B");
    }
    panic!("{what} never selected: {}", text(p));
}

async fn follow(sdk: &Arc<Sdk>, op: String) -> OpState {
    for _ in 0..240 {
        let s = sdk.op().state(op.clone()).await.unwrap();
        if s.is_terminal() {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    sdk.op().state(op).await.unwrap()
}

/// The fixture's operations (their ids), told apart from the binary's on the activity screen.
static KNOWN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn known(op: &str) {
    KNOWN.lock().unwrap().push(op.to_string());
}

/// `key`'s UA registered with its KEM key through the SDK, each write followed to `Landed` (PqVault's e2e's `register`).
async fn register(sdk: &Arc<Sdk>, key: &KeyRef, payer: &KeyRef) {
    let acc = sdk.account();
    let reviewed = acc
        .review_register(Register {
            key: key.clone(),
            chain: "anvil".into(),
            attrs: RegisterAttrs {
                pqz_key: false,
                kem: true,
                payment_kem: PaymentKemAttrs::NONE,
            },
            payer: payer.clone(),
        })
        .await
        .unwrap();
    for w in acc.prepare_register(reviewed).await.unwrap() {
        // `None`: stored on chain already, no transaction
        let Some(q) = acc.quote_registry_write(w.clone()).await.unwrap() else {
            continue;
        };
        let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
        known(&op);
        let s = follow(sdk, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
    }
}

async fn send(sdk: &Arc<Sdk>, call: AppCall) {
    let op = sdk.wallet().submit_native_send(call.quote).await.unwrap();
    known(&op);
    let s = follow(sdk, op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
}

/// A vault of `key` alone at `at` (PqVault's e2e's `create`).
async fn create(
    pv: &PqVault,
    sdk: &Arc<Sdk>,
    payer: &KeyRef,
    at: &Instance,
    key: &KeyRef,
    pass: &Passphrase,
    name: &str,
) -> VaultState {
    let me = MemberKey {
        ua: pv.ua(key).unwrap(),
        key_id: Num(0),
        via: B32::default(),
    };
    let info = VaultInfo {
        name: name.into(),
        shared: false,
        icon: None,
        settings: None,
    };
    let p = pv
        .create_vault(key, &info, &[me], at, Mode::Portable, pass, payer.clone())
        .await
        .unwrap();
    let c = pv.confirm(p).await.unwrap();
    send(sdk, c.call.unwrap()).await;
    let s = c.signed;
    let vid = pqvault_core::records::vault_id(
        s.record.creator,
        s.record.nonce.0,
        0,
        s.record.home_chain,
        s.record.home_vault_contract,
    );
    pv.load(at, vid, pv.ua(key).unwrap()).await.unwrap()
}

/// On its own runtime with 8 MiB worker stacks (the TUI tests' `run`: pqvault-core's work overflows the default 2 MiB at
/// opt-level 0).
#[test]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-e2e-vault)"]
fn tui_vault_on_anvil() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(vault_on_anvil())
}

async fn vault_on_anvil() {
    let (pass, vpass, pw) = (canary("e2e"), canary("vlt"), canary("pwd"));
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-tui-vault-testnet"),
        &[("DEPLOY_PQVAULT", "true"), ("NOTICE_PERIOD", "0")],
    );
    let s = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let (registry, factory, instance) =
        (s("ua_registry"), s("token_factory"), s("pqvault_instance"));
    println!("\nSTEP 0 deploy: PqVault instance {instance}");
    let uid = chain_uid_at(rpc); // the derived word (NET-ALL-0022)
    let chain_profile = json!({"chain_profiles": [{"key": "anvil", "family": "Evm", "chain_id": 31337, "chain_uid": uid,
        "rpc": [{"url": rpc}], "finality": {"Depth": 0}, "tx_gas_cap": 16777216, "registry": registry,
        "factory": factory, "router": null, "max_valid_secs": null,
        // a registration is quoted from the gas rows alone (pqvault-core's e2e opts in the same)
        "gas_opt_in": ["reference"]}]})
    .to_string();
    let d = dirs();
    let pf = d.path().join("chain profiles.json");
    std::fs::write(&pf, &chain_profile).unwrap();

    // the fixture: the seed, its rows and UAs, the two vaults, through the SDK and pqvault-core on the run's data directory
    let personal = {
        let sdk = Sdk::open(SdkConfig {
            chain_profiles: scaas_tui::chain_profiles::parse(&chain_profile)
                .map_err(|r| r.code)
                .unwrap(),
            store: FileStore::new(d.path().join("data").join("scaas")).unwrap(),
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
                label: "seed".into(),
                words: sec(REPO),
                vault_passphrase: sec(&pass),
            })
            .await
            .unwrap()
            .id;
        let acc = sdk.account();
        acc.add_ua(AddUa {
            seed: seed.clone(),
            kind: FNDSA512,
            account: 0,
            index: 0,
            name: "ua-main".into(),
        })
        .await
        .unwrap();
        acc.add_native(AddNative {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
            name: "payer".into(),
        })
        .await
        .unwrap();
        let payer = KeyRef::Native {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        let main = KeyRef::Ua {
            seed: seed.clone(),
            kind: FNDSA512,
            account: 0,
            index: 0,
        };
        let (k0, k1) = (PqVault::vault_key(&seed, 0), PqVault::vault_key(&seed, 1));
        for k in [&main, &k0, &k1] {
            register(&sdk, k, &payer).await;
        }
        println!("STEP 0 the main UA and per-vault UAs 0 and 1 registered");
        let pv = PqVault::new(sdk.clone()).unwrap();
        let at = Instance {
            chain: "anvil".into(),
            chain_id: 31337,
            contract: Addr(unhex(&instance, 20).unwrap().try_into().unwrap()),
        };
        let idx = create(&pv, &sdk, &payer, &at, &k0, &Passphrase::Off, "index").await;
        let per = create(
            &pv,
            &sdk,
            &payer,
            &at,
            &k1,
            &Passphrase::On(sec(&vpass)),
            "personal",
        )
        .await;
        let iu = pv.unlock(&k0, idx, &Passphrase::Off).await.unwrap();
        let p = pv
            .accept(&iu, &per, true, Some(1), payer.clone())
            .await
            .unwrap();
        send(&sdk, pv.confirm(p).await.unwrap().call.unwrap()).await;
        println!("STEP 0 the index and personal vaults created, the personal one accepted");
        drop(pv);
        let _ = sdk.vault().lock_all().await;
        hex(&per.vault_id.0)
    };

    // step 1: the real binary; the seed unlocked by its passphrase in the secret field
    let mut p = Pty::spawn(&["--chain-profiles", pf.to_str().unwrap()], &[], d);
    wait(&p, pty::DEADLINE, "q quit");
    wait(&p, pty::DEADLINE, "> locked");
    key(&mut p, b"\r");
    wait(&p, pty::DEADLINE, "The seed's vault passphrase");
    p.write(pass.as_bytes());
    wait(&p, pty::DEADLINE, "(secret)");
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "> unlocked");
    println!("STEP 1 unlock: ok");

    // step 2: the vault view of the main UA row: the instance from the catalogue, the vaults listed
    p.write(b"\t");
    wait(&p, pty::DEADLINE, "ua-main");
    select(&mut p, "ua-main");
    key(&mut p, b"o");
    wait(&p, pty::DEADLINE, "Operations of this account");
    select(&mut p, "PqVault: your vaults");
    p.write(b"\r");
    wait(
        &p,
        Duration::from_secs(60),
        "from the factory catalogue (class 4)",
    );
    wait(&p, pty::DEADLINE, &instance[..40]);
    // the listing (the index vault and the personal one; the frame holds one row): the personal one selected
    wait(&p, Duration::from_secs(120), "offers    unlock");
    select(&mut p, &personal[..40]);
    println!("STEP 2 list: the personal vault listed");

    // step 3: the personal vault unlocked by its passphrase
    wait(&p, pty::DEADLINE, "offers    unlock");
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "Unlock the vault");
    key(&mut p, vpass.as_bytes());
    key(&mut p, b"\r");
    wait(&p, Duration::from_secs(120), "Items");
    println!("STEP 3 vault unlock: ok");

    // step 4: a login item through the review and the confirm
    key(&mut p, b"o");
    select(&mut p, "A new login");
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "A new login");
    // each piece in its own batch (`key` waits for the frame after it): an Enter never inside a paste burst
    for (i, v) in ["mail", "ann", pw.as_str(), "", ""].iter().enumerate() {
        if !v.is_empty() {
            key(&mut p, v.as_bytes());
        }
        key(&mut p, if i == 4 { b"\r" } else { b"\t" });
    }
    wait(
        &p,
        Duration::from_secs(120),
        "Every line below is what you sign",
    );
    // a review read: the first pass to its prompt, the quote's answer in (it empties what was seen), then the second pass
    // from the top; `Ctrl-Y` after 800 ms
    let read = |p: &mut Pty, prompt: &str, quoted: &[&str]| {
        let to_end = |p: &mut Pty| {
            let mut downs = 0;
            while !key(p, b"\x1b[B").join("\n").contains(prompt) {
                downs += 1;
                assert!(downs < 600, "the review never ended: {}", text(p));
            }
            downs
        };
        let downs = to_end(p);
        assert!(
            p.wait_until(Duration::from_secs(60), |b| {
                let s = rows_of(&screen(b)).join("\n");
                quoted.iter().any(|q| s.contains(q))
            }),
            "no quote: {}",
            text(p)
        );
        for _ in 0..downs + 5 {
            key(p, b"\x1b[A");
        }
        to_end(p);
        let doc = text(p);
        assert!(!doc.contains(pw.as_str()), "the review drew the password");
        std::thread::sleep(Duration::from_millis(800));
        p.write(b"\x19");
    };
    // the vault write's review (CLI-SDK-0036): signed on this confirm, quoted from the gas rows or unquoted
    read(
        &mut p,
        "Ctrl-Y: sign, then send or review again",
        &["max cost", "unquoted: no gas row"],
    );
    // CLI-PQV-0018: sent at once within the reviewed quote, else a second review of the fresh one and its own confirm
    assert!(
        p.wait_until(Duration::from_secs(120), |b| {
            let s = rows_of(&screen(b)).join("\n");
            s.contains("second review") || s.contains("landed")
        }),
        "neither sent nor reviewed again: {}",
        text(&p)
    );
    if rows_of(&screen(&p.bytes()))
        .join("\n")
        .contains("second review")
    {
        println!("STEP 4 the fresh quote is not within the reviewed one: a second review");
        read(&mut p, "Ctrl-Y: sign and send", &["max cost"]);
    }
    // the activity screen: a landed row whose op is none of the fixture's
    let landed = |b: &[u8]| {
        let rows = rows_of(&screen(b));
        let known = KNOWN.lock().unwrap();
        rows.windows(2).any(|w| {
            w[0].contains("landed")
                && w[1].split_once("op ").is_some_and(|(_, rest)| {
                    let id: String = rest.chars().take(36).collect();
                    id.len() == 36 && !known.contains(&id)
                })
        })
    };
    assert!(
        p.wait_until(Duration::from_secs(120), landed),
        "never landed: {}",
        text(&p)
    );
    println!("STEP 4 login item: landed");

    // step 5: the items read again (back to the accounts screen's vault view, its list, Enter on the unlocked vault), the
    // item opened, its password revealed, the item left
    key(&mut p, b"\x1b[Z");
    wait(&p, pty::DEADLINE, "Items");
    key(&mut p, b"\x1b");
    wait(&p, pty::DEADLINE, "offers    unlock");
    key(&mut p, b"\r");
    wait(&p, Duration::from_secs(120), "mail");
    select(&mut p, "mail");
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "(secret)");
    let before = p.bytes().len();
    select(&mut p, "password");
    p.write(b"v");
    wait(&p, pty::DEADLINE, &pw);
    p.settle();
    let shown = p.bytes().len();
    p.write(b"\x1b");
    let ok = p.wait_until(pty::DEADLINE, |b| {
        let s = screen(b).contents();
        s.contains("Items") && !s.contains(pw.as_str())
    });
    assert!(ok, "{}", text(&p));
    p.settle();
    let left = p.bytes().len();
    println!("STEP 5 reveal: ok");

    // step 6: lock all, quit, the byte stream
    p.write(b"L");
    wait(&p, pty::DEADLINE, "> locked");
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    for c in [&pass, &vpass] {
        assert!(
            !contains(&b, c.as_bytes()),
            "a passphrase reached the terminal"
        );
    }
    // the bytes, and every frame as the terminal showed it (ratatui skips a cell that did not change, so a value drawn over
    // another need not be contiguous in the stream)
    assert!(!contains(&b[..before], pw.as_bytes()), "before the reveal");
    assert!(!on_screen(&b, 0, before, &pw), "before the reveal");
    assert!(
        on_screen(&b, before, shown, &pw),
        "the control: the reveal drew it"
    );
    let clear = scaas_tui::term::clear_bytes(80, 24);
    let gone = b[shown..]
        .windows(clear.len())
        .position(|w| w == clear.as_slice())
        .map(|i| shown + i + clear.len())
        .expect("no overwrite after the reveal");
    assert!(gone <= left, "no overwrite when the item was left");
    assert!(!contains(&b[gone..], pw.as_bytes()), "after the overwrite");
    assert!(!on_screen(&b, gone, b.len(), &pw), "after the overwrite");
    for c in [&pass, &vpass] {
        assert!(!on_screen(&b, 0, b.len(), c), "a passphrase drawn");
    }
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
    println!("STEP 6 lock and scan: ok");
}
