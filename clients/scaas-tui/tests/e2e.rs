// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T11: the TUI end to end on `anvil` through the real SDK (gate `tui-e2e`, ignored by default: needs `anvil`, `forge` and
//! `cast` in PATH and `smartcontracts/evm/lib`; a `dev-chain-profiles` build, which takes the anvil chain profile from a file, with
//! `test-hooks` for the PTY harness's input marks and the Runner's operation count). The SDK e2e's chain
//! (`clients/scaas-sdk/tests/common/anvil.rs`: the contracts' own `script/Deploy.s.sol`, a demo `NormalToken` holding half its
//! supply for the repository seed's EVM key 0, no scaas-node: the pay is self-relayed by that key). The repository seed is
//! imported into the run's data directory through the SDK before the binary starts; then the real binary on a pseudo-terminal:
//! the seed unlocked by its passphrase (a random canary) in the secret field, the token balance on the balances screen, a
//! `mtxPay` typed into the pay form (its payer the picker's default: the funded native account), its review checked against
//! every `ReviewField` the SDK gives for the same request, the confirm refused before the end, the review scrolled, the
//! self-relay quote with its payer row, the confirm, the activity row in flight then `landed`, the balance moved by the
//! amount, lock all, quit. Then the byte stream: no canary byte, nothing
//! outside the allow-list (no OSC, DCS, APC, PM), and no replayed screen shows the canary. Local only.
#![cfg(all(feature = "dev-chain-profiles", feature = "test-hooks"))]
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

use anvil_chain::{anvil, cast, chain_uid_at, deploy, funded_holder, REPO};
use pty::{contains, dirs, foreign_sequences, screen, Pty};
use scaas_sdk::account::AddNative;
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{FileStore, ImportWords};
use scaas_sdk::wallet::{Envelope, Pay, PayBody, PayMeta};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const PAY_NO: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
const VALUE: u128 = 1000;
const HALF: u128 = 500_000_000_000;

/// A passphrase no one typed before: 128 random bits from the standard library's hasher keys, as hex.
fn canary() -> String {
    use std::hash::BuildHasher;
    let r = std::hash::RandomState::new();
    format!(
        "e2e{:016x}{:016x}",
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
    p.wait_until(d, |b| {
        rows_of(&screen(b))
            .join("\n")
            .to_ascii_lowercase()
            .contains(&what.to_ascii_lowercase())
    })
}

fn wait(p: &Pty, d: Duration, what: &str) {
    assert!(shows(p, d, what), "never shown: {what:?}\n{}", text(p));
}

/// A frame's text with every space and border character removed (a wrapped value reads whole).
fn squeezed(rows: &[String]) -> String {
    rows.iter()
        .flat_map(|r| r.chars())
        .filter(|c| !c.is_whitespace() && *c != '|')
        .collect()
}

fn balance_ua(rpc: &str, token: &str, who: &str) -> u128 {
    let b = cast(&[
        "call",
        token,
        "balanceOfUA(bytes32)(uint256)",
        who,
        "--rpc-url",
        rpc,
    ]);
    b.split_whitespace().next().unwrap().parse().unwrap()
}

fn ops(f: &std::path::Path) -> String {
    std::fs::read_to_string(f).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-e2e)"]
async fn tui_pay_on_anvil() {
    let pass = canary();
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-tui-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc); // the derived word (NET-ALL-0022)
                                 // the SDK e2e's chain profile: Depth(0) (anvil mines a block per transaction), its measured mtxPay row
    let gas = scaas_sdk::GasRows {
        base: vec![
            scaas_sdk::GasBase {
                entry: "mtxPay".into(),
                kind: "token".into(),
                variant: None,
                fresh: true,
                gas: 400_000,
                per_byte: None,
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                per_item_also: None,
                regular: None,
            },
            scaas_sdk::GasBase {
                // the SDK e2e's `with_tx`: the self-relay's own transaction
                entry: "transaction".into(),
                kind: "evm".into(),
                variant: None,
                fresh: false,
                gas: 21_000,
                per_byte: Some(scaas_sdk::GasPerByte {
                    input: "calldata".into(),
                    gas: 64,
                }),
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                per_item_also: None,
                regular: None,
            },
        ],
        verify: vec![scaas_sdk::GasVerify {
            line: Default::default(),
            signer: 0,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        }],
    };
    let chain_profile = json!({"chain_profiles": [{"key": "anvil", "family": "Evm", "chain_id": 31337, "chain_uid": uid,
        "rpc": [{"url": rpc}], "finality": {"Depth": 0}, "tx_gas_cap": 16777216, "registry": null, "factory": null,
        "router": null, "max_valid_secs": null, "tokens": [{"address": token, "symbol": "DEMO", "decimals": 0}],
        "gas": serde_json::to_value(&gas).unwrap()}]})
    .to_string();
    let d = dirs();
    let pf = d.path().join("chain profiles.json");
    std::fs::write(&pf, &chain_profile).unwrap();
    let opsf = d.path().join("ops");
    let to = format!("0x{}{}", "00".repeat(12), "cafe".repeat(10));
    let valid = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600)
        .to_string();

    // the fixture's keystore: the repository seed imported into the run's data directory (the TUI's `XDG_DATA_HOME/scaas`)
    // with its EVM key 0; the same pay prepared there for the review's reference (prepared, never signed nor sent)
    let reference = {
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
                label: "main".into(),
                words: sec(REPO),
                vault_passphrase: sec(&pass),
            })
            .await
            .unwrap()
            .id;
        sdk.account()
            .add_native(AddNative {
                seed: seed.clone(),
                network: "evm".into(),
                index: 0,
                name: "payer".into(),
            })
            .await
            .unwrap();
        let p = sdk
            .wallet()
            .prepare_pay(Pay {
                signer: KeyRef::Native {
                    seed: seed.clone(),
                    network: "evm".into(),
                    index: 0,
                },
                chain: "anvil".into(),
                token: token.clone(),
                to: to.clone(),
                value: VALUE.to_string(),
                meta: PayMeta {
                    salt: None,
                    pay_no: Some(PAY_NO.into()),
                    save: false,
                    body: PayBody::Note { note: "tui".into() },
                },
                envelope: Envelope {
                    valid_until: valid.parse().unwrap(),
                    mode: 0,
                    relayer: None,
                    fee: "0".into(),
                    fee_recipient: None,
                },
            })
            .await
            .unwrap();
        let fields = p.review();
        let _ = sdk.vault().lock_all().await;
        fields
    };
    assert!(!reference.is_empty());
    let before_to = balance_ua(rpc, &token, &to);

    // step 1: the real binary; the seed unlocked by its passphrase in the secret field
    let mut p = Pty::spawn(
        &["--chain-profiles", pf.to_str().unwrap()],
        &[("SCAAS_TUI_TEST_OPS", opsf.to_str().unwrap())],
        d,
    );
    wait(&p, pty::DEADLINE, "q quit");
    wait(&p, pty::DEADLINE, "> locked");
    key(&mut p, b"\r");
    wait(&p, pty::DEADLINE, "The seed's vault passphrase");
    p.write(pass.as_bytes());
    wait(&p, pty::DEADLINE, "(secret)");
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "> unlocked");
    println!("\nSTEP 1 unlock: ok");

    // step 2: the balances screen shows the fixture's token balance
    p.write(b"\t");
    wait(&p, pty::DEADLINE, &holder);
    p.write(b"\r");
    wait(&p, pty::DEADLINE, "DEMO");
    wait(&p, pty::DEADLINE, &HALF.to_string());
    println!("STEP 2 balance: ok");

    // step 3: the pay form, typed field by field
    p.write(b"\x1b");
    wait(&p, pty::DEADLINE, "p pay");
    p.write(b"p");
    wait(&p, pty::DEADLINE, "Pay (with its PayMeta)");
    let typed = [
        token.as_str(),
        &to,
        &VALUE.to_string(),
        PAY_NO,
        "no",
        "tui",
        &valid,
        "0",
        "0",
        "",
        "",
        "self-relay",
        // the payer: the picker's default (CLI-TUI-0013), the seed's native account whose balance on anvil is above 0
        "",
    ]
    .map(String::from);
    for (i, v) in typed.iter().enumerate() {
        if !v.is_empty() {
            p.write(v.as_bytes());
        }
        if i + 1 == typed.len() {
            wait(&p, pty::DEADLINE, &format!("* {holder}"));
            p.write(b"\r");
        } else {
            p.write(b"\t");
        }
    }
    wait(&p, pty::DEADLINE, "Every line below is what you sign");
    // the confirm before the end: refused, nothing sent (one prepare ran)
    std::thread::sleep(Duration::from_millis(700));
    key(&mut p, b"\x19");
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(ops(&opsf), "ops=1\n", "a confirm before the end ran");
    assert!(text(&p).contains("Every line below is what you sign"));
    // the first pass to the end: the self-relay quote in, then up to the payer's balance, above the end's page at 80 x 24,
    // in too (each empties what was seen)
    let mut downs = 0;
    while !key(&mut p, b"\x1b[B")
        .join("\n")
        .contains("Ctrl-Y: sign and send")
    {
        downs += 1;
        assert!(downs < 400, "the review never ended: {}", text(&p));
    }
    wait(&p, Duration::from_secs(60), "max cost");
    let mut ups = 0;
    while !text(&p).contains("payer balance") {
        key(&mut p, b"\x1b[A");
        ups += 1;
        assert!(ups < 40, "no payer balance above the quote: {}", text(&p));
    }
    let balance = |b: &[u8]| {
        rows_of(&screen(b))
            .iter()
            .any(|l| l.contains("payer balance") && !l.contains("reading"))
    };
    assert!(
        p.wait_until(Duration::from_secs(60), balance),
        "no balance: {}",
        text(&p)
    );
    // the second pass from the top: every frame kept
    for _ in 0..downs + 40 {
        key(&mut p, b"\x1b[A");
    }
    let mut frames = vec![key(&mut p, b"\x1b[A")];
    loop {
        let f = key(&mut p, b"\x1b[B");
        let end = f.join("\n").contains("Ctrl-Y: sign and send");
        frames.push(f);
        if end {
            break;
        }
        assert!(
            frames.len() < 400 + 2,
            "the review never ended: {}",
            text(&p)
        );
    }
    // every ReviewField the SDK gives: its name on a line, its display (and its value when different) whole in one frame
    let flat: Vec<String> = frames.iter().map(|f| squeezed(f)).collect();
    let on_a_line = |w: &str| {
        frames
            .iter()
            .flatten()
            .any(|l| l.split_whitespace().any(|t| t.trim_matches('|') == w))
    };
    let whole = |s: &str| {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        flat.iter().any(|f| f.contains(&s))
    };
    for f in &reference {
        assert!(
            f.display.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{}: a display the check reads as typed only",
            f.name
        );
        assert!(on_a_line(&f.name), "review field {} not drawn", f.name);
        assert!(
            whole(&f.display),
            "review field {}'s display not drawn whole",
            f.name
        );
        if f.value != f.display {
            assert!(whole(&f.value), "review field {}'s value not drawn", f.name);
        }
    }
    // the quote's rows, over the pass: longer than one page at 80 x 24
    let last = frames.concat().join("\n");
    let lower = last.to_ascii_lowercase();
    assert!(last.contains("self-relay"), "{last}");
    assert!(
        last.lines().any(|l| l.contains("payer")
            && l.to_ascii_lowercase()
                .contains(&holder.to_ascii_lowercase())),
        "no payer row: {last}"
    );
    assert!(
        lower.contains("max cost") && lower.contains("fee to relayer"),
        "{last}"
    );
    assert!(whole("mtxPay") && whole("anvil"), "entry and chain drawn");
    println!(
        "STEP 3 review: {} fields checked over {} frames",
        reference.len(),
        frames.len()
    );
    // the confirm at the end, past the settle interval
    std::thread::sleep(Duration::from_millis(800));
    p.write(b"\x19");
    assert!(
        shows(&p, Duration::from_secs(120), "landed  mtxPay  anvil"),
        "never landed: {}",
        text(&p)
    );
    assert_eq!(ops(&opsf), "ops=2\n", "one submit");
    assert!(contains(&p.bytes(), b"in flight"), "no in-flight row drawn");
    assert_eq!(balance_ua(rpc, &token, &to), before_to + VALUE);
    // the balance moved by the amount, on the balances screen: the SDK reads balances one block below the head (scaas-rpc's
    // default `Depth(1)`) and anvil mines only on a transaction, so one block more
    cast(&["rpc", "--rpc-url", rpc, "evm_mine"]);
    p.write(b"\x1b[Z");
    wait(&p, pty::DEADLINE, &holder);
    p.write(b"\r");
    wait(&p, pty::DEADLINE, &(HALF - VALUE).to_string());
    println!("STEP 3 pay: landed, balance moved by {VALUE}");

    // step 4: the pay fixture holds no confidential token; the SDK's Zether e2e (`DEPLOY_ZETHER`, two UA registrations, a
    // factory token) quotes its writes with an app gas figure (`quote_with_gas`), which the TUI does not offer, and no gas row
    // of the chain profile covers them
    println!(
        "\nNOT RUN step 4 (confidential shield and transfer): no Zether or PQZ token in the pay fixture; \
         the SDK's Zether fixture quotes by an app gas figure the TUI does not offer"
    );

    // step 5: lock all, quit, the byte stream
    p.write(b"L");
    wait(&p, pty::DEADLINE, "> locked");
    p.write(b"q");
    assert!(p.wait_exit().success());
    let b = p.bytes();
    assert!(
        !contains(&b, pass.as_bytes()),
        "the passphrase reached the terminal"
    );
    assert!(
        contains(&b, HALF.to_string().as_bytes()),
        "the scan's positive control: a drawn value is in the stream"
    );
    assert_eq!(foreign_sequences(&b), Vec::<String>::new());
    // the screen replayed after every frame: the canary never on it
    let nz = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    let mut v = vt100::Parser::new(nz(24), nz(80), 0);
    let mut at = 0;
    for (i, w) in b.windows(scaas_tui::INPUT_MARK.len()).enumerate() {
        if w == scaas_tui::INPUT_MARK && i >= at {
            v.process(&b[at..i]);
            at = i;
            assert!(!v.screen().contents().contains(&pass), "the canary drawn");
        }
    }
    v.process(&b[at..]);
    assert!(!v.screen().contents().contains(&pass));
    println!("STEP 5 lock and scan: ok");
}
