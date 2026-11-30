// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan B3a: the multi-PTY harness (arch "B3a plan"). One world per test: one local chain (`pqchat-core`'s
//! `tests/common/chain.rs`, `local()`: anvil, the contracts' own deploy with `DEPLOY_PQCHAT`, the repository seed's UAs of
//! accounts `0..n` registered with a KEM key, `mldsa65`, then the chain reloaded under `--enable-tx-gas-limit`; or the local
//! Nethermind copy when `PQCHAT_CHAIN_RPC` names it, the fixture's own switch) and one Synapse (`pqchat-core`'s
//! `tests/e2e/matrix.rs`: Docker, `--memory 1g --cpus 1`, the image pinned by digest, removed on drop), users `u0..un`
//! registered. Each instance is the real binary on its own pseudo-terminal with its own data directory (its own profile
//! until T15): the repository seed imported there under the instance's own passphrase (a random canary), the UA of its
//! account and the seed's native EVM key 0 (the funded payer) listed, the chain profile file naming the world's registry and
//! factory. The test module declares `chain`, `synapse` and `pty` (by `#[path]`) beside this one. Local only.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::chain::{local, Local, KIND, REPO};
use crate::pty::{self, dirs, screen, Pty};
use crate::synapse::Synapse;
use pqchat_core::session::Me;
use scaas_sdk::account::{AddNative, AddUa};
use scaas_sdk::vault::{FileStore, ImportWords};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// A passphrase no one typed before: 128 random bits from the standard library's hasher keys, as hex.
pub fn canary() -> String {
    use std::hash::BuildHasher;
    let r = std::hash::RandomState::new();
    format!(
        "b3a{:016x}{:016x}",
        r.hash_one(std::process::id()),
        r.hash_one(std::time::SystemTime::now())
    )
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// The Matrix user of instance `i`.
pub fn user(i: u32) -> String {
    format!("u{i}")
}

pub struct World {
    pub synapse: Synapse,
    pub chain: Local,
    /// the registered UAs, account `i` at `i`
    pub mes: Vec<Me>,
    /// the TUI's chain profile file's text (key `anvil`, the world's registry and factory)
    pub profiles: String,
}

impl World {
    /// The chain with the UAs of accounts `0..n`, Synapse with users `u0..un`.
    pub async fn start(n: u32) -> World {
        let accounts: Vec<(u32, bool)> = (0..n).map(|i| (i, true)).collect();
        let (chain, mes) = local(&accounts).await;
        // the Synapse helper's reqwest has no rustls provider of its own (the binary's is scaas-matrix's ring)
        let _ = rustls::crypto::ring::default_provider().install_default();
        let synapse = Synapse::start().await;
        for i in 0..n {
            synapse.register(&user(i), false);
        }
        let profiles = json!({"chain_profiles": [{"key": crate::chain::CHAIN, "family": "Evm", "chain_id": 31337,
            "chain_uid": chain.uid, "rpc": [{"url": chain.rpc}], "finality": {"Depth": 0},
            "tx_gas_cap": crate::chain::TX_CAP, "registry": chain.registry, "factory": chain.factory, "router": null,
            "max_valid_secs": null}]})
        .to_string();
        println!(
            "[world] chain {} and Matrix {} up, {n} UAs",
            chain.rpc, synapse.base
        );
        World {
            synapse,
            chain,
            mes,
            profiles,
        }
    }

    /// Instance `i`: its data directory holding the repository seed under a fresh passphrase with the UA of account `i` and
    /// the payer listed, then the binary spawned on it (a `dev-chain-profiles` build: the world's chain profile file).
    pub async fn instance(&self, i: u32) -> Instance {
        let d = dirs();
        let pass = canary();
        let file = d.path().join("chain profiles.json");
        std::fs::write(&file, &self.profiles).unwrap();
        {
            let sdk = Sdk::open(SdkConfig {
                chain_profiles: scaas_tui::chain_profiles::parse(&self.profiles)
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
                    label: format!("seed {i}"),
                    words: sec(REPO),
                    vault_passphrase: sec(&pass),
                })
                .await
                .unwrap()
                .id;
            let ua = sdk
                .account()
                .add_ua(AddUa {
                    seed: seed.clone(),
                    kind: KIND,
                    account: i,
                    index: 0,
                    name: format!("ua{i}"),
                })
                .await
                .unwrap();
            assert_eq!(
                ua.id_text.to_ascii_lowercase(),
                self.mes[i as usize].ua,
                "the instance's UA is the registered one"
            );
            sdk.account()
                .add_native(AddNative {
                    seed,
                    network: "evm".into(),
                    index: 0,
                    name: "payer".into(),
                })
                .await
                .unwrap();
            let _ = sdk.vault().lock_all().await;
        }
        let p = Pty::spawn(&["--chain-profiles", file.to_str().unwrap()], &[], d);
        Instance {
            p,
            pass,
            ua: self.mes[i as usize].ua.clone(),
            user: user(i),
        }
    }
}

/// One TUI instance on its pseudo-terminal.
pub struct Instance {
    pub p: Pty,
    /// its seed's passphrase (a canary: never on its terminal)
    pub pass: String,
    pub ua: String,
    pub user: String,
}

fn rows_of(s: &vt100::Screen) -> Vec<String> {
    s.rows(0, s.size().1.get()).collect()
}

impl Instance {
    pub fn text(&self) -> String {
        rows_of(&screen(&self.p.bytes())).join("\n")
    }

    /// Whether the screen shows `what` (case-insensitive) within `d`.
    pub fn shows(&self, d: Duration, what: &str) -> bool {
        let w = what.to_ascii_lowercase();
        self.p.wait_until(d, |b| {
            rows_of(&screen(b))
                .join("\n")
                .to_ascii_lowercase()
                .contains(&w)
        })
    }

    pub fn wait(&self, what: &str) {
        self.wait_long(pty::DEADLINE, what);
    }

    pub fn wait_long(&self, d: Duration, what: &str) {
        assert!(
            self.shows(d, what),
            "[{}] never shown: {what:?}\n{}",
            self.user,
            self.text()
        );
    }

    /// The seed unlocked by its passphrase in the secret field.
    pub fn unlock(&mut self) {
        self.wait("q quit");
        self.wait("> locked");
        self.p.write(b"\r");
        self.wait("The seed's vault passphrase");
        let pass = self.pass.clone();
        self.p.write(pass.as_bytes());
        self.wait("(secret)");
        self.p.write(b"\r");
        self.wait("> unlocked");
    }

    /// `bytes` written as one piece, then the frame the TUI drew after taking it.
    pub fn key(&mut self, bytes: &[u8]) {
        let marks = |b: &[u8]| {
            b.windows(scaas_tui::INPUT_MARK.len())
                .filter(|w| *w == scaas_tui::INPUT_MARK)
                .count()
        };
        let n = marks(&self.p.bytes());
        self.p.write(bytes);
        assert!(
            self.p.wait_until(pty::DEADLINE, |b| marks(b) > n),
            "[{}] no frame after a key",
            self.user
        );
    }

    /// `key` (at most `n` times) until a line of the screen holds `what` behind the selection mark `>` (a frame's border
    /// before it skipped).
    pub fn select(&mut self, what: &str, key: &[u8], n: usize) {
        let on = |s: &str| {
            s.lines()
                .any(|l| l.trim_start_matches(['|', ' ']).starts_with('>') && l.contains(what))
        };
        for _ in 0..n {
            if on(&self.text()) {
                return;
            }
            self.key(key);
        }
        assert!(
            on(&self.text()),
            "[{}] {what:?} never selected\n{}",
            self.user,
            self.text()
        );
    }

    /// `o`, the operation titled `title` chosen, Enter.
    pub fn op(&mut self, title: &str) {
        self.p.write(b"o");
        self.wait("Operations of this account");
        self.select(title, b"\x1b[B", 40);
        self.p.write(b"\r");
    }

    /// The accounts screen, the UA's row, its chat view.
    pub fn chat(&mut self) {
        self.p.write(b"\t");
        self.wait(&self.ua.clone()[..18]);
        let name = format!("ua{}", &self.user[1..]);
        self.select(&name, b"\x1b[A", 8);
        self.op("Chat: Matrix rooms and PqChat sessions");
        self.wait("Chat: Matrix rooms (classical encryption)");
    }

    /// The open form's fields typed in order (Tab between them), then Enter.
    pub fn submit(&mut self, values: &[&str]) {
        for (i, v) in values.iter().enumerate() {
            if !v.is_empty() {
                self.p.write(v.as_bytes());
            }
            self.p
                .write(if i + 1 < values.len() { b"\t" } else { b"\r" });
        }
    }

    /// The Matrix login on the open chat view: homeserver `base`, the instance's user, `password`.
    pub fn login(&mut self, base: &str, password: &str) {
        self.wait("Sign in");
        self.op("Sign in to Matrix");
        self.wait("homeserver");
        let user = self.user.clone();
        self.submit(&[base, &user, password]);
        self.wait_long(
            Duration::from_secs(90),
            &format!("signed in as @{user}:localhost"),
        );
    }

    /// Back to the top, lock all, quit: the exit status.
    pub fn quit(&mut self) -> std::process::ExitStatus {
        for _ in 0..4 {
            self.p.write(b"\x1b");
        }
        self.p.write(b"L");
        self.wait("> locked");
        self.p.write(b"q");
        self.p.wait_exit()
    }
}
