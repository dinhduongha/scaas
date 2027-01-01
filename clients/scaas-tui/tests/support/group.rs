// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan B3a: the multi-PTY harness (arch "B3a plan"). One world per test: one local chain (`pqchat-core`'s
//! `tests/common/chain.rs`, `local()`: anvil, the contracts' own deploy with `DEPLOY_PQCHAT`, the repository seed's UAs of
//! accounts `0..n` registered with a KEM key, `mldsa65`, then the chain reloaded under `--enable-tx-gas-limit`; or the local
//! Nethermind copy when `PQCHAT_CHAIN_RPC` names it, the fixture's own switch) and one Synapse (`pqchat-core`'s
//! `tests/e2e/matrix.rs`: Docker, `--memory 1g --cpus 1`, the image pinned by digest, removed on drop), users `u0..un`
//! registered. Each instance is the real binary on its own pseudo-terminal with its own data directory (its own user profile,
//! opened by its passphrase): the repository seed imported there under the instance's own passphrase (a random canary), the UA of its
//! account and the seed's native EVM key 0 (the funded payer) listed, the chain profile file naming the world's registry and
//! factory. The test module declares `chain`, `synapse`, `pty` and `user_profile` (by `#[path]`) beside this one. Local only.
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
use crate::user_profile;
use pqchat_core::session::Me;
use scaas_sdk::account::{AddNative, AddUa};
use scaas_sdk::vault::ImportWords;
use scaas_sdk::Sdk;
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
    /// the homeserver (none in a chain-only world: [`World::chain`])
    pub synapse: Option<Synapse>,
    pub chain: Local,
    /// the registered UAs, account `i` at `i`
    pub mes: Vec<Me>,
    /// the TUI's chain profile file's text (key `anvil`, the world's registry and factory)
    pub chain_profiles: String,
}

impl World {
    /// The chain with the UAs of accounts `0..n`, Synapse with users `u0..un`.
    pub async fn start(n: u32) -> World {
        World::with(n, true).await
    }

    /// The chain with the UAs of accounts `0..n`, no homeserver (plan B3's flows that never sign in to Matrix).
    pub async fn chain(n: u32) -> World {
        World::with(n, false).await
    }

    async fn with(n: u32, matrix: bool) -> World {
        let accounts: Vec<(u32, bool)> = (0..n).map(|i| (i, true)).collect();
        let (chain, mes) = local(&accounts).await;
        let synapse = if matrix {
            // the Synapse helper's reqwest has no rustls provider of its own (the binary's is scaas-matrix's ring)
            let _ = rustls::crypto::ring::default_provider().install_default();
            let synapse = Synapse::start().await;
            for i in 0..n {
                synapse.register(&user(i), false);
            }
            Some(synapse)
        } else {
            None
        };
        let chain_profiles = json!({"chain_profiles": [World::profile_of(&chain, crate::chain::CHAIN, &[&chain.rpc], "failover")]})
            .to_string();
        println!(
            "[world] chain {} up, {n} UAs, Matrix {}",
            chain.rpc,
            synapse.as_ref().map_or("none", |s| s.base.as_str())
        );
        World {
            synapse,
            chain,
            mes,
            chain_profiles,
        }
    }

    /// The homeserver of a world started with one.
    pub fn synapse(&self) -> &Synapse {
        self.synapse.as_ref().expect("a world with Matrix")
    }

    /// A chain profile row of the world's chain: `key`, the endpoints `rpc` in order under `policy` (`failover`,
    /// `strict_majority`), the world's registry and factory, the SDK's reference gas rows opted in.
    pub fn chain_profile(&self, key: &str, rpc: &[&str], policy: &str) -> serde_json::Value {
        World::profile_of(&self.chain, key, rpc, policy)
    }

    fn profile_of(chain: &Local, key: &str, rpc: &[&str], policy: &str) -> serde_json::Value {
        let rpc: Vec<_> = rpc.iter().map(|u| json!({"url": u})).collect();
        json!({"key": key, "family": "Evm", "chain_id": 31337, "chain_uid": chain.uid, "rpc": rpc, "rpc_policy": policy,
            "finality": {"Depth": 0}, "tx_gas_cap": crate::chain::TX_CAP, "registry": chain.registry,
            "factory": chain.factory, "router": router_of(chain), "max_valid_secs": null, "gas_opt_in": ["reference"]})
    }

    /// Instance `i`: its data directory holding the repository seed under a fresh passphrase with the UA of account `i` and
    /// the payer listed, then the binary spawned on it (a `dev-chain-profiles` build: the world's chain profile file).
    pub async fn instance(&self, i: u32) -> Instance {
        self.instance_with(i, &self.chain_profiles).await
    }

    /// [`World::instance`] over the chain profile file `chain_profiles` (its text).
    pub async fn instance_with(&self, i: u32, chain_profiles: &str) -> Instance {
        self.instance_extra(i, chain_profiles, &[]).await
    }

    /// [`World::instance_with`] with more rows of the seed (`(account, kind, name)`): a UA of `account`, index 0, never
    /// registered; of the kind 0 (the native space) the native EVM key of index `account`.
    pub async fn instance_extra(
        &self,
        i: u32,
        chain_profiles: &str,
        extra: &[(u32, u16, &str)],
    ) -> Instance {
        let d = dirs();
        let pass = canary();
        let file = d.path().join("chain profiles.json");
        std::fs::write(&file, chain_profiles).unwrap();
        {
            let (up, sdk) = user_profile::default_open(
                d.path(),
                scaas_tui::chain_profiles::parse(chain_profiles)
                    .map_err(|r| r.code)
                    .unwrap(),
            )
            .await;
            self.seed_into(&sdk, i, &pass, extra).await;
            let _ = sdk.vault().lock_all().await;
            drop(sdk);
            up.lock().await;
        }
        let mut p = Pty::spawn(&["--chain-profiles", file.to_str().unwrap()], &[], d);
        p.open_with(user_profile::PROFILE_PASS);
        Instance {
            p,
            pass,
            ua: self.mes[i as usize].ua.clone(),
            user: user(i),
        }
    }
}

impl World {
    /// The repository seed `seed {i}` in `sdk`'s user profile under the vault passphrase `pass`: the UA of account `i` (`ua{i}`),
    /// the rows `extra` ([`World::instance_extra`]) and the payer.
    pub async fn seed_into(&self, sdk: &Arc<Sdk>, i: u32, pass: &str, extra: &[(u32, u16, &str)]) {
        let seed = sdk
            .vault()
            .import_words(ImportWords {
                label: format!("seed{i}"),
                words: sec(REPO),
                vault_passphrase: sec(pass),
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
        for (account, kind, name) in extra {
            if *kind == 0 {
                let row = AddNative {
                    seed: seed.clone(),
                    network: "evm".into(),
                    index: *account,
                    name: (*name).into(),
                };
                sdk.account().add_native(row).await.unwrap();
                continue;
            }
            sdk.account()
                .add_ua(AddUa {
                    seed: seed.clone(),
                    kind: *kind,
                    account: *account,
                    index: 0,
                    name: (*name).into(),
                })
                .await
                .unwrap();
        }
        sdk.account()
            .add_native(AddNative {
                seed,
                network: "evm".into(),
                index: 0,
                name: "payer".into(),
            })
            .await
            .unwrap();
    }
}

/// The chain's `GovernanceRouter`: the one its factory names (`govRouter()`, set once by the deploy).
pub fn router_of(chain: &Local) -> String {
    crate::chain::cast(&[
        "call",
        "--rpc-url",
        &chain.rpc,
        &chain.factory,
        "govRouter()(address)",
    ])
}

/// The chain's clock moved to the wall clock (the fixture's anvil starts at a fixed genesis time): the next block at now,
/// mined. An envelope's `valid until` is checked against the SDK's clock at the prepare and against the chain's time by the
/// signing policy, so a chain whose time lags by more than the window signs nothing.
pub fn clock_to_now(w: &World) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let rpc = w.chain.rpc.as_str();
    crate::chain::cast(&["rpc", "--rpc-url", rpc, "evm_setNextBlockTimestamp", &now]);
    crate::chain::cast(&["rpc", "--rpc-url", rpc, "evm_mine"]);
}

/// A view of `to` through `cast` (`sig` and its arguments), its first word (cast's decimal, without the `[1e3]` note).
pub fn view(chain: &Local, to: &str, sig: &str, args: &[&str]) -> String {
    let mut a = vec!["call", "--rpc-url", &chain.rpc, to, sig];
    a.extend_from_slice(args);
    crate::chain::cast(&a)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// An anvil of another chain than the world's: chain id 31337 too, one fixed other genesis (block 0's timestamp), so every
/// call gives a node of the same chain (plan B3, the strict-majority refusal). Never deployed to.
pub async fn other_chain() -> (crate::chain::Anvil, String) {
    let ts = "1767225601";
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port()
        .to_string();
    let rpc = format!("http://127.0.0.1:{port}");
    let a = crate::chain::Anvil(
        std::process::Command::new("anvil")
            .args([
                "--chain-id",
                "31337",
                "--hardfork",
                "amsterdam",
                "--gas-limit",
                "200000000",
                "--code-size-limit",
                "65536",
                "--timestamp",
                ts,
                "--silent",
                "--port",
                &port,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("anvil in PATH"),
    );
    for _ in 0..300 {
        let id = crate::chain::cast_out(&["chain-id", "--rpc-url", &rpc]);
        if id.status.success() && String::from_utf8_lossy(&id.stdout).trim() == "31337" {
            return (a, rpc);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the second anvil never answered");
}

/// One TUI instance on its pseudo-terminal.
pub struct Instance {
    pub p: Pty,
    /// its seed's passphrase (a canary: never on its terminal)
    pub pass: String,
    pub ua: String,
    pub user: String,
}

pub fn rows_of(s: &vt100::Screen) -> Vec<String> {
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
        self.wait("(filled)");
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
        // by `key`: the mark comes after the frame, and one not waited for is taken for the next key's (one row too far)
        self.key(b"o");
        self.wait("Operations of this account");
        self.select(title, b"\x1b[B", 40);
        self.key(b"\r");
    }

    /// The accounts screen, the UA's row, its chat view.
    pub fn chat(&mut self) {
        self.key(b"\t");
        self.wait(&self.ua.clone()[..18]);
        let name = format!("ua{}", &self.user[1..]);
        self.select(&name, b"\x1b[A", 8);
        self.op("Chat: Matrix rooms and PqChat sessions");
        self.wait("Chat: Matrix rooms (classical encryption)");
    }

    /// The accounts screen, the row named `name` selected.
    pub fn row(&mut self, name: &str) {
        self.screen("Accounts");
        self.wait(&self.ua.clone()[..18]);
        self.key(b"\x1b[H");
        self.select(name, b"\x1b[B", 8);
    }

    /// Tab until the screen `name` (`Seeds`, `Accounts`, `Activity`, ...) is the one shown.
    pub fn screen(&mut self, name: &str) {
        let on = format!("[{name}]");
        for _ in 0..6 {
            if self.text().contains(&on) {
                return;
            }
            self.key(b"\t");
        }
        self.wait(&on);
    }

    /// The balances view of the row named `name`, read: the native balance's smallest units.
    pub fn balances(&mut self, name: &str) -> String {
        self.row(name);
        self.p.write(b"\r");
        self.wait("at block");
        self.native()
    }

    /// The native balance the open balances view shows (its smallest units).
    pub fn native(&self) -> String {
        self.wait("native, smallest units: ");
        let t = self.text();
        t.lines()
            .find_map(|l| l.split("native, smallest units: ").nth(1))
            .map(|v| v.trim_end_matches(['|', ' ']).trim().to_owned())
            .unwrap_or_default()
    }

    /// The router's entry `entry` (`UACreateToken`, `UAMintToUA`, ...) of the row named `row`: its form open.
    pub fn admin(&mut self, row: &str, entry: &str) {
        self.row(row);
        self.op("Admin: the GovernanceRouter's entries");
        self.wait("UAGrantRole");
        let exact = |s: &str| {
            s.lines().any(|l| {
                let l = l.trim_matches(['|', '│', ' ']);
                l.starts_with('>') && l.trim_start_matches(['>', ' ']) == entry
            })
        };
        for _ in 0..90 {
            if exact(&self.text()) {
                break;
            }
            self.key(b"\x1b[B");
        }
        assert!(
            exact(&self.text()),
            "[{}] {entry} never selected\n{}",
            self.user,
            self.text()
        );
        self.p.write(b"\r");
        self.wait("fee recipient");
    }

    /// The open form's fields typed in order, Tab after each (the last one's Tab onto the payer field), then the picker's
    /// payer `payer` waited for and Enter.
    pub fn fill(&mut self, values: &[&str], payer: &str) {
        for v in values {
            if !v.is_empty() {
                self.p.write(v.as_bytes());
            }
            self.key(b"\t");
        }
        self.wait(&format!("* {payer}"));
        self.key(b"\r");
    }

    /// The open review confirmed (see [`Instance::confirm`]), then the activity's newest row (selected) of `entry` in the state `state`
    /// (`landed`, `in flight: simulation refused`) within 3 minutes.
    pub fn sent(&mut self, entry: &str, state: &str) {
        self.confirm();
        self.wait("[Activity]");
        // rows are listed in the order sent: the last one selected, so the newest is drawn
        self.key(b"\x1b[F");
        self.newest(entry, state);
    }

    /// The activity's selected row (the newest one after [`Instance::sent`]) of `entry` in the state `state` within 3 minutes.
    pub fn newest(&self, entry: &str, state: &str) {
        // the selected row (the newest), never an earlier one of the same entry
        let want = format!("> {state}  {entry}  ");
        let want2 = want.clone();
        assert!(
            self.p
                .wait_until(Duration::from_secs(180), move |b| screen(b)
                    .contents()
                    .contains(&want2)),
            "[{}] never {want:?}\n{}",
            self.user,
            self.text()
        );
    }

    /// The open review read to its end and its quote in, then `Ctrl-Y` past the settle interval (CLI-TUI-0008).
    pub fn confirm(&mut self) {
        self.confirm_at("Ctrl-Y: sign and send", &["max cost"]);
    }

    /// [`Self::confirm`] of a review whose prompt starts with `prompt` and whose last figures hold one of `figures`.
    pub fn confirm_at(&mut self, prompt: &str, figures: &[&str]) {
        self.wait_long(
            Duration::from_secs(120),
            "Every line below is what you sign",
        );
        // read by whole pages (a long record is hundreds of lines); a page key that moves nothing (the end reached, the
        // quote not in yet) is not counted: waited
        let (mut downs, mut still) = (0, 0);
        let mut seen = self.text();
        while !seen.contains(prompt) {
            self.key(b"\x1b[6~");
            let now = self.text();
            if now == seen {
                still += 1;
                std::thread::sleep(Duration::from_millis(500));
            } else {
                downs += 1;
            }
            seen = now;
            assert!(
                downs < 400 && still < 240,
                "[{}] the review never ended\n{seen}",
                self.user
            );
        }
        let quoted = self.p.wait_until(Duration::from_secs(60), |b| {
            let s = screen(b).contents();
            figures.iter().any(|f| s.contains(f))
        });
        assert!(quoted, "[{}] no quote\n{}", self.user, self.text());
        // the quote's lines came in after the first pass: read again from the top to the end (each read empties what was
        // seen, CLI-TUI-0008)
        for _ in 0..downs + 5 {
            self.key(b"\x1b[5~");
        }
        let mut again = 0;
        while !self.text().contains(prompt) {
            self.key(b"\x1b[6~");
            again += 1;
            assert!(
                again < 440,
                "[{}] the end never came back\n{}",
                self.user,
                self.text()
            );
        }
        // a prompt over more than one line: its last line drawn too
        for _ in 0..3 {
            self.key(b"\x1b[B");
        }
        std::thread::sleep(Duration::from_millis(800));
        self.p.write(b"\x19");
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
