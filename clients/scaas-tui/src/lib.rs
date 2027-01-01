// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas-tui`: the terminal front-end over `scaas-sdk` (CLI-TUI-0001, docs/clients/scaas-tui.md; spec
//! docs/superpowers/specs/2026-11-17-scaas-tui.md; plan docs/superpowers/plans/2026-11-17-scaas-tui.md). Every call goes to the
//! SDK; the TUI holds no cryptography, transport, signer or byte format (CLI-TUI-0017). UNAUDITED.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod app;
pub mod chain_profiles;
pub mod config;
pub mod idle;
pub mod input;
pub mod log;
#[cfg(feature = "pqchat")]
pub mod matrix;
pub mod runner;
pub mod term;
#[cfg(feature = "pqchat")]
pub mod topics;
pub mod ui;
pub mod user_profile;
#[cfg(feature = "pqvault")]
pub mod vault;
pub mod vm;

use app::{App, Cmd, Exit, Msg};
use runner::Runner;
use scaas_sdk::user_profile::{ProfilesConfig, UserProfile, UserProfiles};
use scaas_sdk::{bits, ChainProfile, Limits, Sdk};
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use ui::text::{inert_value, print_outside, Inert};
use user_profile::{Ctl, Which};
use vm::user_profile::Want;

/// A start-up refusal: a code and where (the TUI's own words; never a value from a file, a URL or a secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    pub what: String,
}

impl Refused {
    pub fn new(code: &'static str, what: impl Into<String>) -> Refused {
        Refused {
            code,
            what: what.into(),
        }
    }
}

/// The SDK features the TUI refuses to run with (CLI-TUI-0017), by bit and name.
pub const REFUSED_FEATURES: [(u64, &str); 3] = [
    (bits::NATIVE_NETWORKS, "native-networks"),
    (bits::RAW_NATIVE, "raw-native"),
    (bits::OPAQUE_CALLS, "opaque-calls"),
];

/// The start check over `Sdk::features()`'s bits: `FeatureRefused` naming the first refused feature present.
pub fn check_features(mask: u64) -> Result<(), Refused> {
    for (bit, name) in REFUSED_FEATURES {
        if mask & bit != 0 {
            return Err(Refused::new("FeatureRefused", name));
        }
    }
    Ok(())
}

/// The mark the PTY harness waits on (feature `test-hooks` only).
#[cfg(feature = "test-hooks")]
pub use hooks::INPUT_MARK;

/// The PTY tests' injected faults (feature `test-hooks`, never in a release): extra feature bits OR'ed into the SDK's (they
/// can only add a refused bit, never hide one), and the fault the key `!` sets off.
#[cfg(feature = "test-hooks")]
mod hooks {
    pub fn extra_bits() -> u64 {
        std::env::var("SCAAS_TUI_TEST_FEATURES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// Set by the key `!` under the fault `draw`: every draw fails from then on, as on a terminal that is gone.
    pub static DRAW_FAILS: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    pub fn draw<T>(r: std::io::Result<T>) -> std::io::Result<T> {
        if DRAW_FAILS.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        r
    }

    pub fn fault() -> String {
        std::env::var("SCAAS_TUI_TEST_FAULT").unwrap_or_default()
    }

    #[allow(clippy::panic)]
    pub fn panic_now() -> ! {
        panic!("scaas-tui-canary-panic-5f1d")
    }

    /// A fixed prepared value and its quote (no chain runs in the PTY tests): `fault` `review`, or `review-opaque` for one whose
    /// `opaque()` is true.
    pub fn fixture(opaque: bool) -> (crate::vm::review::Shown, scaas_sdk::op::SubmitQuote) {
        use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath, SubmitQuote};
        let f = |name: &str, value: &str, display: &str, source| ReviewField {
            name: name.into(),
            value: value.into(),
            display: display.into(),
            source,
        };
        let shown = crate::vm::review::Shown {
            id: "0xhook".into(),
            chain: "hook-evm".into(),
            entry: "mtxPay".into(),
            fields: vec![
                f(
                    "to",
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x00112233445566778899aabbccddeeff00112233",
                    Source::Signed,
                ),
                f("value", "1", "1", Source::Signed),
                f("fee", "0", "0", Source::Signed),
            ],
            signer: KeyRef::Ua {
                seed: "hook".into(),
                kind: 0x0101,
                account: 0,
                index: 0,
            },
            expires_at: 4_102_444_800,
            opaque,
        };
        let q = SubmitQuote {
            path: SubmitPath::Gateway,
            payer: None,
            gas_limit: 0,
            regular_gas: 0,
            gas: None,
            gas_from: None,
            max_fee_per_gas: "0".into(),
            max_priority_fee_per_gas: "0".into(),
            max_cost: "0".into(),
            fee_to_relayer: "0".into(),
            gateways: vec![0],
            tx_nonce: 0,
            tx_type: 2,
        };
        (shown, q)
    }

    /// A pay form filled but for the payer, its focus on the last field (`fault` `form`): Enter prepares it.
    pub fn form() -> Option<crate::vm::seeds::Form> {
        let row = scaas_sdk::account::AccountInfo {
            id: "hook-row".into(),
            seed: "hook".into(),
            name: "hook".into(),
            shape: "ua".into(),
            kind: Some(0x0101),
            account: Some(0),
            index: Some(0),
            network: None,
            id_text: "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234".into(),
            verified: true,
            delegated: false,
        };
        let mut f = crate::vm::send::form(crate::vm::seeds::Kind::Pay, &row, "hook-evm", &[])?;
        let values = [
            ("token", "0x1111111111111111111111111111111111111111"),
            (
                "to",
                "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234",
            ),
            ("value", "1"),
            ("save", "no"),
            ("valid until", "4102444800"),
            ("fee mode", "0"),
            ("fee", "0"),
        ];
        for (name, v) in values {
            if let Some(x) = f.fields.iter_mut().find(|x| x.name == name) {
                v.chars().for_each(|c| {
                    x.push(c);
                });
            }
        }
        f.focus = f.fields.len().saturating_sub(1);
        Some(f)
    }

    /// Written after the frame that follows each input batch (an SGR reset no frame writes in this form; it changes nothing on
    /// screen): the PTY harness sends its next piece only once the batch holding the last one was taken and drawn, so a word
    /// and the Enter after it never meet in one batch however late the input thread runs (plan T7).
    pub const INPUT_MARK: &[u8] = b"\x1b[0;0;0m";

    pub fn mark() {
        use std::io::Write;
        let mut o = std::io::stdout();
        let _ = o.write_all(INPUT_MARK).and_then(|_| o.flush());
    }

    /// The quit's wait in milliseconds (`SCAAS_TUI_TEST_QUIT_MS`), shorter than 30 s for the PTY tests; unset: 30 s.
    pub fn quit_wait() -> Option<std::time::Duration> {
        std::env::var("SCAAS_TUI_TEST_QUIT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(std::time::Duration::from_millis)
    }

    /// Plan T14 part A (`fault` `vault`): the seed `hook`, its UA row and a payer row, and the operations list with the vault
    /// view's entry; Enter opens it. The Runner answers its commands from [`vault`] (no chain in the PTY tests).
    #[cfg(feature = "pqvault")]
    pub fn vault_view(app: &mut crate::app::App) {
        hook_rows(
            app,
            crate::vm::ops::Op::Vault(crate::vm::vault::VaultOp::View),
        );
    }

    /// Plan T14 part C (`fault` `topics`): the same rows, and the operations list with the topics view's entry. The Runner
    /// answers its reads from [`topics`].
    #[cfg(feature = "pqchat")]
    pub fn topics_view(app: &mut crate::app::App) {
        hook_rows(
            app,
            crate::vm::ops::Op::Topics(crate::vm::topics::TopicOp::View),
        );
    }

    /// The seed `hook` unlocked, its UA row and a payer row, and the UA row's operations list holding `op` alone.
    #[cfg(any(feature = "pqvault", feature = "pqchat"))]
    fn hook_rows(app: &mut crate::app::App, op: crate::vm::ops::Op) {
        use crate::app::Msg;
        let row = |id: &str, shape: &str, kind, network: Option<&str>, id_text: &str| {
            scaas_sdk::account::AccountInfo {
                id: id.into(),
                seed: "hook".into(),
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
        };
        let _ = app.msg(Msg::Seeds(Ok(vec![scaas_sdk::vault::SeedInfo {
            id: "hook".into(),
            label: "hook".into(),
            words: 24,
            origin: "generated".into(),
            class: "full".into(),
            warnings: vec![],
            backup: "verified".into(),
            unlocked: true,
            verified: true,
        }])));
        let _ = app.msg(Msg::Accounts {
            seed: "hook".into(),
            chain: None,
            r: Ok(vec![
                row(
                    "hook-ua",
                    "ua",
                    Some(0x0132),
                    None,
                    "0x0123456789abcdeffedcba98765432100011223344556677deadbeefcafe1234",
                ),
                row(
                    "hook-pay",
                    "native",
                    None,
                    Some("evm"),
                    "0x00000000000000000000000000000000000000a1",
                ),
            ]),
        });
        app.screen = crate::vm::Screen::Accounts;
        app.dialog = Some(crate::vm::seeds::Dialog::Ops {
            seed: "hook".into(),
            account: "hook-ua".into(),
            chain: "hook-evm".into(),
            ops: vec![op],
            sel: 0,
        });
    }

    /// The Runner's answers under `fault` `topics`: the instance, 40 topics (`t-name-00`...), each with one post whose body is
    /// `SCAAS_TUI_TEST_TOPIC_BODY` (the PTY test's escapes and OSC), no score and no vote.
    #[cfg(feature = "pqchat")]
    pub fn topics(c: &crate::app::Cmd) -> Option<crate::app::Msg> {
        use crate::app::{Cmd, Msg};
        use crate::vm::topics::{Answer, Read, Score};
        use pqchat_core::topics::{At, Entry, List, Page, Topic};
        let Cmd::TopicRead { at, read } = c else {
            return None;
        };
        let instance = "0x5ca00000000000000000000000000000000000c1";
        let id = |tag: u8, n: u64| format!("0x{tag:02x}{:060x}{n:02x}", 0);
        let n_of = |x: &str| u64::from_str_radix(x.get(64..).unwrap_or("0"), 16).unwrap_or(0);
        let a = match read {
            Read::Instance => Answer::Instance(At {
                chain: at.chain.clone(),
                instance: instance.into(),
            }),
            Read::Page { list, start } => Answer::Page(match list {
                List::Topics => Page {
                    ids: (*start..40.min(start + crate::vm::topics::PAGE))
                        .map(|n| id(0x70, n))
                        .collect(),
                    total: 40,
                },
                List::Posts(t) => Page {
                    ids: vec![id(0xe0, n_of(t))],
                    total: 1,
                },
                _ => Page {
                    ids: vec![],
                    total: 0,
                },
            }),
            Read::Topic(t) => Answer::Topic(Topic {
                id: t.clone(),
                admin: id(0xad, 1),
                home_chain: id(0x01, 1),
                home_chat_contract: instance.into(),
                name: format!("t-name-{:02}", n_of(t)),
                about: b"about".to_vec(),
                open_replies: true,
                seq: 0,
            }),
            Read::Entry(e) => Answer::Entry(Entry {
                id: e.clone(),
                topic_id: id(0x70, n_of(e)),
                author: id(0xa0, 1),
                parent_id: format!("0x{}", "0".repeat(64)),
                depth: 0,
                ref_state: None,
                entry_ref: None,
                media_type: "text/markdown".into(),
                body: std::env::var("SCAAS_TUI_TEST_TOPIC_BODY")
                    .unwrap_or_default()
                    .into_bytes(),
                version_count: 1,
                posted_at: 1_764_288_000,
                edited_at: 0,
                nonce: 1,
            }),
            Read::Score { .. } => Answer::Score(Score {
                up: 0,
                down: 0,
                vote: 0,
                seq: 0,
            }),
            _ => return None,
        };
        Some(Msg::TopicRead {
            at: at.clone(),
            read: read.clone(),
            r: Ok(a),
        })
    }

    /// The Runner's answers under `fault` `vault`: the instance, one vault with a passphrase, and its one login whose password
    /// is `SCAAS_TUI_TEST_VAULT_PW` once the passphrase typed equals `SCAAS_TUI_TEST_VAULT_PASS` (else `PassphraseWrong`).
    #[cfg(feature = "pqvault")]
    pub fn vault(c: &crate::app::Cmd) -> Option<crate::app::Msg> {
        use crate::app::{Cmd, Msg};
        use pqvault_core::records::{Addr, Bytes, Num, VaultCreate, B32};
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let at = pqvault_core::Instance {
            chain: "hook-evm".into(),
            chain_id: 1,
            contract: Addr([0xaa; 20]),
        };
        Some(match c {
            Cmd::VaultInstance { chain, .. } => Msg::VaultAt {
                chain: chain.clone(),
                r: Ok(crate::vm::vault::At {
                    chain: chain.clone(),
                    chain_id: 1,
                    contract: pqvault_core::records::hex(&[0xaa; 20]),
                    from_config: false,
                }),
            },
            Cmd::VaultList { account, .. } => {
                let me = B32([0x22; 32]);
                let s = pqvault_core::VaultState {
                    at,
                    chain_uid: B32([1; 32]),
                    vault_id: B32([0x33; 32]),
                    create: VaultCreate {
                        creator: me,
                        nonce: Num(1),
                        mode: Num(0),
                        home_chain: B32([1; 32]),
                        home_vault_contract: Addr([0xaa; 20]),
                        admins: vec![me],
                        members: vec![],
                        wrap_hashes: vec![],
                        pass_kdf: Num(1),
                        pass_salt: B32::default(),
                        sealed_info: Bytes(vec![]),
                        group_mode: Num(0),
                    },
                    epochs: vec![],
                    me,
                    verified: true,
                    pending: false,
                };
                Msg::VaultRows {
                    account: account.clone(),
                    r: Ok(vec![crate::vm::vault::Row::of(&s)]),
                }
            }
            Cmd::VaultOpen { vault, pass } => {
                let ok = pass.as_ref().is_some_and(|p| {
                    p.0.with(|b| b == env("SCAAS_TUI_TEST_VAULT_PASS").as_bytes())
                });
                Msg::VaultItems {
                    vault: *vault,
                    r: if ok {
                        let v = pqvault_core::ItemVersion {
                            item_id: B32([0x44; 32]),
                            version: 1,
                            version_count: 1,
                            epoch_id: B32([0x33; 32]),
                            author: B32([0x22; 32]),
                            value: {
                                use pqvault_core::{Field, Item};
                                let mut it = Item::new("login");
                                it.set("title", Field::Plain("mail".into()))
                                    .set("username", Field::Plain("ann".into()));
                                Field::secret(env("SCAAS_TUI_TEST_VAULT_PW").as_bytes())
                                    .map(|pw| {
                                        it.set("password", pw);
                                        it
                                    })
                                    .map_err(|_| pqvault_core::Error::Shape)
                            },
                        };
                        Ok(vec![crate::vm::vault::Item::of(&v)])
                    } else {
                        Err("PassphraseWrong")
                    },
                }
            }
            Cmd::VaultsLock => Msg::Locked,
            _ => return None,
        })
    }

    /// `unlocked=<n>` written to the file `SCAAS_TUI_TEST_REPORT` names: the seeds still unlocked after a lock (hang-up,
    /// suspend), as the PTY tests read it.
    pub async fn report(r: &crate::runner::Runner) {
        if let Some(f) = std::env::var_os("SCAAS_TUI_TEST_REPORT") {
            let _ = std::fs::write(f, format!("unlocked={}\n", r.unlocked().await));
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
mod hooks {
    pub fn extra_bits() -> u64 {
        0
    }
}

struct Args {
    #[cfg_attr(not(feature = "dev-chain-profiles"), allow(dead_code))]
    chain_profiles: Option<PathBuf>,
    /// `--log <file>` (spec §8)
    log: Option<PathBuf>,
    /// `--profile <name>` or `--profile-hidden` (CLI-UPR-0016); neither: the one visible user profile, else the picker
    user_profile: vm::user_profile::Want,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Args, Refused> {
    let mut out = Args {
        chain_profiles: None,
        log: None,
        user_profile: Want::One,
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--log" {
            let f = it
                .next()
                .ok_or_else(|| Refused::new("ArgumentMissing", "--log <file>"))?;
            out.log = Some(PathBuf::from(f));
            continue;
        }
        if a == "--profile" || a == "--profile-hidden" {
            if out.user_profile != Want::One {
                return Err(Refused::new(
                    "ArgumentUnknown",
                    "--profile and --profile-hidden: one of them, once",
                ));
            }
            out.user_profile = match a == "--profile" {
                false => Want::Hidden,
                true => it
                    .next()
                    .and_then(|n| n.into_string().ok())
                    .map(Want::Named)
                    .ok_or_else(|| Refused::new("ArgumentMissing", "--profile <name>"))?,
            };
            continue;
        }
        #[cfg(feature = "dev-chain-profiles")]
        if a == "--chain-profiles" {
            let f = it
                .next()
                .ok_or_else(|| Refused::new("ArgumentMissing", "--chain-profiles <file>"))?;
            out.chain_profiles = Some(PathBuf::from(f));
            continue;
        }
        let _ = a;
        return Err(Refused::new(
            "ArgumentUnknown",
            "an argument this build does not take",
        ));
    }
    Ok(out)
}

/// The chain profiles and the banner: the release's, digest-checked; in a `dev-chain-profiles` build `--chain-profiles <file>` instead, with the
/// file's SHA-256 in the banner.
fn load_chain_profiles(args: &Args) -> Result<(Vec<ChainProfile>, Vec<Inert>), Refused> {
    #[cfg(feature = "dev-chain-profiles")]
    if let Some(f) = &args.chain_profiles {
        let text = config::read_bounded(f, "--chain-profiles")?
            .ok_or_else(|| Refused::new("FileUnreadable", "--chain-profiles"))?;
        let banner = vec![
            inert_value("DEVELOPMENT BUILD (dev-chain-profiles): chain profiles from a file"),
            inert_value(&format!("sha256 {}", chain_profiles::sha256_hex(&text))),
        ];
        return Ok((chain_profiles::parse(&text)?, banner));
    }
    let _ = args;
    let p = chain_profiles::pinned(chain_profiles::RELEASE, chain_profiles::RELEASE_SHA256)?;
    let banner = cfg!(feature = "dev-chain-profiles")
        .then(|| inert_value("DEVELOPMENT BUILD (dev-chain-profiles): the release chain profiles"));
    Ok((p, banner.into_iter().collect()))
}

/// Runs the TUI; the process's exit code.
pub fn run() -> ExitCode {
    term::install_panic_hook();
    match start() {
        Ok(c) => c,
        Err(r) => {
            term::restore();
            // the code, where, and the TUI's line for the code (spec §10: a refused file stops the start with a named message)
            let line = ui::messages::message(r.code).map_or(String::new(), |m| format!(" ({m})"));
            print_outside(&inert_value(&format!(
                "scaas-tui: {}: {}{line}",
                r.code, r.what
            )));
            ExitCode::FAILURE
        }
    }
}

fn start() -> Result<ExitCode, Refused> {
    term::harden()?;
    check_features(Sdk::features() | hooks::extra_bits())?;
    let args = parse_args(std::env::args_os().skip(1))?;
    let log = match &args.log {
        Some(f) => Some(log::Log::open(f).map_err(|_| Refused::new("FileUnusable", "--log"))?),
        None => None,
    };
    let cfg_dir = config::dir("XDG_CONFIG_HOME", ".config");
    let tui = match cfg_dir.as_ref().map(|d| d.join("tui.toml")) {
        Some(f) => match config::read_bounded(&f, "tui.toml")? {
            Some(t) => config::parse_tui(&t)?,
            None => config::TuiConfig::default(),
        },
        None => config::TuiConfig::default(),
    };
    let (mut chain_profiles, banner) = load_chain_profiles(&args)?;
    let mut added = vec![];
    if let Some(f) = cfg_dir.map(|d| d.join("endpoints.toml")) {
        if let Some(t) = config::read_bounded(&f, "endpoints.toml")? {
            added = config::apply_overlay(&t, &mut chain_profiles)?;
        }
    }
    if let Some(k) = &tui.default_chain_profile {
        if !chain_profiles.iter().any(|p| &p.key == k) {
            return Err(Refused::new(
                "ChainProfileUnknown",
                "tui.toml default_chain_profile",
            ));
        }
    }
    if tui
        .pqvault
        .keys()
        .any(|k| !chain_profiles.iter().any(|p| &p.key == k))
    {
        return Err(Refused::new("ChainProfileUnknown", "tui.toml pqvault"));
    }
    let mut limits = Limits::default();
    config::apply_caps(&tui.caps, &Limits::default(), &mut limits)?;
    let data = config::dir("XDG_DATA_HOME", ".local/share")
        .ok_or_else(|| Refused::new("DataDirMissing", "XDG_DATA_HOME or HOME"))?;
    // plan T11's e2e: a submit on a real chain overflowed a worker's default 2 MiB stack in a development build (an abort,
    // past every guard); 8 MiB per worker and blocking thread
    let rt = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .map_err(|_| Refused::new("RuntimeFailed", "tokio"))?;
    let look = ui::Look {
        colour: tui.colour && std::env::var_os("NO_COLOR").is_none(),
        ascii: tui.ascii || !ui::utf8_locale(|k| std::env::var(k).ok()),
    };
    let mut app = App::new(banner, look, tui.keymap);
    app.endpoints = vm::endpoints::Endpoints::of(&chain_profiles, &added);
    app.settings = vm::settings::Settings::of(&tui, look, &limits);
    app.idle = idle::Idle::new(app.settings.idle_secs);
    app.remote = vm::backup::remote(|k| std::env::var_os(k).is_some());
    // the chains the accounts screen offers: the EVM chain profiles in use, the default chain profile first chosen
    app.accounts.chains = chain_profiles
        .iter()
        .filter(|p| p.family == scaas_sdk::Family::Evm)
        .map(|p| vm::accounts::Chain {
            key: p.key.clone(),
            index: p.factory.is_some(),
        })
        .collect();
    app.accounts.chain = tui
        .default_chain_profile
        .clone()
        .filter(|k| app.accounts.chains.iter().any(|c| &c.key == k))
        .or_else(|| app.accounts.chains.first().map(|c| c.key.clone()));
    // plan T14 part A (owner 2026-11-27): each EVM chain profile's PqVault inputs, `tui.toml`'s instance over the catalogue's
    #[cfg(feature = "pqvault")]
    for p in chain_profiles
        .iter()
        .filter(|p| p.family == scaas_sdk::Family::Evm)
    {
        app.vault_chains.insert(
            p.key.clone(),
            vm::vault::VaultChain {
                chain_id: p.chain_id.unwrap_or_default(),
                factory: p.factory.clone(),
                contract: tui.pqvault.get(&p.key).map(|i| i.contract.clone()),
            },
        );
    }
    // plan B2: each EVM chain profile's (chain id, chain uid), for a new session's `chain` store
    #[cfg(feature = "pqchat")]
    for p in chain_profiles
        .iter()
        .filter(|p| p.family == scaas_sdk::Family::Evm)
    {
        if let Some(id) = p.chain_id {
            app.chat_chains
                .insert(p.key.clone(), (id, p.chain_uid.to_ascii_lowercase()));
        }
    }
    // the picker first: no user profile is open yet (CLI-UPR-0016)
    app.user_profile.picking = true;
    app.user_profile.want = args.user_profile;
    #[cfg(feature = "pqchat")]
    {
        app.settings.old_matrix = matrix::old_store(&data);
    }
    // the quote's caps in force and the gateways it names by index (CLI-TUI-0012, CLI-TUI-0006)
    app.limits = limits.clone();
    app.gateways = vm::endpoints::gateway_labels(&chain_profiles);
    // the root the CLI uses, its older single store and overlay moved into "default" once (the user profiles' spec §12)
    let mut conf = ProfilesConfig::new(data.to_string_lossy().into_owned());
    conf.legacy = Some(conf.root.clone());
    conf.legacy_overlay = config::dir("XDG_CONFIG_HOME", ".config")
        .map(|d| d.join("overlay.json").to_string_lossy().into_owned());
    conf.limits = limits.clone();
    let parts = user_profile::Parts {
        chain_profiles,
        limits,
        handle: rt.handle().clone(),
    };
    rt.block_on(session(conf, parts, added, app, log))
}

type Batch = (Vec<crossterm::event::Event>, Instant);

/// The input thread: a blocking read, then every event that follows within 20 ms, sent as one batch with its instant. Nothing
/// is read while the terminal is restored (at `SIGTSTP`, at exit).
fn read_input(tx: tokio::sync::mpsc::UnboundedSender<Batch>) {
    use crossterm::event::{poll, read};
    loop {
        if !term::active() {
            if tx.is_closed() {
                return;
            }
            std::thread::park_timeout(Duration::from_millis(100));
            continue;
        }
        match poll(Duration::from_millis(200)) {
            Ok(true) => {}
            Ok(false) if tx.is_closed() => return,
            Ok(false) => continue,
            Err(_) => return,
        }
        let mut batch = Vec::new();
        while term::active() {
            let Ok(e) = read() else { break };
            batch.push(e);
            if !matches!(poll(Duration::from_millis(20)), Ok(true)) {
                break;
            }
        }
        if tx.send((batch, Instant::now())).is_err() {
            return;
        }
    }
}

type Term = ratatui::Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>;

/// The cells overwritten with spaces and a new terminal whose buffers match them, so the next frame draws in full. Not
/// ratatui's `clear`: it asks the terminal for the cursor position (DSR), which a terminal may never answer.
fn fresh_terminal() -> Result<Term, Refused> {
    let (w, h) = crossterm::terminal::size().map_err(io_refused)?;
    let mut out = std::io::stdout();
    out.write_all(&term::clear_bytes(w, h))
        .and_then(|_| out.flush())
        .map_err(io_refused)?;
    ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))
        .map_err(io_refused)
}

fn io_refused<E>(_: E) -> Refused {
    Refused::new("TerminalIo", "the terminal")
}

/// The open user profile and what runs over it.
struct Live {
    user_profile: Arc<UserProfile>,
    /// none before the passphrase of one that is sealed first
    runner: Option<Runner>,
    /// the forwarder of its SDK's events
    events: Option<tokio::task::JoinHandle<()>>,
}

/// The channels of one open user profile: made again at each lock, so no answer of a locked one reaches the next one's App.
struct Lines {
    msg_tx: UnboundedSender<Msg>,
    msg_rx: UnboundedReceiver<Msg>,
    ev_tx: UnboundedSender<scaas_sdk::Event>,
    ev_rx: UnboundedReceiver<scaas_sdk::Event>,
    /// the user-profile calls' answers
    ctl_tx: UnboundedSender<Ctl>,
    ctl_rx: UnboundedReceiver<Ctl>,
}

impl Lines {
    fn new() -> Lines {
        let ((msg_tx, msg_rx), (ev_tx, ev_rx)) = (unbounded_channel(), unbounded_channel());
        let (ctl_tx, ctl_rx) = unbounded_channel();
        Lines {
            msg_tx,
            msg_rx,
            ev_tx,
            ev_rx,
            ctl_tx,
            ctl_rx,
        }
    }
}

/// The Runner over an open user profile's `Sdk`; a protected one with the chat core over its sealed part and the Matrix client
/// over its Matrix store, whose close the profile's lock runs (CLI-UPR-0029).
fn runner_of(
    user_profile: &Arc<UserProfile>,
    sdk: &Arc<Sdk>,
    parts: &user_profile::Parts,
    tx: UnboundedSender<Msg>,
) -> Runner {
    let runner = Runner::new(sdk.clone(), tx);
    #[cfg(feature = "pqchat")]
    let runner = match user_profile::chat_of(user_profile, sdk, topics::conf(&parts.chain_profiles))
    {
        Some((t, m)) => runner.with_topics(t).with_matrix(m),
        None => runner,
    };
    #[cfg(not(feature = "pqchat"))]
    let _ = (user_profile, parts);
    runner
}

impl Live {
    /// `sdk` in use: its events forwarded by one task (the SDK states no cancel safety for `next` inside a `select!`), the
    /// Runner made (again, once a passphrase was set).
    fn attach(&mut self, sdk: &Arc<Sdk>, parts: &user_profile::Parts, lines: &Lines) {
        self.runner = Some(runner_of(
            &self.user_profile,
            sdk,
            parts,
            lines.msg_tx.clone(),
        ));
        if self.events.is_none() {
            let (sub, tx) = (sdk.subscribe(), lines.ev_tx.clone());
            self.events = Some(tokio::spawn(async move {
                while !tx.is_closed() {
                    if let Some(e) = sub.next(1_000).await {
                        let _ = tx.send(e);
                    }
                }
            }));
        }
    }

    /// The user profile locked: every seed and vault, then `UserProfile::lock` (the Matrix client's close first).
    async fn lock(self) {
        if let Some(r) = &self.runner {
            r.lock_all().await;
            #[cfg(feature = "test-hooks")]
            hooks::report(r).await;
        }
        self.user_profile.lock().await;
        if let Some(h) = self.events {
            h.abort();
        }
    }
}

/// The user profile locked, the clipboard's value of this session cleared (CLI-TUI-0014), the terminal restored, and the exit
/// code.
async fn leave(live: Option<Live>, copied: bool, exit: Exit) -> ExitCode {
    if let Some(l) = live {
        l.lock().await;
    }
    let mut out = std::io::stdout();
    if copied {
        let _ = out.write_all(&term::osc52(""));
    }
    let _ = out.flush();
    term::restore();
    match exit {
        Exit::Quit | Exit::Switch => ExitCode::SUCCESS,
        Exit::Internal => {
            print_outside(&inert_value("scaas-tui: Internal"));
            ExitCode::FAILURE
        }
    }
}

/// An opened or protected user profile in use: its Runner, and what its settings and `Sdk` set of the App.
fn ready(
    app: &mut App,
    live: &mut Live,
    o: user_profile::Opened,
    parts: &user_profile::Parts,
    added: &[config::Added],
    lines: &Lines,
    events: Vec<scaas_sdk::Event>,
) -> Box<vm::user_profile::Open> {
    if let Some(sdk) = &o.sdk {
        live.attach(sdk, parts, lines);
        user_profile::apply(app, &o, sdk, &parts.chain_profiles, added);
    }
    let said = events
        .iter()
        .filter_map(user_profile::event_code)
        .next_back();
    if let Some(s) = said.or(o.dropped.then_some(user_profile::DROPPED)) {
        app.seeds.note = Some(vm::seeds::Note::Said(s));
    }
    Box::new(o.open)
}

async fn session(
    conf: ProfilesConfig,
    parts: user_profile::Parts,
    added: Vec<config::Added>,
    mut app: App,
    mut log: Option<log::Log>,
) -> Result<ExitCode, Refused> {
    use tokio::signal::unix::{signal, SignalKind};
    let sig = |k: SignalKind| signal(k).map_err(|_| Refused::new("SignalSetup", "signals"));
    let mut hup = sig(SignalKind::hangup())?;
    let mut term_sig = sig(SignalKind::terminate())?;
    let mut tstp = sig(SignalKind::from_raw(rustix::process::Signal::TSTP.as_raw()))?;
    let mut cont = sig(SignalKind::from_raw(rustix::process::Signal::CONT.as_raw()))?;

    #[cfg(feature = "pqchat")]
    let root = PathBuf::from(&conf.root);
    let all = UserProfiles::new(conf)
        .await
        .map_err(|e| Refused::new(e.code(), "the user profiles' root"))?;
    let mut lines = Lines::new();
    let mut live: Option<Live> = None;
    // a public value was copied since the user profile opened (CLI-TUI-0014: cleared at its lock)
    let mut copied = false;

    term::enter()?;
    app.alt_confirmed = term::alt_screen_confirmed();
    let mut terminal = fresh_terminal()?;
    let (in_tx, mut in_rx) = unbounded_channel::<Batch>();
    std::thread::spawn(move || read_input(in_tx));

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    #[cfg(feature = "test-hooks")]
    {
        app.quit_wait = hooks::quit_wait();
    }
    // after a lock the App starts again from this one: no view model of the user profile before is kept
    let mut fresh = app.clone();
    fresh.user_profile.want = Want::Pick;
    let mut cmds = app.start();
    #[cfg(feature = "test-hooks")]
    let mut taken = false;
    loop {
        for c in std::mem::take(&mut cmds) {
            if let Some(l) = &mut log {
                l.cmd(&c);
            }
            match c {
                Cmd::Exit(Exit::Switch) => {
                    if let Some(l) = live.take() {
                        l.lock().await;
                    }
                    lines = Lines::new();
                    app = fresh.clone();
                    app.idle.touched = true;
                    if std::mem::take(&mut copied) {
                        let mut out = std::io::stdout();
                        out.write_all(&term::osc52(""))
                            .and_then(|_| out.flush())
                            .map_err(io_refused)?;
                    }
                    terminal = fresh_terminal()?;
                    // the picker's own first command; what else this batch held was the locked one's
                    let (tx, all) = (lines.ctl_tx.clone(), all.clone());
                    tokio::spawn(async move { tx.send(user_profile::list(all).await) });
                    break;
                }
                Cmd::ProfileList => {
                    let (tx, all) = (lines.ctl_tx.clone(), all.clone());
                    tokio::spawn(async move { tx.send(user_profile::list(all).await) });
                }
                Cmd::ProfileOpen { id, passphrase } => {
                    let w = Which::Visible { id, passphrase };
                    let (tx, all, parts) = (lines.ctl_tx.clone(), all.clone(), parts.clone());
                    tokio::spawn(async move {
                        tx.send(Ctl::Opened(user_profile::open(all, parts, w).await))
                    });
                }
                Cmd::ProfileOpenHidden { name, passphrase } => {
                    let w = Which::Hidden { name, passphrase };
                    let (tx, all, parts) = (lines.ctl_tx.clone(), all.clone(), parts.clone());
                    tokio::spawn(async move {
                        tx.send(Ctl::Opened(user_profile::open(all, parts, w).await))
                    });
                }
                Cmd::ProfileCreateHidden { name, passphrase } => {
                    let w = Which::NewHidden { name, passphrase };
                    let (tx, all, parts) = (lines.ctl_tx.clone(), all.clone(), parts.clone());
                    tokio::spawn(async move {
                        tx.send(Ctl::Opened(user_profile::open(all, parts, w).await))
                    });
                }
                c @ (Cmd::ProfileCreate { .. }
                | Cmd::ProfilePreview { .. }
                | Cmd::ProfileImport { .. }
                | Cmd::ProfileExport { .. }) => {
                    let (tx, all) = (lines.ctl_tx.clone(), all.clone());
                    let open = live.as_ref().map(|l| l.user_profile.clone());
                    tokio::spawn(async move {
                        if let Some(m) = user_profile::made(all, open, c).await {
                            let _ = tx.send(m);
                        }
                    });
                }
                Cmd::ProfileProtect { passphrase, seeds } => {
                    if let (Some(l), Some(shown)) = (&live, app.user_profile.open.clone()) {
                        let (tx, p, parts) =
                            (lines.ctl_tx.clone(), l.user_profile.clone(), parts.clone());
                        tokio::spawn(async move {
                            let r = user_profile::protect(p, parts, shown, passphrase, seeds).await;
                            tx.send(Ctl::Protected(r))
                        });
                    }
                }
                // ponytail: on the loop itself, a few files a UA; a task with an answer if a store ever grows large
                #[cfg(feature = "pqchat")]
                Cmd::OldMatrix { remove } => {
                    let said = match (matrix::old_store_answer(&root, remove), remove) {
                        (Ok(()), true) => "The older Matrix data is removed.",
                        (Ok(()), false) => "The older Matrix data is kept: the settings screen offers to remove it.",
                        (Err(_), _) => "The older Matrix data could not be changed.",
                    };
                    let there = matrix::old_store(&root);
                    app.settings.old_matrix = there;
                    fresh.settings.old_matrix = there;
                    app.seeds.note = Some(vm::seeds::Note::Said(said));
                }
                Cmd::Exit(e) => {
                    // ratatui's terminal shows the cursor when dropped: before the restore, never after it
                    drop(terminal);
                    return Ok(leave(live, copied, e).await);
                }
                Cmd::Overwrite => terminal = fresh_terminal()?,
                Cmd::Purge => {
                    let mut out = std::io::stdout();
                    out.write_all(term::PURGE)
                        .and_then(|_| out.flush())
                        .map_err(io_refused)?;
                }
                // CLI-TUI-0014: the App emits it only when the clipboard is on, and only for a public value
                Cmd::Copy(p) => {
                    let mut out = std::io::stdout();
                    out.write_all(&term::osc52(p.text()))
                        .and_then(|_| out.flush())
                        .map_err(io_refused)?;
                    copied = true;
                }
                c => {
                    if let Some(r) = live.as_ref().and_then(|l| l.runner.as_ref()) {
                        r.run(c);
                    }
                }
            }
        }
        let mut drawn = None;
        let r = terminal.draw(|f| drawn = Some(app.render(f)));
        #[cfg(feature = "test-hooks")]
        let r = hooks::draw(r);
        // the terminal is gone (an SSH drop, its SIGHUP not read yet): the hang-up's own way out, the signed rows still reach
        // `sent`, then every seed is locked
        if r.is_err() && app.quitting.is_none() {
            cmds = app.quit();
            continue;
        }
        if let Some(d) = drawn {
            app.frame_done(d, Instant::now());
        }
        #[cfg(feature = "test-hooks")]
        if std::mem::take(&mut taken) {
            hooks::mark();
        }
        cmds = tokio::select! {
            Some((mut batch, at)) = in_rx.recv() => {
                #[cfg(feature = "test-hooks")]
                {
                    taken = true;
                }
                #[cfg(feature = "test-hooks")]
                if let Some(r) = live.as_ref().and_then(|l| l.runner.as_ref()) {
                    fault(&batch, r);
                }
                #[cfg(feature = "test-hooks")]
                hook_review(&batch, &mut app);
                // a new size: the cells overwritten at it and the next frame drawn in full (never only an erase-display)
                // raw mode took the terminal's own suspend key: the same signal, so the same way out (CLI-TUI-0016)
                if batch.iter().any(input::suspends) {
                    let _ = rustix::process::kill_process(
                        rustix::process::getpid(),
                        rustix::process::Signal::TSTP,
                    );
                }
                let resized = batch.iter().any(|e| matches!(e, crossterm::event::Event::Resize(..)));
                let mut c = if resized { vec![Cmd::Overwrite] } else { vec![] };
                c.extend(app.input(&batch, at));
                input::secret::wipe(&mut batch);
                // a key moves the idle deadline now
                c.extend(app.tick(idle::now()));
                c
            }
            Some(ctl) = lines.ctl_rx.recv() => {
                let m = match ctl {
                    Ctl::Listed(r) => Msg::UserProfiles(r),
                    // an open that answers after the picker was left another way is dropped: its drop locks it
                    Ctl::Opened(Ok(o)) if live.is_none() => {
                        let l = live.insert(Live {
                            user_profile: o.user_profile.clone(),
                            runner: None,
                            events: None,
                        });
                        Msg::ProfileOpened(Ok(ready(&mut app, l, o, &parts, &added, &lines, all.events())))
                    }
                    Ctl::Protected(Ok(o)) => match live.as_mut() {
                        Some(l) => Msg::ProfileProtected(Ok(ready(&mut app, l, o, &parts, &added, &lines, all.events()))),
                        None => continue,
                    },
                    Ctl::Opened(Ok(_)) => continue,
                    Ctl::Opened(Err(c)) => Msg::ProfileOpened(Err(c)),
                    Ctl::Protected(Err(c)) => Msg::ProfileProtected(Err(c)),
                    Ctl::Previewed(r) => Msg::ProfilePreviewed(r),
                    Ctl::Made(r) => Msg::ProfileMade(r),
                    Ctl::Exported(r) => Msg::ProfileExported(r),
                };
                if let Some(l) = &mut log {
                    l.msg(&m);
                }
                app.msg(m)
            }
            Some(m) = lines.msg_rx.recv() => {
                if let Some(l) = &mut log {
                    l.msg(&m);
                }
                app.msg(m)
            }
            Some(e) = lines.ev_rx.recv() => app.event(&e),
            _ = tick.tick() => app.tick(idle::now()),
            // CLI-TUI-0009: hang-up and SIGTERM wait, bounded, for the signed rows to reach `sent`, then lock and exit
            _ = hup.recv() => {
                let mut c = app.quit();
                c.extend(app.tick(idle::now()));
                c
            }
            _ = term_sig.recv() => {
                let mut c = app.quit();
                c.extend(app.tick(idle::now()));
                c
            }
            _ = tstp.recv() => {
                app.suspend();
                if let Some(r) = live.as_ref().and_then(|l| l.runner.as_ref()) {
                    r.lock_all().await;
                    #[cfg(feature = "test-hooks")]
                    hooks::report(r).await;
                }
                let _ = std::io::stdout().flush();
                term::restore();
                term::stop_self();
                // continued: back in, the seed list, the idle deadline checked (the SIGCONT arm does the same again)
                term::enter()?;
                terminal = fresh_terminal()?;
                app.cont(idle::now())
            }
            _ = cont.recv() => {
                term::enter()?;
                terminal = fresh_terminal()?;
                app.cont(idle::now())
            }
        };
    }
}

/// The test hooks' review and form (plan T5), opened by the key `!`: a fixed prepared value with its quote (its `op quote`
/// command dropped: the hook answers it), or a filled pay form.
#[cfg(feature = "test-hooks")]
fn hook_review(batch: &[crossterm::event::Event], app: &mut App) {
    use crossterm::event::{Event, KeyCode};
    if !batch
        .iter()
        .any(|e| matches!(e, Event::Key(k) if k.code == KeyCode::Char('!')))
    {
        return;
    }
    let fault = hooks::fault();
    match fault.as_str() {
        "review" | "review-opaque" => {
            let (shown, q) = hooks::fixture(fault == "review-opaque");
            let id = shown.id.clone();
            let path = scaas_sdk::op::SubmitPath::Gateway;
            let _ = app.open_review("hook", shown, path, None);
            let serial = app.review().map_or(0, |r| r.serial);
            let _ = app.msg(Msg::Quoted {
                id,
                serial,
                r: Ok(q),
            });
        }
        "form" => app.dialog = hooks::form().map(vm::seeds::Dialog::Form),
        #[cfg(feature = "pqvault")]
        "vault" => hooks::vault_view(app),
        #[cfg(feature = "pqchat")]
        "topics" => hooks::topics_view(app),
        // a signed row whose send is never reported (no SDK operation behind it): quit waits for it
        "signed" => app.activity.add(
            "0xhook-op".into(),
            "hook-evm".into(),
            "mtxPay".into(),
            None,
            None,
        ),
        _ => {}
    }
}

/// The test hooks' faults, set off by the key `!`.
#[cfg(feature = "test-hooks")]
fn fault(batch: &[crossterm::event::Event], runner: &Runner) {
    use crossterm::event::{Event, KeyCode};
    if !batch
        .iter()
        .any(|e| matches!(e, Event::Key(k) if k.code == KeyCode::Char('!')))
    {
        return;
    }
    match hooks::fault().as_str() {
        "panic-ui" => hooks::panic_now(),
        "panic-worker" => {
            tokio::spawn(async { hooks::panic_now() });
        }
        "internal" => runner.reply(Msg::Failed("Internal")),
        "draw" => hooks::DRAW_FAILS.store(true, std::sync::atomic::Ordering::SeqCst),
        _ => {}
    }
}
