// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T22's `sdk-e2e` driven through the CLI (gate `cli-e2e`, ignored by default: needs `anvil`, `forge` and `cast` in PATH
//! and `smartcontracts/evm/lib`; a `dev-chain-profiles` build, which takes the anvil chain profile from a file): the SDK e2e's chain (the
//! contracts' own `script/Deploy.s.sol`, a demo `NormalToken` holding half its supply for the seed's EVM key 0), then the
//! `scaas` binary prepares a `mtxPay`, shows its review and its quote and stops on `n` (nothing sent), then the same command
//! answered `y` submits it as a self-relay by that key, and `scaas op state` follows it to `Landed`; the receiver's balance
//! moved by the amount. The session form passes the prepared operation and its quote by name to `op submit`. The second test runs
//! the Zether pool the same way. Local only.
#![cfg(feature = "dev-chain-profiles")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../scaas-sdk/tests/common/anvil.rs"]
mod anvil_chain;
#[path = "../../scaas-sdk/tests/common/fake_http.rs"]
mod fake_http;

use anvil_chain::{anvil, cast, chain_uid_at, deploy, funded_holder, zether_token_of, REPO};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_scaas");
const PASS: &str = "river-otter-7 ünï";
/// The profile's passphrase (plan W6: every command runs inside the root's "default", protected first).
const PPASS: &str = "a profile passphrase, typed 7";

/// `scaas <args>` with the profile passphrase on descriptor 3 and the seed's vault passphrase on descriptor 4 (one descriptor
/// per secret, CLI-UPR-0016), from files beside the root.
fn run(args: &[String], stdin: &str) -> Output {
    let dir = std::env::temp_dir().join(format!("scaas-cli-e2e-{}", std::process::id()));
    run_in(&dir, args, stdin)
}

/// The same over the files of `dir`.
fn run_in(dir: &std::path::Path, args: &[String], stdin: &str) -> Output {
    let mut p = Command::new("sh")
        .arg("-c")
        .arg("exec \"$0\" \"$@\" 3<\"$SCAAS_TEST_PPASS_FILE\" 4<\"$SCAAS_TEST_PASS_FILE\"")
        .arg(BIN)
        .args(args)
        .env("SCAAS_TEST_PPASS_FILE", dir.join("ppass"))
        .env("SCAAS_TEST_PASS_FILE", dir.join("pass"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    p.wait_with_output().unwrap()
}

fn lines(o: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn balance(rpc: &str, token: &str, who: &str) -> u128 {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate cli-e2e)"]
async fn cli_pay_on_anvil() {
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-cli-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc); // the derived word (NET-ALL-0022)
                                 // the SDK e2e's chain profile: Depth(0) (anvil mines a block per transaction), the measured mtxPay row (no native-key row in
                                 // the table yet)
                                 // and the chain's transaction row (its per-byte calldata gas), which every quote reads since T26 B2-1 (the SDK e2e's
                                 // `with_tx`)
    let gas = scaas_sdk::GasRows {
        base: vec![
            scaas_sdk::GasBase {
                variant: None,
                per_item_also: None,
                entry: "mtxPay".into(),
                kind: "token".into(),
                fresh: true,
                gas: 400_000,
                per_byte: None,
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                regular: None,
            },
            scaas_sdk::GasBase {
                variant: None,
                per_item_also: None,
                entry: "transaction".into(),
                kind: "evm".into(),
                fresh: false,
                gas: 21_000,
                per_byte: Some(scaas_sdk::GasPerByte {
                    input: "calldata".into(),
                    gas: 64,
                    regular: None,
                    measured_max: None,
                }),
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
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
        "gas": serde_json::to_value(&gas).unwrap()}]});
    let dir = std::env::temp_dir().join(format!("scaas-cli-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pf = dir.join("chain_profiles.json");
    std::fs::write(&pf, chain_profile.to_string()).unwrap();
    std::fs::write(dir.join("ppass"), format!("{PPASS}\n")).unwrap();
    std::fs::write(dir.join("pass"), format!("{PASS}\n")).unwrap();
    let root = dir.join("root");
    let o = run(
        &[
            "--data-dir",
            root.to_str().unwrap(),
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ]
        .map(String::from),
        "",
    );
    assert!(o.status.success(), "{}", err(&o));
    let base: Vec<String> = [
        "--json",
        "--data-dir",
        root.to_str().unwrap(),
        "--profile-passphrase-fd",
        "3",
        "--chain-profiles",
        pf.to_str().unwrap(),
    ]
    .map(String::from)
    .to_vec();
    let cli = |extra: &[&str], stdin: String| {
        let mut a = base.clone();
        a.extend(extra.iter().map(|s| s.to_string()));
        tokio::task::spawn_blocking(move || run(&a, &stdin))
    };
    let o = cli(
        &[
            "vault",
            "import-words",
            "--label",
            "main",
            "--words-fd",
            "0",
            "--vault-passphrase-fd",
            "4",
        ],
        format!("{REPO}\n"),
    )
    .await
    .unwrap();
    assert!(o.status.success(), "{}", err(&o));
    let seed = lines(&o)[0]["id"].as_str().unwrap().to_string();
    let key = json!({"Native": {"seed": seed, "network": "evm", "index": 0}}).to_string();
    let path =
        json!({"SelfRelay": {"payer": {"Native": {"seed": seed, "network": "evm", "index": 0}}}})
            .to_string();
    let to = format!("0x{}{}", "00".repeat(12), "cafe".repeat(10));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid = (now + 600).to_string();
    let pay = |answer: &str, pay_no: &str| {
        cli(
            &[
                "--unlock",
                &seed,
                "--passphrase-fd",
                "0",
                "--path",
                &path,
                "wallet",
                "prepare-pay",
                "--signer",
                &key,
                "--chain",
                "anvil",
                "--token",
                &token,
                "--to",
                &to,
                "--value",
                "1000",
                "--meta.pay-no",
                pay_no,
                "--meta.save",
                "false",
                "--meta.body",
                "{\"Note\":{\"note\":\"cli e2e\"}}",
                "--envelope.valid-until",
                &valid,
                "--envelope.mode",
                "0",
                "--envelope.fee",
                "0",
            ],
            format!("{PASS}\n{answer}\n"),
        )
    };
    let before = balance(rpc, &token, &to);
    let nonce = cast(&["nonce", &holder, "--rpc-url", rpc]);
    // n: the review and the quote shown, nothing sent
    let o = pay("n", "01890a5d-ac96-774b-bcce-b302099a8057")
        .await
        .unwrap();
    assert!(
        !o.status.success() && err(&o).contains("NotConfirmed"),
        "{}",
        err(&o)
    );
    let shown = &lines(&o)[0];
    let review = shown["review"].as_array().unwrap();
    for f in ["to", "value"] {
        assert!(
            review.iter().any(|r| r["name"] == f),
            "{f} reviewed: {shown}"
        );
    }
    assert!(shown["quote"]["max_cost"].is_string(), "{shown}");
    assert_eq!(shown["entry"], "mtxPay");
    assert_eq!(
        cast(&["nonce", &holder, "--rpc-url", rpc]),
        nonce,
        "nothing sent on n"
    );
    // y: submitted, sent before the process ends
    let o = pay("y", "01890a5d-ac96-774b-bcce-b302099a8058")
        .await
        .unwrap();
    assert!(o.status.success(), "{}", err(&o));
    let l = lines(&o);
    let op = l[1]["op"].as_str().unwrap().to_string();
    assert_eq!(
        l[1]["state"],
        json!({"InFlight": {"detail": "Sent"}}),
        "{}",
        l[1]
    );
    // followed to Landed by later processes over the same data directory
    let mut last = Value::Null;
    for _ in 0..60 {
        let o = cli(&["op", "state", "--op", &op], String::new())
            .await
            .unwrap();
        assert!(o.status.success(), "{}", err(&o));
        last = lines(&o)[0].clone();
        if last.get("Landed").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(last.get("Landed").is_some(), "{last}");
    assert_eq!(balance(rpc, &token, &to), before + 1000);
    // the session form: the prepared operation and its quote by name, then `op submit` (asked on the terminal: `--yes`)
    let session = [
        json!([
            "--as",
            "p",
            "wallet",
            "prepare-pay",
            "--signer",
            key,
            "--chain",
            "anvil",
            "--token",
            token,
            "--to",
            to,
            "--value",
            "7",
            "--meta.pay-no",
            "01890a5d-ac96-774b-bcce-b302099a8059",
            "--meta.save",
            "false",
            "--meta.body",
            "{\"Note\":{\"note\":\"cli session\"}}",
            "--envelope.valid-until",
            valid,
            "--envelope.mode",
            "0",
            "--envelope.fee",
            "0"
        ]),
        json!([
            "--as",
            "q",
            "op",
            "quote",
            "--prepared",
            "p",
            "--path",
            path
        ]),
        json!(["op", "submit", "--prepared", "p", "--quote", "q"]),
    ]
    .map(|l| format!("{l}\n"))
    .concat();
    let mut a = base.clone();
    a.extend(
        [
            "--yes",
            "--unlock",
            &seed,
            "--passphrase-fd",
            "4",
            "session",
        ]
        .map(String::from),
    );
    let o = tokio::task::spawn_blocking(move || run(&a, &session))
        .await
        .unwrap();
    assert!(o.status.success(), "{}", err(&o));
    let l = lines(&o);
    assert_eq!(l[0]["handle"], "p", "{}", l[0]);
    assert!(l[1]["value"]["max_cost"].is_string(), "{}", l[1]);
    // the submit's confirm printed what it signs, then the send
    assert_eq!(l[2]["prepared"], l[0]["prepared"]["id"], "{}", l[2]);
    let op2 = l[3]["op"].as_str().unwrap().to_string();
    let mut last = Value::Null;
    for _ in 0..60 {
        let o = cli(&["op", "state", "--op", &op2], String::new())
            .await
            .unwrap();
        last = lines(&o)[0].clone();
        if last.get("Landed").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(last.get("Landed").is_some(), "{last}");
    assert_eq!(balance(rpc, &token, &to), before + 1007);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A second wallet's words: public test words whose EVM key 0 anvil funds.
const OTHER: &str = "test test test test test test test test test test test junk";
const ED25519: u16 = 0x0102;
const MSIG: u16 = 0x0120;

fn hex(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("0x{h}")
}

/// `r`'s fields as a command's flags, after `call`.
fn cmd(call: &[&str], r: &Value) -> Vec<String> {
    let mut a: Vec<String> = call.iter().map(|x| x.to_string()).collect();
    for (k, x) in r.as_object().unwrap() {
        a.push(format!("--{}", k.replace('_', "-")));
        a.push(x.as_str().map_or(x.to_string(), str::to_owned));
    }
    a
}

/// A wallet of its own: its data directory and user profile, one seed; every call of it is one process.
struct Wallet {
    dir: std::path::PathBuf,
    base: Vec<String>,
    keys: scaas_ua::wallet::Wallet,
    seed: String,
}

impl Wallet {
    fn new(dir: &std::path::Path, name: &str, words: &str, chains: &Value) -> Wallet {
        let dir = dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (f, text) in [("ppass", PPASS), ("pass", PASS)] {
            std::fs::write(dir.join(f), format!("{text}\n")).unwrap();
        }
        let (pf, root) = (dir.join("chain_profiles.json"), dir.join("root"));
        std::fs::write(&pf, chains.to_string()).unwrap();
        let root = root.to_str().unwrap();
        let first = ["--data-dir", root, "profile", "set-passphrase"];
        let o = run_in(
            &dir,
            &[&first[..], &["--new-profile-passphrase-fd", "3"]]
                .concat()
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>(),
            "",
        );
        assert!(o.status.success(), "{}", err(&o));
        let base = ["--json", "--data-dir", root, "--profile-passphrase-fd", "3"];
        let mut base = base.map(String::from).to_vec();
        base.extend(["--chain-profiles".into(), pf.to_str().unwrap().into()]);
        let mut w = Wallet {
            dir,
            base,
            keys: scaas_ua::wallet::Wallet::from_mnemonic(words, "").unwrap(),
            seed: String::new(),
        };
        let import = "vault import-words --label main --words-fd 0 --vault-passphrase-fd 4";
        let import: Vec<String> = import.split(' ').map(String::from).collect();
        let o = run_in(
            &w.dir,
            &[&w.base[..], &import].concat(),
            &format!("{words}\n"),
        );
        assert!(o.status.success(), "{}", err(&o));
        w.seed = lines(&o)[0]["id"].as_str().unwrap().into();
        w.base
            .extend(["--unlock", &w.seed, "--passphrase-fd", "4"].map(String::from));
        let path = json!({"SelfRelay": {"payer": w.native()}}).to_string();
        w.base.extend(["--path".into(), path]);
        w
    }

    fn native(&self) -> Value {
        json!({"Native": {"seed": self.seed, "network": "evm", "index": 0}})
    }

    fn address(&self) -> String {
        let k = self
            .keys
            .native_key(scaas_ua::wallet::Network::Evm, 0, None);
        k.unwrap().address().unwrap().to_ascii_lowercase()
    }

    fn key(&self, account: u32) -> Value {
        json!({"Ua": {"seed": self.seed, "kind": ED25519, "account": account, "index": 0}})
    }

    fn ua(&self, account: u32) -> String {
        hex(&self.keys.ua_key(ED25519, account, 0).unwrap().ua().unwrap())
    }

    /// One command, `answers` given to what it asks.
    fn go(&self, args: &[String], answers: &str) -> Output {
        run_in(&self.dir, &[&self.base[..], args].concat(), answers)
    }

    /// The same, which succeeds: its lines.
    fn ok(&self, args: &[String], answers: &str) -> Vec<Value> {
        let o = self.go(args, answers);
        assert!(o.status.success(), "{args:?}: {}", err(&o));
        lines(&o)
    }

    /// The session of `all`, every confirm answered by `--yes`.
    fn session(&self, all: &[Vec<String>]) -> Vec<Value> {
        let text: String = all.iter().map(|l| format!("{}\n", json!(l))).collect();
        let o = self.go(&["--yes".into(), "session".into()], &text);
        assert!(o.status.success(), "{}", err(&o));
        lines(&o)
    }

    /// The operation of a send, followed by later processes to its landing.
    fn landed(&self, sent: &[Value]) -> String {
        let op = sent.iter().rev().find_map(|l| l["op"].as_str());
        let op = op
            .unwrap_or_else(|| panic!("nothing sent: {sent:?}"))
            .to_owned();
        let state = cmd(&["op", "state"], &json!({"op": op}));
        until("the landing", || {
            let s = self.ok(&state, "").pop().unwrap();
            s.get("Landed").is_some().then_some(()).ok_or(s)
        });
        op
    }

    fn scan_of(&self, ua: &str, token: &str) -> Value {
        json!({"seed": self.seed, "ua": ua, "chain": "anvil", "token": token})
    }

    /// The notes of `ua` as this wallet's scan prints them.
    fn notes(&self, ua: &str, token: &str) -> Vec<Value> {
        let r = json!({"req": self.scan_of(ua, token)});
        let v = self
            .ok(&cmd(&["confidential", "zether-anon-scan"], &r), "")
            .pop();
        v.unwrap()["notes"].as_array().unwrap().clone()
    }
}

/// `f` until it is `Ok`, half a minute at most; `Err` holds what it read last.
fn until<T>(what: &str, mut f: impl FnMut() -> Result<T, Value>) -> T {
    let mut last = Value::Null;
    for _ in 0..60 {
        match f() {
            Ok(t) => return t,
            Err(v) => last = v,
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("{what}: {last}")
}

/// Zether pool L6 Task 17: the pool through `scaas` alone, on anvil and the pool token of the SDK's e2e. A public deposit to a payee's
/// published request stopped on `n`, then sent; the payee's scan, a withdraw of that received note followed to its landing, and its
/// incoming view key read by the depositor's wallet; then a group's deposit to itself, which leaves by the cooperative exit, each member signing from a user profile of its
/// own. The chain profile lists no gateway: every entry goes from the user's own account, chosen and confirmed (ZAP-0059 "The own
/// account").
/// The taxed payments and the auditor's scan do not run: this token has no tax class. UNAUDITED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate cli-e2e)"]
async fn cli_zether_pool_on_anvil() {
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let name = format!("local-31337-{port}-cli-pool-testnet");
    let dep = deploy(rpc, &name, &[("DEPLOY_ZETHER", "true")]);
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let z = format!("0x{}", "00".repeat(32));
    let (pool, reg) = (
        format!("(1,[100],0,false,0,{z},0)"),
        format!("(0x{},0,0,{z},{z})", "00".repeat(20)),
    );
    let token = zether_token_of(
        rpc,
        &at("token_factory"),
        &holder,
        ["2", "1", &z, &z, &pool, &reg],
    );
    let uid = chain_uid_at(rpc);
    let me = format!("0x{}{}", "00".repeat(12), holder[2..].to_ascii_lowercase());

    // the reference string's source
    let file = format!(
        "{}/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let srs = std::fs::read(file).unwrap();
    let sha = hex(&scaas_ua::sha256(&srs));
    let answer = move |_: &str, path: &str, _: &[u8]| -> (u16, Vec<u8>) {
        match path {
            "/transcript" => (200, srs.clone()),
            _ => (404, b"{\"code\": \"NOT_FOUND\"}".to_vec()),
        }
    };
    let (source, asked) = fake_http::serve(std::sync::Arc::new(answer)).await;

    let row = |entry: &str, kind: &str, gas: u64, fresh: bool| json!({"entry": entry, "kind": kind, "fresh": fresh, "gas": gas});
    let mut rows = vec![row("transaction", "evm", 21_000, false)];
    rows[0]["per_byte"] = json!({"input": "calldata", "gas": 64});
    rows.extend([true, false].map(|f| row("mtxPay", "token", 500_000, f)));
    // the reference table has no public deposit with a delivery
    rows.extend(["first", "next"].map(|n| {
        let mut r = row("mtxPoolDepositPublic", "zether", 9_000_000, true);
        r["variant"] = json!(format!("all.delivery.note-{n}.no-label"));
        r
    }));
    let verify =
        |signer: u16, gas: u64| json!({"signer": signer, "gas": gas, "sig_bytes": 0, "margin": 0});
    let chains = json!({"chain_profiles": [{"key": "anvil", "family": "Evm", "chain_id": 31337, "chain_uid": uid,
        "rpc": [{"url": rpc}], "finality": {"Depth": 0}, "tx_gas_cap": 16777216,
        "registry": at("zether_registry"), "factory": at("token_factory"), "router": null, "max_valid_secs": null,
        "gas": {"base": rows, "verify": [verify(0, 0)]}, "gas_opt_in": ["reference"],
        "zether_pool": {"transcript": [{"url": format!("{source}/transcript")}], "transcript_sha256": sha, "valid_blocks": null}}]});
    let dir = std::env::temp_dir().join(format!("scaas-cli-e2e-pool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let a = Wallet::new(&dir, "a", REPO, &chains);
    let b = Wallet::new(&dir, "b", OTHER, &chains);
    let t = token.as_str();
    let block = || -> u64 { cast(&["block-number", "--rpc-url", rpc]).parse().unwrap() };
    let yes = "y\n".repeat(12);

    // --- the payee: its UA and payment KEM key on chain, its request published ---
    let payee = b.ua(0);
    let register = |w: &Wallet, account: u32, pool: bool| {
        let attrs = json!({"pqz_key": false, "kem": false, "payment_kem": {"zether_pool": pool, "pqz_pool": false}});
        let r =
            json!({"key": w.key(account), "chain": "anvil", "attrs": attrs, "payer": w.native()});
        w.ok(&cmd(&["account", "prepare-register"], &r), &yes);
        let q = cmd(
            &["account", "registration-of"],
            &json!({"chain": "anvil", "ua": w.ua(account)}),
        );
        until("the registration", || {
            let s = w.ok(&q, "").pop().unwrap();
            (s["registered"] == true).then_some(()).ok_or(s)
        });
    };
    register(&b, 0, true);
    let receive = json!({"seed": b.seed, "key": b.key(0), "chain": "anvil", "token": t, "version": 1, "payer": b.native()});
    let known = json!({"req": receive, "entries": []});
    b.ok(
        &cmd(&["confidential", "zether-anon-dedications-confirm"], &known),
        &yes,
    );
    b.ok(
        &cmd(&["confidential", "zether-anon-publish-request"], &receive),
        &yes,
    );
    let published = cmd(
        &["confidential", "zether-anon-published-request"],
        &json!({"chain": "anvil", "payee": payee, "token": t}),
    );
    until("the published request", || {
        let v = a.ok(&published, "").pop().unwrap();
        v["request"].is_string().then_some(()).ok_or(v)
    });

    // --- a public deposit to it: nothing sent on n, sent on y ---
    let to = json!({"Published": {"ua": payee}});
    let terms = json!({"chain": "anvil", "token": t, "payee": to});
    let terms = a
        .ok(
            &cmd(&["confidential", "zether-anon-payee-terms"], &terms),
            "",
        )
        .pop()
        .unwrap();
    let deposit = json!({"seed": a.seed, "key": a.native(), "chain": "anvil", "token": t, "denomination": "100", "payee": to,
        "confirmed": terms, "valid_until_block": block() + 1000});
    let deposit = cmd(&["confidential", "zether-anon-deposit-public"], &deposit);
    let nonce = || cast(&["nonce", &holder, "--rpc-url", rpc]);
    let before = nonce();
    let o = a.go(&deposit, "n\n");
    assert!(
        !o.status.success() && err(&o).contains("NotConfirmed"),
        "{}",
        err(&o)
    );
    assert_eq!(lines(&o)[0]["entry"], "mtxPoolDepositPublic");
    assert_eq!(nonce(), before, "sent on n");
    assert!(b.notes(&payee, t).is_empty());
    a.landed(&a.ok(&deposit, &yes));
    let held = b.notes(&payee, t);
    let value = |v: &str| json!({"Value": {"amount": v}});
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(
        (&held[0]["value"], &held[0]["state"]),
        (&value("100"), &json!("Spendable"))
    );

    // --- the payee withdraws a part, followed to its chain fact ---
    let units = |who: &str| balance(rpc, t, who);
    let out = format!("0x{}{}", "00".repeat(12), "77".repeat(20));
    let w = json!({"scan": b.scan_of(&payee, t), "note": {"Root": {"root": held[0]["root"]}}, "position": held[0]["position"], "leg": "Public", "recipient": out,
        "amount": "30", "valid_blocks": 256});
    let call = cmd(&["confidential", "zether-anon-withdraw"], &w);
    let o = b.go(&call, "");
    assert!(
        err(&o).contains("SubmitPathNone") && err(&o).contains("--own-account"),
        "{}",
        err(&o)
    );
    let mut w = w;
    w["own_account"] = json!(b.address());
    let call = cmd(&["confidential", "zether-anon-withdraw"], &w);
    let o = b.go(&call, "n\n");
    assert!(
        err(&o).contains("NotConfirmed") && units(&out) == 0,
        "{}",
        err(&o)
    );
    let sent = b.ok(&call, &yes);
    let linked: Vec<&Value> = sent.iter().filter(|l| l["link"].is_string()).collect();
    assert_eq!(linked.len(), 1, "the account is asked once");
    assert_eq!(
        linked[0]["payer"].as_str().unwrap().to_ascii_lowercase(),
        b.address()
    );
    let op = b.landed(&sent);
    assert_eq!(units(&out), 30);
    let st = cmd(
        &["confidential", "zether-anon-withdraw-state"],
        &json!({"op": op}),
    );
    assert_eq!(b.ok(&st, "").pop().unwrap()["landed"], json!([op]));
    assert_eq!(b.notes(&payee, t)[0]["live_value"], value("70"), "no fee");

    // --- its incoming view key in the other wallet: the note as that tier shows it ---
    let scope = |w: &Wallet| json!({"seed": w.seed, "ua": payee, "chain": "anvil", "token": t, "tier": "Incoming"});
    let f = dir.join("view-key").to_str().unwrap().to_owned();
    let export = json!({"scope": scope(&b), "out_file": f});
    b.ok(
        &cmd(&["confidential", "zether-anon-view-key-export"], &export),
        &yes,
    );
    let import = ["--as", "v", "confidential", "zether-anon-view-key-import"];
    let of = json!({"view": "v"});
    let read = a.session(&[
        cmd(&import, &json!({"scope": scope(&a), "file": f})),
        cmd(&["confidential", "zether-anon-view-scan"], &of),
        cmd(&["confidential", "zether-anon-view-notes"], &of),
    ]);
    let shown = &read.last().unwrap()["notes"][0];
    assert_eq!(
        (&shown["value"], &shown["state"]),
        (&value("100"), &json!("Received")),
        "{read:?}"
    );

    // --- a group of the two wallets, each member's key in its own ---
    let both = [&a, &b];
    for w in both {
        register(w, 21, false);
    }
    let members: Vec<Value> = both
        .iter()
        .map(|w| json!({"kind": ED25519, "id": w.ua(21), "weight": 1}))
        .collect();
    let s = json!({"members": members, "threshold": 2});
    let s = a
        .ok(&cmd(&["account", "msig-structure"], &s), "")
        .pop()
        .unwrap();
    let slot = |w: &Wallet| {
        let all = s["members"].as_array().unwrap();
        all.iter().position(|m| m["id"] == w.ua(21)).unwrap()
    };
    let own = |w: &Wallet| json!({"Member": {"index": slot(w), "key": w.key(21)}});
    let group = {
        let word = |x: &Value| -> [u8; 32] {
            let x = x.as_str().unwrap();
            std::array::from_fn(|i| u8::from_str_radix(&x[2 + 2 * i..4 + 2 * i], 16).unwrap())
        };
        let member = |m: &Value| scaas_ua::ua_portable::MsigMember {
            kind: ED25519,
            id: word(&m["id"]),
            weight: 1,
        };
        let s = scaas_ua::ua_portable::MsigStructure {
            threshold: 2,
            members: s["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(member)
                .collect(),
        };
        hex(&scaas_ua::derive_ua(MSIG, &s.key_data(), false).unwrap())
    };
    let r = json!({"chain": "anvil", "structure": s, "slots": [], "payer": a.native()});
    a.ok(&cmd(&["account", "prepare-msig-register"], &r), &yes);
    let state = cmd(
        &["account", "msig-state"],
        &json!({"chain": "anvil", "ua": group}),
    );
    let is = |what: &str, active: bool| {
        until(what, || {
            let o = a.go(&state, "");
            let v = if o.status.success() {
                lines(&o).pop().unwrap()
            } else {
                json!(err(&o))
            };
            (v["active"] == active).then_some(()).ok_or(v)
        })
    };
    is("the group's registration", false);
    for w in both {
        let r = json!({"chain": "anvil", "ua": group, "slot": own(w), "payer": w.native()});
        w.ok(&cmd(&["account", "prepare-accept-membership"], &r), &yes);
    }
    is("the group's members", true);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pay = json!({"signer": a.native(), "chain": "anvil", "token": t, "to": group, "value": "500",
        "meta.pay-no": "01890a5d-ac96-774b-bcce-b302099a805a", "meta.save": "false", "meta.body": "{\"Note\":{\"note\":\"cli e2e\"}}",
        "envelope.valid-until": now + 600, "envelope.mode": 0, "envelope.fee": "0"});
    a.landed(&a.ok(&cmd(&["wallet", "prepare-pay"], &pay), &yes));
    assert_eq!(units(&group), 500);

    // --- its deposit to itself: built by one member, checked and signed by the other, sent by the first ---
    let by = |slots: Value| json!({"Msig": {"ua": group, "slots": slots}});
    let bound = block() + 1000;
    let mut d = json!({"seed": a.seed, "key": by(json!([])), "chain": "anvil", "token": t, "denomination": "100",
        "valid_until_block": bound});
    let propose = cmd(
        &["confidential", "zether-anon-deposit-propose"],
        &json!({"req": d}),
    );
    let built = a.ok(&propose, &yes).pop().unwrap();
    let record = json!({"Deposit": {"deposit": {"denomination": "100", "valid_until_block": bound, "built": built}}});
    let q = json!({"req": {"seed": a.seed, "key": a.key(21), "chain": "anvil", "token": t, "msig": group, "record": record}});
    let attested = a
        .ok(
            &cmd(&["confidential", "zether-anon-custody-attest"], &q),
            &yes,
        )
        .pop()
        .unwrap();
    let q = json!({"req": {"seed": b.seed, "chain": "anvil", "token": t, "msig": group, "record": record, "attestation": attested}});
    let told = b
        .ok(&cmd(&["confidential", "zether-anon-custody-check"], &q), "")
        .pop()
        .unwrap();
    assert_eq!(told["member"], a.ua(21));
    (d["group"], d["attestation"]) = (built, attested);
    // the other member's signature over the operation of `call` and `r`, made in its own wallet
    let sign = |call: &str, r: &Value| {
        let mut r = r.clone();
        (r["key"], r["seed"]) = (by(json!([own(&b)])), json!(b.seed));
        if r["scan"].is_object() {
            r["scan"]["seed"] = json!(b.seed);
            r.as_object_mut().unwrap().remove("seed");
        }
        let member = cmd(&["op", "member-sign"], &json!({"prepared": "p"}));
        let made = b.session(&[cmd(&["--as", "p", "confidential", call], &r), member]);
        let sig = made.last().unwrap()["signature"].clone();
        assert!(!sig.is_null(), "{made:?}");
        json!({"Signed": {"index": slot(&b), "member": sig}})
    };
    // the first wallet's own slot beside it, at the test's own gas figure
    let send = |call: &str, r: &Value, theirs: Value| {
        let mut r = r.clone();
        r["key"] = by(json!([theirs, own(&a)]));
        let path = json!({"SelfRelay": {"payer": a.native()}});
        a.landed(&a.session(&[
            cmd(&["--as", "p", "confidential", call], &r),
            cmd(
                &["--as", "q", "op", "quote-with-gas"],
                &json!({"prepared": "p", "path": path, "gas": 10_000_000}),
            ),
            cmd(
                &["op", "submit-linked"],
                &json!({"prepared": "p", "quote": "q"}),
            ),
        ]))
    };
    let call = "zether-anon-deposit-public";
    send(call, &d, sign(call, &d));
    assert_eq!(units(&group), 400);
    let own_note = |w: &Wallet| {
        let mut n = w.notes(&group, t);
        n.retain(|n| n["state"] == "Spendable");
        n
    };
    let note = own_note(&a);
    assert_eq!(note.len(), 1, "{note:?}");

    // --- its exit: proved by the wallet that built it, signed by each member ---
    let prove = json!({"scan": a.scan_of(&group, t), "note": {"Root": {"root": note[0]["root"]}},
        "confirmed": {"depositor": group, "value": "100"}, "valid_until_block": block() + 1000});
    let handoff = a
        .ok(
            &cmd(&["confidential", "zether-anon-ragequit-prove"], &prove),
            &yes,
        )
        .pop()
        .unwrap();
    let r = json!({"scan": a.scan_of(&group, t), "key": null, "handoff": handoff, "value": "100"});
    let call = "zether-anon-ragequit-sign";
    send(call, &r, sign(call, &r));
    assert_eq!(units(&group), 500, "the group's units are its own again");
    assert_eq!(own_note(&a), Vec::<Value>::new(), "the note is spent");
    assert_eq!(
        units(&me),
        1_000_000 - 100 - 500,
        "the holder's: a deposit and the group's units"
    );
    let only = asked
        .lock()
        .unwrap()
        .iter()
        .all(|(_, p, _)| p == "/transcript");
    assert!(only, "the source was asked for the reference string alone");
    std::fs::remove_dir_all(&dir).unwrap();
    eprintln!(
        "cli_zether_pool_on_anvil: deposit, scan, withdraw, view key and an msig's cooperative exit, all through `scaas`; \
         each from the user's own account, no gateway listed; not run: the taxed payments and the auditor's scan (the token has no tax class; a \
         taxed payment on anvil is the SDK's own test, branch sdk-missing-2)"
    );
}
