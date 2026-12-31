// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The e2e tests' local chain (gate `sdk-e2e`, the CLI's `cli-e2e`): an `anvil` on a port the OS gave, the contracts' own
//! `script/Deploy.s.sol`, `cast`, the repository seed's EVM key 0 funded. Shared by `tests/e2e.rs` and
//! `clients/scaas-cli/tests/e2e.rs`. Local only.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scaas_ua::wallet::{Network, Wallet};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The repository's test seed (public): the token holder and payer of the e2e runs.
pub const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

/// anvil's first key (a public test key): the deployer
pub const DEPLOYER: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
pub const DEPLOYER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

pub struct Anvil(pub Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn sc() -> String {
    format!("{}/../../smartcontracts/evm", env!("CARGO_MANIFEST_DIR"))
}

pub fn cast(args: &[&str]) -> String {
    let out = Command::new("cast")
        .args(args)
        .output()
        .expect("cast in PATH");
    assert!(
        out.status.success(),
        "cast {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// The chain's `chain_uid` at `rpc` (NET-ALL-0022): the word its block 0 hash and chain id derive (`scaas_ua::chain_uid`).
pub fn chain_uid_at(rpc: &str) -> String {
    let g = cast(&["block", "0", "--field", "hash", "--rpc-url", rpc]);
    let id: u64 = cast(&["chain-id", "--rpc-url", rpc]).parse().unwrap();
    let g: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&g[2 + 2 * i..4 + 2 * i], 16).unwrap())
        .collect();
    let w = scaas_ua::chain_uid(&g.try_into().unwrap(), id);
    format!(
        "0x{}",
        w.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

/// An `anvil` (stopped on drop) on a port the OS gave as free, ready to answer as chain 31337 while the child is alive; its
/// URL. Never a computed port: another node of the machine (another agent's `anvil`, the testnet stack) is never asked.
/// The hardfork: [`hardfork`]; then the live fork gate ([`fork_gate`]), before any broadcast.
pub async fn anvil() -> (Anvil, String) {
    anvil_on(&hardfork())
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

/// As [`anvil`] at `fork`: a gate's refusal is Err(its line and the deploy key's nonce), the anvil stopped.
pub async fn anvil_on(fork: &str) -> Result<(Anvil, String), String> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port")
        .port();
    let rpc = format!("http://127.0.0.1:{port}");
    let mut a = Anvil(
        Command::new("anvil")
            .args([
                "--chain-id",
                "31337",
                "--hardfork",
                fork,
                "--gas-limit",
                "200000000",
                "--code-size-limit",
                "65536",
                "--port",
                &port.to_string(),
                "--silent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("anvil in PATH"),
    );
    for _ in 0..100 {
        assert!(
            a.0.try_wait().expect("anvil's state").is_none(),
            "anvil exited (port {port} taken?)"
        );
        let id = Command::new("cast")
            .args(["chain-id", "--rpc-url", &rpc])
            .output();
        if id.is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "31337"
        }) {
            assert!(
                a.0.try_wait().expect("anvil's state").is_none(),
                "the node on {port} is not this anvil"
            );
            fork_gate(&rpc)?;
            return Ok((a, rpc));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("anvil on {port} never answered as chain 31337");
}

/// The anvil's hardfork: `SCAAS_TEST_HARDFORK` (test code only, so the refusal case can run), else amsterdam.
pub fn hardfork() -> String {
    std::env::var("SCAAS_TEST_HARDFORK").unwrap_or_else(|_| "amsterdam".into())
}

/// The live fork gate (spec 2026-12-21-pq-kind-path KP-23, review V-8) on `rpc`, after its anvil is up and before the
/// harness's first broadcast: `smartcontracts/evm/script/fork_live_gate.py` from the deploy key's address, `--out out`
/// (the probe built into the out directory the harness's `forge script` uses; the anvil's chain id and block 0 hash read
/// from it). Ok(the pass line), or Err(the refusal line and the deploy key's nonce on that anvil). One gate at a time in
/// a test binary (the probe's build writes one out directory).
pub fn fork_gate(rpc: &str) -> Result<String, String> {
    static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let o = Command::new("python3")
        .current_dir(sc())
        .args([
            "-I",
            "script/fork_live_gate.py",
            rpc,
            "--from",
            DEPLOYER_ADDRESS,
            "--out",
            "out",
        ])
        .output()
        .map_err(|e| format!("[fork-gate] FAIL python3: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let line = text
        .lines()
        .find(|l| l.contains("[fork-gate]"))
        .unwrap_or(text.trim())
        .to_string();
    if o.status.success() {
        return Ok(line);
    }
    let nonce = Command::new("cast")
        .args(["nonce", "--rpc-url", rpc, DEPLOYER_ADDRESS])
        .output()
        .map(|n| String::from_utf8_lossy(&n.stdout).trim().to_string())
        .unwrap_or_else(|e| format!("unread ({e})"));
    Err(format!("{line}; the deploy key's nonce: {nonce}"))
}

/// One forge that sends at a time: [`deploy`]'s, [`create_contract`]'s.
static FORGE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The contracts' own `script/Deploy.s.sol` on `rpc` with `env`; its book (`deployments/<name>.json`, removed after reading).
/// One `forge script` at a time: the tests run in parallel, and forge's broadcast cache of a chain id takes a lock.
pub fn deploy(rpc: &str, name: &str, env: &[(&str, &str)]) -> serde_json::Value {
    let _one = FORGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let status = Command::new("forge")
        .current_dir(sc())
        .args([
            "script",
            "script/Deploy.s.sol",
            "--rpc-url",
            rpc,
            "--broadcast",
            "--slow",
            "--silent",
            "--disable-code-size-limit",
            "--sender",
            DEPLOYER_ADDRESS,
        ])
        .env("PRIVATE_KEY", DEPLOYER)
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        // owner X1: the registry's txGasCap, the deploy book's value; a local anvil applies EIP-7825's 2^24
        .env("TX_GAS_CAP", "16777216")
        .env("DEPLOY_NAME", name)
        .envs(env.iter().copied())
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "forge script failed");
    let book = format!("{}/deployments/{name}.json", sc());
    let dep = serde_json::from_str(&std::fs::read_to_string(&book).unwrap()).unwrap();
    let _ = std::fs::remove_file(&book);
    dep
}

/// A contract of the tests' own, `what` as `<path>:<name>`, that the deployer creates over `args` on `rpc`, an [`anvil`]'s, whose
/// gate it passed; its address.
pub fn create_contract(rpc: &str, what: &str, args: &[&str]) -> String {
    let _one = FORGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let out = Command::new("forge")
        .current_dir(sc())
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .args(["create", "--broadcast", "--json", "--rpc-url", rpc])
        .args(["--private-key", DEPLOYER, what, "--constructor-args"])
        .args(args)
        .output()
        .expect("forge in PATH");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let out: serde_json::Value = serde_json::from_str(&out[out.find('{').unwrap()..]).unwrap();
    out["deployedTo"].as_str().unwrap().to_ascii_lowercase()
}

/// The seed's EVM key 0 (the token holder, the payer), funded with 10 ether.
pub fn funded_holder(rpc: &str) -> String {
    let holder = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap();
    cast(&[
        "rpc",
        "--rpc-url",
        rpc,
        "anvil_setBalance",
        &holder,
        "0x8ac7230489e80000",
    ]);
    holder
}

/// A confidential token the deployer makes at `factory`, its supply the `holder`'s, of `[kind, features, admin, issuer, zetherPool, regulated]`.
pub fn zether_token_of(rpc: &str, factory: &str, holder: &str, of: [&str; 6]) -> String {
    let [kind, features, admin, issuer, pool, reg] = of;
    let z = format!("0x{}", "00".repeat(32));
    let a = format!("0x{}", "00".repeat(20));
    let cfg = format!(
        "(Zether e2e,zE2E,6,{features},0,{admin},({z},{z},{z},{issuer},{z},{z}),1000000,{holder},[],(0,0),\
         (0x,1,1099511627776,0,0,0,0,0,{z},false,0,0,0,false,false,0,(0,0,0,0,0,{z},false,[],0),\
         {pool}),0,{a},0,0,{reg})"
    );
    let init = cast(&[
        "abi-encode",
        "f((string,string,uint8,uint256,uint256,bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32),uint256,address,\
         (address,uint256,uint256)[],(uint32,uint16),(bytes,uint256,uint256,uint256,uint8,uint8,uint256,uint8,bytes32,bool,\
         uint8,uint64,uint64,bool,bool,uint8,(uint8,uint8,uint8,uint8,uint8,bytes32,bool,uint64[],uint64),\
         (uint8,uint64[],uint8,bool,uint8,bytes32,uint8)),uint64,address,uint256,uint256,(address,uint64,uint64,bytes32,bytes32)))",
        &cfg,
    ]);
    let sig = "createToken(uint8,uint64,bytes,bytes32)";
    let salt = format!("0x{}", "5a".repeat(32));
    let base = ["--rpc-url", rpc, factory, sig, kind, "1", &init, &salt];
    let t = cast(&[&["call", "--from", DEPLOYER_ADDRESS][..], &base[..]].concat());
    cast(&[&["send", "--private-key", DEPLOYER][..], &base[..]].concat());
    format!("0x{}", &t[t.len() - 40..]).to_ascii_lowercase()
}
