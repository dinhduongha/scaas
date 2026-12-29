// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chain tests' local chain (gate `pqc-chain`, plan T5–T10). anvil 1.9.0's `--enable-tx-gas-limit` holds a transaction's
//! regular gas to 2^24 (EIP-7825 under EIP-8037; anvil 1.8.5 held the whole gas limit), and the contracts' deploy and the
//! ML-DSA registrations ask more gas in all (their state gas, EIP-8037): so the deploy (`script/Deploy.s.sol` with `DEPLOY_PQCHAT`: the registry, the factory, a `PqChat`
//! release and one listed instance) and the UAs' registrations through the SDK run first on an anvil without the flag, whose
//! state is dumped on exit; the chain every test then writes to is an `anvil --enable-tx-gas-limit` loaded from that state
//! (the same genesis: one fixed timestamp), its positive control first (a loop sent with 30 M gas stops at 2^24). Every write of
//! the crate runs there, and the harness sends no regular gas quoted above 2^24 (the SDK's own figure against its own cap: no
//! second line) and holds each landed receipt to its quote (`receipt_within`, review X-2; anvil 1.9.0's receipt has no regular /
//! state split). Local only; each anvil is stopped on drop and its state file removed.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use pqchat_core::session::Me;
use pqchat_core::{ChainConf, MemoryStore, PqChat, PqChatConfig};
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{ImportWords, MemoryStore as Vaults};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, OpState, RuntimeChoice, Sdk, SdkConfig,
    SecretBytes,
};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

#[allow(dead_code)]
/// `req` reviewed, then signed (ZAP-0077).
async fn reviewed_and_signed(
    acc: &scaas_sdk::account::Account,
    req: scaas_sdk::account::Register,
) -> Result<Vec<std::sync::Arc<scaas_sdk::account::RegistryWrite>>, scaas_sdk::SdkError> {
    acc.prepare_register(acc.review_register(req).await?).await
}

pub const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
pub const PASS: &str = "river-otter-7 ünï";
/// anvil's first key (a public test key): the deployer
pub const DEPLOYER: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
pub const DEPLOYER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
pub const CHAIN: &str = "anvil";
/// `mldsa65` (cached expanded key)
pub const KIND: u16 = 0x0131;
/// `fndsa512`
pub const FNDSA512: u16 = 0x0132;
/// EIP-7825's per-transaction cap
pub const TX_CAP: u64 = 1 << 24;
/// the SDK's `Limits::max_gas` here: above a registration's whole gas (see `sdk_at`)
pub const REGISTER_MAX_GAS: u64 = 1 << 26;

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

pub fn cast_out(args: &[&str]) -> std::process::Output {
    Command::new("cast")
        .args(args)
        .output()
        .expect("cast in PATH")
}

pub fn cast(args: &[&str]) -> String {
    let out = cast_out(args);
    assert!(
        out.status.success(),
        "cast {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// The chain's `chain_uid` at `rpc` (NET-ALL-0022): the word its block 0 hash and chain id derive.
pub fn chain_uid_at(rpc: &str) -> String {
    let g = cast(&["block", "0", "--field", "hash", "--rpc-url", rpc]);
    let id: u64 = cast(&["chain-id", "--rpc-url", rpc]).parse().unwrap();
    let g: [u8; 32] = alloy::hex::decode(g.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();
    format!("0x{}", alloy::hex::encode(scaas_ua::chain_uid(&g, id)))
}

/// The genesis timestamp of both anvils (one genesis, one chain uid).
const GENESIS: &str = "1767225600";

/// An anvil answering as chain 31337 (`flags` added), once up, on the port it binds itself (`--port 0`, read from its
/// `Listening on` line): a port picked free here and released before anvil binds it can go to a parallel test's anvil.
/// The hardfork: [`hardfork`]; then the live fork gate ([`fork_gate`]), before any broadcast.
async fn start(flags: &[&str]) -> (Anvil, String) {
    start_on(&hardfork(), flags)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

/// As [`start`] at `fork`: a gate's refusal is Err(its line and the deploy key's nonce), the anvil stopped.
pub async fn start_on(fork: &str, flags: &[&str]) -> Result<(Anvil, String), String> {
    use std::io::BufRead;
    let mut args = vec![
        "--chain-id",
        "31337",
        "--hardfork",
        fork,
        "--gas-limit",
        "200000000",
        "--code-size-limit",
        "65536",
        "--timestamp",
        GENESIS,
    ];
    args.extend_from_slice(flags);
    args.extend_from_slice(&["--port", "0"]);
    let mut a = Anvil(
        Command::new("anvil")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("anvil in PATH"),
    );
    let mut lines = std::io::BufReader::new(a.0.stdout.take().unwrap()).lines();
    let addr = lines
        .by_ref()
        .map_while(Result::ok)
        .find_map(|l| {
            l.strip_prefix("Listening on ")
                .map(|x| x.trim().to_string())
        })
        .expect("anvil printed no `Listening on` line");
    // anvil logs every call to stdout: keep draining it so a full pipe never blocks it
    std::thread::spawn(move || lines.for_each(drop));
    let rpc = format!("http://{addr}");
    for _ in 0..300 {
        assert!(
            a.0.try_wait().expect("anvil's state").is_none(),
            "anvil exited ({rpc})"
        );
        let id = Command::new("cast")
            .args(["chain-id", "--rpc-url", &rpc])
            .output();
        if id.is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "31337"
        }) {
            fork_gate(&rpc)?;
            return Ok((a, rpc));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("anvil on {rpc} never answered");
}

/// The anvil's hardfork: `SCAAS_TEST_HARDFORK` (test code only, so the refusal case can run), else amsterdam.
pub fn hardfork() -> String {
    std::env::var("SCAAS_TEST_HARDFORK").unwrap_or_else(|_| "amsterdam".into())
}

/// The live fork gate (spec 2026-12-21-pq-kind-path KP-23, plan Task 6) on `rpc`, after its anvil is up and before the
/// harness's first broadcast: `smartcontracts/evm/script/fork_live_gate.py` from the deploy key's address, `--out out`
/// (the probe built into the out directory the harness's `forge script` uses; the anvil's chain id and block 0 hash read
/// from it). Ok(the pass line), or Err(the refusal line and the deploy key's nonce on that anvil). One gate at a time in
/// a test binary (the probe's build writes one out directory).
pub fn fork_gate(rpc: &str) -> Result<String, String> {
    static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = GATE.lock().unwrap_or_else(|e| e.into_inner());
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

/// The contracts' own deploy with `DEPLOY_PQCHAT`: the book (`deployments/<name>.json`, removed after reading).
pub fn deploy(rpc: &str, name: &str) -> serde_json::Value {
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
        .env("TX_GAS_CAP", TX_CAP.to_string())
        .env("DEPLOY_NAME", name)
        .env("DEPLOY_PQCHAT", "true")
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "forge script failed");
    let book = format!("{}/deployments/{name}.json", sc());
    let dep = serde_json::from_str(&std::fs::read_to_string(&book).unwrap()).unwrap();
    let _ = std::fs::remove_file(&book);
    dep
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// `PqChatStore`'s runtime code hash as its release data pins it (`smartcontracts/evm/release-data/PqChatStore.json`).
pub fn store_code_hash() -> String {
    release("runtimeCodeHash")
}

/// The field `k` of `release-data/PqChatStore.json`, lower case.
pub fn release(k: &str) -> String {
    let rel: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/release-data/PqChatStore.json", sc())).unwrap(),
    )
    .unwrap();
    rel[k].as_str().unwrap().to_ascii_lowercase()
}

/// A deployed local chain with the SDK over it: anvil, or (the path-less delta P8, P8b) a node the runner started and
/// deployed to, named by `PQCHAT_CHAIN_RPC` with its book `PQCHAT_CHAIN_BOOK` and a funded key `PQCHAT_CHAIN_FUNDER`
/// (runs/2026-11-27-treekem-pathless-nethermind.sh: the local copy of the SCaaS testnet's chain, chain id 31337).
pub struct Local {
    pub anvil: Option<Anvil>,
    pub rpc: String,
    pub sdk: Arc<Sdk>,
    pub seed: String,
    pub registry: String,
    pub factory: String,
    pub home: String,
    pub uid: String,
    pub payer: KeyRef,
}

impl Local {
    pub fn conf(&self) -> PqChatConfig {
        PqChatConfig {
            chains: vec![ChainConf {
                chain: CHAIN.into(),
                chain_uid: self.uid.clone(),
                // the release data's `PqChatStore` runtime code hash and address (spec 2026-11-21 §5.5, C4)
                chainstore_code_hash: Some(store_code_hash()),
                chainstore_address: Some(release("address")),
                registry: self.registry.clone(),
                factory: self.factory.clone(),
                // the chain's TreeKEM gas rows, the release data an app ships (the path-less delta P8: on a node that
                // counts EIP-8037's state gas, a commit is split into the transactions that fit only with them)
                tree_gas: Some(include_str!("../../../scaas-sdk/gas/pqchat-tree.json").into()),
            }],
            ..PqChatConfig::default()
        }
    }

    /// The crate over the SDK (one live scope at a time).
    pub fn pq(&self) -> Arc<PqChat> {
        PqChat::new(self.sdk.clone(), Arc::new(MemoryStore::new()), self.conf()).unwrap()
    }

    /// The chain's block gas limit set to `gas` (anvil's own call), then one block mined: anvil applies the limit to the next
    /// block while the latest one still names the old limit, which the SDK reads (a quote above the new limit was broadcast
    /// and refused, "tx.gas_limit > env.block.gas_limit"); after the mined block the latest names the limit in force.
    pub fn block_gas(&self, gas: u64) {
        cast(&[
            "rpc",
            "--rpc-url",
            &self.rpc,
            "evm_setBlockGasLimit",
            &format!("{gas:#x}"),
        ]);
        cast(&["rpc", "--rpc-url", &self.rpc, "evm_mine"]);
    }

    /// A view through `cast` (outside the crate's scope).
    pub fn call(&self, sig: &str, args: &[&str]) -> String {
        let mut a = vec!["call", "--rpc-url", &self.rpc, &self.home, sig];
        a.extend_from_slice(args);
        cast(&a)
    }
}

/// The chain profile `key` over the endpoints `rpc` (`(url, class)`, in order) with `finality`.
pub fn profile_of(
    key: &str,
    rpc: &[(&str, scaas_rpc::Class)],
    uid: &str,
    registry: &str,
    factory: &str,
    finality: Finality,
) -> ChainProfile {
    ChainProfile {
        key: key.into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid.into(),
        rpc: rpc
            .iter()
            .map(|(url, class)| EndpointConfig {
                url: (*url).into(),
                class: *class,
                label: None,
                auth: None,
            })
            .collect(),
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry.into()),
        factory: Some(factory.into()),
        router: None,
        finality,
        tx_gas_cap: Some(TX_CAP),
        // review X-1: this chain has no ML-DSA precompile, so a 0x0131 signer's check runs the registry's cached path, which
        // the reference table's (precompile) row does not describe; the chain's own verify row bounds it: the deploy's cap of
        // that path, 5,950,000 (DeployBase `CAP_MLDSA65`; `test/ua/PqGas.t.sol` `test_gas_mldsaCache`: the worst accepting
        // input's least working gas + 30,000 at most the cap), the registry forwarding at most the cap, plus 150,000 for the
        // registry's own check and the expanded key's reads (the precompile row's whole is 122,562)
        gas: scaas_sdk::GasRows {
            base: vec![],
            verify: vec![scaas_sdk::GasVerify {
                signer: 0x0131,
                gas: 6_100_000,
                sig_bytes: 3328,
                margin: 0,
                per_item: None,
                line: Default::default(),
            }],
        },
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        // the SDK's reference table, as the SCaaS chain profiles opt in to it (ARCH-POS-0033): its rows split regular from
        // state gas, so a UA registration's regular gas (about 6 M) is held to the cap, not its whole estimate (about 21 M)
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        disabled_kinds: vec![],
        family_params: None,
    }
}

/// More chain profiles of the same chain beside [`CHAIN`]'s, from `(rpc, uid, registry, factory)` (the e2e's: another finality,
/// another endpoint list).
pub type Extra<'a> = &'a (dyn Fn(&str, &str, &str, &str) -> Vec<ChainProfile> + Sync);

/// The SDK over the anvil at `rpc` (chain profile [`CHAIN`], its final block the latest) and `extra`, with the repository seed
/// imported; its seed id.
async fn sdk_at(
    rpc: &str,
    uid: &str,
    registry: &str,
    factory: &str,
    extra: Vec<ChainProfile>,
) -> (Arc<Sdk>, String) {
    let mut chain_profiles = vec![profile_of(
        CHAIN,
        &[(rpc, scaas_rpc::Class::Named)],
        uid,
        registry,
        factory,
        Finality::Depth(0),
    )];
    chain_profiles.extend(extra);
    let sdk = Sdk::open(SdkConfig {
        chain_profiles,
        store: Vaults::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        // an ML-DSA-65 registration's `cacheExpandedKey` asks 42.3 M gas with EIP-8037's state gas (the reference table,
        // Foundry 1.9.0), above the default 2^24: it runs on the first anvil, without the cap; every later write is held to
        // 2^24 by `land` and by the chain itself
        limits: Limits {
            max_gas: REGISTER_MAX_GAS,
            ..Limits::default()
        },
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
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (sdk, seed)
}

fn payer_of(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// The deployed chain with the seed's UAs `accounts` registered (`(account, with a KEM key)`, `mldsa65`), then reloaded
/// under `--enable-tx-gas-limit` after its positive control; the SDK over it and the UAs in their order.
pub async fn local(accounts: &[(u32, bool)]) -> (Local, Vec<Me>) {
    let a: Vec<(u32, bool, u16)> = accounts.iter().map(|(n, k)| (*n, *k, KIND)).collect();
    let (l, m, _) = local_with(&a, 0).await;
    (l, m)
}

/// `instances` more `PqChat` instances listed through the factory's `createInstance` (anyone may call it; release
/// `(3, 0, 1)`, no owner), each by its own salt: their addresses.
fn create_instances(rpc: &str, factory: &str, instances: usize) -> Vec<String> {
    // CTR-CHAT-0023: the default setting, sstore2 (2)
    let init = cast(&["calldata", "initialize(bytes32,uint8)", ZERO, "2"]);
    (0..instances)
        .map(|i| {
            let salt = cast(&["keccak", &format!("scaas.pqchat.e2e.{i}")]);
            let args = [
                factory,
                "createInstance((uint16,uint16,uint64),bytes32,bytes)(address)",
                "(3,0,1)",
                &salt,
                &init,
            ];
            let mut c = vec!["call", "--rpc-url", rpc, "--from", DEPLOYER_ADDRESS];
            c.extend_from_slice(&args);
            let at = cast(&c).to_ascii_lowercase();
            let mut s = vec!["send", "--rpc-url", rpc, "--private-key", DEPLOYER];
            s.extend_from_slice(&args);
            cast(&s);
            at
        })
        .collect()
}

const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// [`local`] with each UA's signer kind (`(account, with a KEM key, kind)`) and `instances` more listed instances (their
/// addresses, created before the reload).
pub async fn local_with(
    accounts: &[(u32, bool, u16)],
    instances: usize,
) -> (Local, Vec<Me>, Vec<String>) {
    local_with_extra(accounts, instances, &|_, _, _, _| vec![]).await
}

/// [`local_with`] with `extra` chain profiles in the SDK the tests write through.
pub async fn local_with_extra(
    accounts: &[(u32, bool, u16)],
    instances: usize,
    extra: Extra<'_>,
) -> (Local, Vec<Me>, Vec<String>) {
    if let Ok(rpc) = std::env::var("PQCHAT_CHAIN_RPC") {
        return on_node(rpc, accounts, instances, extra).await;
    }
    static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let run = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pqchat-core-chain-{}-{run}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.json");
    let st = state.to_str().unwrap().to_string();
    let (a, rpc) = start(&["--dump-state", &st]).await;
    let port = rpc.rsplit(':').next().unwrap();
    let dep = deploy(&rpc, &format!("local-31337-{port}-testnet"));
    let addr = |k: &str| {
        dep[k]
            .as_str()
            .unwrap_or_else(|| panic!("the book has no {k}"))
            .to_ascii_lowercase()
    };
    let (registry, factory, home) = (
        addr("ua_registry"),
        addr("token_factory"),
        addr("pqchat_instance"),
    );
    let uid = chain_uid_at(&rpc); // the derived word (NET-ALL-0022)
    let holder = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(scaas_ua::wallet::Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap();
    cast(&[
        "rpc",
        "--rpc-url",
        &rpc,
        "anvil_setBalance",
        &holder,
        "0x8ac7230489e80000",
    ]);
    println!("[chain] deployed: registry {registry}, factory {factory}, PqChat {home}");
    let more = create_instances(&rpc, &factory, instances);
    if !more.is_empty() {
        println!("[chain] instances listed through the factory: {more:?}");
    }
    let mut mes = vec![];
    {
        let (sdk, seed) = sdk_at(&rpc, &uid, &registry, &factory, vec![]).await;
        for (account, kem, kind) in accounts {
            mes.push(register_kind(&sdk, &seed, *account, *kem, *kind).await);
        }
        println!("[chain] {} UAs registered", mes.len());
    }
    // the state dumped on a graceful stop, then the chain under the cap
    let pid = a.0.id().to_string();
    assert!(Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .unwrap()
        .success());
    let mut a = a;
    a.0.wait().unwrap();
    assert!(state.exists(), "anvil dumped no state");
    let (anvil, rpc) = start(&["--enable-tx-gas-limit", "--load-state", &st]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        chain_uid_at(&rpc),
        uid,
        "the reloaded chain has another genesis"
    );
    // anvil 1.9.0 (Amsterdam) caps a transaction's regular gas at 2^24 under EIP-8037, as a node does, not its gas limit
    node_positive_control(&rpc);
    let (sdk, seed) = sdk_at(
        &rpc,
        &uid,
        &registry,
        &factory,
        extra(&rpc, &uid, &registry, &factory),
    )
    .await;
    for m in &mut mes {
        if let KeyRef::Ua { seed: s, .. } = &mut m.key {
            s.clone_from(&seed);
        }
    }
    let payer = payer_of(&seed);
    (
        Local {
            anvil: Some(anvil),
            rpc,
            sdk,
            seed,
            registry,
            factory,
            home,
            uid,
            payer,
        },
        mes,
        more,
    )
}

/// The operation followed to a terminal state.
pub async fn follow(sdk: &Arc<Sdk>, op: String) -> OpState {
    for _ in 0..240 {
        let s = sdk.op().state(op.clone()).await.unwrap();
        if s.is_terminal() {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    sdk.op().state(op).await.unwrap()
}

/// The landed call's receipt held to its quote `q` (ARCH-POS-0033; wave-2 review X-2): the transaction is `from`'s with the call's
/// `selector` in block `block` (`Landed` names the block); the gas it used at most the quote's gas limit, and where the receipt
/// carries EIP-8037's split (`gasUsedRegular`), its regular gas at most the quote's regular bound. Anvil 1.9.0's receipt
/// carries no split (checked 2026-11-30: `gasUsed` only): there the regular bound is checked only when the whole gas used is
/// within it (regular gas is at most the whole), else said so on the output.
pub fn receipt_within(
    rpc: &str,
    block: u64,
    from: &str,
    selector: &str,
    q: &scaas_sdk::op::SubmitQuote,
) {
    let b: serde_json::Value = serde_json::from_str(&cast(&[
        "rpc",
        "eth_getBlockByNumber",
        &format!("{block:#x}"),
        "true",
        "--rpc-url",
        rpc,
    ]))
    .unwrap();
    let str_of = |v: &serde_json::Value, k: &str| {
        v.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-")
            .to_ascii_lowercase()
    };
    let tx = b["transactions"]
        .as_array()
        .into_iter()
        .flatten()
        .rfind(|t| {
            str_of(t, "from") == from.to_ascii_lowercase()
                && str_of(t, "input").starts_with(selector)
        })
        .expect("the landed call in its block");
    let r: serde_json::Value = serde_json::from_str(&cast(&[
        "rpc",
        "eth_getTransactionReceipt",
        &str_of(tx, "hash"),
        "--rpc-url",
        rpc,
    ]))
    .unwrap();
    let num = |k: &str| {
        r.get(k)
            .and_then(serde_json::Value::as_str)
            .map(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).unwrap())
    };
    let used = num("gasUsed").expect("a receipt's gasUsed");
    assert!(
        used <= q.gas_limit,
        "gas used {used} above the quote's gas limit {}",
        q.gas_limit
    );
    match num("gasUsedRegular") {
        Some(reg) => assert!(
            reg <= q.regular_gas,
            "regular gas used {reg} above the quote's regular bound {}",
            q.regular_gas
        ),
        None if used <= q.regular_gas => {}
        None => println!(
            "[gas] {selector}: the receipt has no regular / state split; regular bound {} not checked (gas used {used})",
            q.regular_gas
        ),
    }
}

/// The landed call's `(selector, from)`, as [`receipt_within`] finds it.
pub fn call_key(call: &scaas_sdk::app_core::AppCall) -> (String, String) {
    (
        call.quote.data.get(..10).unwrap_or("0x").to_string(),
        call.quote.from.to_ascii_lowercase(),
    )
}

/// `call` refused by the harness when its regular gas is quoted above 2^24 (EIP-7825 under EIP-8037, ARCH-POS-0033), else sent
/// exactly, followed to `Landed` and its receipt held to its quote ([`receipt_within`]); its gas limit.
pub async fn land(l: &Local, call: scaas_sdk::app_core::AppCall) -> u64 {
    let gas = call.quote.quote.gas_limit;
    let regular = call.quote.quote.regular_gas;
    assert!(
        regular <= TX_CAP,
        "the harness sends no regular gas above 2^24 ({regular})"
    );
    let (selector, from) = (
        call.quote.data.get(..10).unwrap_or("0x").to_string(),
        call.quote.from.to_ascii_lowercase(),
    );
    let quote = call.quote.quote.clone();
    let op = l.sdk.wallet().submit_native_send(call.quote).await.unwrap();
    let s = follow(&l.sdk, op).await;
    let OpState::Landed { block, .. } = &s else {
        panic!("{s:?}")
    };
    receipt_within(&l.rpc, *block, &from, &selector, &quote);
    // the path-less delta P8: every landed transaction's gas as the node counts it (its receipt), its entry by selector; a
    // gas count, no timing. `Landed` names the block; the transaction is the sender's one with that selector in it
    if let (true, OpState::Landed { block, .. }) = (std::env::var("PQCHAT_GAS_ROWS").is_ok(), &s) {
        let b: serde_json::Value = serde_json::from_str(&cast(&[
            "rpc",
            "eth_getBlockByNumber",
            &format!("{block:#x}"),
            "true",
            "--rpc-url",
            &l.rpc,
        ]))
        .unwrap();
        let str_of = |v: &serde_json::Value, k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_ascii_lowercase()
        };
        for t in b["transactions"].as_array().into_iter().flatten() {
            if str_of(t, "from") != from || !str_of(t, "input").starts_with(&selector) {
                continue;
            }
            let r: serde_json::Value = serde_json::from_str(&cast(&[
                "rpc",
                "eth_getTransactionReceipt",
                &str_of(t, "hash"),
                "--rpc-url",
                &l.rpc,
            ]))
            .unwrap();
            println!(
                "[gas] {selector} gasUsed {} regular {} state {} gasLimit {gas}",
                str_of(&r, "gasUsed"),
                str_of(&r, "gasUsedRegular"),
                str_of(&r, "gasUsedState")
            );
        }
    }
    gas
}

/// The positive control of the chain's cap under Amsterdam (EIP-7825 under EIP-8037, the SDK's M20 run; anvil 1.9.0's
/// `--enable-tx-gas-limit` and a node alike): the cap is on the regular gas, not on the gas limit, so initcode that loops for
/// ever (JUMPDEST PUSH1 0 JUMP) sent with a 30 M limit stops at 2^24 (status 0, gasUsed 2^24).
fn positive_control(rpc: &str) {
    let out = cast_out(&[
        "send",
        "--rpc-url",
        rpc,
        "--private-key",
        DEPLOYER,
        "--gas-limit",
        "30000000",
        "--create",
        "0x5b600056",
        "--json",
    ]);
    let out = String::from_utf8_lossy(&out.stdout).to_string();
    let r: serde_json::Value = serde_json::from_str(&out).unwrap();
    let used =
        u64::from_str_radix(r["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_eq!(
        r["status"].as_str(),
        Some("0x0"),
        "the loop did not stop: {r}"
    );
    // review C-6: exactly the cap, so a node that stops the loop early for another reason fails too
    assert_eq!(
        used, TX_CAP,
        "the loop used {used} gas: the node does not cap the regular gas at 2^24"
    );
    println!("[chain] {rpc}: a 30 M loop stopped at {used} gas (positive control)");
}

/// [`local_with_extra`] on the node of `PQCHAT_CHAIN_RPC`: the contracts already deployed by the runner (its book), the
/// deployer and the seed's EVM key 0 funded by `PQCHAT_CHAIN_FUNDER`; no state reload (the node enforces 2^24 itself, the
/// positive control says so).
async fn on_node(
    rpc: String,
    accounts: &[(u32, bool, u16)],
    instances: usize,
    extra: Extra<'_>,
) -> (Local, Vec<Me>, Vec<String>) {
    let book = std::env::var("PQCHAT_CHAIN_BOOK").expect("PQCHAT_CHAIN_BOOK with PQCHAT_CHAIN_RPC");
    let dep: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&book).unwrap()).unwrap();
    let addr = |k: &str| {
        dep[k]
            .as_str()
            .unwrap_or_else(|| panic!("the book has no {k}"))
            .to_ascii_lowercase()
    };
    let (registry, factory, home) = (
        addr("ua_registry"),
        addr("token_factory"),
        addr("pqchat_instance"),
    );
    let uid = chain_uid_at(&rpc); // the derived word (NET-ALL-0022)
    let funder =
        std::env::var("PQCHAT_CHAIN_FUNDER").expect("PQCHAT_CHAIN_FUNDER with PQCHAT_CHAIN_RPC");
    let holder = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(scaas_ua::wallet::Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap();
    for to in [holder.as_str(), DEPLOYER_ADDRESS] {
        cast(&[
            "send",
            "--rpc-url",
            &rpc,
            "--private-key",
            &funder,
            "--value",
            "100ether",
            to,
        ]);
    }
    println!("[chain] node {rpc}: registry {registry}, factory {factory}, PqChat {home}");
    positive_control(&rpc);
    let more = create_instances(&rpc, &factory, instances);
    let (sdk, seed) = sdk_at(
        &rpc,
        &uid,
        &registry,
        &factory,
        extra(&rpc, &uid, &registry, &factory),
    )
    .await;
    // the tests share the node's chain: each run's UAs from its own accounts (`PQCHAT_ACCOUNT_BASE` + account)
    let base: u32 = std::env::var("PQCHAT_ACCOUNT_BASE").map_or(0, |b| b.parse().unwrap());
    let mut mes = vec![];
    for (account, kem, kind) in accounts {
        mes.push(register_kind(&sdk, &seed, base + *account, *kem, *kind).await);
    }
    println!(
        "[chain] {} UAs registered (accounts from {base})",
        mes.len()
    );
    let payer = payer_of(&seed);
    (
        Local {
            anvil: None,
            rpc,
            sdk,
            seed,
            registry,
            factory,
            home,
            uid,
            payer,
        },
        mes,
        more,
    )
}

/// The seed's UA of `account` registered on `sdk`'s chain (with a KEM key, version 0, or without), self-relayed: its `Me`.
pub async fn register(sdk: &Arc<Sdk>, seed: &str, account: u32, kem: bool) -> Me {
    register_kind(sdk, seed, account, kem, KIND).await
}

/// [`register`] with the signer `kind`.
pub async fn register_kind(sdk: &Arc<Sdk>, seed: &str, account: u32, kem: bool, kind: u16) -> Me {
    use scaas_sdk::account::{Register, RegisterAttrs};
    let key = KeyRef::Ua {
        seed: seed.into(),
        kind,
        account,
        index: 0,
    };
    let acc = sdk.account();
    let writes = reviewed_and_signed(
        &acc,
        Register {
            key: key.clone(),
            chain: CHAIN.into(),
            attrs: RegisterAttrs {
                pqz_key: false,
                kem,
                payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
            },
            payer: payer_of(seed),
        },
    )
    .await
    .unwrap();
    let ua = writes[0].ua();
    for w in writes {
        let q = acc
            .quote_registry_write(w.clone())
            .await
            .unwrap()
            .expect("not stored yet");
        let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
        let s = follow(sdk, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
    }
    Me {
        key,
        ua: ua.to_ascii_lowercase(),
    }
}
