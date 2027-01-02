// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Fable C-2: the service against a real `OFFCHAIN` token on anvil. Opt-in, like the node's e2e:
//!
//! `cargo test --offline --locked -j2 --test anvil -- --ignored --nocapture`
//!
//! Needs `anvil` and `forge` in `PATH` and `smartcontracts/evm/lib` installed (`scripts/evm_libs.sh install`). The base stack
//! by the repo's deploy script (`script/Deploy.s.sol`, which builds `out/`); the PQZ release (kind 4, `deps = [0]`: no PQZ
//! precompile on anvil) with its libraries and body modules on that factory; a token naming the service's key as its
//! transferable verifier; two `fndsa512` holders with PQZ keys of this set and stored proof bytes. pqz-ffi is faked (`…01`
//! for every input `pqz_ffi::decode` accepts, T-14): no prover here and no `R_REG` proof of these keys; `tests/service.rs` runs it real on the vector rows.
//! What this run shows: the views, argument tuples (`ownTag`), registry reads and the locally built `UAAuth` digest of the
//! service are the contracts', and the token accepts the verdict on chain (`PqzVerified` over exactly the statement and
//! proof). It also checks every selector of `abi.rs` against the built ABI. UNAUDITED.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::{SolCall, SolError, SolEvent, SolValue};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use serde_json::{json, Value};
use tower::ServiceExt;

use scaas_pqz_verifier::abi::{self, IPqzToken, IUARegistry, KemKey};
use scaas_pqz_verifier::{
    chain::Rpc, check_pins, http, pqz_key_hash, Config, Pqz, Service, PROBE_STATEMENT, VALID,
};

#[path = "../../scaas-node/tests/fork_gate/mod.rs"]
mod fork_gate;

#[path = "common/anvil_lean.rs"]
mod lean_routes;
#[path = "common/anvil_pool.rs"]
mod pool;
#[path = "common/anvil_stage.rs"]
mod stage;

const CHAIN_ID: u64 = 31961;
/// anvil's first test account (its well-known key): the deployer, owner and the transfer's sender.
const DEPLOYER: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const DEPLOYER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const UA_FNDSA512: u16 = 0x0132;
const TAG: B256 = B256::repeat_byte(0x7a);

mod t {
    alloy::sol! {
        #[derive(Default)]
        struct Roles { bytes32 minter; bytes32 rateAdmin; bytes32 guardian; bytes32 issuer; bytes32 compliance; bytes32 burner; }
        #[derive(Default)]
        struct Leg { address underlying; uint256 num; uint256 den; }
        #[derive(Default)]
        struct RateConfig { uint32 rateDelay; uint16 maxRateStepBps; }
        #[derive(Default)]
        struct ConfidentialConfig { bytes auditorKey; uint256 shieldScale; uint256 maxShielded; uint256 confidentialFee;
            uint8 disclosureMode; uint8 auditorMode; uint256 minDecoyFee; uint8 pqzVerifyMode; bytes32 pqzVerifierUA;
            bool pqzVerifierFixed; uint8 proofStore; uint64 verifierFee; uint64 verifierFeeMax;
            bool pqzOwnKey; bool pqzOpening; // the three-key model (CTR-PQZ-0037)
            uint8 pqzProofCarry; // CTR-PQZ-0082: 0 PROOF, 1 HASH
            PqzPoolConfig pqzPool; ZetherPoolConfig zetherPool; } // PQP-0001, ZAP-0001: both pools off (all zero)
        #[derive(Default)]
        struct PqzPoolConfig { uint8 mode; uint8 hashMatrix; uint8 hashKind; uint8 ragequitMode; uint8 associationMode;
            bytes32 aspUA; bool auditorLink; uint64[] denominations; uint64 maxFee; }
        #[derive(Default)]
        struct ZetherPoolConfig { uint8 mode; uint64[] denominations; uint8 ragequitMode; bool auditorLink; uint8 associationMode;
            bytes32 aspUA; uint8 depositProofSystem; }
        #[derive(Default)]
        struct RegulatedParams { address complianceRegistry; uint64 requiredFlags; uint64 deniedFlags; bytes32 termsHash;
            bytes32 taxRecipient; }
        #[derive(Default)]
        struct TokenConfig { string name; string symbol; uint8 decimals; uint256 features; uint256 lockedFeatures; bytes32 owner;
            Roles roles; uint256 initialSupply; address initialHolder; Leg[] legs; RateConfig rate; ConfidentialConfig conf;
            uint64 grantDelay; address rescueTo; uint256 maxSupply; uint256 maxWrapSupply; RegulatedParams reg; }
        struct FactoryEnv { address registry; address smartKeyAccountImpl; bool hedera; address[] deps; bytes32[] params;
            address[] libs; bytes32[] libCodeHashes; }
        struct PqzImplArgs { address[] modules; uint256 secondAuditorBothMaxPayees; } // SAU-0022
        function tokenEnvOf(uint8 kind, uint16 envVersion) external view returns (FactoryEnv);
        function publishTokenEnv(uint8 kind, uint16 envVersion, bytes32 chainUid, FactoryEnv env) external;
        function deployTokenImplementation(uint8 kind, uint64 version, uint16 envVersion, bytes initcode, bytes implArgs,
            bytes32 chainUid) external returns (address);
        function createToken(uint8 kind, uint64 version, bytes initArgs, bytes32 salt) external returns (address);
        function setTokenKindEnabled(uint8 kind, bool on, bytes32 chainUid) external;
        function latestTokenEnvVersion(uint8 kind) external view returns (uint16);
        function latestVersion(uint8 kind) external view returns (uint64);

        struct KemKeyT { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function register(uint16 kind, bytes keyData, UAAttrsT attrs, bytes pop, bytes pqzPop) external returns (bytes32 ua);
        struct UAPaymentKemAttrT { uint8 family; uint64 version; KemKeyT kem; UASig sig; }
        struct UAAttrsT { bytes pqzKey; bytes32 pqzPopHash; KemKeyT kem; bytes32 kemPkHash; UAPaymentKemAttrT[] paymentKems; }
        function uaOf(uint16 kind, bytes keyData) external pure returns (bytes32);
        function cacheExpandedKey(uint16 kind, bytes pk, uint256 part) external returns (bytes32 ua);
        function keyHashOf(uint16 kind, bytes keyData) external pure returns (bytes32);
        function registrationDigest(bytes32 ua, uint16 kind, bytes32 pqzKeyHash, bytes32 kemRecordHash, bytes32 pqzPopHash)
            external pure returns (bytes32);
        function generation() external view returns (uint8);

        #[derive(Default)]
        struct PqzOpeningT { bytes mlkemCt; bytes32 x25519Eph; bytes sealedSeed; }
        struct PqzTransferArgs { uint64 p; uint256 validUntilBlock; uint256 shieldIn; bytes32 fromUA; uint64 keyVersion;
            bytes32 toUA; bytes32 beneficiaryUA; bytes16 salt; bytes32 ownTag; bytes u; bytes vTo; bytes vFrom; bytes vAuditor;
            bytes uFrom; bytes sealedMemo; PqzOpeningT openingTo; PqzOpeningT openingAuditor; }
        struct InnerSig { uint16 index; bytes sig; }
        struct MemberSig { uint16 index; InnerSig[] members; bytes sig; }
        struct UASig { bytes keyData; bytes signature; MemberSig[] members; }
        // K3-0003 (CTR-UA-0043): a scoped key record and its stored proof
        function setPqzScopedKey(bytes32 ua, address scope, uint64 version, bytes pqzKey, bytes32 pqzPopHash, KemKeyT openKem,
            uint64 validUntilBlock, UASig sig) external;
        function storePqzScopedPop(bytes32 ua, address scope, uint64 version, bytes pqzPop) external;
        function pqzScopedKeyRecordDigest(bytes32 ua, uint8 keyClass, bytes32 chainUid, address token, uint64 version,
            bytes32 pqzKeyHash, bytes32 pqzPopHash, bytes32 openKemHash, uint64 validUntilBlock) external pure returns (bytes32);
        struct PqzVerdict { address token; uint256 chainId; bytes32 proofSystemId; bytes32 statementHash; bytes32 proofHash;
            uint32 pqzVerifierEpoch; uint64 validUntil; }
        struct PqzSignedVerdict { PqzVerdict pqzVerdict; UASig sig; }
        function mtxConfidentialTransferSingle(PqzTransferArgs t, bytes32 auditorUA, uint64 auditorKeyVersion, uint8 auditorCheck,
            bytes proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict) external returns (bytes32 entryRef);
        event PqzVerified(bytes32 statementHash, bytes32 proofHash, bytes32 verifier, uint32 pqzVerifierEpoch);
        error PqzVerdictMismatch(uint8 field);
        error PqzVerdictRejected();
    }
}

/// An anvil process, killed at drop; the one on `CHAIN_ID`'s port holds [`ON_CHAIN_ID`] until then.
struct Anvil(
    Child,
    #[allow(dead_code)] Option<tokio::sync::MutexGuard<'static, ()>>,
);

/// One test at a time on `CHAIN_ID`'s port and deploy book (the tests run in parallel; two anvils on one port, or two
/// deploy scripts on one broadcast record, break each other).
static ON_CHAIN_ID: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sc() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/evm")
}

fn read_json(p: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{p}: {e}")))
        .unwrap()
}

/// The service's verdict key from the test's alloy signer (the same secret bytes, CTR-PQZ-0028 Change).
fn verdict_key(s: &PrivateKeySigner) -> scaas_pqz_verifier::VerdictKey {
    scaas_pqz_verifier::VerdictKey::from_secret(zeroize::Zeroizing::new(s.to_bytes().to_vec()))
        .unwrap()
}

fn deployer() -> PrivateKeySigner {
    DEPLOYER.parse().unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The anvil on `CHAIN_ID`'s port, at [`fork_gate::hardfork`]; then the live fork gate, before any broadcast.
async fn start_anvil() -> (Anvil, String) {
    start_anvil_on(&fork_gate::hardfork())
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

/// As [`start_anvil`] at `fork`: the live fork gate (spec 2026-12-21-pq-kind-path KP-23, review V-8; the node's shared
/// helper) once the anvil answers and before the harness's first broadcast; a refusal is Err(its line and the deploy
/// key's nonce), the anvil stopped.
async fn start_anvil_on(fork: &str) -> Result<(Anvil, String), String> {
    let guard = ON_CHAIN_ID.lock().await;
    let child = Command::new("anvil")
        .args([
            "--chain-id",
            &CHAIN_ID.to_string(),
            "--hardfork",
            fork,
            "--gas-limit",
            "200000000",
            "--code-size-limit",
            "65536",
            // EIP-7825: a transaction's regular gas is at most 2^24
            "--enable-tx-gas-limit",
            "--port",
            &CHAIN_ID.to_string(),
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("anvil in PATH");
    let rpc = format!("http://127.0.0.1:{CHAIN_ID}");
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
            .get_chain_id()
            .await
            .is_ok()
        {
            break;
        }
    }
    let a = Anvil(child, Some(guard));
    fork_gate::gate(&rpc, DEPLOYER_ADDRESS)?;
    Ok((a, rpc))
}

/// KP-23 (spec 2026-12-21-pq-kind-path, review V-8): the harness refuses an anvil at osaka by the live fork gate's name,
/// before any broadcast (the deploy key's nonce 0, read before the anvil stops); at amsterdam it passes.
#[tokio::test]
#[ignore]
async fn fork_gate_refuses_osaka() {
    let e = match start_anvil_on("osaka").await {
        Err(e) => e,
        Ok(_) => panic!("an anvil at osaka passed the gate"),
    };
    assert!(
        e.contains("[fork-gate] FAIL FORK_NO_EIP8037") && e.ends_with("nonce: 0"),
        "{e}"
    );
    // the positive control: the same harness at amsterdam passes the gate
    start_anvil_on("amsterdam")
        .await
        .unwrap_or_else(|e| panic!("amsterdam refused: {e}"));
}

async fn view<C: SolCall>(rpc: &str, to: Address, c: C) -> C::Return {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    C::abi_decode_returns(
        &p.call(
            TransactionRequest::default()
                .to(to)
                .input(c.abi_encode().into()),
        )
        .await
        .unwrap(),
    )
    .unwrap()
}

async fn send(rpc: &str, to: Address, data: Vec<u8>) -> alloy::rpc::types::TransactionReceipt {
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(deployer()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let r = p
        .send_transaction(TransactionRequest::default().to(to).input(data.into()))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(r.status(), "reverted: {r:?}");
    r
}

/// `eth_call` then send: the return value of a state-changing call.
async fn create(rpc: &str, to: Address, data: Vec<u8>) -> Address {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let out = p
        .call(
            TransactionRequest::default()
                .from(deployer().address())
                .to(to)
                .input(data.clone().into()),
        )
        .await
        .unwrap();
    send(rpc, to, data).await;
    Address::abi_decode(&out).unwrap()
}

async fn deploy_code(rpc: &str, code: Vec<u8>) -> Address {
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(deployer()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let r = p
        .send_transaction(TransactionRequest::default().with_deploy_code(code))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(r.status(), "CREATE reverted");
    r.contract_address.unwrap()
}

/// The repo's deploy script on the anvil (the node e2e's way): its book `deployments/local-<id>-testnet.json`.
fn deploy(rpc: &str) -> Value {
    deploy_with(rpc, &[])
}

/// The same with `env` set for the script.
fn deploy_with(rpc: &str, env: &[(&str, &str)]) -> Value {
    let name = format!("local-{CHAIN_ID}-testnet");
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
        .env("DEMO_SUPPLY", "1000000000000")
        .env("DEMO_HOLDER", DEPLOYER_ADDRESS)
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        // owner X1: the registry's txGasCap, the deploy book's value; a local anvil applies EIP-7825's 2^24
        .env("TX_GAS_CAP", "16777216")
        .env("DEPLOY_NAME", &name)
        .envs(env.iter().copied())
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "forge script failed");
    read_json(&format!("{}/deployments/{name}.json", sc()))
}

/// The init code of `out/<file>/<name>.json`, every library linked (the deploy's or `extra`'s), with the transitive library
/// closure, leaf first (the node e2e's `linked_closure_in`).
fn linked(file: &str, name: &str, extra: &BTreeMap<String, Address>) -> (Vec<u8>, Vec<Address>) {
    let run = read_json(&format!(
        "{}/broadcast/Deploy.s.sol/{CHAIN_ID}/run-latest.json",
        sc()
    ));
    let mut libs: BTreeMap<String, Address> = run["libraries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            let (path, addr) = l.as_str().unwrap().rsplit_once(':').unwrap();
            (path.to_string(), addr.parse().unwrap())
        })
        .collect();
    libs.extend(extra.iter().map(|(k, v)| (k.clone(), *v)));
    fn walk(
        file: &str,
        name: &str,
        libs: &BTreeMap<String, Address>,
        out: &mut Vec<Address>,
    ) -> Vec<u8> {
        let art = read_json(&format!("{}/out/{file}/{name}.json", sc()));
        let mut code = art["bytecode"]["object"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x")
            .to_string();
        for (path, by) in art["bytecode"]["linkReferences"].as_object().unwrap() {
            for (lib, at) in by.as_object().unwrap() {
                let a = *libs
                    .get(&format!("{path}:{lib}"))
                    .unwrap_or_else(|| panic!("{path}:{lib} not deployed"));
                walk(path.rsplit('/').next().unwrap(), lib, libs, out);
                if !out.contains(&a) {
                    out.push(a);
                }
                for o in at.as_array().unwrap() {
                    let i = 2 * o["start"].as_u64().unwrap() as usize;
                    code.replace_range(i..i + 40, &alloy::hex::encode(a));
                }
            }
        }
        alloy::hex::decode(code).unwrap()
    }
    let mut closure = Vec::new();
    let code = walk(file, name, &libs, &mut closure);
    (code, closure)
}

/// Kind 4's body modules as `(artifact file, contract)` (`script/KindModules.sol`, what DeployBase reads).
fn kind_modules(kind: u8) -> Vec<(String, String)> {
    let src = std::fs::read_to_string(format!("{}/script/KindModules.sol", sc())).unwrap();
    let at = src
        .find(&format!("if (kind == {kind}) {{"))
        .unwrap_or_else(|| panic!("kind {kind} in KindModules.sol"));
    let body = &src[at..at + src[at..].find("return n;").unwrap()];
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(|q| {
            let (f, n) = q.split_once(':').unwrap();
            (f.to_string(), n.to_string())
        })
        .collect()
}

/// A `fndsa512` UA (pure Solidity Falcon, no precompile) registered with PQZ key `pqz_key` and stored proof bytes `pop`
/// (unchecked: anvil's registry has no `pqz-mlwe` verifier).
struct Holder {
    ua: B256,
    sk: pqcrypto_falcon::falconpadded512::SecretKey,
}

impl Holder {
    async fn register(rpc: &str, registry: Address, pqz_key: Vec<u8>, pop: Vec<u8>) -> Self {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::PublicKey as _;
        let (pk, sk) = falcon::keypair();
        let pk = pk.as_bytes().to_vec();
        let ua = view(
            rpc,
            registry,
            t::uaOfCall {
                kind: UA_FNDSA512,
                keyData: pk.clone().into(),
            },
        )
        .await;
        let no_kem = t::KemKeyT {
            scheme: 0,
            mlkemEk: Bytes::new(),
            x25519: B256::ZERO,
        };
        let krh = view(
            rpc,
            registry,
            IUARegistry::kemRecordHashCall {
                ua,
                version: 0,
                kem: KemKey {
                    scheme: 0,
                    mlkemEk: Bytes::new(),
                    x25519: B256::ZERO,
                },
            },
        )
        .await;
        let kh = view(
            rpc,
            registry,
            t::keyHashOfCall {
                kind: 0x0142,
                keyData: pqz_key.clone().into(),
            },
        )
        .await;
        assert_eq!(
            pqz_key_hash(&pqz_key),
            kh,
            "the service's keyHashOf(pqz-mlwe, key) is the registry's"
        );
        let ph = keccak256(&pop);
        let rd = view(
            rpc,
            registry,
            t::registrationDigestCall {
                ua,
                kind: UA_FNDSA512,
                pqzKeyHash: kh,
                kemRecordHash: krh,
                pqzPopHash: ph,
            },
        )
        .await;
        let me = Self { ua, sk };
        let sig = me.sign(rpc, registry, b"scaas.ua.purpose.pop.v2", rd).await;
        send(
            rpc,
            registry,
            t::registerCall {
                kind: UA_FNDSA512,
                keyData: pk.into(),
                attrs: t::UAAttrsT {
                    pqzKey: pqz_key.into(),
                    pqzPopHash: ph,
                    kem: no_kem,
                    kemPkHash: B256::ZERO,
                    paymentKems: vec![],
                },
                pop: sig.into(),
                pqzPop: pop.into(),
            }
            .abi_encode(),
        )
        .await;
        me
    }

    /// K3-0003: its scoped version 0 of `token` (class 3, the opening off: no KEM key), signed under `PURPOSE_PQZ_SCOPED_KEY`,
    /// then the proof bytes stored (unchecked here).
    async fn register_scoped(
        &self,
        rpc: &str,
        registry: Address,
        token: Address,
        pqz_key: Vec<u8>,
        pop: Vec<u8>,
    ) {
        self.register_scoped_at(rpc, registry, token, 0, pqz_key, pop)
            .await;
    }
    /// The same of its `version`, the one after the last.
    async fn register_scoped_at(
        &self,
        rpc: &str,
        registry: Address,
        token: Address,
        version: u64,
        pqz_key: Vec<u8>,
        pop: Vec<u8>,
    ) {
        let kh = pqz_key_hash(&pqz_key);
        let (ph, uid) = (
            keccak256(&pop),
            view(rpc, registry, IUARegistry::chainUidCall {}).await,
        );
        let rd = view(
            rpc,
            registry,
            t::pqzScopedKeyRecordDigestCall {
                ua: self.ua,
                keyClass: 3,
                chainUid: uid,
                token,
                version,
                pqzKeyHash: kh,
                pqzPopHash: ph,
                openKemHash: B256::ZERO,
                validUntilBlock: u64::MAX,
            },
        )
        .await;
        let sig = self
            .sign(rpc, registry, b"scaas.ua.purpose.pqz-scoped-key.v1", rd)
            .await;
        send(
            rpc,
            registry,
            t::setPqzScopedKeyCall {
                ua: self.ua,
                scope: token,
                version,
                pqzKey: pqz_key.into(),
                pqzPopHash: ph,
                openKem: t::KemKeyT {
                    scheme: 0,
                    mlkemEk: Bytes::new(),
                    x25519: B256::ZERO,
                },
                validUntilBlock: u64::MAX,
                sig: t::UASig {
                    keyData: Bytes::new(),
                    signature: sig.into(),
                    members: vec![],
                },
            }
            .abi_encode(),
        )
        .await;
        send(
            rpc,
            registry,
            t::storePqzScopedPopCall {
                ua: self.ua,
                scope: token,
                version,
                pqzPop: pop.into(),
            }
            .abi_encode(),
        )
        .await;
    }

    /// The Falcon signature over the registry's `uaMessage(fndsa512, purpose, digest)`.
    async fn sign(&self, rpc: &str, registry: Address, purpose: &[u8], digest: B256) -> Vec<u8> {
        self.sign_tag(rpc, registry, keccak256(purpose), digest)
            .await
    }

    /// The same under the purpose's tag.
    async fn sign_tag(&self, rpc: &str, registry: Address, tag: B256, digest: B256) -> Vec<u8> {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::DetachedSignature as _;
        let m = view(
            rpc,
            registry,
            IUARegistry::uaMessageCall {
                kind: UA_FNDSA512,
                purposeTag: tag,
                digest,
            },
        )
        .await;
        falcon::detached_sign(m.as_slice(), &self.sk)
            .as_bytes()
            .to_vec()
    }
}

/// Q11, Q9: a post-quantum verifier UA as its operator makes it, by `pop` (a `ua-rs` signer of the key, built for the PoP
/// purpose): every part of its expanded key cached, then `register` with its PoP (no PQZ key, no KEM key). Its id.
async fn register_pq(rpc: &str, registry: Address, pop: &scaas_ua::wallet::MlDsaSigner) -> B256 {
    let (kind, pk) = (pop.kind(), pop.key_data());
    let ua = view(
        rpc,
        registry,
        t::uaOfCall {
            kind,
            keyData: pk.clone().into(),
        },
    )
    .await;
    let parts = if kind == scaas_pqz_verifier::MLDSA44 {
        1
    } else {
        2
    };
    for part in 0..parts {
        send(
            rpc,
            registry,
            t::cacheExpandedKeyCall {
                kind,
                pk: pk.clone().into(),
                part: U256::from(part),
            }
            .abi_encode(),
        )
        .await;
    }
    let no_kem = KemKey {
        scheme: 0,
        mlkemEk: Bytes::new(),
        x25519: B256::ZERO,
    };
    let krh = view(
        rpc,
        registry,
        IUARegistry::kemRecordHashCall {
            ua,
            version: 0,
            kem: no_kem,
        },
    )
    .await;
    let rd = view(
        rpc,
        registry,
        t::registrationDigestCall {
            ua,
            kind,
            pqzKeyHash: B256::ZERO,
            kemRecordHash: krh,
            pqzPopHash: B256::ZERO,
        },
    )
    .await;
    let pop_tag = keccak256(b"scaas.ua.purpose.pop.v2");
    let sig = pop.sign_ua(&pop_tag.0, &rd.0).unwrap();
    send(
        rpc,
        registry,
        t::registerCall {
            kind,
            keyData: pk.into(),
            attrs: t::UAAttrsT {
                pqzKey: Bytes::new(),
                pqzPopHash: B256::ZERO,
                kem: t::KemKeyT {
                    scheme: 0,
                    mlkemEk: Bytes::new(),
                    x25519: B256::ZERO,
                },
                kemPkHash: B256::ZERO,
                paymentKems: vec![],
            },
            pop: sig.into(),
            pqzPop: Bytes::new(),
        }
        .abi_encode(),
    )
    .await;
    ua
}

/// The check of `k` on the key itself does not fit a transaction of this chain, whose software figure is the reference table's: the
/// kind's verifier runs out of gas on it, with more gas than 2^24 too (from Amsterdam what is above the cap is state gas alone),
/// and the registry refuses to register the key with none of its expanded key cached (`UAKeyNotCached`). The signature it ran out
/// on, which [`cached_is_accepted`] takes once the key is cached: the control.
async fn uncached_is_refused(
    rpc: &str,
    registry: Address,
    k: &scaas_pqz_verifier::PqVerdictKey,
) -> Bytes {
    use scaas_pqz_verifier::{VerdictSigner, MLDSA65};
    mod u {
        alloy::sol! {
            function verify(bytes keyData, bytes32 message, bytes sig) external view returns (bool);
            error UAKeyNotCached(bytes32 ua);
        }
    }
    const CAP: u64 = 1 << 24;
    let table = format!(
        "{}/../../clients/scaas-sdk/gas/reference/UARegistry.json",
        sc()
    );
    let rows = read_json(&table)["verify"].take();
    let row = |path: &str| {
        let rows = rows.as_array().unwrap().iter();
        let mut of = rows.filter(|r| r["signer"] == MLDSA65 && r["path"] == path);
        of.next().unwrap()["measured"].as_u64().unwrap()
    };
    assert!(row("cache") < CAP && CAP < row("uncached"));

    let any = scaas_pqz_verifier::registry_domain(1, CHAIN_ID, registry, B256::ZERO);
    let purpose = scaas_pqz_verifier::purpose_pqz_verdict();
    let message = scaas_ua::ua_message(MLDSA65, &purpose.0, &CHECKED.0).unwrap();
    let verifier = view(rpc, registry, IUARegistry::verifierOfCall { kind: MLDSA65 }).await;
    let sig = k.sign_verdict(&any, CHECKED).unwrap().signature;
    let check = u::verifyCall {
        keyData: k.key_data().into(),
        message: message.into(),
        sig: sig.clone(),
    };
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    for gas in [CAP, 2 * CAP] {
        let tx = TransactionRequest::default()
            .from(deployer().address())
            .to(verifier)
            .gas_limit(gas);
        let e = pr.call(tx.input(check.abi_encode().into())).await;
        let e = e.expect_err("the check on the key itself").to_string();
        assert!(e.contains("OutOfGas"), "{gas}: {e}");
    }

    let attrs = t::UAAttrsT {
        pqzKey: Bytes::new(),
        pqzPopHash: B256::ZERO,
        kem: t::KemKeyT {
            scheme: 0,
            mlkemEk: Bytes::new(),
            x25519: B256::ZERO,
        },
        kemPkHash: B256::ZERO,
        paymentKems: vec![],
    };
    let call = t::registerCall {
        kind: MLDSA65,
        keyData: k.key_data().into(),
        attrs,
        pop: vec![0; 3_309].into(),
        pqzPop: Bytes::new(),
    };
    let refused = stage::dry(rpc, registry, call.abi_encode()).await;
    let want: Bytes = u::UAKeyNotCached { ua: k.ua() }.abi_encode().into();
    assert_eq!(refused, Err(want));
    eprintln!(
        "ok uncached_check_refused: {} gas against 2^24, {} cached",
        row("uncached"),
        row("cache")
    );
    sig
}

/// The digest whose signature [`uncached_is_refused`] checks.
const CHECKED: B256 = B256::repeat_byte(0x42);

/// The control of [`uncached_is_refused`]: the registry takes the same signature `sig` of `ua`, its key cached.
async fn cached_is_accepted(rpc: &str, registry: Address, ua: B256, sig: Bytes) {
    let call = IUARegistry::requireAuthorizedCall {
        ua,
        purposeTag: scaas_pqz_verifier::purpose_pqz_verdict(),
        digest: CHECKED,
        auth: abi::UASig {
            keyData: Bytes::new(),
            signature: sig,
            members: vec![],
        },
    };
    let got = stage::dry(rpc, registry, call.abi_encode()).await;
    assert_eq!(got, Ok(vec![]), "the same signature, the key cached");
}

/// verifier-pq-sign Task 4 (Q11): the verifier's start check on anvil (no ML-DSA precompile: the cached key). An
/// `mldsa65` verdict key not registered is refused with its UA id and kind; once its expanded key is cached
/// (`cacheExpandedKey`, both parts) and it is registered with its PoP, it starts; the same seed named `mldsa44` is
/// another id with no record, the same refusal; a native `secp256k1` control reads no record and starts.
#[tokio::test]
#[ignore]
async fn verifier_ua_usable_before_it_serves() {
    use scaas_pqz_verifier::{
        check_verifier_ua, PqVerdictKey, RpcPolicy, VerdictSigner, MLDSA44, MLDSA65,
    };
    let (_anvil, rpc) = start_anvil().await;
    let dep = deploy(&rpc);
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let nodes = Rpc::connect(&[rpc.parse().unwrap()], CHAIN_ID)
        .await
        .unwrap();
    let xi = [0x5du8; 32];
    let k = PqVerdictKey::from_secret(MLDSA65, zeroize::Zeroizing::new(xi.to_vec())).unwrap();
    let refused = |e: anyhow::Error, key: &dyn VerdictSigner| {
        let t = format!("{e:#}");
        assert!(
            t.contains("not registered"),
            "want `not registered`, got: {t}"
        );
        assert!(
            t.contains(&key.ua().to_string()) && t.contains(&format!("{:#06x}", key.kind())),
            "{t}"
        );
    };
    refused(
        check_verifier_ua(&nodes, &k, registry, RpcPolicy::Failover)
            .await
            .expect_err("not registered: refused"),
        &k,
    );
    let sig = uncached_is_refused(&rpc, registry, &k).await;
    // register it: the cache (both parts), then `register` with its PoP (no PQZ key, no KEM key)
    let pop_tag = keccak256(b"scaas.ua.purpose.pop.v2");
    let pop = scaas_ua::wallet::MlDsaSigner::from_seed(MLDSA65, &xi, &[pop_tag.0]).unwrap();
    let ua = register_pq(&rpc, registry, &pop).await;
    assert_eq!(ua, k.ua(), "the service's UA is the registry's uaOf");
    cached_is_accepted(&rpc, registry, ua, sig).await;
    check_verifier_ua(&nodes, &k, registry, RpcPolicy::Failover)
        .await
        .expect("registered and cached: starts");
    // the same seed named mldsa44: another id, no record
    let k44 = PqVerdictKey::from_secret(MLDSA44, zeroize::Zeroizing::new(xi.to_vec())).unwrap();
    assert_ne!(k44.ua(), k.ua());
    refused(
        check_verifier_ua(&nodes, &k44, registry, RpcPolicy::Failover)
            .await
            .expect_err("mldsa44: refused"),
        &k44,
    );
    // the native control
    check_verifier_ua(
        &nodes,
        &verdict_key(&deployer()),
        registry,
        RpcPolicy::Failover,
    )
    .await
    .expect("secp256k1: no record read");
}

/// The typed `PqzAuth` digest of a debit statement and its proof (`PqzCore.authDigest`; the node e2e's `pqz_auth_digest`).
fn pqz_auth_digest(op: u8, stmt: &[u8], proof: &[u8]) -> B256 {
    const T: &[u8] = b"PqzAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,\
bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,\
bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,\
bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)";
    let d = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    let domain = keccak256(
        [
            &d[..],
            &keccak256(b"SCaaS PqzToken")[..],
            &keccak256(b"1")[..],
            &stmt[64..96],
            &stmt[96..128],
            &stmt[512..544],
        ]
        .concat(),
    );
    let mut o = [0u8; 32];
    o[31] = op;
    let h = keccak256(
        [
            &keccak256(T)[..],
            &o[..],
            &stmt[..640],
            &keccak256(&stmt[640..])[..],
            &keccak256(proof)[..],
            &[0; 96], // no auditor is named (ABS-0001)
        ]
        .concat(),
    );
    keccak256([&[0x19, 0x01][..], &domain[..], &h[..]].concat())
}

/// Every selector of the interfaces in `abi.rs` is in the built ABI of the contract it reads (`out/<C>.sol/<C>.json`,
/// `methodIdentifiers`): the two PQZ faces (kind 4 and kind 5, whose `unshieldUnwrapStatement` is its own), the registry.
fn selectors_in_built_abi() {
    for (names, ours) in [
        (
            &["NormalPqzToken", "WrappedPqzToken"][..],
            IPqzToken::IPqzTokenCalls::SELECTORS,
        ),
        (
            &["UARegistry"][..],
            IUARegistry::IUARegistryCalls::SELECTORS,
        ),
    ] {
        let arts: Vec<Value> = names
            .iter()
            .map(|n| read_json(&format!("{}/out/{n}.sol/{n}.json", sc())))
            .collect();
        let built: Vec<&str> = arts
            .iter()
            .flat_map(|a| a["methodIdentifiers"].as_object().unwrap().values())
            .map(|v| v.as_str().unwrap())
            .collect();
        let name = names.join(" + ");
        for s in ours {
            assert!(
                built.contains(&alloy::hex::encode(s).as_str()),
                "{name}: selector {} not in the built ABI",
                alloy::hex::encode(s)
            );
        }
    }
}

/// The proof bytes a registration stores, unchecked.
fn stored_pop() -> Vec<u8> {
    let p = read_json(&format!("{}/../vectors/ua/portable.json", sc()));
    let name = format!("mldsa65/{}", pqz_ffi::stmt::SET);
    let mut rows = p["registrations"].as_array().unwrap().iter();
    let row = rows.find(|r| r["name"] == *name).unwrap();
    alloy::hex::decode(row["pqzPop"].as_str().unwrap()).unwrap()
}

async fn post(app: &axum::Router, path: &str, body: String) -> (u16, Value) {
    let req = Request::post(path)
        .header("content-type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))))
        .body(Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let b = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// Q9's verifier seed (a public test value), the operator's 24 words.
const VERIFIER_SEED: &str = "zebra walnut tobacco squirrel quantum pyramid oyster nephew mosquito lobster kangaroo jaguar \
                             hamster giraffe eagle dolphin cactus buffalo avocado vintage ugly lizard pelican laundry";

#[tokio::test]
#[ignore]
async fn verdict_lands_on_anvil() {
    verdict_lands(false).await;
}

/// Q9: an `OFFCHAIN` token naming an `mldsa65` verifier UA (its expanded key cached, then registered, by a `ua-rs` signer
/// from the operator's seed, not by the service) accepts the verdict the service signs in normal mode from that seed's
/// file; the same verdict with one signature byte changed is refused `PqzVerdictRejected()`.
#[tokio::test]
#[ignore]
async fn mldsa65_verdict_lands_on_anvil() {
    verdict_lands(true).await;
}

/// The service's verdict on an `OFFCHAIN` token's debit lands: under its native `secp256k1` key (`pq` false, beside the
/// strict-majority case) or its `mldsa65` key in normal mode (`pq`, Q9).
async fn verdict_lands(pq: bool) {
    let (_anvil, rpc) = start_anvil().await;
    let dep = deploy(&rpc);
    selectors_in_built_abi();
    let at = |k: &str| -> Address {
        dep[k]
            .as_str()
            .unwrap_or_else(|| panic!("{k}"))
            .parse()
            .unwrap()
    };
    let (factory, registry) = (at("token_factory"), at("ua_registry"));
    // the PQZ release on deps = [0]: its four libraries, the face, the kind's body modules
    let mut extra = BTreeMap::new();
    for lib in ["PqzBurnLib", "PqzStateLib", "PqzTransferLib", "PqzViewLib"] {
        let (code, _) = linked(&format!("{lib}.sol"), lib, &BTreeMap::new());
        extra.insert(
            format!("src/pqz/{lib}.sol:{lib}"),
            deploy_code(&rpc, code).await,
        );
    }
    let (code, mut libs) = linked("NormalPqzToken.sol", "NormalPqzToken", &extra);
    let mut modules = Vec::new();
    for (file, name) in kind_modules(4) {
        let (mut m, closure) = linked(&file, &name, &extra);
        m.extend((factory, Bytes::new()).abi_encode_params());
        modules.push(deploy_code(&rpc, m).await);
        libs.extend(
            closure
                .into_iter()
                .filter(|l| !libs.contains(l))
                .collect::<Vec<_>>(),
        );
    }
    libs.extend(modules.iter().copied());
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let mut hashes = Vec::new();
    for l in &libs {
        hashes.push(keccak256(pr.get_code_at(*l).await.unwrap()));
    }
    let mut env = view(
        &rpc,
        factory,
        t::tokenEnvOfCall {
            kind: 0,
            envVersion: 1,
        },
    )
    .await;
    (env.deps, env.libs, env.libCodeHashes) = (vec![Address::ZERO], libs, hashes);
    let ev = view(&rpc, factory, t::latestTokenEnvVersionCall { kind: 4 }).await + 1;
    // the factory's chainUid: the chain's word (NET-ALL-0022), the deploy's, which the registry holds too
    let uid0 = view(&rpc, registry, IUARegistry::chainUidCall {}).await;
    send(
        &rpc,
        factory,
        t::publishTokenEnvCall {
            kind: 4,
            envVersion: ev,
            chainUid: uid0,
            env,
        }
        .abi_encode(),
    )
    .await;
    let ver = view(&rpc, factory, t::latestVersionCall { kind: 4 }).await + 1;
    send(
        &rpc,
        factory,
        t::deployTokenImplementationCall {
            kind: 4,
            version: ver,
            envVersion: ev,
            initcode: code.into(),
            implArgs: t::PqzImplArgs {
                modules,
                secondAuditorBothMaxPayees: U256::from(4),
            }
            .abi_encode()
            .into(),
            chainUid: uid0,
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        factory,
        t::setTokenKindEnabledCall {
            kind: 4,
            on: true,
            chainUid: uid0,
        }
        .abi_encode(),
    )
    .await;

    // the service: its own key, the chain pinned (an operator reads chainUid and the registry's generation once)
    let signer = PrivateKeySigner::random();
    let uid = view(&rpc, registry, IUARegistry::chainUidCall {}).await; // the derived word (NET-ALL-0022)
    let generation = view(&rpc, registry, t::generationCall {}).await;
    let release = view(
        &rpc,
        factory,
        IFactory::implementationOfCall {
            kind: 4,
            version: ver,
        },
    )
    .await;
    let dir = std::env::temp_dir().join(format!("scaas-ver-anvil-{pq}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("records.sqlite");
    let cfg = Config::parse(&format!(
        r#"
bind = "127.0.0.1:0"
rpc_urls = ["{rpc}"]
chain_id = {CHAIN_ID}
chain_uid = "{uid}"
registry = "{registry}"
registry_generation = {generation}
{key}
valid_minutes = 5
concurrency = 2
queue = 8
rate_per_minute = 1000
entries = ["mtxConfidentialTransferSingle"]
valid_max_secs = 1200
sig_max = 7856
record_store = {store:?}
key_claims_max = 1000
list_max = 100
[releases]
"{release}" = "{set}"
"#,
        set = pqz_ffi::stmt::SET,
        key = if pq {
            // normal mode: a post-quantum kind, no setting; the seed from its file
            "key_kind = \"mldsa65\"\nmnemonic_env = \"VPS_Q9_SEED\""
        } else {
            "keystore = \"unused-in-this-test.json\"\nkey_kind = \"secp256k1\"\nallow_non_post_quantum_key = true\n\
             keystore_password_env = \"UNUSED_IN_THIS_TEST\""
        }
    ))
    .unwrap();
    let key: Box<dyn scaas_pqz_verifier::VerdictSigner> = if pq {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("scaas-ver-anvil-q9-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("seed");
        std::fs::write(&f, VERIFIER_SEED).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::env::set_var("VPS_Q9_SEED_FILE", &f);
        let k = cfg.verdict_key();
        std::env::remove_var("VPS_Q9_SEED_FILE");
        std::fs::remove_dir_all(&d).unwrap();
        let k = k.expect("normal mode: the mldsa65 key from the seed file");
        // the operator's steps before a token names it, by a ua-rs signer from the same seed
        let pop_tag = keccak256(b"scaas.ua.purpose.pop.v2");
        let pop = scaas_ua::wallet::MlDsaSigner::from_mnemonic(
            VERIFIER_SEED,
            "",
            scaas_pqz_verifier::MLDSA65,
            0,
            0,
            &[pop_tag.0],
        )
        .unwrap();
        assert_eq!(
            register_pq(&rpc, registry, &pop).await,
            k.ua(),
            "the service's UA"
        );
        k
    } else {
        Box::new(verdict_key(&signer))
    };
    // no prover and no R_REG proof of these keys here: pqz-ffi answers …01 (tests/service.rs runs it real)
    // T-14 (Fable u3-5): the fake still answers `…01`, but only for an input the real decoder accepts: every statement the token
    // built and the service framed reaches `pqz_ffi::decode` (op byte, lengths, the id), so a framing drift fails here
    let pqz: Pqz = Arc::new(|input: &[u8]| {
        if let Err(e) = pqz_ffi::decode(input) {
            panic!(
                "T-14: pqz_ffi::decode refuses the service's input ({} B): {e:?}",
                input.len()
            );
        }
        Ok(VALID)
    });
    let rpc_nodes = Rpc::connect(&cfg.rpc_urls, CHAIN_ID).await.unwrap();
    check_pins(&rpc_nodes, &cfg)
        .await
        .expect("the registry's generation() and chainUid() are the pinned ones (Fable R-4)");
    scaas_pqz_verifier::check_verifier_ua(&rpc_nodes, &*key, cfg.registry, cfg.rpc_policy)
        .await
        .expect("the verifier UA is usable (Q11)");
    let svc = Arc::new(Service::new(Arc::new(rpc_nodes), pqz, key, &cfg).unwrap());
    let app = http::router(svc.clone(), &cfg);

    // the OFFCHAIN token naming the service's UA
    let c = t::TokenConfig {
        name: "SCaaS PQZ OFFCHAIN".into(),
        symbol: "pqOFF".into(),
        decimals: 6,
        features: U256::from(1u8),
        owner: deployer().address().into_word(),
        initialSupply: U256::from(1_000_000u64),
        initialHolder: deployer().address(),
        conf: t::ConfidentialConfig {
            shieldScale: U256::from(1u8),
            maxShielded: U256::from(1u64 << 40),
            pqzVerifyMode: 1,
            pqzVerifierUA: svc.ua(),
            pqzOwnKey: true,
            ..Default::default()
        },
        ..Default::default()
    }; // class 3, opening off
    let token = create(
        &rpc,
        factory,
        t::createTokenCall {
            kind: 4,
            version: ver,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x3f),
        }
        .abi_encode(),
    )
    .await;
    let probe = json!({"token": token, "chainId": CHAIN_ID}).to_string();
    let r = post(&app, "/v1/pqz-verdict/probe", probe).await;
    assert_eq!(r.0, 200, "probe: {}", r.1);
    assert_eq!(
        r.1["pqzVerdict"]["statementHash"],
        json!(keccak256(PROBE_STATEMENT))
    );

    // the holders: real PQZ keys of this set (portable.json), proof bytes stored unchecked
    let p = read_json(&format!("{}/../vectors/ua/portable.json", sc())); // the registration's proof bytes (stored unchecked)
    let row = |tb: &str, n: &str| {
        p[tb]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == n)
            .unwrap_or_else(|| panic!("{tb} {n}"))
            .clone()
    };
    let hexb =
        |v: &Value| alloy::hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let set = pqz_ffi::stmt::SET;
    let pop = hexb(&row("registrations", &format!("mldsa65/{set}"))["pqzPop"]);
    // canonical keys of this set (every coefficient below q: the statement the token builds reaches pqz_ffi::decode, T-14):
    // the R_TX vector's pk_f / pk_t as the class-3 records, its pk_a and the R_REG vector's key as the class-1 keys (the
    // portable.json keys are random bytes, refused by the decoder)
    let vdir = if set == "n2048-kmax1024" {
        format!("{}/../vectors/pqz", sc())
    } else {
        format!("{}/../vectors/pqz/{set}", sc())
    };
    let st = hexb(&read_json(&format!("{vdir}/statement_transfer.json"))["rows"][0]["stmt"]);
    let reg_pk = hexb(&read_json(&format!("{vdir}/statement_register.json"))["rows"][0]["stmt"])
        [96..96 + pqz_ffi::stmt::PK_BYTES]
        .to_vec();
    let at = |i: usize| {
        st[640 + i * pqz_ffi::stmt::PK_BYTES..640 + (i + 1) * pqz_ffi::stmt::PK_BYTES].to_vec()
    };
    let (key_a, key_b) = (at(0), at(1));
    let from = Holder::register(&rpc, registry, at(2), pop.clone()).await;
    let to = Holder::register(&rpc, registry, reg_pk, pop.clone()).await;
    // class 3: each holder's version 0 scoped to the token (a key is unique per UA and across record spaces)
    from.register_scoped(&rpc, registry, token, key_a, pop.clone())
        .await;
    to.register_scoped(&rpc, registry, token, key_b, pop).await;

    // op 1 from `from` to `to`, a direct call (binding 0) with ownTag; the statement from the token's own view
    let block = pr.get_block_number().await.unwrap();
    let lanes = |n: usize| -> Bytes {
        (0..n / 8)
            .flat_map(|_| [0, 0, 0, 0, 0, 0, 0, 1u8])
            .collect::<Vec<u8>>()
            .into()
    };
    let (pk, v) = (pqz_ffi::stmt::PK_BYTES, pqz_ffi::stmt::V_BYTES);
    let args = t::PqzTransferArgs {
        p: 0,
        validUntilBlock: U256::from(block + 200),
        shieldIn: U256::ZERO,
        fromUA: from.ua,
        keyVersion: 0,
        toUA: to.ua,
        beneficiaryUA: B256::ZERO,
        salt: FixedBytes([0x5a; 16]),
        ownTag: TAG,
        u: lanes(pk),
        vTo: lanes(v),
        vFrom: lanes(v),
        vAuditor: Bytes::new(),
        uFrom: Bytes::new(),
        sealedMemo: Bytes::new(),
        openingTo: Default::default(),
        openingAuditor: Default::default(),
    };
    // the service's own argument tuple (abi.rs) asks the token's view
    let ours = abi::PqzTransferArgs {
        p: 0,
        validUntilBlock: args.validUntilBlock,
        shieldIn: U256::ZERO,
        fromUA: from.ua,
        keyVersion: 0,
        toUA: to.ua,
        beneficiaryUA: B256::ZERO,
        salt: args.salt,
        ownTag: TAG,
        u: args.u.clone(),
        vTo: args.vTo.clone(),
        vFrom: args.vFrom.clone(),
        vAuditor: Bytes::new(),
        uFrom: Bytes::new(),
        sealedMemo: Bytes::new(),
        openingTo: Default::default(),
        openingAuditor: Default::default(),
    };
    let stmt = view(
        &rpc,
        token,
        IPqzToken::transferSingleStatementCall {
            t: ours,
            auditorUA: B256::ZERO,
            auditorKeyVersion: 0,
            auditorCheck: 0,
            binding: B256::ZERO,
        },
    )
    .await
    .to_vec();
    let epoch = view(&rpc, token, IPqzToken::pqzVerifyConfigCall {})
        .await
        .pqzVerifierEpoch;
    let proof = vec![0x9f; 96];
    let req = json!({"token": token, "chainId": CHAIN_ID, "pqzVerifierEpoch": epoch,
        "statement": format!("0x{}", alloy::hex::encode(&stmt)), "proof": format!("0x{}", alloy::hex::encode(&proof)),
        "op": {"entry": "mtxConfidentialTransferSingle", "auditorUA": B256::ZERO, "auditorKeyVersion": 0, "auditorCheck": 0, "args": {"p": 0, "validUntilBlock": args.validUntilBlock, "shieldIn": "0",
            "fromUA": from.ua, "keyVersion": 0, "toUA": to.ua, "beneficiaryUA": B256::ZERO, "salt": args.salt, "ownTag": TAG,
            "u": args.u, "vTo": args.vTo, "vFrom": args.vFrom, "vAuditor": "0x", "uFrom": "0x", "sealedMemo": "0x",
            "openingTo": {"mlkemCt": "0x", "x25519Eph": B256::ZERO, "sealedSeed": "0x"},
            "openingAuditor": {"mlkemCt": "0x", "x25519Eph": B256::ZERO, "sealedSeed": "0x"}}}});
    let (status, signed) = post(&app, "/v1/pqz-verdict", req.to_string()).await;
    assert_eq!(status, 200, "verdict: {signed}");
    // plan T9 (CLI-RPC-0012): the same request under rpc_policy = "strict_majority" over three anvils of this one state
    if !pq {
        strict_majority_on_three_anvils(&rpc, &cfg, &signer, registry, token, to.ua, &req).await;
    }
    let pv = &signed["pqzVerdict"];
    let verdict = t::PqzSignedVerdict {
        pqzVerdict: t::PqzVerdict {
            token,
            chainId: U256::from(CHAIN_ID),
            proofSystemId: pv["proofSystemId"].as_str().unwrap().parse().unwrap(),
            statementHash: keccak256(&stmt),
            proofHash: keccak256(&proof),
            pqzVerifierEpoch: epoch,
            validUntil: pv["validUntil"].as_u64().unwrap(),
        },
        sig: t::UASig {
            keyData: Bytes::new(),
            signature: alloy::hex::decode(signed["pqzVerdictSig"]["signature"].as_str().unwrap())
                .unwrap()
                .into(),
            members: vec![],
        },
    };
    assert!(verdict.pqzVerdict.validUntil > now());
    let auth = t::UASig {
        keyData: Bytes::new(),
        members: vec![],
        signature: from
            .sign(
                &rpc,
                registry,
                b"scaas.ua.purpose.zether-auth.v1",
                pqz_auth_digest(1, &stmt, &proof),
            )
            .await
            .into(),
    };
    // the probe's verdict (signed, this verifier, this token's epoch) on the same debit: the token's _check refuses it at
    // statementHash, PqzVerdictMismatch(3); the probe signs a statement no token builds
    let probe_verdict = t::PqzSignedVerdict {
        pqzVerdict: t::PqzVerdict {
            statementHash: keccak256(PROBE_STATEMENT),
            proofHash: keccak256(b""),
            validUntil: r.1["pqzVerdict"]["validUntil"].as_u64().unwrap(),
            ..verdict.pqzVerdict.clone()
        },
        sig: t::UASig {
            keyData: Bytes::new(),
            members: vec![],
            signature: alloy::hex::decode(r.1["pqzVerdictSig"]["signature"].as_str().unwrap())
                .unwrap()
                .into(),
        },
    };
    let with_probe = t::mtxConfidentialTransferSingleCall {
        t: args.clone(),
        auditorUA: B256::ZERO,
        auditorKeyVersion: 0,
        auditorCheck: 0,
        proof: proof.clone().into(),
        pqzAuth: auth.clone(),
        accHint: Bytes::new(),
        pqzVerdict: probe_verdict,
    }
    .abi_encode();
    let e = pr
        .call(
            TransactionRequest::default()
                .from(deployer().address())
                .to(token)
                .input(with_probe.into()),
        )
        .await
        .expect_err("a probe verdict on a real debit");
    assert_eq!(
        e.as_error_resp().and_then(|p| p.as_revert_data()),
        Some(t::PqzVerdictMismatch { field: 3 }.abi_encode().into()),
        "the probe verdict refused at statementHash: {e}"
    );
    if pq {
        // Q9's negative, one change: one byte of the signature
        let mut bad = verdict.clone();
        let mut sig = bad.sig.signature.to_vec();
        sig[100] ^= 1;
        bad.sig.signature = sig.into();
        let call = t::mtxConfidentialTransferSingleCall {
            t: args.clone(),
            auditorUA: B256::ZERO,
            auditorKeyVersion: 0,
            auditorCheck: 0,
            proof: proof.clone().into(),
            pqzAuth: auth.clone(),
            accHint: Bytes::new(),
            pqzVerdict: bad,
        }
        .abi_encode();
        let e = pr
            .call(
                TransactionRequest::default()
                    .from(deployer().address())
                    .to(token)
                    .input(call.into()),
            )
            .await
            .expect_err("Q9: one signature byte changed");
        assert_eq!(
            e.as_error_resp().and_then(|p| p.as_revert_data()),
            Some(t::PqzVerdictRejected {}.abi_encode().into()),
            "Q9: refused PqzVerdictRejected(): {e}"
        );
    }
    let rc = send(
        &rpc,
        token,
        t::mtxConfidentialTransferSingleCall {
            t: args,
            auditorUA: B256::ZERO,
            auditorKeyVersion: 0,
            auditorCheck: 0,
            proof: proof.clone().into(),
            pqzAuth: auth,
            accHint: Bytes::new(),
            pqzVerdict: verdict,
        }
        .abi_encode(),
    )
    .await;
    let ev = rc
        .inner
        .logs()
        .iter()
        .find_map(|l| t::PqzVerified::decode_log_data(l.data()).ok())
        .expect("a PqzVerified log: the token accepted the service's verdict");
    assert_eq!(
        (
            ev.statementHash,
            ev.proofHash,
            ev.verifier,
            ev.pqzVerifierEpoch
        ),
        (keccak256(&stmt), keccak256(&proof), svc.ua(), epoch),
        "the verdict landed on chain"
    );
    svc.settled().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

alloy::sol! {
    interface IFactory {
        function implementationOf(uint8 kind, uint64 version) external view returns (address);
    }
}

/// A JSON-RPC call by hand (the anvil_* methods).
async fn raw(url: &str, method: &str, params: Value) -> Value {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), url.parse().unwrap());
    p.raw_request::<Value, Value>(method.to_string().into(), params)
        .await
        .unwrap_or_else(|e| panic!("{method}: {e}"))
}

/// Another anvil of the same arguments on a free port (F28), loading `state` (a JSON state file), killed on drop.
async fn another_anvil(state: &std::path::Path) -> (Anvil, String) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new("anvil")
        .args([
            "--chain-id",
            &CHAIN_ID.to_string(),
            "--hardfork",
            "amsterdam",
            "--gas-limit",
            "200000000",
            "--code-size-limit",
            "65536",
            // EIP-7825: a transaction's regular gas is at most 2^24
            "--enable-tx-gas-limit",
            "--port",
            &port.to_string(),
            "--silent",
            "--load-state",
        ])
        .arg(state)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("anvil in PATH");
    let rpc = format!("http://127.0.0.1:{port}");
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
            .get_chain_id()
            .await
            .is_ok()
        {
            break;
        }
    }
    (Anvil(child, None), rpc)
}

/// CLI-RPC-0012 on real chains: A's state loaded into B and C (the positive control: the three heads' hashes are equal). The reads
/// of an agreed request are at `Depth(1)`, so each step mines two blocks on every node at the same timestamps (equal states give
/// equal block hashes). One node's key record altered (the receiver's scoped key pointer's code; its blocks then differ) is
/// outvoted and the verdict signed; two altered differently is `RPC_NO_MAJORITY`, nothing signed.
/// Two more nodes of the state of `a`, one head hash on the three.
async fn copies_of(a: &str) -> [(Anvil, String); 2] {
    // anvil_dumpState answers gzipped JSON; --load-state reads the JSON (the RPC anvil_loadState refuses a body this large)
    let dump =
        alloy::hex::decode(raw(a, "anvil_dumpState", json!([])).await.as_str().unwrap()).unwrap();
    let mut state = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&dump[..]), &mut state).unwrap();
    let file =
        std::env::temp_dir().join(format!("scaas-ver-anvil-state-{}.json", std::process::id()));
    std::fs::write(&file, state).unwrap();
    let two = [another_anvil(&file).await, another_anvil(&file).await];
    let _ = std::fs::remove_file(&file);
    let head = |u: String| async move {
        raw(&u, "eth_getBlockByNumber", json!(["latest", false])).await["hash"].clone()
    };
    let h = head(a.to_string()).await;
    assert_eq!(
        (head(two[0].1.clone()).await, head(two[1].1.clone()).await),
        (h.clone(), h),
        "the positive control: one state, one head hash"
    );
    two
}

/// Two blocks at `ts` on every node of `all`.
async fn mine_on(all: &[String], ts: u64) {
    for _ in 0..2 {
        for u in all {
            raw(u, "evm_setNextBlockTimestamp", json!([ts])).await;
            raw(u, "evm_mine", json!([])).await;
        }
    }
}

async fn strict_majority_on_three_anvils(
    a: &str,
    cfg: &Config,
    signer: &PrivateKeySigner,
    registry: Address,
    token: Address,
    to: B256,
    req: &Value,
) {
    let [(_b, b), (_c, c)] = copies_of(a).await;
    let all = [a.to_string(), b.clone(), c.clone()];
    let mine = |ts: u64| mine_on(&all, ts);
    let ts = u64::from_str_radix(head_ts(a).await.trim_start_matches("0x"), 16).unwrap();
    let urls = [a.to_string(), b.clone(), c.clone()];
    let strict = Config {
        rpc_urls: urls.to_vec(),
        rpc_policy: scaas_pqz_verifier::RpcPolicy::StrictMajority,
        ..clone_cfg(cfg)
    };
    async fn app(cfg: &Config, signer: &PrivateKeySigner) -> axum::Router {
        let nodes = Rpc::connect(&cfg.rpc_urls, CHAIN_ID).await.unwrap();
        let pqz: Pqz = Arc::new(|_: &[u8]| Ok(VALID));
        http::router(
            Arc::new(Service::new(Arc::new(nodes), pqz, verdict_key(signer), cfg).unwrap()),
            cfg,
        )
    }
    let ptr = view(
        a,
        registry,
        IUARegistry::pqzScopedKeyAtCall {
            ua: to,
            scope: token,
            version: 0,
        },
    )
    .await
    .ptr;
    raw(&c, "anvil_setCode", json!([ptr, "0x00deadbeef"])).await;
    mine(ts + 1).await;
    let (status, signed) = post(
        &app(&strict, signer).await,
        "/v1/pqz-verdict",
        req.to_string(),
    )
    .await;
    assert_eq!(status, 200, "one altered node is outvoted: {signed}");
    raw(&b, "anvil_setCode", json!([ptr, "0x00cafe"])).await;
    mine(ts + 2).await;
    let (status, refused) = post(
        &app(&strict, signer).await,
        "/v1/pqz-verdict",
        req.to_string(),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (503, Some("RPC_NO_MAJORITY")),
        "{refused}"
    );
    assert!(refused.get("pqzVerdictSig").is_none());
}

/// The latest block's timestamp (hex).
async fn head_ts(u: &str) -> String {
    raw(u, "eth_getBlockByNumber", json!(["latest", false])).await["timestamp"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `Config` has no `Clone`: the same values through its TOML.
fn clone_cfg(c: &Config) -> Config {
    let releases: String = c
        .releases
        .iter()
        .map(|(a, s)| format!("\"{a}\" = \"{s}\"\n"))
        .collect();
    Config::parse(&format!(
        r#"
bind = "{}"
rpc_urls = {:?}
chain_id = {}
chain_uid = "{}"
registry = "{}"
registry_generation = {}
keystore = "unused-in-this-test.json"
key_kind = "secp256k1"
allow_non_post_quantum_key = true
keystore_password_env = "UNUSED_IN_THIS_TEST"
valid_minutes = {}
concurrency = {}
queue = {}
rate_per_minute = {}
entries = ["mtxConfidentialTransferSingle"]
valid_max_secs = 1200
sig_max = 7856
record_store = {:?}
key_claims_max = 1000
list_max = 100
[releases]
{releases}"#,
        c.bind,
        c.rpc_urls,
        c.chain_id,
        c.chain_uid,
        c.registry,
        c.registry_generation,
        c.valid_minutes,
        c.concurrency,
        c.queue,
        c.rate_per_minute,
        c.record_store
    ))
    .unwrap()
}
