// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `anvil.rs`'s chain for the lean routes: the PQZ releases by the repo's deploy script (`DEPLOY_PQZ`; no PQZ precompile), the lean
//! service, an operation asked of it and sent with its verdict. Calls are encoded from the built ABI, so the request's field names are
//! the contract's. The proof bytes are filler and pqz-ffi answers `…01` for what its decoder accepts, as in the rest of `anvil.rs`: the
//! token takes the verdict, never the proof. The service is a deployment's: normal mode, its `mldsa65` key from the seed file its
//! configuration names, checked by the registry on the cached key; the members of an `msig` alone are native. UNAUDITED.

use alloy::signers::SignerSync;
use alloy::sol_types::SolStruct;
use scaas_pqz_verifier::lean::{read, Encoding, SIG_MAX_LEAST};
use scaas_pqz_verifier::{registry_domain, verdict_digest, VerdictSigner, MLDSA65};
use scaas_rpc::verify::{put, results, PqzOutcome};

use scaas_ua::wallet::MlDsaSigner;

use super::*;

pub const D1: u64 = 1_000_000;
pub const PROOF: [u8; 96] = [0x9f; 96];
// ------------------------------------------------------------------ calls by the built ABI

/// A contract at its address with its built artifact.
pub struct Face {
    pub at: Address,
    pub art: Value,
}

impl Face {
    pub fn new(at: Address, name: &str) -> Self {
        Self {
            at,
            art: read_json(&format!("{}/out/{name}.sol/{name}.json", sc())),
        }
    }
    /// The call data of the function `name` that takes as many arguments as `args`.
    pub fn data(&self, name: &str, args: &[Value]) -> Vec<u8> {
        let abi = self.art["abi"].as_array().unwrap().iter();
        let f = abi
            .filter(|f| f["type"] == "function" && f["name"] == name)
            .find(|f| f["inputs"].as_array().unwrap().len() == args.len())
            .unwrap_or_else(|| panic!("{name} of {} arguments", args.len()));
        let inputs = f["inputs"].as_array().unwrap();
        let types: Vec<String> = inputs.iter().map(canonical).collect();
        let by = &self.art["methodIdentifiers"][format!("{name}({})", types.join(","))];
        let mut out = alloy::hex::decode(by.as_str().unwrap()).unwrap();
        out.extend(tuple(inputs.iter().zip(args).map(|(t, v)| encoded(t, v))).1);
        out
    }
    /// What `eth_call` answers.
    pub async fn ask(&self, rpc: &str, name: &str, args: &[Value]) -> Vec<u8> {
        let r = dry(rpc, self.at, self.data(name, args)).await;
        r.unwrap_or_else(|e| panic!("{name} reverted: {e:?}"))
    }
    pub async fn word(&self, rpc: &str, name: &str, args: &[Value]) -> B256 {
        B256::from_slice(&self.ask(rpc, name, args).await[..32])
    }
    pub async fn send(
        &self,
        rpc: &str,
        name: &str,
        args: &[Value],
    ) -> alloy::rpc::types::TransactionReceipt {
        send(rpc, self.at, self.data(name, args)).await
    }
}

/// The parameter's type as a selector's text has it.
fn canonical(p: &Value) -> String {
    let t = p["type"].as_str().unwrap();
    let Some(array) = t.strip_prefix("tuple") else {
        return t.into();
    };
    let parts: Vec<String> = p["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(canonical)
        .collect();
    format!("({}){array}", parts.join(","))
}

/// The ABI encoding of the JSON value `v` as the parameter `p`, and whether it is dynamic: a tuple by its fields' names.
pub fn encoded(p: &Value, v: &Value) -> (bool, Vec<u8>) {
    let t = p["type"].as_str().unwrap();
    let raw = || alloy::hex::decode(v.as_str().unwrap_or_else(|| panic!("{p}: {v}"))).unwrap();
    let word = |b: &[u8]| (false, B256::left_padding_from(b).to_vec());
    if let Some(of) = t.strip_suffix("[]") {
        let mut one = p.clone();
        one["type"] = of.into();
        let items = v.as_array().unwrap();
        let mut b = word(&items.len().to_be_bytes()).1;
        b.extend(tuple(items.iter().map(|x| encoded(&one, x))).1);
        return (true, b);
    }
    match t {
        "tuple" => {
            let fields = p["components"].as_array().unwrap();
            assert_eq!(v.as_object().unwrap().len(), fields.len(), "{p}: {v}");
            tuple(
                fields
                    .iter()
                    .map(|f| encoded(f, &v[f["name"].as_str().unwrap()])),
            )
        }
        "bytes" => {
            let mut b = raw();
            let mut out = word(&b.len().to_be_bytes()).1;
            b.resize(b.len().next_multiple_of(32), 0);
            out.extend(b);
            (true, out)
        }
        "bool" => word(&[v.as_bool().unwrap().into()]),
        "address" => word(&raw()),
        _ if t.starts_with("bytes") => (false, B256::right_padding_from(&raw()).to_vec()),
        _ => {
            let n = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
            word(&U256::from_str_radix(&n, 10).unwrap().to_be_bytes::<32>())
        }
    }
}

fn tuple(parts: impl Iterator<Item = (bool, Vec<u8>)>) -> (bool, Vec<u8>) {
    let parts: Vec<_> = parts.collect();
    let head: usize = parts
        .iter()
        .map(|(d, b)| if *d { 32 } else { b.len() })
        .sum();
    let (mut out, mut tail) = (vec![], Vec::<u8>::new());
    for (dynamic, b) in &parts {
        if *dynamic {
            out.extend(U256::from(head + tail.len()).to_be_bytes::<32>());
            tail.extend(b);
        } else {
            out.extend(b);
        }
    }
    out.extend(tail);
    (parts.iter().any(|x| x.0), out)
}

/// `eth_call` by the deployer: the answer, or the revert's data.
pub async fn dry(rpc: &str, to: Address, data: Vec<u8>) -> Result<Vec<u8>, Bytes> {
    dry_from(rpc, deployer().address(), to, data).await
}

pub async fn dry_from(
    rpc: &str,
    from: Address,
    to: Address,
    data: Vec<u8>,
) -> Result<Vec<u8>, Bytes> {
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let tx = TransactionRequest::default().from(from).to(to);
    match pr.call(tx.input(data.into())).await {
        Ok(b) => Ok(b.to_vec()),
        Err(e) => Err(e
            .as_error_resp()
            .and_then(|p| p.as_revert_data())
            .unwrap_or_else(|| panic!("no revert: {e}"))),
    }
}

// ------------------------------------------------------------------ values

pub fn hx(b: impl AsRef<[u8]>) -> Value {
    alloy::hex::encode_prefixed(b).into()
}

/// A canonical digest: each 64-bit lane below the modulus.
pub fn digest(seed: u64) -> Value {
    let n = |a: u64, b: u64, shift: usize| ((U256::from(a) << shift) | U256::from(b)).to_string();
    json!({"w0": n(seed, seed, 192), "w1": n(seed + 1, seed + 2, 128)})
}

/// `n` bytes of canonical lanes that differ by `seed`.
pub fn lanes(seed: u64, n: usize) -> Vec<u8> {
    (0..n as u64 / 8)
        .flat_map(|i| (1 + (seed * 65_537 + i) % 0xffff_ffff).to_be_bytes())
        .collect()
}

/// The stored form of 64-bit lanes (`PqzCt.packMem`): four coefficients to a group, each of `Q`'s bits.
pub fn packed(raw: &[u8]) -> Value {
    let b = (u64::BITS - pqz_ffi::stmt::Q.leading_zeros()) as usize;
    let group = |g: &[u8]| {
        let x = g
            .chunks(8)
            .fold(U256::ZERO, |x, l| (x << b) | U256::from_be_slice(l));
        x.to_be_bytes::<32>()[32 - b / 2..].to_vec()
    };
    hx(raw.chunks(32).flat_map(group).collect::<Vec<u8>>())
}

pub const PK: usize = pqz_ffi::stmt::PK_BYTES;
pub const V: usize = pqz_ffi::stmt::V_BYTES;

pub fn no_opening() -> Value {
    json!({"mlkemCt": "0x", "x25519Eph": B256::ZERO, "sealedSeed": "0x"})
}

/// Leaves the row of the request `q` in `store`, as a client does.
pub async fn leave(store: &dyn scaas_rpc::verify::Mailbox, q: &Value) {
    let row = json!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q});
    let (entry, row) = (q["op"]["entry"].as_str().unwrap(), row.to_string());
    put(store, entry, row.as_bytes(), Encoding::Json)
        .await
        .unwrap();
}

/// A verdict of the service as the token's argument.
pub fn argument(outcome: PqzOutcome) -> Value {
    let PqzOutcome::Verdict {
        verdict: v,
        key_data,
        signature,
    } = outcome
    else {
        panic!("{outcome:?}")
    };
    json!({"pqzVerdict": {"token": hx(v.token), "chainId": v.chain_id, "proofSystemId": hx(v.proof_system_id),
            "statementHash": hx(v.statement_hash), "proofHash": hx(v.proof_hash), "pqzVerifierEpoch": v.epoch,
            "validUntil": v.valid_until.to_string()},
        "sig": {"keyData": hx(key_data), "signature": hx(signature), "members": []}})
}

pub fn no_delivery() -> Value {
    json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"})
}

// ------------------------------------------------------------------ the chain and the service

/// A party of the pool: a Falcon UA, or the deployer's own key as its native UA.
pub enum Who<'a> {
    Falcon(&'a Holder),
    Deployer,
}

pub struct Stage {
    _anvil: Anvil,
    pub rpc: String,
    pub registry: Address,
    pub factory: Address,
    pub uid: B256,
    pub generation: u8,
    pub svc: Arc<Service>,
    /// the file of the service's records and of what it keeps
    pub store: std::path::PathBuf,
    /// the configuration of the service without its key and its tables
    config: String,
    releases: String,
    pub dir: std::path::PathBuf,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The key of the service, by the names of a deployment's configuration.
const NAMED_KEY: &str = "key_kind = \"mldsa65\"\nmnemonic_env = \"VPS_STAGE_SEED\"\n";
/// The variable [`NAMED_KEY`] names the seed's file by.
const SEED_FILE: &str = "VPS_STAGE_SEED_FILE";

/// The service of `cfg` under `key`, its records and what it keeps in the file `store`; a registration's proof is answered
/// `registered`, any other valid.
async fn started(
    cfg: &mut Config,
    key: Box<dyn VerdictSigner>,
    store: std::path::PathBuf,
    registered: pqz_ffi::Word,
) -> Arc<Service> {
    let pqz: Pqz = Arc::new(move |input: &[u8]| {
        pqz_ffi::decode(input).unwrap_or_else(|e| panic!("op {}: {e:?}", input[0]));
        let registers = input[0] == pqz_ffi::stmt::OP_REGISTER;
        Ok(if registers { registered } else { VALID })
    });
    cfg.record_store = store;
    let nodes = Rpc::connect(&cfg.rpc_urls, CHAIN_ID).await.unwrap();
    check_pins(&nodes, cfg).await.unwrap();
    scaas_pqz_verifier::check_verifier_ua(&nodes, &*key, cfg.registry, cfg.rpc_policy)
        .await
        .expect("the verifier's UA is usable");
    let svc = Service::new(Arc::new(nodes), pqz, key, cfg).unwrap();
    Arc::new(svc.with_stores(cfg.stores().unwrap()))
}

/// A file of its own in `dir`.
fn a_store(dir: &std::path::Path) -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    dir.join(format!("records-{n}.sqlite"))
}

impl Stage {
    pub async fn new() -> Self {
        let (anvil, rpc) = start_anvil().await;
        let book = deploy_with(&rpc, &[("DEPLOY_PQZ", "true")]);
        let at = |k: &str| -> Address {
            book[k]
                .as_str()
                .unwrap_or_else(|| panic!("{k}"))
                .parse()
                .unwrap()
        };
        let (factory, registry) = (at("token_factory"), at("ua_registry"));
        let uid = view(&rpc, registry, IUARegistry::chainUidCall {}).await;
        let generation = view(&rpc, registry, t::generationCall {}).await;
        let (n4, n12) = (
            at("implementation_normal_pqz"),
            at("implementation_normal_pqz_regulated"),
        );
        let set = pqz_ffi::stmt::SET;
        let config = format!(
            r#"
bind = "127.0.0.1:0"
chain_id = {CHAIN_ID}
chain_uid = "{uid}"
registry = "{registry}"
registry_generation = {generation}
valid_minutes = 5
concurrency = 2
queue = 8
rate_per_minute = 1000
entries = ["mtxConfidentialTransferSingle", "mtxConfidentialPayWithTax", "verifyTransferAmount", "mtxPoolDepositHidden", "mtxPoolDepositComplete", "mtxPoolWithdraw", "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden", "mtxPoolWithdrawStepB", "mtxPoolRagequit", "mtxPoolLink", "mtxPoolPayWithTax",
    "mtxConfidentialTransferSecondAuditor", "mtxConfidentialPayWithTaxSecondAuditor",
    "mtxPoolWithdrawStepASecondAuditor", "mtxPoolWithdrawStepBSecondAuditor", "mtxPoolWithdrawHiddenSecondAuditor",
    "mtxPoolPayWithTaxSecondAuditor",
    "verifyTransferAmountSecondAuditor"]
valid_max_secs = 1200
sig_max = 7856
record_store = "unused-in-tests.sqlite"
key_claims_max = 1000
list_max = 100
"#
        );
        let releases = format!("[releases]\n\"{n4}\" = \"{set}\"\n\"{n12}\" = \"{set}\"\n");
        let dir =
            std::env::temp_dir().join(format!("scaas-ver-anvil-stage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // the operator's steps: the seed in its file, the expanded key cached, the UA registered
        let seed = dir.join("seed");
        std::fs::write(&seed, VERIFIER_SEED).unwrap();
        std::fs::set_permissions(&seed, std::os::unix::fs::PermissionsExt::from_mode(0o400))
            .unwrap();
        std::env::set_var(SEED_FILE, &seed);
        let pop = keccak256(b"scaas.ua.purpose.pop.v2").0;
        let pop = MlDsaSigner::from_mnemonic(VERIFIER_SEED, "", MLDSA65, 0, 0, &[pop]);
        register_pq(&rpc, registry, &pop.unwrap()).await;
        let mail = format!(
            "[mailbox.local]\nadapter = \"dir\"\npath = {:?}\n",
            dir.join("mail")
        );
        let mut cfg = Config::parse(&format!(
            "rpc_urls = [\"{rpc}\"]\n{NAMED_KEY}{config}{releases}{mail}"
        ))
        .unwrap();
        let key = cfg.verdict_key().unwrap();
        let svc = started(&mut cfg, key, a_store(&dir), VALID).await;
        Self {
            _anvil: anvil,
            rpc,
            registry,
            factory,
            uid,
            generation,
            svc,
            store: cfg.record_store,
            config,
            releases,
            dir,
        }
    }

    /// Another endpoint of this configuration, of the service's own signer or of the native `member`, over `nodes`, with `keys` and
    /// `tables` added to it.
    pub async fn endpoint(
        &self,
        member: Option<&PrivateKeySigner>,
        nodes: &[&str],
        keys: &str,
        tables: &str,
    ) -> (Config, Arc<Service>) {
        let native = "keystore = \"unused-in-this-test.json\"\nkey_kind = \"secp256k1\"\n\
            allow_non_post_quantum_key = true\nkeystore_password_env = \"UNUSED_IN_THIS_TEST\"\n";
        let kind = member.map_or(NAMED_KEY, |_| native);
        let text = format!(
            "rpc_urls = {nodes:?}\n{kind}{}{keys}\n{}{tables}",
            self.config, self.releases
        );
        let mut cfg = Config::parse(&text).unwrap();
        let key = match member {
            Some(k) => Box::new(verdict_key(k)),
            None => cfg.verdict_key().unwrap(),
        };
        let svc = started(&mut cfg, key, a_store(&self.dir), VALID).await;
        (cfg, svc)
    }

    /// The service's signer started over the file `store`; a registration's proof is answered `registered`.
    pub async fn over(&self, store: &str, registered: pqz_ffi::Word) -> (Config, Arc<Service>) {
        let text = format!(
            "rpc_urls = [\"{}\"]\n{NAMED_KEY}{}{}",
            self.rpc, self.config, self.releases
        );
        let mut cfg = Config::parse(&text).unwrap();
        let key = cfg.verdict_key().unwrap();
        let svc = started(&mut cfg, key, self.dir.join(store), registered).await;
        (cfg, svc)
    }

    /// The file of a program that listens at `bind`: this configuration and signer, records and a store of its own.
    pub fn program(&self, bind: &SocketAddr) -> String {
        let records = self.dir.join("program.sqlite");
        let config = self.config.replace("127.0.0.1:0", &bind.to_string());
        let config = config.replace("unused-in-tests.sqlite", records.to_str().unwrap());
        format!(
            "rpc_urls = [\"{}\"]\n{NAMED_KEY}{config}{}[mailbox.local]\nadapter = \"dir\"\npath = {:?}\n",
            self.rpc,
            self.releases,
            self.dir.join("program-mail")
        )
    }

    /// A token of `kind` naming the service, its key per token, the pool on.
    pub async fn token(&self, kind: u8, change: impl FnOnce(&mut t::TokenConfig)) -> Face {
        let mut c = t::TokenConfig {
            name: "SCaaS PQZ pool".into(),
            symbol: "pqPOOL".into(),
            decimals: 6,
            features: U256::ONE,
            owner: deployer().address().into_word(),
            initialSupply: U256::from(1_000_000_000_000u64),
            initialHolder: deployer().address(),
            conf: t::ConfidentialConfig {
                shieldScale: U256::ONE,
                maxShielded: U256::from(1u64 << 40),
                pqzVerifyMode: 1,
                pqzVerifierUA: self.svc.ua(),
                pqzOwnKey: true,
                pqzPool: t::PqzPoolConfig {
                    mode: 1,
                    denominations: vec![D1],
                    maxFee: 1 << 32,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        change(&mut c);
        let call = t::createTokenCall {
            kind,
            version: 1,
            initArgs: c.abi_encode().into(),
            salt: PrivateKeySigner::random().address().into_word(),
        };
        let at = create(&self.rpc, self.factory, call.abi_encode()).await;
        Face::new(
            at,
            if kind == 4 {
                "NormalPqzToken"
            } else {
                "NormalPqzRegulatedToken"
            },
        )
    }

    /// A kind-12 token with the features of the taxed payments' fixture.
    pub async fn taxed(&self) -> Face {
        let native = deployer().address().into_word();
        let bits = |b: &[usize]| b.iter().fold(U256::ZERO, |x, i| x | (U256::ONE << *i));
        self.token(12, |c| {
            // PAYABLE, the regulated features, TAX, RELAY_FEE_MIN, TAX_ACCOUNT
            c.features = bits(&[0, 5, 6, 7, 10, 23, 33, 34]);
            c.roles.issuer = native;
            // `RECORD` and the issuer's `FORCE` are never one account's (CTR-AS-0003)
            c.roles.compliance = B256::left_padding_from(&[0xc0]);
            c.reg.termsHash = keccak256(b"terms");
            c.reg.taxRecipient = B256::left_padding_from(&[0x07, 0xa0]);
        })
        .await
    }

    /// Its tax account, class 1 (8 %), class 2 (5 units), the least amount and the fee floors.
    pub async fn tax_terms(&self, t: &Face, account: B256) {
        let (native, uid) = (json!(deployer().address().into_word()), json!(self.uid));
        for (name, args) in [
            ("grantRole", vec![json!(33), native, uid.clone()]),
            ("setConfTaxAccount", vec![json!(account), uid.clone()]),
            (
                "setConfTaxClass",
                vec![
                    json!(1),
                    json!(1),
                    json!(80_000),
                    json!(0),
                    json!(false),
                    json!(0),
                    uid.clone(),
                ],
            ),
            (
                "setConfTaxClass",
                vec![
                    json!(2),
                    json!(3),
                    json!(0),
                    json!(0),
                    json!(false),
                    json!(5),
                    uid.clone(),
                ],
            ),
            ("setConfMinAmt", vec![json!(10), uid.clone()]),
            ("setConfFeeFloors", vec![json!(10_000), json!(0), uid]),
        ] {
            t.send(&self.rpc, name, &args).await;
        }
    }

    /// The block the calls of now end at.
    pub async fn until(&self) -> String {
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), self.rpc.parse().unwrap());
        (pr.get_block_number().await.unwrap() + 200).to_string()
    }

    /// `who`'s signature of `digest` under `purpose`, as a `UASig`.
    pub async fn sign(&self, who: &Who<'_>, purpose: B256, digest: B256) -> Value {
        let sig = match who {
            Who::Falcon(h) => h.sign_tag(&self.rpc, self.registry, purpose, digest).await,
            Who::Deployer => {
                let ua = deployer().address().into_word();
                let a = abi::UAAuth {
                    ua,
                    purpose,
                    digest,
                };
                deployer()
                    .sign_hash_sync(&a.eip712_signing_hash(&self.domain()))
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            }
        };
        json!({"keyData": "0x", "signature": hx(sig), "members": []})
    }

    /// The newest root of the token's note tree.
    pub async fn root(&self, t: &Face) -> Value {
        let b = t.ask(&self.rpc, "poolRoots", &[]).await;
        let w = |i: usize| U256::from_be_slice(&b[32 * i..32 * (i + 1)]);
        let last = (w(60).to::<usize>() - 1) % 30;
        json!({"w0": w(2 * last).to_string(), "w1": w(2 * last + 1).to_string()})
    }

    /// The verdict's own bytes by this service's key under another proof system `id`: what the service never signs.
    pub fn under(&self, v: &Value, id: B256) -> Value {
        let mut v = v.clone();
        v["pqzVerdict"]["proofSystemId"] = json!(id);
        let purpose = scaas_pqz_verifier::purpose_pqz_verdict().0;
        let key = MlDsaSigner::from_mnemonic(VERIFIER_SEED, "", MLDSA65, 0, 0, &[purpose]).unwrap();
        let sig = key.sign_ua(&purpose, &self.digest(&v["pqzVerdict"]).0);
        v["sig"]["signature"] = hx(sig.unwrap());
        v
    }

    /// The registry's domain.
    pub fn domain(&self) -> alloy::sol_types::Eip712Domain {
        registry_domain(self.generation, CHAIN_ID, self.registry, self.uid)
    }

    /// `PqzVerdict`'s digest of the JSON verdict `x`.
    pub fn digest(&self, x: &Value) -> B256 {
        let s = |f: &str| x[f].as_str().unwrap().parse::<B256>().unwrap();
        let n = |f: &str| {
            x[f].as_str()
                .map_or_else(|| x[f].as_u64().unwrap(), |t| t.parse().unwrap())
        };
        let struct_ = abi::PqzVerdict {
            token: x["token"].as_str().unwrap().parse().unwrap(),
            chainId: U256::from(CHAIN_ID),
            proofSystemId: s("proofSystemId"),
            statementHash: s("statementHash"),
            proofHash: s("proofHash"),
            pqzVerifierEpoch: n("pqzVerifierEpoch") as u32,
            validUntil: n("validUntil"),
        };
        verdict_digest(&struct_, self.uid)
    }

    /// `op` on `t` as `subject` asks it of the verifier `verifier`, signed by `who`: its statement from the token's view, the request.
    pub async fn request(
        &self,
        verifier: B256,
        t: &Face,
        op: &Op,
        subject: B256,
        who: &Who<'_>,
    ) -> (Vec<u8>, Value) {
        let st = t.ask(&self.rpc, op.view, &op.view_args).await;
        let st = Bytes::abi_decode(&st).unwrap().to_vec();
        let config = view(&self.rpc, t.at, IPqzToken::pqzVerifyConfigCall {}).await;
        let at = now() / 60 * 60;
        let mut q = json!({"v": 1, "chainId": CHAIN_ID, "token": t.at, "verifier": verifier,
            "pqzVerifierEpoch": config.pqzVerifierEpoch, "op": op.json, "statement": hx(&st), "proof": hx(PROOF),
            "verdictValidUntil": (at + 600).to_string(), "expiresAt": (at + 300).to_string(), "subject": subject});
        q[op.field] = json!({"keyData": "0x", "signature": "0x00", "members": []});
        let (purpose, digest) = decoded(&q).signed_digest(self.uid).unwrap();
        q[op.field] = self.sign(who, purpose, digest).await;
        (st, q)
    }

    /// The service's verdict for `q` as the token's argument.
    pub async fn verdict(&self, q: &Value) -> Value {
        Self::verdict_of(&self.svc, q).await
    }

    /// The same by the service's `dir` store: a client leaves the request's row, a pass of the service answers it there.
    pub async fn verdict_by_row(&self, q: &Value) -> Value {
        let (store, entry) = (&self.svc.stores()[0], q["op"]["entry"].as_str().unwrap());
        leave(&*store.at, q).await;
        self.svc.pass(store).await.unwrap();
        self.svc.publish().await.unwrap();
        let found = results(&*store.at, &self.svc.ua().0, &decoded(q).id.0, 9).await;
        let [r] = &found.unwrap()[..] else {
            panic!("{entry}: no one result row")
        };
        argument(r.outcome.clone())
    }

    pub async fn verdict_of(svc: &Service, q: &Value) -> Value {
        let done = svc.run(&decoded(q), Encoding::Json).await;
        let done = done.unwrap_or_else(|e| panic!("{}: {e:?}", q["op"]["entry"]));
        let v: Value = serde_json::from_slice(&done.result.unwrap()).unwrap();
        assert!(v["pqzVerdict"].is_object(), "{}: {v}", q["op"]["entry"]);
        json!({"pqzVerdict": v["pqzVerdict"], "sig": v["pqzVerdictSig"]})
    }

    /// Sends `op` as `q` signed it with `verdict`: the token's `PqzVerified` over exactly the statement and the proof.
    pub async fn land(&self, t: &Face, op: &Op, q: &Value, verdict: &Value) -> u64 {
        let rc = t.send(&self.rpc, op.entry, &op.call(q, verdict)).await;
        let logs = rc.inner.logs().iter();
        let ev = logs
            .filter_map(|l| t::PqzVerified::decode_log_data(l.data()).ok())
            .next();
        let ev = ev.unwrap_or_else(|| panic!("{}: no PqzVerified log", op.entry));
        let st = alloy::hex::decode(q["statement"].as_str().unwrap()).unwrap();
        assert_eq!(
            (ev.statementHash, ev.proofHash),
            (keccak256(st), keccak256(PROOF)),
            "{}",
            op.entry
        );
        rc.gas_used
    }
}

/// An operation: the request's `op`, its statement view and its entry's call.
pub struct Op {
    pub entry: &'static str,
    /// `op` of the request
    pub json: Value,
    pub view: &'static str,
    pub view_args: Vec<Value>,
    /// the entry's arguments before the proof
    pub args: Vec<Value>,
    /// the request's field of its signature
    pub field: &'static str,
}

impl Op {
    /// The entry's arguments: a debit carries its signature and an account hint, a ragequit its own, any other entry none.
    pub fn call(&self, q: &Value, verdict: &Value) -> Vec<Value> {
        let mut c = self.args.clone();
        c.push(hx(PROOF));
        if self.field != "requestSig" {
            c.push(q[self.field].clone());
        }
        if self.field == "pqzAuth" {
            c.push(json!("0x"));
        }
        c.push(verdict.clone());
        c
    }
}

pub fn decoded(q: &Value) -> scaas_pqz_verifier::lean::Request {
    let r = read(q.to_string().as_bytes(), Encoding::Json, SIG_MAX_LEAST);
    r.unwrap_or_else(|e| panic!("{}: {e:?}", q["op"]["entry"]))
}
