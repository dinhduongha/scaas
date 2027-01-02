// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 27: a hidden deposit's step 1 by the public calls, over the fake chain with a funded holder of the shared rows
//! (`tests/common/pqz_world.rs`) whose token has a pool, and a gateway that is told what it lists. Every refusal beside its control.
//! UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;
#[path = "common/pqz_made.rs"]
mod pqz_made;
#[path = "common/pqz_world.rs"]
mod pqz_world;

use alloy::sol_types::SolCall;
use fake_chain::{fake, serve, uid, Fake, CHAIN_ID};
use pqz_world::*;
use scaas_sdk::confidential::{
    AnonPayee, AnonPayeeTerms, PqzAnonDepositHidden, PqzAnonOwnSteps, PqzUnshield,
};
use scaas_sdk::op::{ConfirmPayerLink, KeyRef, OpState, Prepared, SubmitPath};
use scaas_sdk::vault::{MemoryStore, SecureStore};
use scaas_sdk::{ChainProfile, Sdk};
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::wallet::{Network, Wallet};
use serde_json::{json, Value};
use std::sync::Arc;

const STEP_TWO: &str = "mtxPoolDepositComplete";
/// The set's own, from its generated constants.
const SET: &str = include_str!("../../../pqz-core/params/sets/n2304-kmax4096/PqzSet.sol");

fn pool_id() -> W {
    let l = SET.lines().find(|l| l.contains("PQZH_POOL_ID_MDS ="));
    let hex = l.unwrap().split("= ").nth(1).unwrap();
    unhex(hex.trim_end_matches(';')).try_into().unwrap()
}

alloy::sol! {
    #[derive(Default)]
    struct Digest { uint256 w0; uint256 w1; }
    #[derive(Default)]
    struct Config {
        uint8 mode; uint8 hashMatrix; uint8 hashKind; uint8 ragequitMode; uint8 associationMode; bytes32 aspUA;
        bool auditorLink; uint64[] denominations; uint64 maxFee;
    }
    function poolOn() external view returns (bool);
    function poolConfig() external view returns (Config);
    function poolPsid() external view returns (bytes32);
    function poolAssocStep() external view returns (uint8);
    function poolAssocRoots() external view returns (Digest[30] roots, uint64 rootCount, uint64 assocEpoch);
    function poolAspRoots() external view returns (Digest[30] roots, uint64 aspSeq);
    function poolDepositCount() external view returns (uint64);
    function poolNextIndex() external view returns (uint64);
    function poolReservedLeaves() external view returns (uint64);
    function poolSpends(uint64 from, uint64 count) external view returns (Digest[] spends, uint64 spendCount);
    function verifierOf(uint16 kind) external view returns (address);
    function PRECOMPILE() external view returns (address);
}

/// The registry checks the holder's kind by a precompile, else in software.
fn by_precompile(c: &Fake, kind: u16, on: bool) {
    let verifier = format!("0x{}", "5e".repeat(20));
    let word = |b: &str| format!("0x{:0>64}", b.repeat(20));
    let rows = [
        (
            REGISTRY.to_ascii_lowercase(),
            verifierOfCall { kind }.abi_encode(),
            word("5e"),
        ),
        (verifier, PRECOMPILECall {}.abi_encode(), word("12")),
    ];
    let mut c = c.lock().unwrap();
    for (to, data, out) in rows {
        let data = hx(&data);
        c.answers.retain(|a| (&a.0, &a.1) != (&to, &data));
        if on {
            c.answers.push((to, data, out));
        }
    }
}

/// The chain's own row of a check of the holder's kind: of the path that chain has, unnamed (KP-14).
fn own_check(signer: u16, gas: u64) -> scaas_sdk::GasVerify {
    scaas_sdk::GasVerify {
        signer,
        gas,
        sig_bytes: if signer == KIND { 2_432 } else { 3_328 },
        margin: 0,
        per_item: None,
        line: Default::default(),
    }
}

/// A chain's own row of a step 1 that delivers.
fn passed() -> scaas_sdk::GasBase {
    scaas_sdk::GasBase {
        entry: "mtxPoolDepositHidden".into(),
        kind: "pqz".into(),
        variant: Some("op1=pqzl,U=0,delivery=populated,step=0,path=precompile".into()),
        fresh: true,
        gas: 29_000_000,
        regular: Some(5_600_000),
        per_item_also: None,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
    }
}

/// The chain's own table, every row of these contracts' reference files, and no other opted in.
fn reference_as_own(c: &mut ChainProfile) {
    (c.gas_opt_in, c.gas) = (vec![], Default::default());
    for f in ["PqzToken", "Transaction", "UARegistry"] {
        let p = format!("{}/gas/reference/{f}.json", env!("CARGO_MANIFEST_DIR"));
        let mut rows: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let all = rows.as_object_mut().unwrap();
        for k in ["base", "verify"] {
            all.entry(k).or_insert(json!([]));
        }
        let t = json!({"format": "scaas.gas-table", "v": 2, "name": f, "family": "evm",
            "base": all["base"], "verify": all["verify"]});
        let rows = scaas_sdk::GasTable::parse(&t.to_string()).unwrap().rows;
        c.gas.base.extend(rows.base);
        c.gas.verify.extend(rows.verify);
    }
}

struct World {
    kind: u16,
    s: Arc<Sdk>,
    seed: String,
    c: Fake,
    store: Arc<MemoryStore>,
    /// the payee: another UA of the same words
    a: W,
}

fn answer(c: &Fake, call: impl SolCall, ret: &[u8]) {
    let (data, out) = (hx(&call.abi_encode()), hx(ret));
    c.lock().unwrap().answers.push((TOKEN.into(), data, out));
}

/// What the gateway lists of the token's fee-0 entries.
fn lists(c: &Fake, entries: &[&str]) {
    let pool = json!({"token": TOKEN, "design": "pqz", "relayers": [], "fee_min": {}, "release_margin_blocks": 0,
        "fee0_entries": entries});
    c.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
        "chain_uid": uid(), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
}

impl World {
    async fn new(ragequit_mode: u8, edit: impl FnOnce(&mut ChainProfile)) -> World {
        World::of(KIND, ragequit_mode, edit).await
    }

    /// The depositor signs by a key of `kind`; its PQZ key is of its seed and index, whatever the kind.
    async fn of(kind: u16, ragequit_mode: u8, edit: impl FnOnce(&mut ChainProfile)) -> World {
        let c = fake();
        let url = serve(c.clone()).await;
        let mut pr = chain_profile(vec![endpoint(&url)]);
        pr.gateways = vec![endpoint(&url)];
        pr.gas_opt_in = vec!["reference".into()];
        edit(&mut pr);
        let (s, seed, store) = sdk_with(pr).await;
        let a = ua_of(&s, &seed, 0).await;
        let words = Wallet::from_mnemonic(PQ_KAT, "").unwrap();
        let b = words.ua_key(kind, 0, 1).unwrap().ua().unwrap();
        pqz_state(&c, &b, &row("B:"));
        {
            let mut c = c.lock().unwrap();
            c.timestamp = now();
            c.block_gas_limit = 200_000_000;
            c.domains
                .insert(TOKEN.into(), ("SCaaS PqzToken".into(), uid()));
        }
        let config = Config {
            ragequitMode: ragequit_mode,
            ..Default::default()
        };
        let none = || std::array::from_fn(|_| Digest::default());
        answer(&c, poolOnCall {}, &be(1));
        answer(
            &c,
            poolConfigCall {},
            &poolConfigCall::abi_encode_returns(&config),
        );
        answer(&c, poolPsidCall {}, &pool_id());
        answer(&c, poolAssocStepCall {}, &be(0));
        let roots = poolAssocRootsReturn {
            roots: none(),
            rootCount: 1,
            assocEpoch: 0,
        };
        answer(
            &c,
            poolAssocRootsCall {},
            &poolAssocRootsCall::abi_encode_returns(&roots),
        );
        let roots = poolAspRootsReturn {
            roots: none(),
            aspSeq: 0,
        };
        answer(
            &c,
            poolAspRootsCall {},
            &poolAspRootsCall::abi_encode_returns(&roots),
        );
        answer(&c, poolDepositCountCall {}, &be(0));
        answer(&c, poolNextIndexCall {}, &be(0));
        answer(&c, poolReservedLeavesCall {}, &be(0));
        let spends = poolSpendsReturn {
            spends: vec![],
            spendCount: 0,
        };
        let call = poolSpendsCall { from: 0, count: 0 };
        answer(&c, call, &poolSpendsCall::abi_encode_returns(&spends));
        lists(&c, &[STEP_TWO]);
        by_precompile(&c, kind, true);
        World {
            kind,
            s,
            seed,
            c,
            store,
            a,
        }
    }

    /// The payee's request for this token.
    fn request(&self) -> Value {
        let w = Wallet::from_mnemonic(PQ_KAT, "").unwrap();
        let h = w.pqz_pool_spend(self.a).unwrap();
        let own = w.payment_kem_key(self.a, 2, 1).unwrap().kem_pk_hash();
        let set = scaas_ua::facade::pqz::pqz_set().name;
        let token = json!({"chainUid": uid(), "token": TOKEN, "set": set, "hashMatrix": 0, "poolPsid": hx(&pool_id())});
        let body = json!({"token": token, "version": 1, "k": 3, "read": {"kemPkHash": hx(&own), "readsAgreed": true}});
        let none = PqzPoolHandles::default();
        let r = h.pool_call("poolIssueRequest", body.to_string().as_bytes(), &none);
        serde_json::from_str(&r.unwrap()).unwrap()
    }

    fn deposit(&self, payee: Option<(AnonPayee, AnonPayeeTerms)>) -> PqzAnonDepositHidden {
        let (payee, confirmed) = payee.unzip();
        PqzAnonDepositHidden {
            seed: self.seed.clone(),
            key: KeyRef::Ua {
                seed: self.seed.clone(),
                kind: self.kind,
                account: 0,
                index: 1,
            },
            key_version: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            amount: "100".into(),
            payee,
            confirmed,
            batch: None,
            valid_until_block: 1_000,
            envelope: env(),
            payer: None,
            own_steps: None,
            own_link: None,
            submitter: false,
            group: None,
            attestation: None,
            accept_token_key_exposure: None,
        }
    }

    async fn prepare(&self, r: PqzAnonDepositHidden) -> Result<Arc<Prepared>, scaas_sdk::SdkError> {
        self.s.confidential().pqz_anon_deposit_hidden(r).await
    }

    /// A deposit for oneself on lane `batch`.
    async fn deposit_on(&self, batch: &str) -> Result<Arc<Prepared>, scaas_sdk::SdkError> {
        let mut r = self.deposit(None);
        r.batch = Some(batch.into());
        self.prepare(r).await
    }

    /// A debit of the same account that is no deposit, on lane `batch`.
    async fn unshield_on(&self, batch: &str) -> Result<Arc<Prepared>, scaas_sdk::SdkError> {
        let r = PqzUnshield {
            accept_token_key_exposure: None,
            signer: signer(&self.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: batch.into(),
            key_version: 0,
            recipient: hx(&[3; 32]),
            amount: "7".into(),
            valid_until_block: 1_000,
            envelope: env(),
        };
        self.s.confidential().prepare_pqz_unshield(r).await
    }

    async fn payee(&self) -> (AnonPayee, AnonPayeeTerms) {
        let p = AnonPayee::Request {
            request: self.request().to_string(),
        };
        let api = self.s.confidential();
        let t = api.pqz_anon_payee_terms("local".into(), TOKEN.into(), p.clone());
        (p, t.await.unwrap())
    }

    /// The job the gateway took of `p`, the raw state, and the operation.
    async fn send(&self, p: Arc<Prepared>) -> (Value, String, String) {
        let q = self
            .s
            .op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
        let before = self.sent();
        let op = self.s.op().submit(p, q).await.unwrap();
        // the send goes on after `submit`
        for _ in 0..3_000 {
            if self.sent() > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let why = self.s.op().refusal(op.clone()).await;
        assert!(self.sent() > before, "{op}: no job after a minute: {why:?}");
        let body = self.c.lock().unwrap().bodies.last().cloned().unwrap();
        let state = self.store.get("sdk.state".into(), "test".into()).await;
        let state = String::from_utf8(state.unwrap().unwrap().bytes.to_vec()).unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        (body["op"].clone(), state, op)
    }

    async fn state(&self, op: &str) -> OpState {
        self.s.op().state(op.into()).await.unwrap()
    }

    fn sent(&self) -> usize {
        self.c.lock().unwrap().bodies.len()
    }
}

fn shows(p: &Prepared, k: &str) -> Option<String> {
    let l = p.review();
    l.iter().find(|f| f.name == k).map(|f| f.value.clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn self_deposit_and_deposit_to_another_owner() {
    let w = World::new(1, |_| ()).await;
    let p = w.prepare(w.deposit(None)).await.unwrap();
    assert_eq!(p.entry(), "mtxPoolDepositHidden");
    assert_eq!(shows(&p, "payee").as_deref(), Some("self"));
    assert_eq!(shows(&p, "request.amount").as_deref(), Some("100"));
    let id = p.id();
    let (op, state, sent) = w.send(p).await;
    assert_eq!(op["entry"], "mtxPoolDepositHidden");
    let a = &op["args"];
    assert_eq!(a["args"]["toUA"], hx(&scaas_ua::pqz_pool_sink()));
    assert_eq!(a["delivery"]["kemCt"], "0x");
    assert_ne!(a["pqzAuth"]["signature"], "0x");
    assert_ne!(op["auth"], a["pqzAuth"]);
    assert_ne!(op["auth"]["signature"], Value::Null);
    assert!(!state.contains("\"100\""), "the amount in the clear");

    // sent, it ends as a debit does: it holds its nonce until its executed event
    assert!(matches!(w.state(&sent).await, OpState::InFlight { .. }));
    assert_eq!(code(w.prepare(w.deposit(None)).await), "LaneCommitted");
    {
        let mut c = w.c.lock().unwrap();
        let n = c.finalized;
        c.logs.push(fake_chain::executed_log(TOKEN, &id, n, false));
        c.nonces.insert(TOKEN.into(), 1);
    }
    assert!(matches!(w.state(&sent).await, OpState::Landed { .. }));

    // another owner's: the confirmed terms, the delivery with its creator memo at step 1, nothing of the payee in the clear
    let (payee, terms) = w.payee().await;
    // no measured row stands for a populated delivery: only the chain's own prices it
    let r = w.deposit(Some((payee, terms)));
    assert_eq!(code(w.prepare(r).await), "GasUnquoted");
    let w = World::new(1, |c| c.gas.base.push(passed())).await;
    let (payee, terms) = w.payee().await;
    let other = AnonPayeeTerms {
        k: terms.k + 1,
        ..terms.clone()
    };
    let r = w.deposit(Some((payee.clone(), other)));
    assert_eq!(code(w.prepare(r).await), "Argument");
    let p = w
        .prepare(w.deposit(Some((payee, terms.clone()))))
        .await
        .unwrap();
    assert!(shows(&p, "payee.revocable").is_some());
    let (op, state, _) = w.send(p).await;
    let d = &op["args"]["delivery"];
    assert_eq!(d["kemScheme"].to_string().trim_matches('"'), "1");
    for k in ["kemCt", "sealedNote", "creatorMemo"] {
        assert!(d[k].as_str().unwrap().len() > 2, "{k}");
    }
    for clear in [&terms.a_k, &terms.recipient, "\"100\""] {
        let clear = clear.trim_start_matches("0x");
        assert!(!state.to_ascii_lowercase().contains(clear), "{clear}");
    }
}

/// What the node was asked since the last call: each request's method and parameters, the reads of the state between two others in one
/// order, since some are sent together.
fn trace(c: &Fake) -> Vec<Value> {
    let all = std::mem::take(&mut c.lock().unwrap().requests);
    let one = |v: Value| match v {
        Value::Array(a) => a,
        v => vec![v],
    };
    let all = all
        .iter()
        .flat_map(|r| one(serde_json::from_str(r).unwrap()));
    let mut all: Vec<Value> = all.map(|x| json!([x["method"], x["params"]])).collect();
    let state = |x: &Value| {
        let m = x[0].as_str().unwrap();
        ["eth_call", "eth_getStorageAt", "eth_getCode"].contains(&m)
    };
    for reads in all.chunk_by_mut(|a, b| state(a) == state(b)) {
        reads.sort_by_cached_key(Value::to_string);
    }
    all
}

/// CLI-SDK-0010, ARCH-POS-0013: a step 1 above the balance asks for what one within it does.
#[tokio::test(flavor = "multi_thread")]
async fn requests_equal_whether_the_balance_covers_it() {
    let w = World::new(1, |_| ()).await;
    let mut above = w.deposit(None);
    above.amount = (1u64 << 43).to_string();
    let mut asked = vec![];
    // the first for what a process reads once
    for _ in 0..2 {
        trace(&w.c);
        assert_eq!(code(w.prepare(above.clone()).await), "Argument");
        asked = trace(&w.c);
    }
    w.prepare(w.deposit(None)).await.unwrap();
    assert!(!asked.is_empty());
    assert_eq!(asked, trace(&w.c));
}

/// The confirmation that names the holder's own native account.
fn own_link() -> ConfirmPayerLink {
    let key = Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let key = key.native_key(Network::Evm, 0, None).unwrap();
    ConfirmPayerLink {
        payer: key.address().unwrap().to_string(),
    }
}

/// PQP-0091: nothing of a step 1 is proved while its step 2 has no price or nobody who takes it.
#[tokio::test(flavor = "multi_thread")]
async fn step_two_has_a_price_and_a_path_before_step_one() {
    let w = World::new(0, |_| ()).await;
    lists(&w.c, &["mtxPoolRagequit"]);
    assert_eq!(code(w.prepare(w.deposit(None)).await), "SubmitPathNone");
    // the holder's own payer, whose quote passes a cap of 2^24: a figure is held to it without its margin
    let payer = Some(KeyRef::Native {
        seed: w.seed.clone(),
        network: "evm".into(),
        index: 0,
    });
    let mut r = w.deposit(None);
    r.payer = payer;
    // named for no step it sends none
    assert_eq!(code(w.prepare(r.clone()).await), "SubmitPathNone");
    r.own_steps = Some(PqzAnonOwnSteps::Two);
    assert_eq!(code(w.prepare(r.clone()).await), "ConfirmationMissing");
    r.own_link = Some(own_link());
    assert_eq!(code(w.prepare(r.clone()).await), "Ok");
    let wide = World::new(0, |c| c.tx_gas_cap = Some(1 << 26)).await;
    lists(&wide.c, &[]);
    r.seed = wide.seed.clone();
    r.key = signer(&wide.seed, 1);
    r.payer = Some(KeyRef::Native {
        seed: wide.seed.clone(),
        network: "evm".into(),
        index: 0,
    });
    assert_eq!(code(wide.prepare(r.clone()).await), "Ok");
    // a key without an account on the chain is none to confirm: nothing is signed
    for key in [
        KeyRef::Imported {
            seed: wide.seed.clone(),
            network: "evm".into(),
            index: 0,
        },
        KeyRef::Native {
            seed: wide.seed.clone(),
            network: "solana".into(),
            index: 0,
        },
    ] {
        r.payer = Some(key.clone());
        let got = code(wide.prepare(r.clone()).await);
        assert_eq!(got, "Argument", "{key:?}");
    }
    // the app's own submitter
    let mut r = w.deposit(None);
    r.submitter = true;
    assert_eq!(code(w.prepare(r).await), "Ok");
    assert_eq!(w.sent() + wide.sent(), 0);

    let tight = World::new(0, |c| c.tx_gas_cap = Some(12_000_000)).await;
    assert_eq!(
        code(tight.prepare(tight.deposit(None)).await),
        "AnonDepositUnavailable"
    );
    // asked before who takes it, so before anything is read for the proof or proved
    lists(&tight.c, &["mtxPoolRagequit"]);
    assert_eq!(
        code(tight.prepare(tight.deposit(None)).await),
        "AnonDepositUnavailable"
    );
    assert_eq!(tight.sent(), 0);

    // the read it is judged by is answered by no node: a word of it is missing
    let cut = World::new(0, |_| ()).await;
    let word = hx(&poolReservedLeavesCall {}.abi_encode());
    cut.c.lock().unwrap().answers.retain(|a| a.1 != word);
    let got = code(cut.prepare(cut.deposit(None)).await);
    assert_eq!(got, "AnonDepositUnavailable");
    assert_eq!(cut.sent(), 0);
}

/// CLI-SDK-0009, by a gateway: without a gas row nobody can price the step 2 a deposit owes, so step 1 is refused by name with nothing kept
/// or sent. The control is the reference table opted in.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_deposit_without_a_gas_row_is_refused() {
    for (rows, want) in [(false, "GasUnquoted"), (true, "Ok")] {
        let edit = |c: &mut ChainProfile| c.gas_opt_in.retain(|_| rows);
        let w = World::new(1, edit).await;
        let kept = async || {
            let i = w.store.get("sdk.state".into(), "test".into()).await;
            i.unwrap().map(|i| i.bytes)
        };
        let before = kept().await;
        assert_eq!(code(w.prepare(w.deposit(None)).await), want);
        assert_eq!((kept().await, w.sent()), (before, 0));
    }
}

/// The depositor on a token of its own key ([`pqz_world::own_key`]). The verifier of index 7 is reached and answers.
fn own_key(w: &World) {
    let (_w, k) = verifier_key(7);
    hash_token(&w.c);
    pqz_world::own_key(&w.c, 1, "B:", 5_000_000);
    name_verifier(&w.c, 7);
    verifier_read(&w.c, &k);
    let mut c = w.c.lock().unwrap();
    c.verify_fn = Some(verify_answers);
    let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    let auth = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
    c.answers.push((REGISTRY.into(), auth, "0x".into()));
}

/// PQP-0143 points 1 and 7: step 1 of an `OFFCHAIN` token of its own key. Its proof decrypts the depositor's balance under a key the
/// verifier can recover, so the depositor's word on that token and chain comes with the request, before a word of the holder is read, and is
/// shown; the step leaves only with its verdict.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_step_one_is_accepted_shown_and_asked() {
    let w = World::new(1, |_| ()).await;
    own_key(&w);
    let (_w, k) = verifier_key(7);
    let url = serve(w.c.clone()).await;
    w.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
    let ask = |accept| {
        let mut r = w.deposit(None);
        r.accept_token_key_exposure = accept;
        w.prepare(r)
    };
    let mut elsewhere = accepted(TOKEN);
    elsewhere.as_mut().unwrap().chain_uid = hx(&[7; 32]);
    let words = Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let ua = words.ua_key(KIND, 0, 1).unwrap().ua().unwrap();
    let holder = hx(&map(&ua, &be(17)))[2..].to_owned();
    let scoped = hx(&[0xd7; 20])[2..].to_owned();
    for (what, accept) in [
        ("none", None),
        ("another token's", accepted(REGISTRY)),
        ("another chain's", elsewhere),
    ] {
        w.c.lock().unwrap().requests.clear();
        assert_eq!(
            code(ask(accept).await),
            "TokenKeyExposureNotAccepted",
            "{what}"
        );
        let read = w.c.lock().unwrap().requests.concat();
        assert!(
            !read.contains(&holder) && !read.contains(&scoped),
            "{what}: read"
        );
    }
    let p = ask(accepted(TOKEN)).await.unwrap();
    let line = shows(&p, "exposure.tokenKey").unwrap();
    assert!(line.contains(TOKEN) && line.contains(&uid()), "{line}");
    assert_eq!(shows(&p, "commitment").as_deref(), Some("at-request"));
    let asked = || {
        let r = w.c.lock().unwrap().requests.clone();
        r.iter().filter(|b| b.contains("\"pqzAuth\"")).count()
    };
    assert_eq!((asked(), w.sent()), (0, 0), "nothing leaves in `prepare`");
    let (op, _, _) = w.send(p).await;
    assert_eq!(asked(), 1);
    let all = w.c.lock().unwrap().requests.clone();
    let of = all.iter().find(|b| b.contains("\"pqzAuth\"")).unwrap();
    pqz_made::made("lean", &serde_json::from_str(of).unwrap());
    pqz_made::posted(&op, None);
    pqz_made::carried(&op, true);
    let epoch = &op["args"]["pqz_verdict"]["pqzVerifierEpoch"];
    assert_eq!(epoch.as_u64(), Some(EPOCH), "{op}");

    // no path to its verifier, then a step 2 that does not fit: named before the balance is opened, nothing sent
    let n = w.sent();
    w.s.verify_at("local", [0x5e; 32], &url).unwrap();
    assert_eq!(code(ask(accepted(TOKEN)).await), "SignerPathUnconfigured");
    const CAP: u64 = 12_000_000;
    // step 1 itself fits that cap: the calldata sent above (its text, above two characters a byte) on the floor and on the standard side
    let bytes = op.to_string().len() as u64 / 2 + 2_000;
    let (floor, standard) = (21_000 + 64 * bytes, 1_500_000 + 16 * bytes);
    assert!(floor.max(standard) < CAP, "{bytes} bytes");
    let tight = World::new(1, |c| c.tx_gas_cap = Some(CAP)).await;
    own_key(&tight);
    let url = serve(tight.c.clone()).await;
    tight.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
    let mut r = tight.deposit(None);
    r.accept_token_key_exposure = accepted(TOKEN);
    tight.c.lock().unwrap().requests.clear();
    let got = code(tight.prepare(r).await);
    assert_eq!(got, "AnonDepositUnavailable", "step 1 without its step 2");
    let read = tight.c.lock().unwrap().requests.concat();
    let of_holder = read.contains(&holder) || read.contains(&scoped);
    assert!(
        !of_holder,
        "the holder read for a deposit that has no step 2"
    );
    assert_eq!((w.sent(), tight.sent()), (n, 0));
}

/// CTR-PQZ-0037, PQP-0091: on a token with the opening, of its own key and of the shared one, step 1 is made: its step 2 fits, the holder
/// is asked no word on an exposure, and it leaves with its verdict, the payer's own part and no opening for the pool's sink in it. Its
/// own price is a row of the split relation: without one nothing is proved. What makes its step 2 under each key is `scaas-ua`'s
/// `every_class_makes_both_steps`.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_deposit_of_an_opening_token_has_its_step_two() {
    let split = scaas_sdk::GasBase {
        variant: Some("op1=pqzl-split,U=0,delivery=empty,step=0,path=offchain".into()),
        ..passed()
    };
    let words = Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let ua = words.ua_key(KIND, 0, 1).unwrap().ua().unwrap();
    for (own, priced) in [(false, true), (true, true), (true, false)] {
        let row = priced.then(|| split.clone());
        // the chain's own table without the split relation's rows
        let edit = |c: &mut ChainProfile| {
            reference_as_own(c);
            let of_split =
                |v: &Option<String>| v.as_ref().is_some_and(|v| v.contains("pqzl-split"));
            c.gas.base.retain(|b| !of_split(&b.variant));
            c.gas.base.extend(row);
        };
        let w = World::new(1, edit).await;
        own_key(&w);
        opening_token(&w.c, own);
        let k = opening_key(&words, 1, own);
        opening_record(&w.c, own, &ua, (&k.pk(), &k.open_kem_pk()), 0xb0);
        one_shield(&w.c, &ua, 250);
        let (_w, k) = verifier_key(7);
        let url = serve(w.c.clone()).await;
        w.s.verify_at("local", k.ua().unwrap(), &url).unwrap();
        let api = w.s.confidential();
        let two = api
            .pqz_anon_availability("local".into(), TOKEN.into())
            .await;
        assert!(two.unwrap().available, "own {own}: its step 2");
        let p = w.prepare(w.deposit(None)).await;
        if !priced {
            assert_eq!(code(p), "GasUnquoted");
            continue;
        }
        let p = p.unwrap();
        assert_eq!(shows(&p, "exposure.tokenKey"), None);
        let learns = shows(&p, "verifier.learns").unwrap();
        assert!(learns.contains("learn no amount or opening"), "{learns}");
        let (op, _, _) = w.send(p).await;
        let epoch = &op["args"]["pqz_verdict"]["pqzVerifierEpoch"];
        assert_eq!(epoch.as_u64(), Some(EPOCH), "{op}");
        let a = &op["args"]["args"];
        assert_eq!(a["toUA"], hx(&scaas_ua::pqz_pool_sink()));
        assert!(a["uFrom"].as_str().unwrap().len() > 1_000, "own {own}");
        for k in ["openingTo", "openingAuditor"] {
            assert_eq!(a[k]["mlkemCt"], "0x", "{k}");
        }
    }
}

/// OPL-0005: a hidden deposit debits the account on its UA's lane, so it holds and is held as a debit is, on another batch too, by
/// the lane's nonce: until the final block, whose words the next is proved over, has it. Both ways, a deposit and an unshield.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_deposit_holds_and_is_held() {
    for deposit in [true, false] {
        let w = World::new(1, |_| ()).await;
        let next = async || {
            let (d, u) = (w.deposit_on("1").await, w.unshield_on("1").await);
            [code(d), code(u)]
        };
        assert_eq!(next().await, ["Ok"; 2], "control: {deposit}");
        let first = match deposit {
            true => w.deposit_on("0").await,
            false => w.unshield_on("0").await,
        };
        w.send(first.unwrap()).await;
        assert_eq!(next().await, ["LaneCommitted"; 2], "queued: {deposit}");
        {
            let mut c = w.c.lock().unwrap();
            c.nonces.insert(TOKEN.into(), 1);
            c.head = c.finalized + 1;
            c.nonces_from = c.head;
        }
        assert_eq!(next().await, ["LaneCommitted"; 2], "mined: {deposit}");
        w.c.lock().unwrap().nonces_from = 0;
        assert_eq!(next().await, ["Ok"; 2], "final: {deposit}");
    }
}

/// CLI-SDK-0009's second Change of 2026-12-27: the entry has two signatures of the depositor checked, the envelope's and the statement's,
/// each at this chain's own check for its key. The same deposit on two chains that differ in that check alone differs by the two rows'
/// difference twice, in both figures: a chain's own row, and the reference table's of the registry's cached path (ARCH-POS-0018).
/// Without a row for the path nothing of it is proved.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_one_is_priced_with_both_its_checks() {
    // the reference table's own checks of the kind: by its precompile, and on the cached path
    const HARD: u64 = 133_000;
    const CACHE: u64 = 4_133_000;
    let quoted = async |w: &World| {
        let payer = KeyRef::Native {
            seed: w.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        // PQP-0093: the account's own quote is of a deposit built for that account alone
        let mut r = w.deposit(None);
        r.payer = Some(payer.clone());
        r.own_steps = Some(PqzAnonOwnSteps::One);
        r.own_link = Some(own_link());
        let p = w.prepare(r).await.unwrap();
        let path = SubmitPath::SelfRelay { payer };
        let q = w.s.op().quote(p, path).await.unwrap();
        (q.regular_gas, q.gas.unwrap())
    };
    let hard = quoted(&World::new(1, |_| ()).await).await;
    for (own, check) in [(true, 2_133_000), (false, CACHE)] {
        let edit = |c: &mut ChainProfile| {
            c.gas.verify.extend(own.then(|| own_check(KIND, check)));
        };
        let w = World::new(1, edit).await;
        by_precompile(&w.c, KIND, false);
        let soft = quoted(&w).await;
        // two proofs differ by some words of calldata: far less than a check
        let checks = |a: u64, b: u64| (a - b) as f64 / (check - HARD) as f64;
        let (regular, whole) = (checks(soft.0, hard.0), checks(soft.1, hard.1));
        assert!((regular - 2.0).abs() < 0.05, "regular: {regular} checks");
        assert!(
            (whole - 3.0).abs() < 0.05,
            "whole, with its half: {whole} checks"
        );
    }

    // the chain's own rows are the reference table's but the kind's check
    let w = World::new(1, reference_as_own).await;
    let p = w.prepare(w.deposit(None)).await;
    assert_eq!(code(p), "Ok", "control: with the kind's check");
    let bare = |c: &mut ChainProfile| {
        reference_as_own(c);
        c.gas.verify.retain(|v| v.signer != KIND);
    };
    let w = World::new(1, bare).await;
    assert_eq!(code(w.prepare(w.deposit(None)).await), "GasUnquoted");
    assert_eq!(w.sent(), 0);
}

/// CLI-SDK-0009's second Change of 2026-12-27, its test (3): an `mldsa65` holder's hidden deposit on a chain that checks signatures in
/// software. Its two checks together pass the regular cap, one would not: refused before anything is proved, so an amount its balance
/// does not cover, which the proof's build refuses, has the same name. The controls: no cap named, and a check that fits twice. So on
/// the reference table's own row of the cached path, by its figure and not for want of one.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_one_whose_two_checks_pass_the_cap_is_not_proved() {
    const MLDSA65: u16 = 0x0131;
    for (check, cap, refused) in [
        (Some(5_800_000), Some(1 << 24), true),
        (Some(5_800_000), None, false),
        (Some(4_000_000), Some(1 << 24), false),
        (None, Some(1 << 24), true),
        (None, None, false),
    ] {
        let edit = |c: &mut ChainProfile| {
            c.tx_gas_cap = cap;
            let own = check.map(|check| own_check(MLDSA65, check));
            c.gas.verify.extend(own);
        };
        let w = World::of(MLDSA65, 1, edit).await;
        by_precompile(&w.c, MLDSA65, false);
        let what = format!("a check of {check:?} under {cap:?}");
        let all = code(w.prepare(w.deposit(None)).await);
        assert_eq!(all, if refused { "GasAboveTxCap" } else { "Ok" }, "{what}");
        let more = PqzAnonDepositHidden {
            amount: "9999999999".into(),
            ..w.deposit(None)
        };
        let more = code(w.prepare(more).await);
        assert_eq!(more == "GasAboveTxCap", refused, "{what}: {more}");
        assert_ne!(more, "Ok", "{what}: not covered");
        assert_eq!(w.sent(), 0);
    }
}

/// The entries a hidden deposit folds are in its two figures (the depositor has two waiting): at a block's limit that they alone exceed it is
/// refused before anything is proved, so an amount its balance does not cover has the same name, the pool's for the block's limit
/// (`GasAboveTxCap` is the regular cap's); and its quote carries them.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_one_counts_its_waiting_entries() {
    const EACH: u64 = 50_000_000;
    let credit = |gas: u64| {
        move |c: &mut ChainProfile| {
            c.gas.base.push(scaas_sdk::GasBase {
                entry: "mtxConfidentialPayWithTax".into(),
                kind: "pqz.credit".into(),
                variant: None,
                gas,
                regular: Some(1),
                ..passed()
            });
        }
    };
    let gas = |w: &World, p: Arc<Prepared>| {
        let s = w.s.clone();
        async move {
            let q = s.op().quote(p, scaas_sdk::op::SubmitPath::Gateway).await;
            q.unwrap().gas.unwrap()
        }
    };
    let mut quoted = vec![];
    for (each, refused) in [(1, false), (EACH, true)] {
        let w = World::new(1, credit(each)).await;
        let p = w.prepare(w.deposit(None)).await.unwrap();
        quoted.push(gas(&w, p).await);
        w.c.lock().unwrap().block_gas_limit = 2 * EACH;
        let all = code(w.prepare(w.deposit(None)).await);
        assert_eq!(
            all,
            if refused { "AnonBlockTooSmall" } else { "Ok" },
            "{each}"
        );
        let more = PqzAnonDepositHidden {
            amount: "9999999999".into(),
            ..w.deposit(None)
        };
        let more = code(w.prepare(more).await);
        assert_eq!(more == "AnonBlockTooSmall", refused, "{each}: {more}");
    }
    // the limit asked is the figure and its half; two proofs differ by some words of calldata
    let over = quoted[1].checked_sub(quoted[0]).unwrap();
    assert!(over.abs_diff(3 * EACH) < 1_000_000, "{quoted:?}");
}

/// A step 1 is proved only where the operations' item has room for its row and for its step 2's.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_one_needs_room_for_both_rows() {
    let w = World::new(1, |_| ()).await;
    let p = w.prepare(w.deposit(None)).await.unwrap();
    w.send(p).await;
    // its nonce passed: the row is there and holds the account no more (OPL-0005)
    w.c.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    let name = || "sdk.state".to_owned();
    // a row at its bound: twelve times 160 KiB of calldata, and 64 KiB
    let row = 12 * 160 * 1024 + 65_536;
    for (left, want) in [
        (row, "StateFull"),
        (2 * row - 1, "StateFull"),
        (3 * row, "Ok"),
    ] {
        let item = w.store.get(name(), "test".into()).await.unwrap().unwrap();
        let mut v: Value = serde_json::from_slice(&item.bytes).unwrap();
        v["cursors"] = json!({});
        let len = v.to_string().len();
        v["cursors"] = json!({"x".repeat((16 << 20) - len - left): 1});
        let bytes = serde_json::to_vec(&v).unwrap();
        w.store.delete(name()).await.unwrap();
        let put = w.store.put_if(name(), None, bytes, Default::default());
        put.await.unwrap();
        assert_eq!(code(w.deposit_on("1").await), want, "{left} left");
    }
}
