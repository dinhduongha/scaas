// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Every pool entry through its verdict on `anvil.rs`'s chain (VS-0080 "Pool"): an `OFFCHAIN` pool token of kind 4 with the auditor's
//! link and a taxed one of kind 12, the trees hashed in software; then the program itself from its configuration file. UNAUDITED.

use std::collections::HashMap;

use alloy::sol_types::SolStruct;
use scaas_pqz_verifier::auth::token_domain;
use scaas_rpc::verify::{results, PqzOutcome};

use super::stage::*;
use super::*;

const HIDDEN: &str = "mtxPoolDepositHidden";
const PAY_TAX: &str = "mtxPoolPayWithTax";
// the payouts with a second auditor
const STEP_A_2: &str = "mtxPoolWithdrawStepASecondAuditor";
const STEP_B_2: &str = "mtxPoolWithdrawStepBSecondAuditor";
const WITHDRAW_HIDDEN_2: &str = "mtxPoolWithdrawHiddenSecondAuditor";
const PAY_TAX_2: &str = "mtxPoolPayWithTaxSecondAuditor";

mod p {
    alloy::sol! {
        struct PqzPoolDigest { uint256 w0; uint256 w1; }
        struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo; }
        struct PqzPoolPublicDeposit { bytes32 chainUid; address token; bytes32 depositor; uint64 denomination; uint8 passed;
            PqzPoolDigest precommitment; bytes16 salt; PqzPoolDelivery delivery; uint256 batch; uint256 nonce; uint64 validUntilBlock; }
        error PoolWithdrawForm(uint8 form);
        error SecondAuditorKeyMoved(bytes32 secondAuditorUA, uint64 signedVersion, uint64 currentVersion);
        error SecondAuditorAsParty(bytes32 secondAuditorUA);
    }
}

fn no_digest() -> Value {
    json!({"w0": "0", "w1": "0"})
}

/// A pool output with the auditor's copy, or the empty one.
fn output(seed: Option<u64>) -> Value {
    let f = |i: u64, n: usize| seed.map_or(json!("0x"), |s| packed(&lanes(s + i, n)));
    json!({"u": f(0, PK), "vRecipient": f(1, V), "vAuditor": f(2, V), "openingTo": no_opening(), "openingAuditor": no_opening()})
}

const VIEWS: [(&str, &str); 13] = [
    (HIDDEN, "poolDepositHiddenStatement"),
    ("mtxPoolDepositComplete", "poolNoteInStatement"),
    ("mtxPoolWithdraw", "poolWithdrawStatement"),
    ("mtxPoolWithdrawStepA", "poolStepAStatement"),
    ("mtxPoolWithdrawHidden", "poolWithdrawHiddenStatement"),
    ("mtxPoolWithdrawStepB", "poolStepBStatement"),
    ("mtxPoolRagequit", "poolRagequitStatement"),
    ("mtxPoolLink", "poolLinkStatement"),
    (PAY_TAX, "poolPayWithTaxStatement"),
    (STEP_A_2, "poolStepASecondAuditorStatement"),
    (STEP_B_2, "poolStepBSecondAuditorStatement"),
    (
        WITHDRAW_HIDDEN_2,
        "poolWithdrawHiddenSecondAuditorStatement",
    ),
    (PAY_TAX_2, "poolPayWithTaxSecondAuditorStatement"),
];

/// The pool entry `entry` with the named arguments `args`.
fn op(entry: &'static str, args: Value) -> Op {
    let view = VIEWS.iter().find(|v| v.0 == entry).unwrap().1;
    // the entries' parameters, each entry's in its own order (the token's ABI does not name them)
    let names = "t commitment delivery n w b r l out a link".split(' ');
    let call: Vec<Value> = names.filter_map(|n| args.get(n).cloned()).collect();
    let (mut json, mut view_args) = (json!({"entry": entry, "args": args}), call.clone());
    if entry == HIDDEN {
        json["binding"] = json!(B256::ZERO);
        view_args.push(json!(B256::ZERO));
    }
    let field = match entry {
        HIDDEN => "pqzAuth",
        "mtxPoolRagequit" => "poolAuth",
        _ => "requestSig",
    };
    Op {
        entry,
        json,
        view,
        view_args,
        args: call,
        field,
    }
}

/// The entries that did not land: the others still run, so that one run names them all.
static FAILED: std::sync::Mutex<Vec<&str>> = std::sync::Mutex::new(vec![]);

/// [`landed`], its panic printed and kept in [`FAILED`].
async fn land(s: &Stage, t: &Face, entry: &'static str, args: Value, subject: B256, who: &Who<'_>) {
    use std::future::Future;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::task::Poll;
    let mut run = std::pin::pin!(landed(s, t, entry, args, subject, who));
    let ok =
        std::future::poll_fn(
            |cx| match catch_unwind(AssertUnwindSafe(|| run.as_mut().poll(cx))) {
                Ok(Poll::Pending) => Poll::Pending,
                Ok(Poll::Ready(())) => Poll::Ready(true),
                Err(_) => Poll::Ready(false),
            },
        );
    if !ok.await {
        eprintln!("FAILED pool_entry_{entry}");
        FAILED.lock().unwrap().push(entry);
    }
}

/// `entry` asked by a row of the store and directly, one verdict, refused by the token under the other of its two proof systems,
/// then landed.
async fn landed(
    s: &Stage,
    t: &Face,
    entry: &'static str,
    args: Value,
    subject: B256,
    who: &Who<'_>,
) {
    let op = op(entry, args);
    let (st, q) = s.request(s.svc.ua(), t, &op, subject, who).await;
    if entry == HIDDEN {
        // VS-0003 (`step_1_pqz_auth_with_op_byte_1`): signed over a transfer's op byte, which the token holds it to
        let own = decoded(&q).signed_digest(s.uid).unwrap().1;
        assert_eq!(own, pqz_auth_digest(1, &st, &PROOF));
        let mut other = q.clone();
        let step2 = pqz_auth_digest(8, &st, &PROOF);
        other["pqzAuth"] = s
            .sign(who, keccak256(b"scaas.ua.purpose.zether-auth.v1"), step2)
            .await;
        let refused = s
            .svc
            .run(&decoded(&other), scaas_pqz_verifier::lean::Encoding::Json)
            .await;
        assert_eq!(refused.unwrap_err().error, "SUBJECT_SIG_INVALID");
    }
    let verdict = s.verdict_by_row(&q).await;
    let direct = s.verdict(&q).await;
    assert_eq!(verdict["sig"]["signature"], direct["sig"]["signature"]);
    let other = match entry {
        HIDDEN | PAY_TAX | STEP_B_2 | PAY_TAX_2 => "poolPsid",
        _ => "proofSystemId",
    };
    let swapped = s.under(&verdict, t.word(&s.rpc, other, &[]).await);
    let refused = dry(&s.rpc, t.at, t.data(entry, &op.call(&q, &swapped))).await;
    let want: Bytes = t::PqzVerdictMismatch { field: 2 }.abi_encode().into();
    assert_eq!(
        refused,
        Err(want),
        "swapped_id_pair_refused_by_the_token: {entry}"
    );
    let gas = s.land(t, &op, &q, &verdict).await;
    eprintln!("ok pool_entry_{entry}_verdict_accepted_by_the_token: gas {gas}");
}

/// SAU-0073: the payout `args` whose second auditor the token refuses by `error`, whatever the verdict, the service refuses by the same
/// name before it looks at the proof.
async fn refused_second(
    s: &Stage,
    t: &Face,
    (entry, args): (&'static str, Value),
    (subject, who): (B256, &Who<'_>),
    (code, error): (&str, impl alloy::sol_types::SolError),
) {
    let op = op(entry, args);
    let (_, q) = s.request(s.svc.ua(), t, &op, subject, who).await;
    let json = scaas_pqz_verifier::lean::Encoding::Json;
    let refused = s.svc.run(&decoded(&q), json).await;
    let refused = refused.unwrap().result.unwrap();
    let refused: Value = serde_json::from_slice(&refused).unwrap();
    assert_eq!(refused["refusal"]["code"], code, "{entry}: {refused}");
    let detail = refused["refusal"]["detail"].as_str().unwrap();
    let verdict = json!({"pqzVerdict": {"token": t.at, "chainId": CHAIN_ID, "proofSystemId": B256::ZERO, "statementHash": B256::ZERO,
        "proofHash": B256::ZERO, "pqzVerifierEpoch": 0, "validUntil": "0"}, "sig": {"keyData": "0x", "signature": "0x", "members": []}});
    let landing = dry(&s.rpc, t.at, t.data(entry, &op.call(&q, &verdict))).await;
    assert_eq!(landing, Err(error.abi_encode().into()), "{entry}");
    let name = error_name(&error);
    assert!(detail.contains(name), "{entry}: {name}: {detail}");
    eprintln!("ok {entry}_refused_as_the_token_does: {name}");
}

/// The name in the signature of `_e`.
fn error_name<E: alloy::sol_types::SolError>(_e: &E) -> &'static str {
    E::SIGNATURE.split_once('(').unwrap().0
}

/// The proof the service kept of the link that landed under `nf` (VS-0027), fetched by the words of the token's own record and nothing
/// else: the call's arguments and the proof.
async fn kept_link(s: &Stage, t: &Face, nf: &Value, args: &Value) {
    let word = |w: &str| nf[w].as_str().unwrap().parse::<U256>().unwrap();
    let nf = abi::PqzPoolDigest {
        w0: word("w0"),
        w1: word("w1"),
    };
    let key = keccak256(nf.abi_encode());
    let record = view(&s.rpc, t.at, abi::IPqzPool::poolLinkCall { nf }).await;
    assert!(record.linked);
    s.svc.settled().await;
    let item = s.svc.link_proof(&t.at, &key, &record.proofHash).await;
    let item = abi::PqzPoolLinkProofWire::abi_decode(&item.expect("a kept proof")).unwrap();
    assert_eq!((item.token, &item.proof[..]), (t.at, &PROOF[..]));
    assert_eq!(hx(&item.link.u), args["link"]["u"]);
    assert_eq!(hx(&item.link.v), args["link"]["v"]);
    assert_eq!(hx(item.l.linkHash), args["l"]["linkHash"]);
    eprintln!("ok kept_link_proof_by_the_words_of_the_landed_record");
}

/// Of the two UAs the same link served, the auditor's signing key is kept as the registry holds it, and nothing of the subject's: an EVM
/// account, of which the registry answers each view with none, never a revert.
async fn kept_uas(s: &Stage, native: B256, auditor: B256) {
    let key_of = |ua| view(&s.rpc, s.registry, IUARegistry::keyOfCall { ua });
    let kind_of = |ua| view(&s.rpc, s.registry, IUARegistry::kindOfCall { ua });
    assert_eq!((kind_of(native).await, key_of(native).await.len()), (0, 0));
    let kem = view(&s.rpc, s.registry, IUARegistry::kemKeyOfCall { ua: native }).await;
    let listed = view(&s.rpc, s.registry, IUARegistry::paymentKemFamiliesCall {}).await;
    assert_eq!((kem.kem.scheme, listed.bit(2)), (0, true));
    let last = IUARegistry::paymentKemLatestCall {
        ua: native,
        family: 2,
    };
    let version = view(&s.rpc, s.registry, last).await;
    let record = IUARegistry::paymentKemAtCall {
        ua: native,
        family: 2,
        version,
    };
    let record = view(&s.rpc, s.registry, record).await;
    assert_eq!((version, record.kemPkHash), (0, B256::ZERO));

    let store = sqlx::sqlite::SqliteConnectOptions::new().filename(&s.store);
    let mut store = sqlx::ConnectOptions::connect(&store).await.unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as("SELECT id, item FROM kept_keys")
        .fetch_all(&mut store)
        .await
        .unwrap();
    let of = |ua: B256, kind: u8| {
        let mine = rows.iter().filter(move |r| r.0[0] == kind);
        let mine = mine.filter(move |r| r.0[1..33] == ua[..]);
        mine.map(|r| r.1.clone()).collect::<Vec<_>>()
    };
    let key = [
        &kind_of(auditor).await.to_be_bytes()[..],
        &key_of(auditor).await[..],
    ]
    .concat();
    assert_eq!(of(auditor, 1), [key]);
    assert_eq!(of(auditor, 2).len(), 1);
    assert!([1, 2, 4].iter().all(|kind| of(native, *kind).is_empty()));
    eprintln!("ok kept_keys_of_a_link_asked_by_an_evm_account");
}

/// The program on this chain from a file of names alone: it starts, so its UA is usable; its probe is signed for the token; and `q`,
/// whose proof is filler, is refused by the verifier's own software, directly and by a row of its store.
async fn the_program_checks_proofs(s: &Stage, t: &Face, q: &Value) {
    // a free port: the listener is dropped at the end of the statement
    let free = std::net::TcpListener::bind("127.0.0.1:0");
    let bind = free.and_then(|l| l.local_addr()).unwrap();
    let file = s.dir.join("pqz-verifier.toml");
    let text = s.program(&bind);
    std::fs::write(&file, &text).unwrap();
    let stores = Config::parse(&text).unwrap().stores().unwrap();
    let store = &*stores[0].at;
    leave(store, q).await;
    let child = Command::new(env!("CARGO_BIN_EXE_scaas-pqz-verifier"))
        .arg(&file)
        .spawn()
        .unwrap();
    let mut child = Anvil(child, None);
    let ask = async |path: &str, body: &Value| {
        let url = format!("http://{bind}{path}");
        let post = scaas_rpc::tls::client().post(url).body(body.to_string());
        let post = post.timeout(Duration::from_secs(120));
        let r = post.header("content-type", "application/json").send().await;
        let r = r.ok()?;
        let status = r.status().as_u16();
        Some((
            status,
            serde_json::from_slice::<Value>(&r.bytes().await.unwrap()).unwrap(),
        ))
    };
    let probe = json!({"token": t.at, "chainId": CHAIN_ID});
    let mut answer = None;
    for _ in 0..600 {
        answer = ask("/v1/pqz-verdict/probe", &probe).await;
        if answer.is_some() {
            break;
        }
        assert!(child.0.try_wait().unwrap().is_none(), "it did not start");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (status, probed) = answer.expect("the program listens");
    assert_eq!(status, 200, "{probed}");
    // the signature is the registered key's: the registry takes it, checked on the cached key
    let signed =
        json!({"keyData": "0x", "signature": probed["pqzVerdictSig"]["signature"], "members": []});
    let args = [
        json!(s.svc.ua()),
        json!(scaas_pqz_verifier::purpose_pqz_verdict()),
        json!(s.digest(&probed["pqzVerdict"])),
        signed,
    ];
    let registry = Face::new(s.registry, "UARegistry");
    assert!(dry(
        &s.rpc,
        s.registry,
        registry.data("requireAuthorized", &args)
    )
    .await
    .is_ok());

    let mut refused = Value::Null;
    for _ in 0..120 {
        refused = ask("/v1/pqz-verify", q).await.unwrap().1;
        if refused["status"] != "pending" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(refused["refusal"]["code"], "VERDICT_ZERO", "{refused}");
    let id = decoded(q).id.0;
    for _ in 0..120 {
        let found = results(store, &s.svc.ua().0, &id, 9).await.unwrap();
        if let [r] = &found[..] {
            let zero = matches!(&r.outcome, PqzOutcome::Refusal { code } if code == "VERDICT_ZERO");
            assert!(zero, "{r:?}");
            eprintln!("ok the_program_checks_proofs_in_software");
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no result row in the store");
}

/// Every pool entry an `OFFCHAIN` token takes lands with the verdict the service gives for it (its line printed as
/// `pool_entry_<entry>_verdict_accepted_by_the_token`), and is refused `PqzVerdictMismatch(2)` with the same verdict under the
/// other of the token's proof systems; the payouts with a second auditor too (SAU-0073), whose refusals by the token are the service's. The
/// merged hidden withdraw (ops 10 and 21) has no `OFFCHAIN` token: the token refuses the entry `PoolWithdrawForm(2)` with a verdict in
/// hand.
#[tokio::test]
#[ignore]
async fn pool_entries_land_with_their_verdicts() {
    let s = Stage::new().await;
    let me = deployer().address();
    let native = me.into_word();
    let keys: HashMap<&str, Holder> = {
        let mut m = HashMap::new();
        for (i, who) in ["alice", "bob", "carol", "aud", "second"]
            .into_iter()
            .enumerate()
        {
            let pk = lanes(9_000 + i as u64, PK);
            m.insert(
                who,
                Holder::register(&s.rpc, s.registry, pk, stored_pop()).await,
            );
        }
        m
    };
    let mut seed = 9_100;
    let mut scoped = async |t: &Face| {
        for h in keys.values() {
            seed += 1;
            h.register_scoped(&s.rpc, s.registry, t.at, lanes(seed, PK), stored_pop())
                .await;
        }
    };

    // ---------------------------------------------------------------- kind 4: the auditor and its link
    let t4 = s
        .token(4, |c| {
            c.conf.auditorKey = keys["aud"].ua.abi_encode().into();
            c.conf.auditorMode = 1; // OPTIONAL
            c.conf.pqzPool.auditorLink = true;
        })
        .await;
    scoped(&t4).await;
    let head = json!({"chainUid": s.uid, "token": t4.at});
    let with = |head: &Value, rest: Value| {
        let mut h = head.clone();
        h.as_object_mut()
            .unwrap()
            .extend(rest.as_object().unwrap().clone());
        h
    };
    // two public deposits by a holder: no verdict (no proof), the value the public withdraw and the ragequit pay
    let alice = &keys["alice"];
    let funds = [json!(alice.ua), json!(D1.to_string())];
    // and one to a token of no auditor, whose payout in the clear reads no PQZ key: the stage's have filler registration proofs, which
    // a service without the precompile refuses before it looks at the operation's own
    let plain = s.token(4, |_| {}).await;
    scoped(&plain).await;
    for (i, t) in (0u64..).zip([&t4, &t4, &plain]) {
        t.send(&s.rpc, "transferToUA", &funds).await;
        let d = p::PqzPoolPublicDeposit {
            chainUid: s.uid,
            token: t.at,
            depositor: alice.ua,
            denomination: D1,
            passed: 0,
            precommitment: p::PqzPoolDigest {
                w0: U256::from(3_001 + i),
                w1: U256::from(5),
            },
            salt: FixedBytes([3; 16]),
            delivery: p::PqzPoolDelivery {
                kemScheme: 0,
                kemCt: Bytes::new(),
                sealedNote: Bytes::new(),
                creatorMemo: Bytes::new(),
            },
            batch: U256::ZERO,
            nonce: t
                .word(&s.rpc, "mtxNonce", &[json!(alice.ua), json!(0)])
                .await
                .into(),
            validUntilBlock: s.until().await.parse().unwrap(),
        };
        let digest = d.eip712_signing_hash(&token_domain(U256::from(CHAIN_ID), t.at, s.uid));
        let auth = s
            .sign(
                &Who::Falcon(alice),
                keccak256(b"scaas.ua.purpose.pqz-pool.v1"),
                digest,
            )
            .await;
        let head = json!({"chainUid": s.uid, "token": t.at});
        let d = with(
            &head,
            json!({"depositor": alice.ua, "denomination": D1, "passed": 0,
            "precommitment": {"w0": d.precommitment.w0.to_string(), "w1": "5"}, "salt": d.salt, "delivery": no_delivery(),
            "batch": "0", "nonce": d.nonce.to_string(), "validUntilBlock": d.validUntilBlock}),
        );
        t.send(&s.rpc, "mtxPoolDepositPublic", &[d, auth]).await;
    }
    // step 1, signed by its depositor over op byte 1; step 2 of its deposit, asked by the same depositor
    let sink = t4.word(&s.rpc, "poolSink", &[]).await;
    let until = s.until().await;
    let step1 = json!({"t": {"p": "0", "validUntilBlock": until, "shieldIn": "0", "fromUA": alice.ua, "keyVersion": "0",
            "toUA": sink, "beneficiaryUA": B256::ZERO, "salt": hx([7; 16]), "ownTag": TAG, "u": hx(lanes(1, PK)),
            "vTo": hx(lanes(2, V)), "vFrom": hx(lanes(3, V)), "vAuditor": hx(lanes(4, V)), "uFrom": "0x", "sealedMemo": "0x",
            "openingTo": no_opening(), "openingAuditor": no_opening()},
        "commitment": digest(3_003), "delivery": no_delivery()});
    land(&s, &t4, HIDDEN, step1, alice.ua, &Who::Falcon(alice)).await;
    let step2 = json!({"n": with(&head, json!({"depositNo": "2", "leaf": digest(3_040), "validUntilBlock": until}))});
    land(
        &s,
        &t4,
        "mtxPoolDepositComplete",
        step2,
        alice.ua,
        &Who::Falcon(alice),
    )
    .await;

    // the rest is asked by the relayer each names, the deployer, but for the step A's link
    let bob = keys["bob"].ua;
    let spend = |root: Value, nf: u64, rest: Value| {
        let common = json!({"root": root, "aspRoot": no_digest(), "nullifier": digest(nf), "changeLeaf": digest(nf + 100),
            "vMemo": no_digest(), "salt": hx([9; 16]), "recipient": bob, "relayer": me, "fee": "0", "feeRecipient": B256::ZERO,
            "delivery": no_delivery(), "linkCommit": digest(nf + 200), "feeL": "0", "validUntilBlock": until});
        json!({"w": with(&with(&head, common), rest)})
    };
    let link = |nf: u64| {
        let (u, v) = (packed(&lanes(nf + 1, PK)), packed(&lanes(nf + 2, V)));
        let mut hash = U256::from(32).to_be_bytes::<32>().to_vec();
        let bytes = json!({"type": "tuple", "components": [{"name": "u", "type": "bytes"}, {"name": "v", "type": "bytes"}]});
        let l = json!({"u": u, "v": v});
        hash.extend(encoded(&bytes, &l).1);
        json!({"l": with(&head, json!({"nullifier": digest(nf), "linkHash": keccak256(&hash), "relayer": me,
            "feeRecipient": B256::ZERO, "validUntilBlock": until})), "link": l})
    };
    let by = Who::Deployer;
    let w = spend(
        s.root(&t4).await,
        4_000,
        json!({"recipient": native, "amount": "1000"}),
    );
    land(&s, &t4, "mtxPoolWithdraw", w, native, &by).await;
    land(&s, &t4, "mtxPoolLink", link(4_000), native, &by).await;
    kept_link(&s, &t4, &digest(4_000), &link(4_000)).await;
    kept_uas(&s, native, keys["aud"].ua).await;
    let a = spend(
        s.root(&t4).await,
        5_000,
        json!({"cw": digest(5_300), "wMemo": hx([1; 8]), "feeB": "0"}),
    );
    land(&s, &t4, "mtxPoolWithdrawStepA", a, native, &by).await;
    // the step's recipient asks: the nullifier's record names none, its step A's does
    let his = Who::Falcon(&keys["bob"]);
    land(&s, &t4, "mtxPoolLink", link(5_000), bob, &his).await;
    let b = with(
        &head,
        json!({"nullifier": digest(5_000), "recipientKeyVersion": "0", "openingsHash": B256::ZERO, "relayer": me,
        "feeRecipient": B256::ZERO, "validUntilBlock": until}),
    );
    land(
        &s,
        &t4,
        "mtxPoolWithdrawStepB",
        json!({"b": b.clone(), "out": output(Some(5_400))}),
        native,
        &by,
    )
    .await;
    let r = with(
        &head,
        json!({"depositor": alice.ua, "depositNo": "0", "leafIndex": 0, "nullifier": digest(6_000), "payout": 1,
        "amount": D1.to_string(), "keyVersion": "0", "salt": hx([6; 16]), "openingsHash": B256::ZERO, "validUntilBlock": until}),
    );
    land(
        &s,
        &t4,
        "mtxPoolRagequit",
        json!({"r": r, "out": output(None)}),
        alice.ua,
        &Who::Falcon(alice),
    )
    .await;
    // the same with a second auditor: step A names it, step B its key's current version
    let second = &keys["second"];
    let spend_2 = |root: Value, nf: u64, c: B256| {
        let mut a = spend(
            root,
            nf,
            json!({"cw": digest(nf + 300), "wMemo": hx([1; 8]), "feeB": "0"}),
        );
        a["a"] = json!({"secondAuditorUA": c, "payId": B256::repeat_byte(0x2d)});
        a
    };
    let root = s.root(&t4).await;
    for party in [bob, keys["aud"].ua] {
        let error = p::SecondAuditorAsParty {
            secondAuditorUA: party,
        };
        let args = spend_2(root.clone(), 10_000, party);
        refused_second(
            &s,
            &t4,
            (STEP_A_2, args),
            (native, &by),
            ("STATEMENT_VIEW_REVERTED", error),
        )
        .await;
    }
    land(
        &s,
        &t4,
        STEP_A_2,
        spend_2(root, 10_000, second.ua),
        native,
        &by,
    )
    .await;
    land(&s, &t4, "mtxPoolLink", link(10_000), bob, &his).await;
    let step_b = |version: u64| {
        let mut b = b.clone();
        b["nullifier"] = digest(10_000);
        json!({"b": b, "out": output(Some(10_400)), "a": {"secondAuditorKeyVersion": version.to_string(),
            "vSecondAuditor": packed(&lanes(10_404, V)), "openingSecondAuditor": no_opening()}})
    };
    // C rotates between the two steps: the view still builds a statement at the version named
    second
        .register_scoped_at(
            &s.rpc,
            s.registry,
            t4.at,
            1,
            lanes(10_500, PK),
            stored_pop(),
        )
        .await;
    let moved = p::SecondAuditorKeyMoved {
        secondAuditorUA: second.ua,
        signedVersion: 0,
        currentVersion: 1,
    };
    refused_second(
        &s,
        &t4,
        (STEP_B_2, step_b(0)),
        (native, &by),
        ("SECOND_AUDITOR_KEY_MOVED", moved),
    )
    .await;
    land(&s, &t4, STEP_B_2, step_b(1), native, &by).await;
    // op 10, and op 21 with a second auditor: a verdict, and no `OFFCHAIN` token that takes it
    let mut h = spend(
        s.root(&t4).await,
        7_000,
        json!({"recipientKeyVersion": "0", "openingsHash": B256::ZERO}),
    )["w"]
        .take();
    for f in ["aspRoot", "linkCommit", "feeL"] {
        h.as_object_mut().unwrap().remove(f);
    }
    let c = json!({"secondAuditorUA": second.ua, "secondAuditorKeyVersion": "1", "payId": B256::ZERO,
        "vSecondAuditor": packed(&lanes(7_404, V)), "openingSecondAuditor": no_opening()});
    let out = output(Some(7_400));
    for hidden in [
        op(
            "mtxPoolWithdrawHidden",
            json!({"w": h.clone(), "out": out.clone()}),
        ),
        op(WITHDRAW_HIDDEN_2, json!({"w": h, "out": out, "a": c})),
    ] {
        let (_, q) = s.request(s.svc.ua(), &t4, &hidden, native, &by).await;
        let call = hidden.call(&q, &s.verdict_by_row(&q).await);
        let refused = dry(&s.rpc, t4.at, t4.data(hidden.entry, &call)).await;
        let want = p::PoolWithdrawForm { form: 2 }.abi_encode().into();
        assert_eq!(refused, Err(want), "{}", hidden.entry);
    }

    let rest = json!({"token": plain.at, "linkCommit": no_digest(), "recipient": native, "amount": "1000"});
    let w = op("mtxPoolWithdraw", spend(s.root(&plain).await, 9_000, rest));
    let (_, q) = s.request(s.svc.ua(), &plain, &w, native, &by).await;
    the_program_checks_proofs(&s, &plain, &q).await;

    // ---------------------------------------------------------------- kind 12: op 17, a step A paid taxed
    let t12 = s.taxed().await;
    scoped(&t12).await;
    let carol = keys["carol"].ua;
    s.tax_terms(&t12, carol).await;
    let mut a = spend(
        s.root(&t12).await,
        8_000,
        json!({"token": t12.at, "cw": digest(8_300), "wMemo": hx([1; 8]), "feeB": "0"}),
    );
    a["w"]["linkCommit"] = no_digest();
    land(&s, &t12, "mtxPoolWithdrawStepA", a, native, &by).await;
    let mut b = json!({"chainUid": s.uid, "token": t12.at, "nullifier": digest(8_000), "salt": hx([8; 16]), "taxAccount": carol,
        "feePayee": B256::ZERO, "payeeKeyVersion": "0", "taxKeyVersion": "0", "feeKeyVersion": "0", "taxClass": 1,
        "taxRateLo": 80_000, "taxFloor": "0", "taxRateHi": 80_000, "taxCap": "0", "minAmt": "10", "feeRateLo": 0,
        "feeFloor": "0", "payId": B256::repeat_byte(0x1d), "openingsHash": B256::ZERO, "relayer": me,
        "feeRecipient": B256::ZERO, "validUntilBlock": s.until().await});
    let mut out = json!({"uPay": packed(&lanes(8_401, PK)), "vNet": packed(&lanes(8_402, V)), "vTax": packed(&lanes(8_403, V))});
    for f in [
        "vNetAuditor",
        "vTaxAuditor",
        "vFee",
        "vFeeAuditor",
        "uFee",
        "envPayee",
        "envTax",
        "sealedRef",
    ] {
        out[f] = json!("0x");
    }
    for f in [
        "openingPayee",
        "openingTax",
        "openingAuditor",
        "openingFee",
        "openingFeeAuditor",
    ] {
        out[f] = no_opening();
    }
    (out["envPayeeKemVersion"], out["envTaxKemVersion"]) = (json!("0"), json!("0"));
    let args = json!({"b": b.clone(), "out": out.clone()});
    land(&s, &t12, PAY_TAX, args, native, &by).await;
    // op 22: the same of a step A made with a second auditor, which carries the reference
    let mut a = spend_2(s.root(&t12).await, 11_000, second.ua);
    (a["w"]["token"], a["w"]["linkCommit"]) = (json!(t12.at), no_digest());
    land(&s, &t12, STEP_A_2, a, native, &by).await;
    b.as_object_mut().unwrap().remove("payId");
    (b["nullifier"], b["secondAuditorKeyVersion"]) = (digest(11_000), json!("0"));
    for (f, i) in [
        ("uPay", 0),
        ("vNet", 1),
        ("vTax", 2),
        ("vNetSecondAuditor", 3),
    ] {
        out[f] = packed(&lanes(11_400 + i, if f == "uPay" { PK } else { V }));
    }
    (out["uTax"], out["openingSecondAuditor"]) = (json!("0x"), no_opening());
    land(
        &s,
        &t12,
        PAY_TAX_2,
        json!({"b": b, "out": out}),
        native,
        &by,
    )
    .await;
    let failed = FAILED.lock().unwrap();
    assert!(failed.is_empty(), "did not land: {failed:?}");
}
