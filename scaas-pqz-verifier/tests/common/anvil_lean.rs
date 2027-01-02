// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The lean routes against the contracts (VS-0080): a payment and a disclosure asked over HTTP in both encodings, the parts of an
//! `msig` verifier put together and taken by a token, a mailbox two members read, three nodes under a majority, a taxed payment landed
//! by a third party from its mailbox row. UNAUDITED.

use std::collections::BTreeSet;

use alloy::signers::SignerSync;
use scaas_pqz_verifier::auth::token_domain;
use scaas_pqz_verifier::lean::Encoding;
use scaas_pqz_verifier::msig::{member_auth_digest, member_digest, purpose_member};
use scaas_pqz_verifier::{purpose_pqz_verdict, registry_domain, INVALID};
use scaas_rpc::verify::{put, read_result, request_row, results, PqzOutcome};

use super::stage::*;
use super::*;

const SINGLE: &str = "mtxConfidentialTransferSingle";
const TAX: &str = "mtxConfidentialPayWithTax";
const NO_AUDITOR: [&str; 2] = ["0", "0"];

/// Two holders with their global keys, seeded from `seed`.
async fn holders(s: &Stage, seed: u64) -> [Holder; 2] {
    let one = |i: u64| Holder::register(&s.rpc, s.registry, lanes(seed + i, PK), stored_pop());
    [one(0).await, one(1).await]
}

async fn scoped(s: &Stage, t: &Face, holders: &[Holder], seed: u64) {
    for (h, i) in holders.iter().zip(seed..) {
        h.register_scoped(&s.rpc, s.registry, t.at, lanes(i, PK), stored_pop())
            .await;
    }
}

/// A direct debit `entry` of `t`, no auditor named, the statement bound to `binding`.
fn debit(entry: &'static str, view: &'static str, t: Value, binding: Value) -> Op {
    let [version, check] = NO_AUDITOR;
    let args = vec![t.clone(), json!(B256::ZERO), json!(version), json!(check)];
    let json = json!({"entry": entry, "auditorUA": B256::ZERO, "auditorKeyVersion": version, "auditorCheck": 0,
        "binding": binding, "args": t});
    let mut view_args = args.clone();
    view_args.push(binding);
    Op {
        entry,
        json,
        view,
        view_args,
        args,
        field: "pqzAuth",
    }
}

/// A payment to one recipient, every ciphertext from `seed`.
async fn payment(s: &Stage, from: &Holder, to: &Holder, seed: u64) -> Op {
    let t = json!({"p": "0", "validUntilBlock": s.until().await, "shieldIn": "0", "fromUA": from.ua, "keyVersion": "0",
        "toUA": to.ua, "beneficiaryUA": B256::ZERO, "salt": hx([seed as u8; 16]), "ownTag": B256::repeat_byte(seed as u8),
        "u": hx(lanes(seed, PK)), "vTo": hx(lanes(seed + 1, V)), "vFrom": hx(lanes(seed + 2, V)), "vAuditor": "0x",
        "uFrom": "0x", "sealedMemo": "0x", "openingTo": no_opening(), "openingAuditor": no_opening()});
    debit(SINGLE, "transferSingleStatement", t, json!(B256::ZERO))
}

/// The answer of the lean route to `q` in `encoding`, as the token's argument.
async fn asked(app: &axum::Router, q: &Value, encoding: Encoding) -> Value {
    let body = match encoding {
        Encoding::Json => q.to_string().into_bytes(),
        Encoding::Abi => decoded(q).abi(),
    };
    let req = Request::post("/v1/pqz-verify")
        .header("content-type", encoding.content_type())
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))))
        .body(Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let b = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    argument(read_result(&b).unwrap().outcome)
}

fn rejected() -> Bytes {
    t::PqzVerdictRejected {}.abi_encode().into()
}

// ------------------------------------------------------------------ an msig verifier

/// A 2-of-3 `msig` of native keys, every slot accepted, and a service for each member.
struct Msig {
    ua: B256,
    keys: Vec<PrivateKeySigner>,
    members: Vec<Arc<Service>>,
}

impl Msig {
    async fn new(s: &Stage, tables: &str) -> Self {
        let mut keys: Vec<_> = (0..3).map(|_| PrivateKeySigner::random()).collect();
        keys.sort_by_key(|k| k.address());
        let id = |k: &PrivateKeySigner| k.address().into_word();
        let members: Vec<_> = keys
            .iter()
            .map(|k| json!({"kind": 1, "id": id(k), "weight": 1}))
            .collect();
        let registry = Face::new(s.registry, "UARegistry");
        let attrs = json!({"pqzKey": "0x", "pqzPopHash": B256::ZERO, "kemPkHash": B256::ZERO, "paymentKems": [],
            "kem": {"scheme": 0, "mlkemEk": "0x", "x25519": B256::ZERO}});
        let call = [
            json!({"threshold": 2, "members": members}),
            attrs,
            json!([]),
            json!("0x"),
        ];
        let ua = registry.word(&s.rpc, "registerMsig", &call).await;
        registry.send(&s.rpc, "registerMsig", &call).await;
        let mut services = vec![];
        for (i, k) in keys.iter().enumerate() {
            let accepts = scaas_ua::ua_portable::membership_digest(&ua.0, &id(k).0);
            let sig = hx(k.sign_hash_sync(&accepts.into()).unwrap().as_bytes());
            let slot = json!({"index": i, "members": [], "sig": sig});
            registry
                .send(&s.rpc, "acceptMembership", &[json!(ua), slot])
                .await;
            let msig = format!("[msig]\nua = \"{ua}\"\nindex = {i}\n{tables}");
            services.push(s.endpoint(Some(k), &[&s.rpc], "", &msig).await.1);
        }
        Self {
            ua,
            keys,
            members: services,
        }
    }

    async fn token(&self, s: &Stage) -> Face {
        s.token(4, |c| c.conf.pqzVerifierUA = self.ua).await
    }
}

/// The part of the member `svc` for `q`, and the verdict it is a part of.
async fn part(svc: &Service, q: &Value) -> (Value, Value) {
    let done = svc.run(&decoded(q), Encoding::Json).await.unwrap();
    let mut v: Value = serde_json::from_slice(&done.result.unwrap()).unwrap();
    assert!(v["part"].is_object(), "{v}");
    (v["pqzVerdict"].take(), v["part"].take())
}

/// The parts put together: the `msig`'s signature is its members' (CTR-UA-0009).
fn assembled(verdict: &Value, parts: &[&Value]) -> Value {
    json!({"pqzVerdict": verdict, "sig": {"keyData": "0x", "signature": "0x", "members": parts}})
}

/// One chain, the plan's cases one after the other, each printed as it holds.
#[tokio::test]
#[ignore]
async fn lean_routes_on_a_local_chain() {
    let s = Stage::new().await;
    let pair = holders(&s, 20_000).await;
    let [alice, bob] = &pair;
    let t = s.token(4, |_| {}).await;
    scoped(&s, &t, &pair, 20_010).await;
    let (cfg, svc) = s.endpoint(None, &[&s.rpc], "", "").await;
    let app = http::router(svc, &cfg);

    let mut entry = B256::ZERO;
    for (encoding, seed) in [(Encoding::Json, 101), (Encoding::Abi, 111)] {
        let op = payment(&s, alice, bob, seed).await;
        let (_, q) = s
            .request(s.svc.ua(), &t, &op, alice.ua, &Who::Falcon(alice))
            .await;
        let verdict = asked(&app, &q, encoding).await;
        entry = t.word(&s.rpc, SINGLE, &op.call(&q, &verdict)).await;
        let gas = s.land(&t, &op, &q, &verdict).await;
        eprintln!("ok transfer_through_pqz_verify_accepted_by_the_token ({encoding:?}): gas {gas}");
    }

    // the receiver discloses what it got: the token's own answer under the verdict, and none under another amount
    let args = |amount: &str| {
        vec![
            json!(entry),
            json!("0"),
            json!(amount),
            json!(1),
            json!("0"),
        ]
    };
    let op = Op {
        entry: "verifyTransferAmount",
        json: json!({"entry": "verifyTransferAmount", "args": {"entryRef": entry, "leg": "0", "amount": "1000", "kind": 1,
            "keyVersion": "0", "subjectRole": 2, "senderCounter": "0"}}),
        view: "disclosureStatement",
        view_args: args("1000"),
        args: args("1000"),
        field: "requestSig",
    };
    let (_, q) = s
        .request(s.svc.ua(), &t, &op, bob.ua, &Who::Falcon(bob))
        .await;
    let verdict = asked(&app, &q, Encoding::Json).await;
    let yes = t.word(&s.rpc, op.entry, &op.call(&q, &verdict)).await;
    assert_eq!(yes, B256::with_last_byte(1));
    let other = Op {
        args: args("1001"),
        ..op
    };
    let no = dry(&s.rpc, t.at, t.data(other.entry, &other.call(&q, &verdict))).await;
    assert_ne!(no, Ok(yes.to_vec()));
    eprintln!("ok disclosure_verdict_answers_verify_transfer_amount");

    // a signer that kept the keys of a payment (VS-0027) starts again: the next one between the same two is answered as by a signer
    // that checks their registration proofs, though none passes here, and lands
    let next = async |seed: u64| {
        let op = payment(&s, alice, bob, seed).await;
        let by = Who::Falcon(alice);
        let (_, q) = s.request(s.svc.ua(), &t, &op, alice.ua, &by).await;
        (op, q)
    };
    let (_, q) = next(151).await;
    let before = s.over("kept.sqlite", VALID).await.1;
    Stage::verdict_of(&before, &q).await;
    before.settled().await;
    drop(before);
    let (op, q) = next(161).await;
    let none = s.over("nothing-kept.sqlite", INVALID).await.1;
    let refused = none.run(&decoded(&q), Encoding::Json).await.unwrap();
    let refused: Value = serde_json::from_slice(&refused.result.unwrap()).unwrap();
    assert_eq!(refused["refusal"]["code"], "POP_INVALID", "{refused}");
    let again = s.over("kept.sqlite", INVALID).await.1;
    let verdict = Stage::verdict_of(&again, &q).await;
    // the words alone: an ML-DSA signature is another one each time, and the landing checks this one
    let first = s.verdict(&q).await;
    assert_eq!(verdict["pqzVerdict"], first["pqzVerdict"]);
    let gas = s.land(&t, &op, &q, &verdict).await;
    eprintln!("ok kept_keys_after_a_restart_same_verdict_lands: gas {gas}");

    // three nodes under a majority: one altered node is outvoted, two leave none
    let op = payment(&s, alice, bob, 121).await;
    let (_, q) = s
        .request(s.svc.ua(), &t, &op, alice.ua, &Who::Falcon(alice))
        .await;
    let ([(_b, b), (_c, c)], all) = {
        let copies = copies_of(&s.rpc).await;
        let all = [s.rpc.clone(), copies[0].1.clone(), copies[1].1.clone()];
        (copies, all)
    };
    let nodes = all.each_ref().map(|u| u.as_str());
    let scoped_key = IUARegistry::pqzScopedKeyAtCall {
        ua: bob.ua,
        scope: t.at,
        version: 0,
    };
    let ptr = view(&s.rpc, s.registry, scoped_key).await.ptr;
    let mut ts = u64::from_str_radix(head_ts(&s.rpc).await.trim_start_matches("0x"), 16).unwrap();
    // blocks of each node's own: a loaded state serves none before them
    ts += 1;
    mine_on(&all, ts).await;
    for (altered, code, want) in [
        (&c, "0x00deadbeef", None),
        (&b, "0x00cafe", Some("RPC_NO_MAJORITY")),
    ] {
        // started while two nodes agree: where none do, its own UA has no majority either and it does not start
        let (_, strict) = s
            .endpoint(None, &nodes, "rpc_policy = \"strict_majority\"", "")
            .await;
        raw(altered, "anvil_setCode", json!([ptr, code])).await;
        ts += 1;
        mine_on(&all, ts).await;
        let r = strict.run(&decoded(&q), Encoding::Json).await;
        assert_eq!(r.as_ref().err().map(|e| e.error), want);
        if let Ok(r) = r {
            let v: Value = serde_json::from_slice(&r.result.unwrap()).unwrap();
            assert!(v["pqzVerdict"].is_object(), "{v}");
        }
    }
    eprintln!("ok strict_majority_three_nodes");

    // an msig verifier: two of its members' parts
    let dir = s.dir.join("mailbox");
    let tables = format!("[mailbox.shared]\nadapter = \"dir\"\npath = {dir:?}\n");
    let msig = Msig::new(&s, &tables).await;
    let t = msig.token(&s).await;
    scoped(&s, &t, &pair, 20_020).await;
    let op = payment(&s, alice, bob, 131).await;
    let (_, q) = s
        .request(msig.ua, &t, &op, alice.ua, &Who::Falcon(alice))
        .await;
    let (verdict, first) = part(&msig.members[0], &q).await;
    let (same, second) = part(&msig.members[2], &q).await;
    assert_eq!(verdict, same);
    let call = |parts: &[&Value]| t.data(SINGLE, &op.call(&q, &assembled(&verdict, parts)));
    assert_eq!(
        dry(&s.rpc, t.at, call(&[&first])).await,
        Err(rejected()),
        "one part of two"
    );
    let by_hand = |purpose: B256| {
        let k = &msig.keys[2];
        let md = member_digest(msig.ua, purpose, s.digest(&verdict));
        let sig = k.sign_hash_sync(&member_auth_digest(
            &s.domain(),
            k.address().into_word(),
            md,
        ));
        json!({"index": 2, "members": [], "sig": hx(sig.unwrap().as_bytes())})
    };
    // the control: the same part made by hand under the verdict's purpose is taken
    assert!(dry(
        &s.rpc,
        t.at,
        call(&[&first, &by_hand(purpose_pqz_verdict())])
    )
    .await
    .is_ok());
    let other = dry(&s.rpc, t.at, call(&[&first, &by_hand(purpose_member())])).await;
    assert_eq!(other, Err(rejected()));
    eprintln!("ok part_under_another_purpose_refused");
    let gas = s
        .land(&t, &op, &q, &assembled(&verdict, &[&first, &second]))
        .await;
    eprintln!("ok member_parts_assembled_accepted_by_require_authorized: gas {gas}");

    // the same through a directory two members read; the third never comes
    let op = payment(&s, alice, bob, 141).await;
    let (_, q) = s
        .request(msig.ua, &t, &op, alice.ua, &Who::Falcon(alice))
        .await;
    let store = &*msig.members[0].stores()[0].at;
    let row = json!({"v": 1, "verifier": msig.ua, "expiresAt": q["expiresAt"], "request": q});
    put(store, SINGLE, row.to_string().as_bytes(), Encoding::Json)
        .await
        .unwrap();
    let id = decoded(&q).id;
    let (mut verdict, mut parts) = (Value::Null, vec![]);
    for i in [0, 1] {
        let m = &msig.members[i];
        m.pass(&m.stores()[0]).await.unwrap();
        m.publish().await.unwrap();
        let found = results(store, &msig.keys[i].address().into_word().0, &id.0, 9)
            .await
            .unwrap();
        let [r] = &found[..] else { panic!("{found:?}") };
        let PqzOutcome::Part { index, sig, .. } = &r.outcome else {
            panic!("{r:?}")
        };
        parts.push(json!({"index": index, "members": [], "sig": hx(sig)}));
        verdict = part(m, &q).await.0;
    }
    let gas = s
        .land(&t, &op, &q, &assembled(&verdict, &[&parts[0], &parts[1]]))
        .await;
    eprintln!("ok mailbox_on_a_dir_store_two_members: gas {gas}");

    generation_1_msig(&s, &msig, &verdict).await;
}

/// CTR-UA-0060: a registry of generation 2 has the members of an `msig` of generation 1 checked where the `msig` stands, in that
/// registry's domain, which is the one a member's `[msig]` table names.
async fn generation_1_msig(s: &Stage, msig: &Msig, verdict: &Value) {
    let (mut code, _) = linked("UARegistry.sol", "UARegistry", &BTreeMap::new());
    let first = Face::new(s.registry, "UARegistry");
    let number = |b: B256| U256::from_be_bytes(b.0).to_string();
    let budget = number(first.word(&s.rpc, "verifyBudget", &[]).await);
    let cap = number(first.word(&s.rpc, "txGasCap", &[]).await);
    let ctor = first.art["abi"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["type"] == "constructor")
        .unwrap();
    let args = json!({"chainUid_": s.uid, "predecessor_": s.registry, "hederaNative_": false, "verifyBudget_": budget,
        "txGasCap_": cap, "smartKeyAccountImpl_": Address::ZERO, "msig_": true, "kinds_": []});
    code.extend(
        encoded(
            &json!({"type": "tuple", "components": ctor["inputs"]}),
            &args,
        )
        .1,
    );
    let second = Face::new(deploy_code(&s.rpc, code).await, "UARegistry");
    let digest = s.digest(verdict);
    let md = member_digest(msig.ua, purpose_pqz_verdict(), digest);
    let signed = |domain: &alloy::sol_types::Eip712Domain| {
        let part = |i: usize| {
            let k = &msig.keys[i];
            let sig = k
                .sign_hash_sync(&member_auth_digest(domain, k.address().into_word(), md))
                .unwrap();
            json!({"index": i, "members": [], "sig": hx(sig.as_bytes())})
        };
        json!({"keyData": "0x", "signature": "0x", "members": [part(0), part(1)]})
    };
    let ask = async |sig: Value| {
        let args = [
            json!(msig.ua),
            json!(purpose_pqz_verdict()),
            json!(digest),
            sig,
        ];
        dry(&s.rpc, second.at, second.data("requireAuthorized", &args)).await
    };
    assert!(ask(signed(&s.domain())).await.is_ok());
    assert!(ask(signed(&registry_domain(2, CHAIN_ID, second.at, s.uid)))
        .await
        .is_err());
    eprintln!("ok native_member_of_a_generation_1_msig_through_generation_2");
}

// ------------------------------------------------------------------ a taxed payment by a third party

mod e {
    alloy::sol! {
        error MetaTxUnauthorizedRelayer(address allowed, address caller);
    }
}

/// `name`'s EIP-712 type text over `types`, the row's of `typed_ops.json`: its own fields, then the structs it names, by name.
fn type_text(types: &Value, name: &str) -> String {
    let mut named = BTreeSet::from([name.to_string()]);
    let mut open = vec![name.to_string()];
    while let Some(n) = open.pop() {
        let fields = types[&n].as_array().unwrap().iter();
        let structs = fields
            .map(|f| f["type"].as_str().unwrap())
            .filter(|t| !types[t].is_null());
        open.extend(
            structs
                .filter(|t| named.insert(t.to_string()))
                .map(str::to_string),
        );
    }
    named.remove(name);
    let one = |n: &str| {
        let fields = types[n].as_array().unwrap().iter();
        let fields = fields.map(|f| {
            format!(
                "{} {}",
                f["type"].as_str().unwrap(),
                f["name"].as_str().unwrap()
            )
        });
        format!("{n}({})", fields.collect::<Vec<_>>().join(","))
    };
    std::iter::once(name)
        .chain(named.iter().map(String::as_str))
        .map(one)
        .collect()
}

/// The EIP-712 struct hash of the JSON value `v` as `name`.
fn hash_struct(types: &Value, name: &str, v: &Value) -> B256 {
    let mut words = keccak256(type_text(types, name)).to_vec();
    for f in types[name].as_array().unwrap() {
        let (t, x) = (f["type"].as_str().unwrap(), &v[f["name"].as_str().unwrap()]);
        words.extend(match t {
            "bytes" => keccak256(alloy::hex::decode(x.as_str().unwrap()).unwrap()).to_vec(),
            t if !types[t].is_null() => hash_struct(types, t, x).to_vec(),
            _ => encoded(f, x).1,
        });
    }
    keccak256(words)
}

/// A taxed payment of `from` in class 2, its tax to `account`, no auditor and no fee leg, every ciphertext from `seed`.
async fn taxed_args(s: &Stage, [from, payee, account]: [B256; 3], seed: u64) -> Value {
    let mut a = json!({"p": "0", "validUntilBlock": s.until().await, "shieldIn": "0", "fromUA": from, "keyVersion": "0",
        "beneficiaryUA": B256::ZERO, "salt": hx([seed as u8; 16]), "ownTag": B256::repeat_byte(seed as u8),
        "vFrom": hx(lanes(seed, V)), "payee": payee, "taxAccount": account, "feePayee": B256::ZERO, "taxClass": 2,
        "taxRateLo": 0, "taxFloor": "5", "taxRateHi": 1_000_000, "taxCap": u64::MAX.to_string(), "minAmt": "10",
        "feeRateLo": 0, "feeFloor": "0", "payId": B256::repeat_byte(seed as u8), "kemVersionPayee": "0", "kemVersionTax": "0",
        "uPay": hx(lanes(seed + 1, PK)), "vNet": hx(lanes(seed + 2, V)), "vTax": hx(lanes(seed + 3, V))});
    for f in [
        "uFrom",
        "sealedMemo",
        "envelopePayee",
        "envelopeTax",
        "sealedRef",
        "vNetAuditor",
        "vTaxAuditor",
        "uFee",
        "vFee",
        "vFeeAuditor",
    ] {
        a[f] = json!("0x");
    }
    for f in [
        "openingPayee",
        "openingTax",
        "openingAuditor",
        "openingFeePayee",
        "openingFeeAuditor",
    ] {
        a[f] = no_opening();
    }
    a
}

/// VS-0080 `tax_row_lands`: a buyer leaves a taxed payment in the class it chose and its signed envelope in a mailbox; whoever holds
/// the row and the verdict lands it, and under `MODE_RESTRICT_RELAYER` the named relayer alone.
#[tokio::test]
#[ignore]
async fn tax_row_lands() {
    let s = Stage::new().await;
    let t = s.taxed().await;
    let pair = holders(&s, 30_000).await;
    let [alice, bob] = &pair;
    let [carol, _] = &holders(&s, 30_002).await;
    scoped(&s, &t, &pair, 30_010).await;
    scoped(&s, &t, std::slice::from_ref(carol), 30_012).await;
    s.tax_terms(&t, carol.ua).await;
    let dir = s.dir.join("mailbox");
    let tables = format!("[mailbox.shared]\nadapter = \"dir\"\npath = {dir:?}\n");
    let (_, svc) = s.endpoint(None, &[&s.rpc], "", &tables).await;
    let store = &*svc.stores()[0].at;
    let me = deployer().address();
    let stranger = Address::repeat_byte(0xb0);
    let typed = read_json(&format!("{}/../vectors/typed/typed_ops.json", sc()));

    // anyone's to land, then the deployer's alone
    for (seed, mode, relayer, lands) in [(200, 0, Address::ZERO, stranger), (220, 1, me, me)] {
        let a = taxed_args(&s, [alice.ua, bob.ua, carol.ua], seed).await;
        let nonce = U256::from_be_bytes(
            t.word(&s.rpc, "mtxNonce", &[json!(alice.ua), json!(0)])
                .await
                .0,
        )
        .to_string();
        let envelope = json!({"from": alice.ua, "batch": "0", "nonce": nonce, "validUntil": (now() + 3_600).to_string(),
            "mode": mode, "relayer": relayer, "fee": "0", "feeRecipient": Address::ZERO});
        let mut call = envelope.clone();
        call["data"] = json!("0x");
        let binding = t.word(&s.rpc, "envelopeBinding", &[call]).await;
        let op = debit(TAX, "taxStatement", a, json!(binding));
        let (_, q) = s
            .request(s.svc.ua(), &t, &op, alice.ua, &Who::Falcon(alice))
            .await;

        // the buyer's second signature: the envelope over the whole call
        let mut signed = envelope.clone();
        signed["args"] = op.args[0].clone();
        for (f, v) in [
            ("auditorUA", json!(B256::ZERO)),
            ("auditorKeyVersion", json!("0")),
            ("auditorCheck", json!(0)),
            ("proof", hx(PROOF)),
            ("accHint", json!("0x")),
        ] {
            signed[f] = v;
        }
        let row = &typed["ops"]["UAPqzPayWithTax"];
        let types = &row["types"];
        assert_eq!(
            json!(keccak256(type_text(types, "UAPqzPayWithTax"))),
            row["typehash"]
        );
        let domain = token_domain(U256::from(CHAIN_ID), t.at, s.uid).separator();
        let hash = hash_struct(types, "UAPqzPayWithTax", &signed);
        let digest = keccak256([&[0x19, 1], &domain[..], &hash[..]].concat());
        let auth = s
            .sign(
                &Who::Falcon(alice),
                keccak256(b"scaas.ua.purpose.metatx.v1"),
                digest,
            )
            .await;
        let row = json!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q,
            "signedForm": {"envelope": envelope, "auth": auth}});
        let row = row.to_string();
        put(store, TAX, row.as_bytes(), Encoding::Json)
            .await
            .unwrap();

        // the third party: the row's bytes and the signer's answer, nothing of the buyer's
        let row_id = keccak256(&row).0;
        let (row, _) = request_row(store, &row_id, |_| 1 << 20)
            .await
            .unwrap()
            .unwrap();
        let row: Value = serde_json::from_slice(&row).unwrap();
        svc.pass(&svc.stores()[0]).await.unwrap();
        svc.publish().await.unwrap();
        let q = &row["request"];
        let verdict = s.verdict(q).await;
        let form = &row["signedForm"];
        let op = debit(
            TAX,
            "taxStatement",
            q["op"]["args"].clone(),
            q["op"]["binding"].clone(),
        );
        let mut relayed = op.call(q, &verdict);
        relayed.insert(0, form["envelope"].clone());
        relayed.insert(8, form["auth"].clone());
        let data = t.data(TAX, &relayed);
        // without the signed form: the payment's own signature is bound to an envelope nobody holds
        assert!(
            dry_from(&s.rpc, stranger, t.at, t.data(TAX, &op.call(q, &verdict)))
                .await
                .is_err()
        );
        if mode == 1 {
            let refused = dry_from(&s.rpc, stranger, t.at, data.clone()).await;
            let want = e::MetaTxUnauthorizedRelayer {
                allowed: me,
                caller: stranger,
            };
            assert_eq!(refused, Err(want.abi_encode().into()));
        }
        let entry = dry_from(&s.rpc, lands, t.at, data.clone()).await.unwrap();
        let rc = send(&s.rpc, t.at, data).await;
        let record = t.ask(&s.rpc, "taxedEntry", &[hx(&entry[..32])]).await;
        // `(blob, TaxedBlobView)`: the class is the view's eighth word
        assert_eq!(
            U256::from_be_slice(&record[8 * 32..9 * 32]),
            U256::from(2),
            "the class the buyer signed"
        );
        eprintln!("ok tax_row_lands (mode {mode}): gas {}", rc.gas_used);
    }
}

/// SAU-0073 on the contracts: a payment that names a second auditor C lands by the service's verdict under `secondAuditorPsid()`, and C
/// discloses its copy under the same id; the token's own id is none there, and a payment without C has no role 4. UNAUDITED.
#[tokio::test]
#[ignore]
async fn a_second_auditor_on_a_local_chain() {
    let s = Stage::new().await;
    let pair = holders(&s, 40_000).await;
    let [alice, bob] = &pair;
    let [c, _] = &holders(&s, 40_002).await;
    let t = s.token(4, |_| {}).await;
    scoped(&s, &t, &pair, 40_010).await;
    scoped(&s, &t, std::slice::from_ref(c), 40_012).await;

    let pay = json!({"p": "0", "validUntilBlock": s.until().await, "shieldIn": "0", "fromUA": alice.ua, "keyVersion": "0",
        "beneficiaryUA": B256::ZERO, "decoyFee": "0", "salt": hx([61; 16]), "ownTag": B256::repeat_byte(61),
        "u": [hx(lanes(301, PK))], "legs": [{"ua": bob.ua, "v": hx(lanes(302, V)), "vAuditor": "0x"}],
        "vFrom": hx(lanes(303, V)), "sealedMemo": "0x"});
    let second = json!({"auditorUA": B256::ZERO, "auditorKeyVersion": "0", "auditorCheck": 0, "secondAuditorUA": c.ua,
        "secondAuditorKeyVersion": "0", "vSecondAuditor": [hx(lanes(304, V))], "uFrom": "0x", "openingTo": no_opening(),
        "openingAuditor": no_opening(), "openingSecondAuditor": no_opening(), "payId": B256::repeat_byte(62), "recordMode": 1});
    let entry = "mtxConfidentialTransferSecondAuditor";
    let op = Op {
        entry,
        json: json!({"entry": entry, "binding": B256::ZERO, "args": {"t": pay, "a": second}}),
        view: "transferSecondAuditorStatement",
        view_args: vec![pay.clone(), second.clone(), json!("0x"), json!(B256::ZERO)],
        args: vec![pay, second],
        field: "pqzAuth",
    };
    let by = Who::Falcon(alice);
    let (_, q) = s.request(s.svc.ua(), &t, &op, alice.ua, &by).await;
    let verdict = s.verdict(&q).await;
    let own = t.word(&s.rpc, "secondAuditorPsid", &[]).await;
    assert_eq!(verdict["pqzVerdict"]["proofSystemId"], json!(own));
    let token_id = t.word(&s.rpc, "proofSystemId", &[]).await;
    let other = s.under(&verdict, token_id);
    let no = dry(&s.rpc, t.at, t.data(entry, &op.call(&q, &other))).await;
    assert!(no.is_err(), "the token's own id at the entry of C");
    let paid = t.word(&s.rpc, entry, &op.call(&q, &verdict)).await;
    let gas = s.land(&t, &op, &q, &verdict).await;
    eprintln!("ok a_payment_with_c_lands: gas {gas}");

    let shown = |entry: &'static str, view, paid: B256, amount: &str| {
        let args = vec![json!(paid), json!("0"), json!(amount), json!(3), json!("0")];
        Op {
            entry,
            json: json!({"entry": entry, "args": {"entryRef": paid, "leg": "0", "amount": amount, "kind": 3,
                "keyVersion": "0", "subjectRole": 4, "senderCounter": "0"}}),
            view,
            view_args: args.clone(),
            args,
            field: "requestSig",
        }
    };
    let twin = "verifyTransferAmountSecondAuditor";
    let op = shown(twin, "disclosureSecondAuditorStatement", paid, "1000");
    let (_, q) = s.request(s.svc.ua(), &t, &op, c.ua, &Who::Falcon(c)).await;
    let verdict = s.verdict(&q).await;
    assert_eq!(verdict["pqzVerdict"]["proofSystemId"], json!(own));
    let yes = t.word(&s.rpc, twin, &op.call(&q, &verdict)).await;
    assert_eq!(yes, B256::with_last_byte(1));
    for (args, what) in [
        (op.call(&q, &s.under(&verdict, token_id)), "another id"),
        (
            shown(twin, op.view, paid, "1001").call(&q, &verdict),
            "another amount",
        ),
    ] {
        let no = dry(&s.rpc, t.at, t.data(twin, &args)).await;
        assert_ne!(no, Ok(yes.to_vec()), "{what}");
    }
    eprintln!("ok c_discloses_its_copy");

    // the receiver is not C; the built name does not read this entry
    let refused = async |q: &Value| s.svc.run(&decoded(q), Encoding::Json).await.err();
    let mut x = q.clone();
    x["subject"] = json!(bob.ua);
    let (purpose, digest) = decoded(&x).signed_digest(s.uid).unwrap();
    x["requestSig"] = s.sign(&Who::Falcon(bob), purpose, digest).await;
    let e = refused(&x).await.expect("the receiver in the role of C");
    assert_eq!(e.error, "SUBJECT_MISMATCH");
    let mut x = q.clone();
    x["op"]["entry"] = "verifyTransferAmount".into();
    (x["op"]["args"]["kind"], x["op"]["args"]["subjectRole"]) = (json!(1), json!(2));
    x["subject"] = json!(bob.ua);
    // under the built id, or its word 1 is refused before the entry is read
    let mut st = alloy::hex::decode(x["statement"].as_str().unwrap()).unwrap();
    st[32..64].copy_from_slice(token_id.as_slice());
    x["statement"] = json!(hx(&st));
    let (purpose, digest) = decoded(&x).signed_digest(s.uid).unwrap();
    x["requestSig"] = s.sign(&Who::Falcon(bob), purpose, digest).await;
    let e = refused(&x).await.expect("the built name on an entry of C");
    assert_eq!(e.error, "SUBJECT_MISMATCH");

    // a payment without C has nobody in role 4
    let op = payment(&s, alice, bob, 171).await;
    let (_, q) = s.request(s.svc.ua(), &t, &op, alice.ua, &by).await;
    let verdict = s.verdict(&q).await;
    let built = t.word(&s.rpc, SINGLE, &op.call(&q, &verdict)).await;
    s.land(&t, &op, &q, &verdict).await;
    let op = shown(twin, "disclosureSecondAuditorStatement", paid, "1000");
    let (_, mut x) = s.request(s.svc.ua(), &t, &op, c.ua, &Who::Falcon(c)).await;
    x["op"]["args"]["entryRef"] = json!(built);
    let (purpose, digest) = decoded(&x).signed_digest(s.uid).unwrap();
    x["requestSig"] = s.sign(&Who::Falcon(c), purpose, digest).await;
    let e = refused(&x).await.expect("role 4 on a built entry");
    assert_eq!(e.error, "SUBJECT_MISMATCH");
    eprintln!("ok role_4_is_the_entrys_c_alone");

    // the taxed payment of a regulated token, under its own id too
    let t = s.taxed().await;
    let [account, _] = &holders(&s, 40_004).await;
    let all = [
        (alice, 40_020),
        (bob, 40_021),
        (c, 40_022),
        (account, 40_023),
    ];
    for (h, seed) in all {
        scoped(&s, &t, std::slice::from_ref(h), seed).await;
    }
    s.tax_terms(&t, account.ua).await;
    let pay = taxed_args(&s, [alice.ua, bob.ua, account.ua], 320).await;
    let second = json!({"auditorUA": B256::ZERO, "auditorKeyVersion": "0", "auditorCheck": 0, "secondAuditorUA": c.ua,
        "secondAuditorKeyVersion": "0", "vNetSecondAuditor": hx(lanes(330, V)), "uTax": "0x", "openingSecondAuditor": no_opening()});
    let entry = "mtxConfidentialPayWithTaxSecondAuditor";
    let op = Op {
        entry,
        json: json!({"entry": entry, "binding": B256::ZERO, "args": {"t": pay, "a": second}}),
        view: "taxSecondAuditorStatement",
        view_args: vec![pay.clone(), second.clone(), json!(B256::ZERO)],
        args: vec![pay, second],
        field: "pqzAuth",
    };
    let (_, q) = s.request(s.svc.ua(), &t, &op, alice.ua, &by).await;
    let verdict = s.verdict(&q).await;
    let own = t.word(&s.rpc, "secondAuditorPsid", &[]).await;
    assert_eq!(verdict["pqzVerdict"]["proofSystemId"], json!(own));
    let gas = s.land(&t, &op, &q, &verdict).await;
    eprintln!("ok a_taxed_payment_with_c_lands: gas {gas}");
}
