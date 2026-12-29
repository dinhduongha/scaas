// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An operation of an `OFFCHAIN` token of each class, from clientkeys' wire row of its entry, over a statement and a proof that are bytes:
//! what its row asks, when, and what it is sent with. The verifier, its registry and the gateway are doubles. UNAUDITED.
use super::*;
use crate::confidential::{PqzAnonPayoutHandoff, PqzAnonRequestAuth};
use crate::op::row::pqz::{Class, Ends, Path, PoolRow};
use scaas_ua::facade::pqz_pool::{
    pqz_request_id, verify_request_typed_data, PqzPoolDomain, PqzPoolVerifyClass,
};

/// The signers' caps here: `(request_max_secs, valid_max_secs)`.
const CAPS: (u64, u64) = (600, 900);
const RELAYER: [u8; 20] = [0xab; 20];

/// One entry of each class but the plain debit ([`burn`]): its struct, the argument that holds it, and where its last block is.
const CLASSES: [(&str, &str, &str); 7] = [
    ("mtxPoolDepositHidden", "UAPqzPoolDepositHidden", "t"),
    ("mtxPoolDepositComplete", "PqzPoolNoteIn", "n"),
    ("mtxPoolWithdraw", "PqzPoolWithdraw", "w"),
    ("mtxPoolWithdrawStepB", "PqzPoolWithdrawStepB", "b"),
    ("mtxPoolLink", "PqzPoolLinkOpen", "l"),
    ("mtxPoolPayWithTax", "PqzPoolPayWithTax", "b"),
    ("mtxPoolRagequit", "PqzPoolRagequit", "r"),
];

/// clientkeys' request of `entry`, authenticated.
fn wire(entry: &str) -> Value {
    let f = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json"
    );
    let f: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
    let mut rows = f["verifyWire"].as_array().unwrap().iter();
    rows.find(|r| r["name"] == entry).unwrap()["request"].clone()
}

/// Every pool digest in `v`, a canonical one.
fn small(v: &mut Value) {
    match v {
        Value::Object(o) if o.contains_key("w0") => {
            o.values_mut().for_each(|w| *w = "1".into());
        }
        Value::Object(o) => o.values_mut().for_each(small),
        _ => {}
    }
}

/// The gateway takes every entry of the token's pool, for nothing.
fn announced(t: &T) {
    let pool = json!({"token": TOKEN, "design": "pqz", "relayers": [hex(&RELAYER)],
        "fee_min": {"fee": "0", "feeHidden": "0", "feeA": "0", "feeB": "0", "feeL": "0"}, "release_margin_blocks": 8,
        "fee0_entries": ["mtxPoolDepositComplete", "mtxPoolRagequit"]});
    t.chain.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = json!([pool]);
}

/// The operation of `entry`, its last block `until`: sent through the gateway, and its id. A class whose request its party signs waits for
/// that party's signature.
async fn sent(t: &T, entry: &str, until: u64) -> String {
    announced(t);
    for l in t.sdk.lean.lock().unwrap().values_mut() {
        let l = Arc::get_mut(l).unwrap();
        l.caps.insert(NATIVE, (7_856, CAPS.0, CAPS.1));
    }
    let (_, name, arg) = CLASSES.iter().find(|c| c.0 == entry).unwrap();
    let q = wire(entry);
    let mut op = q["op"].clone();
    let step_one = entry == "mtxPoolDepositHidden";
    if step_one {
        op["args"]["t"]["fromUA"] = ua().into();
    }
    op["args"][arg]["validUntilBlock"] = until.to_string().into();
    // the row's digests are counters, no element of the field
    small(&mut op["args"]);
    // of this chain and token, where the struct names them
    for (k, v) in [("chainUid", fake_chain::uid()), ("token", TOKEN.into())] {
        if let Some(x) = op["args"][arg].get_mut(k) {
            *x = v.into();
        }
    }
    let subject: W = match step_one {
        true => unhex(&ua()).unwrap().try_into().unwrap(),
        false => unhex(q["subject"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let mut verdict = stored(
        ("local", TOKEN),
        op.clone(),
        (&statement(), PROOF),
        &subject,
    );
    let mut extra = op["args"].clone();
    extra["proof"] = PROOF.into();
    extra["pqzVerdict"] = crate::confidential::no_verdict();
    match ["pqzAuth", "poolAuth"]
        .into_iter()
        .find(|k| q.get(k).is_some())
    {
        Some(k) => extra[k] = q[k].clone(),
        None => verdict["by"] = json!("handed"),
    }
    let of = &op["args"];
    let d = cancel(t, "token", TOKEN, "5", "0");
    let message = match entry {
        "mtxPoolDepositHidden" => {
            json!({"from": ua(), "args": of["t"], "commitment": of["commitment"], "delivery": of["delivery"],
            "proof": PROOF, "accHint": "0x", "batch": "7", "validUntil": d.message["validUntil"], "mode": 0,
            "relayer": ZERO, "fee": "0", "feeRecipient": ZERO})
        }
        "mtxPoolRagequit" => {
            json!({"op": of["r"], "proofHash": hex(&scaas_ua::keccak256(&unhex(PROOF).unwrap()))})
        }
        _ => of[arg].clone(),
    };
    if step_one {
        extra = json!({"pqzAuth": extra["pqzAuth"], "pqzVerdict": extra["pqzVerdict"], "pqz_fee": FEE.to_string()});
    }
    let d = Draft {
        name,
        kind: "pqz",
        message,
        extra,
        signer: match step_one {
            true => d.signer.clone(),
            false => KeyRef::Signed {
                signer: hex(&subject),
            },
        },
        ..d
    };
    let from = unhex(&ua()).unwrap();
    let lane = (
        d.contract,
        from.as_slice(),
        alloy::primitives::U256::from(7),
        None,
    );
    let lane = Some(lane).filter(|_| step_one);
    let r = Op::reads(&t.sdk, "local", "pqz", &d.signer, lane)
        .await
        .unwrap();
    let signed = Some((Value::Null, gas::NATIVE_EVM)).filter(|_| !step_one);
    let p = Op::build(&t.sdk, d, signed, r, Some(verdict)).unwrap();
    let gateways = t.sdk.chain("local").unwrap().gateways.clone().unwrap();
    let row = PoolRow {
        class: match entry {
            "mtxPoolDepositHidden" => Class::StepOne,
            "mtxPoolDepositComplete" => Class::StepTwo,
            "mtxPoolWithdraw" => Class::FirstSpend,
            "mtxPoolRagequit" => Class::Ragequit,
            _ => Class::Continuation,
        },
        group: "g".into(),
        path: Path::Gateway,
        relayer: Some(RELAYER),
        door: Some(gateways.endpoints()[0].source_id().to_owned()),
        ends: Ends::Shared,
        from: (0, 0),
        until: Some(until),
        n: 0,
        fee: 1 << 40,
        owes: (false, false),
        dead: false,
        variants: vec![],
    };
    assert!(p.t.pqz_pool.set(row).is_ok());
    let q = gateway_quote(t, &p).await;
    t.sdk.op().submit(p, q).await.unwrap()
}

/// The registry takes a `requestSig` over this digest, of this subject, alone; `None`: over none.
fn takes(t: &T, digest: Option<(W, W)>) {
    let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    let sel = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
    let bare = |w: &W| hex(w)[2..].to_owned();
    let tag = bare(&scaas_ua::pqz_verify_request_purpose_tag());
    let of = digest.map(|(who, d)| bare(&who) + &tag + &bare(&d));
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, q| {
        let data = q["params"][0]["input"].as_str().unwrap_or_default();
        let ours = q["method"] == "eth_call" && data.starts_with(&sel) && data.contains(&tag);
        let held = of
            .as_ref()
            .is_some_and(|w| data.get(10..).is_some_and(|d| d.starts_with(w)));
        (ours && !held).then(|| json!({"error": {"code": 3, "message": "execution reverted"}}))
    }));
}

const WITHDRAW: &str = "mtxPoolWithdraw";

async fn handoff(t: &T, op: &str) -> PqzAnonPayoutHandoff {
    let c = t.sdk.confidential();
    c.pqz_anon_payout_handoff(op.into()).await.unwrap()
}

/// The recipient's answer to `h` with these times, over `proof`, and the digest it signs.
fn answer(
    h: &PqzAnonPayoutHandoff,
    (expires, until): (u64, u64),
    proof: &str,
) -> (PqzAnonRequestAuth, (W, W)) {
    let args: Value = serde_json::from_str(&h.args).unwrap();
    let who = wire(&h.entry)["subject"].clone();
    let q = json!({"v": 1, "chainId": fake_chain::CHAIN_ID, "token": TOKEN, "verifier": h.verifier,
        "pqzVerifierEpoch": h.pqz_verifier_epoch, "op": {"entry": h.entry, "args": args}, "statement": h.statement,
        "proof": proof, "verdictValidUntil": until.to_string(), "expiresAt": expires.to_string(), "subject": who});
    let domain = PqzPoolDomain {
        contract: addr20(TOKEN).unwrap(),
        chain_id: fake_chain::CHAIN_ID,
        chain_uid: unhex(&fake_chain::uid()).unwrap().try_into().unwrap(),
    };
    let id = pqz_request_id(&q).unwrap();
    let class = match h.entry == "mtxPoolDepositComplete" {
        true => PqzPoolVerifyClass::NoteIn,
        false => PqzPoolVerifyClass::NoteOut,
    };
    let td = verify_request_typed_data(&domain, class, &id, &q);
    let sig = json!({"keyData": "0x01", "signature": hex(&[0x77; 65]), "members": []});
    let a = PqzAnonRequestAuth {
        verifier: h.verifier.clone(),
        pqz_verifier_epoch: h.pqz_verifier_epoch,
        verdict_valid_until: until,
        expires_at: expires,
        request_sig: sig.to_string(),
        origin: h.origin.clone(),
    };
    let who: W = unhex(who.as_str().unwrap()).unwrap().try_into().unwrap();
    (a, (who, td.unwrap().digest().unwrap()))
}

async fn attach(t: &T, op: &str, a: &PqzAnonRequestAuth) -> &'static str {
    let c = t.sdk.confidential();
    code(c.pqz_anon_payout_attach(op.into(), a.clone()).await)
}

fn head(t: &T) -> (u64, u64) {
    let c = t.chain.lock().unwrap();
    (c.head, c.timestamp)
}

/// The whole minute `m` minutes after the head's.
fn minute(t: &T, m: u64) -> u64 {
    (head(t).1 / 60 + m) * 60
}

async fn waits(t: &T, op: &str) {
    assert_eq!(t.sdk.op().state(op.into()).await.unwrap(), COMMITTED);
    let why = t.sdk.op().refusal(op.into()).await.unwrap();
    assert_eq!(why.as_deref(), Some("RequestAuthDue"));
    assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing sent");
}

/// The operation waits by name, and what it hands over is its own; signed by its recipient over this statement and proof it lands.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_waits_for_its_recipient() {
    let (t, shelf) = offchain().await;
    let puts = || shelf.put.lock().unwrap().clone();
    shelf.answers.store(true, SeqCst);
    let op = sent(&t, WITHDRAW, 1_000_000).await;
    waits(&t, &op).await;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    waits(&t, &op).await;
    let h = handoff(&t, &op).await;
    assert_eq!(
        (h.entry.as_str(), h.proof.as_str()),
        ("mtxPoolWithdraw", PROOF)
    );
    assert_eq!(h.statement, hex(&statement()));
    assert_eq!(
        (h.valid_until_block, h.verdict_valid_until),
        (1_000_000, None)
    );
    assert_eq!(
        (h.verifier.as_str(), h.pqz_verifier_epoch),
        (hex(&NATIVE).as_str(), 7)
    );
    let s = &h.signers[0];
    assert_eq!((h.signers.len(), s.ua.as_str()), (1, hex(&NATIVE).as_str()));
    assert_eq!((s.request_max_secs, s.valid_max_secs), CAPS);

    let times = (minute(&t, 5), minute(&t, 10));
    // the same request over another proof is another one, whose signature is not this one's
    let (a, other) = answer(&h, times, "0xb8");
    takes(&t, Some(other));
    assert_eq!(attach(&t, &op, &a).await, "RequestAuthRefused");
    waits(&t, &op).await;
    assert!(puts().is_empty(), "nothing asked");

    let (a, digest) = answer(&h, times, PROOF);
    takes(&t, Some(digest));
    assert_eq!(attach(&t, &op, &a).await, "Ok");
    let put = puts();
    assert_eq!(put.len(), 1);
    let (row, state) = &put[0];
    let sig: Value = serde_json::from_str(&a.request_sig).unwrap();
    assert_eq!(row["request"]["requestSig"], sig);
    assert!(
        row.get("signedForm").is_none_or(Value::is_null),
        "no signed form"
    );
    let life = &state["ops"][0]["verdict"]["asked"]["lives"][0];
    assert_eq!(
        life["request"]["requestSig"], sig,
        "on the row before it leaves"
    );
    let body: Value = serde_json::from_str(&bodies(&t, 1).await[0]).unwrap();
    assert_eq!(body["op"]["args"]["proof"], PROOF);
    let v = &body["op"]["args"]["pqzVerdict"]["pqzVerdict"];
    assert_eq!(v["validUntil"], times.1.to_string());
}

/// The sender's own checks at its own head, each alone; after every one of them the untouched signature is still taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_signature_is_checked_by_the_sender() {
    type Edit = fn(&mut PqzAnonRequestAuth);
    let (t, shelf) = offchain().await;
    shelf.answers.store(true, SeqCst);
    let last = head(&t).0 + 3;
    let op = sent(&t, WITHDRAW, last).await;
    let h = handoff(&t, &op).await;
    let good = (minute(&t, 5), minute(&t, 10));
    let caps = (minute(&t, 10), minute(&t, 16));
    for (what, times) in [
        ("expired", (minute(&t, 0), good.1)),
        ("no whole minute", (good.0 + 1, good.1)),
        ("a verdict of no whole minute", (good.0, good.1 + 1)),
        ("beyond the request's cap", (minute(&t, 11), minute(&t, 12))),
        ("beyond the verdict's cap", caps),
        ("a verdict before the request ends", (good.0, good.0 - 60)),
        (
            "a verdict too far from the request",
            (minute(&t, 2), minute(&t, 14)),
        ),
        ("no margin left", (minute(&t, 1), minute(&t, 1))),
    ] {
        let (a, digest) = answer(&h, times, PROOF);
        takes(&t, Some(digest));
        assert_eq!(attach(&t, &op, &a).await, "RequestAuthRefused", "{what}");
    }
    let (a, digest) = answer(&h, good, PROOF);
    takes(&t, Some(digest));
    let edits: [(&str, Edit); 4] = [
        ("another epoch", |a| a.pqz_verifier_epoch = 6),
        ("another verifier", |a| a.verifier = hex(&[0x34; 32])),
        ("no signature", |a| a.request_sig = "{}".into()),
        ("no JSON", |a| a.request_sig = "0x".into()),
    ];
    for (what, edit) in edits {
        let mut a = a.clone();
        edit(&mut a);
        assert_eq!(attach(&t, &op, &a).await, "RequestAuthRefused", "{what}");
    }
    takes(&t, None);
    let r = attach(&t, &op, &a).await;
    assert_eq!(r, "RequestAuthRefused", "not the recipient's");
    takes(&t, Some(digest));
    t.chain.lock().unwrap().head += 3;
    let r = attach(&t, &op, &a).await;
    assert_eq!(r, "RequestAuthRefused", "its last block is not ahead");
    t.chain.lock().unwrap().head -= 1;
    assert!(shelf.put.lock().unwrap().is_empty(), "nothing asked");
    waits(&t, &op).await;
    assert_eq!(attach(&t, &op, &a).await, "Ok");
    bodies(&t, 1).await;
    assert_eq!(
        attach(&t, &op, &a).await,
        "Argument",
        "a row that waits no more"
    );
}

/// A request that expired without a verdict, and a signature that came back late: the first ends the wait for nobody, the second is
/// asked of nobody; the next handoff's lands the same proof, and the verdict asked for keeps its time.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_signature_asks_nothing_and_the_next_one_lands() {
    let (t, shelf) = offchain().await;
    let op = sent(&t, WITHDRAW, 1_000_000).await;
    let h = handoff(&t, &op).await;
    let (a, digest) = answer(&h, (minute(&t, 5), minute(&t, 15)), PROOF);
    takes(&t, Some(digest));
    assert_eq!(attach(&t, &op, &a).await, "Ok");
    let puts = || shelf.put.lock().unwrap().clone();
    assert_eq!(puts().len(), 1);
    later(&t, 301, 0);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    waits(&t, &op).await;
    assert_eq!(attach(&t, &op, &a).await, "RequestAuthRefused");
    assert_eq!(puts().len(), 1, "late: nothing asked");
    let h = handoff(&t, &op).await;
    assert_eq!(h.verdict_valid_until, Some(a.verdict_valid_until));
    let times = (minute(&t, 2), a.verdict_valid_until);
    let (b, digest) = answer(&h, times, PROOF);
    takes(&t, Some(digest));
    assert_eq!(attach(&t, &op, &b).await, "Ok");
    shelf.answers.store(true, SeqCst);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    bodies(&t, 1).await;
    let put = puts();
    let of = |i: usize| &put[i].0["request"];
    assert_eq!(put.len(), 2);
    for k in ["statement", "proof", "op", "subject", "verdictValidUntil"] {
        assert_eq!(of(0)[k], of(1)[k], "{k}");
    }
    assert_ne!(id_of(of(0)), id_of(of(1)));
}
