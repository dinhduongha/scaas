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

/// The operation of `entry` ([`built`]) sent through the gateway, and its id. A class whose request its party signs waits for that party's
/// signature.
async fn sent(t: &T, entry: &str, until: u64) -> String {
    let p = built(t, entry, until).await;
    let q = gateway_quote(t, &p).await;
    let op = t.sdk.op().submit(p, q).await;
    op.unwrap_or_else(|e| panic!("{entry}: {e:?}"))
}

/// The prepared operation of `entry`, its last block `until`.
async fn built(t: &T, entry: &str, until: u64) -> Arc<Prepared> {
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
    recorded(t, &op, Some(&subject));
    let mut verdict = stored(
        ("local", TOKEN),
        op.clone(),
        (&statement(), PROOF),
        &subject,
    )
    .unwrap();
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
    let lane = step_one.then_some(lane);
    let r = Op::reads(&t.sdk, "local", "pqz", &d.signer, lane)
        .await
        .unwrap();
    // step 1's envelope is signed by its checked call alone, no generic route: here as one signed elsewhere
    let by = match step_one {
        true => q["pqzAuth"].clone(),
        false => Value::Null,
    };
    let signed = Some((by, gas::NATIVE_EVM));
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
    p
}

/// The record of the first spend before `op` names `to`; `None`: there is no record. Of another entry nothing.
fn recorded(t: &T, op: &Value, to: Option<&W>) {
    use crate::confidential::pqz_pool::{pages::step_a_slot, withdraw};
    use crate::confidential::words::add;
    let Some(of) = ["b", "l"].iter().find_map(|k| op["args"].get(*k)) else {
        return;
    };
    let nf = withdraw::field(of, "nullifier").unwrap();
    let slot = add(&step_a_slot(&withdraw::nullifier_key(&nf)), 2);
    let at = (TOKEN.to_ascii_lowercase(), hex(&slot));
    let to = hex(to.unwrap_or(&[0; 32]));
    t.chain.lock().unwrap().storage.insert(at, to);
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
    let why = t.sdk.op().refusal(op.clone()).await.unwrap();
    assert_eq!(why.as_deref(), Some("RequestAuthDue"));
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
    // the first minute after the request's end is the first one a new verdict may end at (PQP-0105)
    let good = (minute(&t, 5), minute(&t, 6));
    let caps = (minute(&t, 10), minute(&t, 16));
    for (what, times) in [
        ("expired", (minute(&t, 0), good.1)),
        ("no whole minute", (good.0 + 1, good.1)),
        ("a verdict of no whole minute", (good.0, good.1 + 1)),
        ("beyond the request's cap", (minute(&t, 11), minute(&t, 12))),
        ("beyond the verdict's cap", caps),
        ("a verdict before the request ends", (good.0, good.0 - 60)),
        ("a new verdict that ends with its request", (good.0, good.0)),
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

/// The recipient's signature is on the row before anything is asked with it: where the node falls silent right after the check, nothing is
/// asked, and the next resume asks with that signature, the recipient not again.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_signature_is_on_the_row_before_it_is_used() {
    let (t, shelf) = offchain().await;
    let op = sent(&t, WITHDRAW, 1_000_000).await;
    let h = handoff(&t, &op).await;
    let (a, digest) = answer(&h, (minute(&t, 5), minute(&t, 10)), PROOF);
    takes(&t, Some(digest));
    let checks = t.chain.lock().unwrap().on_rpc.take().unwrap();
    let checked = AtomicBool::new(false);
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |m, q| {
        // the check's own read confirms its block by the number; the next one asks for the head
        if checked.load(SeqCst) && q["method"] == "eth_blockNumber" {
            return Some(json!({"error": {"code": -32000, "message": "busy"}}));
        }
        let tag = hex(&scaas_ua::pqz_verify_request_purpose_tag());
        let data = q["params"][0]["input"].as_str().unwrap_or_default();
        checked.fetch_or(data.contains(&tag[2..]), SeqCst);
        checks(m, q)
    }));
    assert_eq!(attach(&t, &op, &a).await, "Ok");
    assert!(shelf.put.lock().unwrap().is_empty(), "nothing asked");
    t.chain.lock().unwrap().on_rpc = None;
    shelf.answers.store(true, SeqCst);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    let sig: Value = serde_json::from_str(&a.request_sig).unwrap();
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].0["request"]["requestSig"], sig);
}

/// Caps that leave no minute after the request's end: a new verdict may end with it (R1-20), which the test above refuses under wider ones.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_verdict_ends_with_its_request_under_tight_caps_alone() {
    let (t, shelf) = offchain().await;
    let op = sent(&t, WITHDRAW, 1_000_000).await;
    for l in t.sdk.lean.lock().unwrap().values_mut() {
        let l = Arc::get_mut(l).unwrap();
        l.caps.insert(NATIVE, (7_856, 600, 300));
    }
    let h = handoff(&t, &op).await;
    let (a, digest) = answer(&h, (minute(&t, 5), minute(&t, 5)), PROOF);
    takes(&t, Some(digest));
    assert_eq!(attach(&t, &op, &a).await, "Ok");
    assert_eq!(shelf.put.lock().unwrap().len(), 1, "asked");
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

/// PQP-0104, PQP-0143 point 4: a handed payout whose attached verdict lapsed before it landed, sent with it or not, waits for its recipient's
/// next signature and goes out with the next verdict. While the verdict holds nobody is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_verdict_of_a_handed_payout_is_asked_again() {
    for state in ["signed", "sent"] {
        let (t, shelf) = offchain().await;
        shelf.answers.store(true, SeqCst);
        let op = sent(&t, WITHDRAW, 1_000_000).await;
        let signed = async |n: usize| {
            let h = handoff(&t, &op).await;
            let (a, digest) = answer(&h, (minute(&t, 5), minute(&t, 10)), PROOF);
            takes(&t, Some(digest));
            assert_eq!(attach(&t, &op, &a).await, "Ok", "{state}");
            assert_eq!(shelf.put.lock().unwrap().len(), n, "{state}");
            let body = bodies(&t, n).await.remove(n - 1);
            let body: Value = serde_json::from_str(&body).unwrap();
            let v = &body["op"]["args"]["pqzVerdict"]["pqzVerdict"]["validUntil"];
            assert_eq!(v, &json!(a.verdict_valid_until.to_string()), "{state}");
        };
        signed(1).await;
        let c = t.sdk.confidential();
        let held = c.pqz_anon_payout_handoff(op.clone()).await;
        assert_eq!(code(held), "Argument", "{state}: its verdict holds");
        let read = state::row(&t.sdk, &op).await.unwrap();
        let mut row = read.clone();
        row.state = state.into();
        state::put_held(&t.sdk, &row, &read).await.unwrap();
        later(&t, 900, 0);
        signed(2).await;
    }
}

/// PQP-0100: over a statement known to have moved, no signature is asked and none is taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_moved_statement_is_signed_by_nobody() {
    let (t, shelf) = offchain().await;
    let op = sent(&t, WITHDRAW, 1_000_000).await;
    let h = handoff(&t, &op).await;
    let (a, digest) = answer(&h, (minute(&t, 5), minute(&t, 10)), PROOF);
    takes(&t, Some(digest));
    let read = state::row(&t.sdk, &op).await.unwrap();
    let mut row = read.clone();
    row.verdict.as_mut().unwrap()["asked"] = json!({"lives": [], "ended": [], "abi": [], "shorter": 0, "renew": false,
        "moved": "StatementMoved"});
    state::put_held(&t.sdk, &row, &read).await.unwrap();
    let c = t.sdk.confidential();
    let h = c.pqz_anon_payout_handoff(op.clone()).await;
    assert_eq!(code(h), "PreparedStale");
    assert_eq!(attach(&t, &op, &a).await, "PreparedStale");
    assert!(shelf.put.lock().unwrap().is_empty());
}

/// PQP-0100: a continuation is asked, and its recipient's signature with it, only once a final block has the first spend's record with that
/// recipient. The control is every other test of these entries, whose record is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_continuation_waits_for_the_record_before_it() {
    for (entry, ..) in &CLASSES[3..6] {
        let (t, shelf) = offchain().await;
        let p = built(&t, entry, 1_000_000).await;
        let of = json!({"args": wire(entry)["op"]["args"]});
        let mut of = of;
        small(&mut of);
        let party: W = unhex(wire(entry)["subject"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        recorded(&t, &of, None);
        let q = gateway_quote(&t, &p).await;
        let op = t.sdk.op().submit(p, q).await.unwrap();
        let c = t.sdk.confidential();
        for (to, why) in [
            (None, "this step waits for the first spend to be final"),
            (
                Some([9; 32]),
                "the first spend's record names another recipient",
            ),
        ] {
            recorded(&t, &of, to.as_ref());
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
            let said = t.sdk.op().refusal(op.clone()).await.unwrap().unwrap();
            assert!(said.starts_with(why), "{entry}: {said}");
            let h = c.pqz_anon_payout_handoff(op.clone()).await;
            assert_eq!(code(h), "RecipientUnverified", "{entry}");
        }
        assert!(shelf.put.lock().unwrap().is_empty(), "{entry}");
        recorded(&t, &of, Some(&party));
        shelf.answers.store(true, SeqCst);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        assert!(signs_on(&t, &t.sdk, &op).await, "{entry}");
        assert_eq!(shelf.put.lock().unwrap().len(), 1, "{entry}");
        bodies(&t, 1).await;
    }
}

/// PQP-0100: an endpoint that does not find the statement of a continuation is asked again over the same proof once the token's own view, read at
/// a newer final block, still says it.
#[tokio::test(flavor = "multi_thread")]
async fn a_continuations_statement_is_read_again() {
    use alloy::sol_types::SolValue;
    // `poolStepBStatement`, `poolLinkStatement`, `poolPayWithTaxStatement`, from the contract's ABI
    for (entry, view) in [
        ("mtxPoolWithdrawStepB", "0xdcedb503"),
        ("mtxPoolLink", "0xf16718b0"),
        ("mtxPoolPayWithTax", "0x7267a860"),
    ] {
        let (t, _, d) = Direct::world(false).await;
        let s = alloy::primitives::Bytes::from(statement()).abi_encode();
        let answer = (TOKEN.to_ascii_lowercase(), view.into(), hex(&s));
        t.chain.lock().unwrap().answers.push(answer);
        let op = sent(&t, entry, 1_000_000).await;
        assert!(signs_on(&t, &t.sdk, &op).await, "{entry}");
        assert_eq!(d.posts(), 1, "{entry}");
        *d.no.lock().unwrap() = None;
        later(&t, 120, 1);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0, "{entry}");
        let why = t.sdk.op().refusal(op.clone()).await.unwrap();
        assert!(signs_on(&t, &t.sdk, &op).await, "{entry}: {why:?}");
        let seen = d.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{entry}: one new request");
        assert_eq!(seen[1]["proof"], seen[0]["proof"], "{entry}");
        bodies(&t, 1).await;
    }
}

// ---------------------------------------------------------------- OPL-0003's Change: the two thresholds; what a restart asks

/// Every class that a request goes out for.
const ALL: [&str; 8] = [
    "mtxUnshield",
    CLASSES[0].0,
    CLASSES[1].0,
    CLASSES[2].0,
    CLASSES[3].0,
    CLASSES[4].0,
    CLASSES[5].0,
    CLASSES[6].0,
];

/// [`sent`] of any class, the plain debit among them; a party's signature over the next request handed over where the class waits for one.
async fn asked(t: &T, entry: &str, until: u64) -> String {
    if entry != "mtxUnshield" {
        let op = sent(t, entry, until).await;
        signs_on(t, &t.sdk, &op).await;
        return op;
    }
    let p = burn_until(t, 7, true, until).await.unwrap();
    let q = gateway_quote(t, &p).await;
    t.sdk.op().submit(p, q).await.unwrap()
}

/// Whether the row of `op` waited for its party's signature, given now on `sdk`: over the same times for one head's minute.
async fn signs_on(t: &T, sdk: &Arc<Sdk>, op: &str) -> bool {
    if sdk.op().refusal(op.into()).await.unwrap().as_deref() != Some("RequestAuthDue") {
        return false;
    }
    let c = sdk.confidential();
    let h = c.pqz_anon_payout_handoff(op.into()).await.unwrap();
    let (a, digest) = answer(&h, (minute(t, 5), minute(t, 10)), PROOF);
    takes(t, Some(digest));
    c.pqz_anon_payout_attach(op.into(), a).await.unwrap();
    true
}

/// (1) and (2)(a), for every class: a block before the last one its request goes out, at the last one nothing does, a verdict that
/// waits for it included, and nobody is asked for a signature; the row is in flight.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_leaves_from_the_last_block_on() {
    for entry in ALL {
        let (t, shelf) = offchain().await;
        let puts = || shelf.put.lock().unwrap().len();
        let last = head(&t).0 + 2;
        let op = asked(&t, entry, last).await;
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(row.last_block().unwrap(), Some(last), "{entry}");
        assert_eq!(puts(), 1, "{entry}");
        // the last block but one, a new request due
        later(&t, 601, 1);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        signs_on(&t, &t.sdk, &op).await;
        assert_eq!(puts(), 2, "{entry}: still asked");
        // the last block
        t.chain.lock().unwrap().head += 1;
        shelf.answers.store(true, SeqCst);
        for secs in [0, 601] {
            later(&t, secs, 0);
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0, "{entry}");
            assert_eq!(puts(), 2, "{entry}: asked at its last block");
            let c = t.sdk.confidential();
            let h = code(c.pqz_anon_payout_handoff(op.clone()).await);
            assert_eq!(h, "PreparedStale", "{entry}");
            let q = json!(state::row(&t.sdk, &op).await.unwrap().verdict.unwrap()["quote"]);
            let q = serde_json::from_value(q).unwrap();
            assert_eq!(
                code(t.sdk.op().resend(op.clone(), q).await),
                "PreparedStale"
            );
        }
        assert!(t.chain.lock().unwrap().bodies.is_empty(), "{entry}: sent");
        assert_eq!(t.sdk.op().state(op).await.unwrap(), COMMITTED, "{entry}");
    }
    // a class this build does not know is a fault, never one without a last block
    let m = json!({"validUntilBlock": "7"});
    assert_eq!(code(state::last_block("pqz", "mtxNew", &m)), "Internal");
    assert_eq!(
        code(state::last_block("pqz", "mtxUnshield", &m)),
        "Internal"
    );
    assert_eq!(
        state::last_block("token", "mtxTransfer", &json!({})).unwrap(),
        None
    );
}

/// (2)(b): between the head at the last block and a final block past it the row is in flight and holds its lane; what was sent before
/// lands there; then it ends, long before its envelope's time, and the lane is free.
#[tokio::test(flavor = "multi_thread")]
async fn a_debit_ends_by_a_final_block_past_its_last_one() {
    for lands in [false, true] {
        let (t, shelf) = offchain().await;
        let (at, _) = head(&t);
        let last = at + 3;
        shelf.answers.store(true, SeqCst);
        let op = asked(&t, "mtxUnshield", last).await;
        bodies(&t, 1).await;
        let now = async || t.sdk.op().state(op.clone()).await.unwrap();
        let blocks = |head: u64, last: u64| {
            let mut c = t.chain.lock().unwrap();
            (c.head, c.finalized) = (head, last);
        };
        // (what landed is seen once its own block is final)
        let still = [(last, at), (last + 5, at), (last + 5, last)];
        for (head, of) in still.into_iter().take(3 - usize::from(lands)) {
            blocks(head, of);
            assert!(
                matches!(now().await, OpState::InFlight { .. }),
                "{head} {of}"
            );
            let other = burn_until(&t, 7, true, last + 100).await;
            assert_eq!(code(other), "LaneCommitted");
        }
        if lands {
            let digest = state::row(&t.sdk, &op).await.unwrap().digest;
            let log = executed_log(TOKEN, &digest, last, false);
            t.chain.lock().unwrap().logs.push(log);
        }
        blocks(last + 5, last + u64::from(!lands));
        match lands {
            true => {
                assert!(matches!(now().await, OpState::Landed { block, .. } if block == last))
            }
            false => {
                assert!(matches!(now().await, OpState::Expired { .. }));
                assert!(
                    burn_until(&t, 7, true, last + 100).await.is_ok(),
                    "the lane is free"
                );
            }
        }
    }
}

/// The verifier's endpoint of [`Direct`] on another device of the same rows.
fn also(t: &T, sdk: &Sdk) {
    let of = t.sdk.lean.lock().unwrap().get("local").cloned().unwrap();
    sdk.lean.lock().unwrap().insert("local".into(), of);
}

/// A kill between each two writes of the row, for every class: the next start resumes the one request, and every send is of the one
/// operation, which lands once.
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_between_two_writes_asks_and_lands_once() {
    for entry in ALL {
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = None;
        let (_, from) = head(&t);
        t.store.puts.lock().unwrap().clear();
        let op = asked(&t, entry, 1_000_000).await;
        let first = bodies(&t, 1).await[0].clone();
        // its last write too, or it comes over the first restart's
        state::when(&t.sdk, &op, |r| r.state == "sent").await;
        let kept = t.store.puts.lock().unwrap().clone();
        assert!(kept.len() >= 4, "{entry}: {}", kept.len());
        let bare = |b: &str| {
            let mut b: Value = serde_json::from_str(b).unwrap();
            let of = b["op"]["args"].as_object_mut().unwrap();
            assert!(of
                .remove("pqz_verdict")
                .or(of.remove("pqzVerdict"))
                .is_some());
            b
        };
        for (i, state) in kept.into_iter().enumerate() {
            t.chain.lock().unwrap().timestamp = from;
            // the first write holds no request: at that kill none had left, and the next start makes its own
            let first_write = i == 0;
            let had = d.seen.lock().unwrap().clone();
            if first_write {
                d.seen.lock().unwrap().clear();
            }
            let now = t.store.get("sdk.state".into(), String::new()).await;
            let rev = now.unwrap().map(|x| x.rev);
            let put = t
                .store
                .put_if("sdk.state".into(), rev, state, Default::default());
            put.await.unwrap();
            let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
            also(&t, &again);
            // a minute on a new request would have other times
            t.chain.lock().unwrap().timestamp = from + 60 * u64::from(!first_write);
            again.op().resume().await.unwrap();
            // one that waits for its party gets the signature that was handed over
            if again.op().refusal(op.clone()).await.unwrap().as_deref() == Some("RequestAuthDue") {
                t.chain.lock().unwrap().timestamp = from;
                signs_on(&t, &again, &op).await;
            }
            for _ in 0..100 {
                if state::row(&again, &op).await.unwrap().state == "sent" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let row = state::row(&again, &op).await.unwrap();
            assert_eq!(row.state, "sent", "{entry}, write {i}: {:?}", row.refusal);
            let ids: std::collections::BTreeSet<W> =
                d.seen.lock().unwrap().iter().map(id_of).collect();
            assert_eq!(ids.len(), 1, "{entry}, write {i}: one request");
            let all = std::mem::take(&mut t.chain.lock().unwrap().bodies);
            let same = |b: &String| match first_write {
                true => bare(b) == bare(&first),
                false => *b == first,
            };
            assert!(all.iter().all(same), "{entry}, write {i}: one operation");
            *d.seen.lock().unwrap() = had;
        }
    }
}

/// The row keeps no request's id, which its bytes alone make (VS-0002).
#[tokio::test(flavor = "multi_thread")]
async fn a_row_keeps_no_request_id() {
    let (t, shelf) = offchain().await;
    let op = asked(&t, "mtxUnshield", 1_000_000).await;
    let row = state::row(&t.sdk, &op).await.unwrap();
    let life = &row.verdict.unwrap()["asked"]["lives"][0];
    assert!(
        life["request"].is_object() && life.get("id").is_none(),
        "{life}"
    );
    shelf.answers.store(true, SeqCst);
    assert_eq!(
        t.sdk.op().resume().await.unwrap(),
        1,
        "read by the id made again"
    );
}

/// An endpoint that took the request and is silent, then the store, then the endpoint's late answer: one verdict is used, one operation
/// sent, nothing asked or sent after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_and_a_stores_land_once() {
    for entry in ["mtxUnshield", WITHDRAW] {
        let (t, shelf, d) = Direct::world(true).await;
        *d.no.lock().unwrap() = Some("PENDING");
        let op = asked(&t, entry, 1_000_000).await;
        let puts = || shelf.put.lock().unwrap().len();
        assert_eq!((d.posts(), puts()), (1, 0), "{entry}");
        later(&t, 61, 0);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        assert_eq!(
            (d.posts(), puts()),
            (1, 1),
            "{entry}: the store after its minute"
        );
        *d.no.lock().unwrap() = None;
        shelf.answers.store(true, SeqCst);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
        bodies(&t, 1).await;
        for _ in 0..2 {
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0, "{entry}");
        }
        assert_eq!((d.posts(), puts()), (1, 1), "{entry}: nothing asked again");
        assert_eq!(t.chain.lock().unwrap().bodies.len(), 1, "{entry}");
        assert_eq!(state::row(&t.sdk, &op).await.unwrap().refusal, None);
    }
}

/// CTR-PQZ-0081, for every class: a verdict that differs in any one of its seven fields is no answer and nothing is sent with it. The
/// control is the untouched one, from the same endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_of_another_thing_sends_nothing() {
    // what the token's views answer: the value id, the pool's and the tax pool's
    let ids = [0x9c, 0x1a, 0x1b].map(|b| hex(&[b; 32]));
    let mut edits = vec![
        ("token", json!(OTHER)),
        ("chainId", json!(1)),
        ("proofSystemId", json!(hex(&[0x9d; 32]))),
        ("statementHash", json!(hex(&[1; 32]))),
        ("proofHash", json!(hex(&[1; 32]))),
        ("pqzVerifierEpoch", json!(8)),
        ("validUntil", json!("1800000000")),
    ];
    let fixed = edits.len();
    for entry in ALL {
        let own = match entry {
            "mtxPoolPayWithTax" => 2,
            "mtxPoolDepositHidden" | "mtxUnshield" => 0,
            _ => 1,
        };
        edits.truncate(fixed);
        let others = ids.iter().enumerate().filter(|(i, _)| *i != own);
        edits.extend(others.map(|(_, id)| ("proofSystemId", json!(id))));
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = None;
        *d.edit.lock().unwrap() = Some((edits[0].0.into(), edits[0].1.clone()));
        let op = asked(&t, entry, 1_000_000).await;
        for (k, v) in &edits {
            *d.edit.lock().unwrap() = Some(((*k).into(), v.clone()));
            for _ in 0..2 {
                assert_eq!(
                    t.sdk.op().resume().await.unwrap(),
                    0,
                    "{entry}: another {k}"
                );
            }
            let row = state::row(&t.sdk, &op).await.unwrap();
            assert!(
                row.verdict.unwrap().get("attached").is_none(),
                "{entry}: another {k}"
            );
        }
        assert!(t.chain.lock().unwrap().bodies.is_empty(), "{entry}");
        *d.edit.lock().unwrap() = None;
        assert_eq!(
            t.sdk.op().resume().await.unwrap(),
            1,
            "{entry}: the control"
        );
        let body: Value = serde_json::from_str(&bodies(&t, 1).await[0]).unwrap();
        let (id, row) = (&ids[own], state::row(&t.sdk, &op).await.unwrap());
        assert_eq!(body["op"], row.op_json, "{entry}");
        let v = &row.verdict.unwrap()["attached"]["pqzVerdict"];
        assert_eq!(v["proofSystemId"], json!(id), "{entry}: its own id");
        assert!(row.calldata.contains(&id[2..]), "{entry}: in its bytes");
        // an enveloped entry's job (a burn, step 1) leaves the id out, the node's to rebuild; another's names it
        let of = &body["op"]["args"];
        match entry {
            "mtxUnshield" | "mtxPoolDepositHidden" => {
                assert_eq!(of["pqz_verdict"]["validUntil"], v["validUntil"]);
                assert!(of["pqz_verdict"].get("proofSystemId").is_none());
            }
            _ => {
                // the job's numbers are decimal strings
                let mut v = v.clone();
                v["chainId"] = json!(v["chainId"].to_string());
                assert_eq!(of["pqzVerdict"]["pqzVerdict"], v, "{entry}");
            }
        }
    }
}

/// `validUntil` at the send: a verdict that came for a request of long ago is not used once its time is past; the next request's is.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_past_its_time_is_not_sent() {
    for entry in ALL {
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = Some("PENDING");
        let op = asked(&t, entry, 1_000_000).await;
        later(&t, CAPS.1 + 1, 0);
        *d.no.lock().unwrap() = None;
        if t.sdk.op().resume().await.unwrap() == 0 {
            assert!(signs_on(&t, &t.sdk, &op).await, "{entry}");
        }
        let body: Value = serde_json::from_str(&bodies(&t, 1).await[0]).unwrap();
        let of = &body["op"]["args"];
        let v = [&of["pqz_verdict"], &of["pqzVerdict"]["pqzVerdict"]];
        let v = v.into_iter().find_map(|v| v["validUntil"].as_str());
        let until: u64 = v.unwrap_or_else(|| panic!("{of}")).parse().unwrap();
        assert!(until > head(&t).1, "{entry}: {until}");
        assert_eq!(d.posts(), 2, "{entry}");
    }
}

// ---------------------------------------------------------------- CLI-SDK-0009's Change: the row of the token's own path, and its verdict's check

/// The chain's rows with the burn's own on an `OFFCHAIN` token, of `gas`: figures of this test.
fn own_row(p: &mut ChainProfile, gas: u64) {
    let mut row = p
        .gas
        .base
        .iter()
        .find(|b| b.key() == ("mtxUnshield", "pqz", true));
    let row = row.take().unwrap().clone();
    p.gas.base.push(crate::GasBase {
        variant: Some(gas::OFFCHAIN.into()),
        gas,
        ..row
    });
    // a transaction's other row, at the same prices, with what a new slot costs: a verdict's check is held to the chain's limits
    let tx = gas::tx_row();
    p.gas.base.push(crate::GasBase {
        entry: "transaction.standard".into(),
        per_item: Some(crate::GasPerItem {
            item: "slots".into(),
            gas: 0,
            regular: None,
            measured_max: None,
        }),
        ..tx
    });
}

/// A chain profile without any gas row: the gateways take every class once it is prepared, its quote says that it has no figure. What is
/// refused before it is prepared is `availability_tests`' to hold.
#[tokio::test(flavor = "multi_thread")]
async fn every_class_goes_by_the_gateways_without_a_gas_row() {
    for entry in ALL {
        let (t, shelf) = offchain_on(|p| p.gas = Default::default()).await;
        let op = asked(&t, entry, 1_000_000).await;
        let row = state::row(&t.sdk, &op).await.unwrap();
        let quote = row.verdict.unwrap()["quote"].clone();
        assert!(quote["gas"].is_null(), "{entry}: {quote}");
        shelf.answers.store(true, SeqCst);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 1, "{entry}");
        bodies(&t, 1).await;
    }
}

/// A burn's own transaction is quoted by the path's row and the check of the verdict its verifier gives; without either there is no
/// figure and nothing is sent, and a `PRECOMPILE` row never answers. The gateway takes it all the same. What was quoted holds what is
/// sent, the verdict's calldata too, and stands on the row for a later `resend`.
#[tokio::test(flavor = "multi_thread")]
async fn a_burns_own_transaction_is_quoted_on_its_path() {
    let own = |t: &T| SubmitPath::SelfRelay { payer: payer(t) };
    let quote = async |t: &T| {
        let p = burn(t, 7, true).await.unwrap();
        (t.sdk.op().quote(p.clone(), own(t)).await, p)
    };
    let (t, _) = offchain().await;
    let (q, p) = quote(&t).await;
    assert_eq!(code(q), "GasUnquoted", "the other path's row alone");
    let g = t.sdk.op().quote(p, SubmitPath::Gateway).await.unwrap();
    assert_eq!(g.gas, None);
    // the verifier's kind without a row
    let (t, _) = offchain_on(|p| {
        own_row(p, 900_000);
        p.gas.verify.retain(|v| v.signer != gas::NATIVE_EVM);
    })
    .await;
    assert_eq!(code(quote(&t).await.0), "GasUnquoted", "no check's row");
    assert!(t.chain.lock().unwrap().sent.is_empty());

    let check = 50_000;
    let (t, shelf) = offchain_on(|p| {
        own_row(p, 900_000);
        for v in &mut p.gas.verify {
            if v.signer == gas::NATIVE_EVM {
                v.gas = check;
            } else {
                v.sig_bytes = 128;
            }
        }
    })
    .await;
    let (q, p) = quote(&t).await;
    let q = q.unwrap();
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64 + 2 * 128 + 96;
    // the test's transaction row: 21,000 and 64 a byte on either side; the holder's own two checks cost their calldata alone here
    let whole = 21_000 + 64 * len + 900_000 + check;
    assert_eq!(q.gas, Some(gas::with_margin(whole)));
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(
        row.check,
        gas::Check::Of {
            gas: check,
            bytes: 96
        }
    );
    shelf.answers.store(true, SeqCst);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    sent_txs(&t, 1).await;
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(
        row.gas_limit,
        Some(q.gas_limit),
        "nothing grew that was not counted"
    );
}

/// The paths of the values of `v`, a digest one value.
fn paths(at: &str, v: &Value, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::Object(o) if !o.contains_key("w0") => {
            for (k, v) in o {
                paths(&format!("{at}.{k}"), v, out);
            }
        }
        Value::Array(a) if a.iter().any(Value::is_object) => {
            a.iter().for_each(|v| paths(at, v, out));
        }
        _ => {
            out.insert(at.trim_start_matches('.').to_owned());
        }
    }
}

/// VS-0062's row, for an entry of every class: with the prepared operation, before anyone is asked anything; every field of the request
/// that is then asked stands in it once, under the party that asks.
#[tokio::test(flavor = "multi_thread")]
async fn the_row_is_shown_before_the_verifier_is_asked() {
    use crate::confidential::pqz_pool::learns;
    for entry in ALL {
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = None;
        let p = match entry {
            "mtxUnshield" => burn_until(&t, 7, true, 1_000_000).await.unwrap(),
            _ => built(&t, entry, 1_000_000).await,
        };
        let shown = p.review();
        let of = |n: &str| shown.iter().find(|f| f.name == n).map(|f| f.value.clone());
        let row = of(learns::ROW).unwrap_or_else(|| panic!("{entry}: no row"));
        let row: Value = serde_json::from_str(&row).unwrap();
        assert!(of(learns::FIELD).is_some(), "{entry}");
        let q = gateway_quote(&t, &p).await;
        assert_eq!(d.posts(), 0, "{entry}: asked before the review");
        let op = t.sdk.op().submit(p, q).await.unwrap();
        signs_on(&t, &t.sdk, &op).await;
        let asked = d.seen.lock().unwrap().first().cloned();
        let mut op = asked.unwrap_or_else(|| panic!("{entry}: the control"))["op"].clone();
        op.as_object_mut().unwrap().remove("entry");
        let mut want = Default::default();
        paths("", &op, &mut want);
        let of = |k: &str| {
            row[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
        };
        let told: Vec<String> = of("named").chain(of("ciphertexts")).collect();
        assert_eq!(told.len(), want.len(), "{entry}: {told:?}");
        assert_eq!(
            told.into_iter().collect::<std::collections::BTreeSet<_>>(),
            want,
            "{entry}"
        );
        let (asks, hides) = match entry {
            "mtxUnshield" => ("sender", "remaining-balance"),
            "mtxPoolDepositHidden" | "mtxPoolDepositComplete" => ("depositor", "note"),
            "mtxPoolRagequit" => ("depositor", "hidden-payout-value"),
            "mtxPoolWithdraw" => ("recipient", "source-deposit"),
            "mtxPoolWithdrawStepB" => ("recipient", "amount"),
            "mtxPoolLink" => ("recipient", "auditor-ciphertext-content"),
            _ => ("recipient", "amounts"),
        };
        assert_eq!(row["asks"], asks, "{entry}");
        assert!(of("hidden").any(|h| h == hides), "{entry}: {row}");
        assert_eq!(row["address"], json!(["own-device"]), "{entry}");
    }
}
