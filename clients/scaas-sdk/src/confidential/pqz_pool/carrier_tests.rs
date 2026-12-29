// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Task 25: a carrier's four steps over a row (PQP-0096), each against what a stranger may have written there. The requests
//! are `scaas-ua`'s own rows of `typed-signer.json`; the quorum, the results and the chain are the verifier's tests'. UNAUDITED.
use super::super::super::carrier::{signed_form, Carried};
use super::*;
use scaas_rpc::node::NodeClient;
use scaas_ua::facade::pqz_pool::{pqz_direct_calldata, pqz_request_abi};
use scaas_ua::wallet::entries::entry;

const WIRE: &str =
    include_str!("../../../../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json");
const FEE: u64 = 0x0102_0304_0506_0708;
/// The verdict's times of every row here.
const T: Times = Times {
    expires_at: NOON + 120,
    valid_until: NOON + 600,
};

/// `entry` as `scaas-ua`'s vectors name it, over a statement whose fee word is [`FEE`], and its authentication.
fn of(entry: &'static str) -> (About, Value) {
    let v: Value = serde_json::from_str(WIRE).unwrap();
    let rows = v["verifyWire"].as_array().unwrap();
    let r = rows.iter().find(|r| r["request"]["op"]["entry"] == entry);
    let r = r.unwrap()["request"].clone();
    let mut named = r["op"].as_object().unwrap().clone();
    named.remove("entry");
    let mut statement = vec![0x5a; 700];
    statement[8 * 32..9 * 32].fill(0);
    statement[9 * 32 - 8..9 * 32].copy_from_slice(&FEE.to_be_bytes());
    let about = About {
        chain_id: 22779,
        token: TOKEN,
        entry,
        args: named.remove("args").unwrap(),
        named,
        statement,
        proof: vec![0xb9; 64],
        subject: [0x21; 32],
    };
    (about, r[sig_field(entry).unwrap()].clone())
}

/// The operation's named fields as its signer names them, the request's own part of it apart.
fn message(more: Value) -> Value {
    let mut m = json!({"from": hex(&[0x21; 32]), "batch": "3", "nonce": "9", "validUntil": "1800003600", "mode": 0,
        "relayer": hex(&[0; 20]), "fee": "0", "feeRecipient": hex(&[0; 20]), "accHint": "0x", "proof": hex(&[0xb9; 64])});
    let o = m.as_object_mut().unwrap();
    o.extend(more.as_object().unwrap().clone());
    m
}

/// The row of `entry` for `q`'s verifier with a signed form over `m`, and the life its client keeps.
fn row(q: &Quorum, e: &'static str, m: Option<&Value>) -> (Value, Life) {
    let (a, auth) = of(e);
    let f = sig_field(e).unwrap();
    let mut l = Life::with_auth(&a, &q.side, T, (f, auth), &q.admission(&[0])).unwrap();
    l.signed_form = m.map(|m| signed_form(e, m, &sig()).unwrap());
    (
        serde_json::from_slice(&l.row(super::Encoding::Json).unwrap().0).unwrap(),
        l,
    )
}

fn sig() -> Value {
    json!({"keyData": "0x0102", "signature": hex(&[0x55; 64]), "members": []})
}

fn read(q: &Quorum, row: &Value) -> Result<Carried, SdkError> {
    Carried::read(row.to_string().as_bytes(), &DOMAIN, &q.side)
}

const BURN: &str = "mtxUnshield";

/// Step 1: the id is the request's own, whatever the store files the row under, and a row that is not VS-0032's form, or not for this
/// token and its verifier now, is skipped.
#[test]
fn carrier_recomputes_the_id() {
    let q = Quorum::new(1, &[1], 0, 1);
    let m = message(json!({}));
    let (good, life) = row(&q, BURN, Some(&m));
    let c = read(&q, &good).unwrap();
    assert_eq!(c.life().id, life.id);
    assert_ne!(
        c.life().id,
        scaas_ua::keccak256(good.to_string().as_bytes()),
        "a store's rowId is no request id"
    );
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit, &str); 14] = [
        ("version", |r| r["v"] = json!(2), "Argument"),
        ("another field", |r| r["id"] = json!("0x00"), "Argument"),
        (
            "verifier copy",
            |r| r["verifier"] = hex(&[9; 32]).into(),
            "Argument",
        ),
        (
            "expiry copy",
            |r| r["expiresAt"] = "1800000180".into(),
            "Argument",
        ),
        ("null form", |r| r["signedForm"] = Value::Null, "Argument"),
        (
            "a version tag over 8 bytes",
            |r| r["request"]["pqzAuth"] = json!({"keyData": "0x", "signature": hex(&[1; 9]), "members": [{"index": 0, "members": [], "sig": "0x01"}]}),
            "Argument",
        ),
        (
            "mode text",
            |r| r["signedForm"]["envelope"]["mode"] = "0".into(),
            "Argument",
        ),
        (
            "envelope field",
            |r| r["signedForm"]["envelope"]["accHint"] = "0x".into(),
            "Argument",
        ),
        (
            "token",
            |r| r["request"]["token"] = hex(&[0x12; 20]).into(),
            "Argument",
        ),
        (
            "chain",
            |r| r["request"]["chainId"] = json!(22777),
            "Argument",
        ),
        (
            "no entry",
            |r| drop(r["request"]["op"].as_object_mut().unwrap().remove("entry")),
            "Argument",
        ),
        (
            "no pqzAuth",
            |r| drop(r["request"].as_object_mut().unwrap().remove("pqzAuth")),
            "Argument",
        ),
        (
            "epoch",
            |r| r["request"]["pqzVerifierEpoch"] = json!(6),
            "VerdictRefused",
        ),
        (
            "verifier",
            |r| {
                r["request"]["verifier"] = hex(&[9; 32]).into();
                r["verifier"] = hex(&[9; 32]).into();
            },
            "VerdictRefused",
        ),
    ];
    for (what, edit, want) in edits {
        let mut r = good.clone();
        edit(&mut r);
        assert_eq!(read(&q, &r).err().map(|e| e.code()), Some(want), "{what}");
    }
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let deep = Carried::read(deep.as_bytes(), &DOMAIN, &q.side);
    assert_eq!(deep.err().map(|e| e.code()), Some("Argument"));
    // a pool entry's request is carried too, with no signed form: the envelope signature is a debit's alone
    let (pool, _) = row(&q, "mtxPoolRagequit", None);
    assert!(read(&q, &pool).is_ok(), "the control");
    let mut formed = pool.clone();
    formed["signedForm"] = good["signedForm"].clone();
    assert_eq!(read(&q, &formed).err().map(|e| e.code()), Some("Argument"));
}

/// Step 2: a result is used once its verdict is the one this request expects, its signature that of the token's verifier and the chain
/// takes it; never once it is about to end.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_trusts_a_result_only_after_its_checks() {
    let q = Quorum::new(1, &[1], 0, 1);
    let (r, life) = row(&q, BURN, Some(&message(json!({}))));
    let c = fake_chain::fake();
    let sdk = on_chain(&c).await;
    let takes = |ok: bool| {
        let mut c = c.lock().unwrap();
        // `requireAuthorized` alone, the reads before it as they are
        c.on_rpc = Some(Arc::new(move |_, r| {
            let sel = hex(&requireAuthorizedCall::SELECTOR);
            let asked = r["method"] == "eth_call" && r["params"][0].to_string().contains(&sel);
            let answer = if ok {
                json!({"result": "0x"})
            } else {
                json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}})
            };
            asked.then_some(answer)
        }));
    };
    let writer = q.side.verifier.signers()[0].ua;
    let part = q.sign(0, &life.expected);
    let good = answer(2, &life, &writer, 0, &part);
    let mut other: Value = serde_json::from_str(&good).unwrap();
    other["pqzVerdict"]["statementHash"] = hex(&[1; 32]).into();
    let mut bad = part.clone();
    bad[7] ^= 1;
    for (what, text, chain, head, want) in [
        (
            "another statement's",
            other.to_string(),
            true,
            NOON,
            Ok(false),
        ),
        (
            "another signature",
            answer(2, &life, &writer, 0, &bad),
            true,
            NOON,
            Ok(false),
        ),
        ("the chain refuses", good.clone(), false, NOON, Ok(false)),
        (
            "too late",
            good.clone(),
            true,
            NOON + 421,
            Err("VerdictRefused"),
        ),
        ("good", good.clone(), true, NOON + 420, Ok(true)),
    ] {
        takes(chain);
        let shelf = Arc::new(Shelf::default());
        shelf.rows.lock().unwrap().push(store_row(&text));
        let p = paths(vec![], vec![(writer, shelf.clone())]);
        let mut carried = read(&q, &r).unwrap();
        let got = carried
            .verdict(&q.on(), (&sdk, "local"), &p, (head, 180))
            .await;
        let got = got.map(|v| v.is_some()).map_err(|e| e.code());
        assert_eq!(got, want, "{what}");
        assert!(
            shelf.put.lock().unwrap().is_empty(),
            "{what}: a carrier puts no row"
        );
    }
}

/// Step 3 for step 1's deposit: the request asked in both encodings, and the node job its own named fields give, the same as its
/// signer's build.
#[test]
fn step1_request_in_json_and_abi_carried_as_the_named_job() {
    let q = Quorum::new(1, &[1], 0, 1);
    let pay = "mtxConfidentialTransferSingle";
    for (e, name) in [
        (pay, "UAPqzTransferSingle"),
        ("mtxPoolDepositHidden", "UAPqzPoolDepositHidden"),
        (BURN, "UAPqzUnshield"),
    ] {
        let (a, auth) = of(e);
        let own = if e == BURN {
            json!({"args": a.args, "amount": a.named["amount"], "recipient": a.named["recipient"]})
        } else if e == pay {
            let n = &a.named;
            json!({"args": a.args, "auditorUA": n["auditorUA"], "auditorKeyVersion": n["auditorKeyVersion"], "auditorCheck": n["auditorCheck"]})
        } else {
            json!({"args": a.args["t"], "commitment": a.args["commitment"], "delivery": a.args["delivery"]})
        };
        let m = message(own);
        let (r, life) = row(&q, e, Some(&m));
        // VS-0007: the integers of 64 bits and more are decimal strings in the row, and the two encodings are one request
        let p = if e != "mtxPoolDepositHidden" {
            &r["request"]["op"]["args"]["p"]
        } else {
            &r["request"]["op"]["args"]["t"]["p"]
        };
        assert!(p.is_string());
        assert!(!pqz_request_abi(&life.request).unwrap().is_empty());
        let verdict = signed(life.expected.json(), &single(&[], &[0x66; 65]));
        let job = read(&q, &r).unwrap().operation(&verdict).unwrap();
        let extra = json!({"pqzAuth": auth, "pqzVerdict": verdict, "pqz_fee": FEE.to_string()});
        let want = entry(name, "pqz", &TOKEN, &m, &extra, &sig()).unwrap();
        assert_eq!(job.op, want.op, "{e}");
        assert_eq!(job.calldata, want.calldata, "{e}");
        assert_eq!(job.op.unwrap()["args"]["pqz_fee"], FEE.to_string());
        // no signed form: whoever carries the row has nothing to post
        let (bare, _) = row(&q, e, None);
        let refused = read(&q, &bare).unwrap().operation(&verdict);
        assert_eq!(refused.err().map(|e| e.code()), Some("Argument"));
    }
}

/// Step 4: a direct form's row is the carrier's own transaction, the entry's own parameters with the verdict last; none for a signed form,
/// nor for a request whose proof is over an envelope nobody put beside it.
#[test]
fn a_direct_form_is_the_carriers_own_call() {
    let q = Quorum::new(1, &[1], 0, 1);
    let (r, life) = row(&q, "mtxPoolRagequit", None);
    let verdict = signed(life.expected.json(), &single(&[], &[0x66; 65]));
    let call = read(&q, &r).unwrap().direct(&verdict).unwrap();
    assert_eq!(
        call,
        pqz_direct_calldata(&life.request, &verdict).unwrap(),
        "the row's own request"
    );
    for m in [None, Some(message(json!({})))] {
        let (signed_form, _) = row(&q, BURN, m.as_ref());
        let refused = read(&q, &signed_form).unwrap().direct(&verdict);
        assert_eq!(refused.err().map(|e| e.code()), Some("Argument"));
    }
}

/// Steps 3 and 4 at the node: the job under the request's id, and where another job of the operation lives its uid followed.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_follows_the_duplicate_digest_uid() {
    let q = Quorum::new(1, &[1], 0, 1);
    let (a, _) = of(BURN);
    let m = message(
        json!({"args": a.args, "amount": a.named["amount"], "recipient": a.named["recipient"]}),
    );
    let (r, life) = row(&q, BURN, Some(&m));
    let verdict = signed(life.expected.json(), &single(&[], &[0x66; 65]));
    let c = read(&q, &r).unwrap();
    let op = c.operation(&verdict).unwrap();
    let node = |url: &str| {
        let e = vec![Endpoint::new(url, Class::Named, None, None).unwrap()];
        NodeClient::new(NodeList::new(e, Policy::Failover, 5_000, 5_000, 10_000).unwrap()).unwrap()
    };
    let duplicate =
        json!({"client_ref": "x", "error": "DUPLICATE_DIGEST", "detail": "live", "uid": 41});
    let refused =
        json!({"results": [{"client_ref": "x", "error": "NONCE_USED", "detail": "dead"}]});
    for (status, body, want) in [
        (
            200,
            json!({"results": [{"client_ref": "x", "uid": 17, "created": true, "state": "queued"}]}),
            Ok(17),
        ),
        (200, json!({"results": [duplicate]}), Ok(41)),
        (
            409,
            json!({"code": "DUPLICATE_DIGEST", "detail": "live", "uid": 41}),
            Ok(41),
        ),
        (200, refused, Err("NodeRefused")),
        (200, json!({"results": []}), Err("EndpointAllFailed")),
        (503, json!({}), Err("EndpointAllFailed")),
    ] {
        let (url, _, seen) = endpoint(vec![(status, body.to_string())]).await;
        let got = c.post((&node(&url), 0), "carrier", &op).await;
        assert_eq!(got.map_err(|e| e.code()), want, "{status} {body}");
        let (line, sent) = seen.lock().unwrap()[0].clone();
        assert_eq!(line, "POST /v1/jobs");
        let job = &serde_json::from_str::<Value>(&sent).unwrap()["jobs"][0];
        assert_eq!(job["origin"]["key"], hex(&life.id));
        assert_eq!(
            (&job["chain_key"], &job["kind"]),
            (&json!("evm:22779"), &json!("ua_metatx"))
        );
        assert_eq!(job["payload"]["op"], *op.op.as_ref().unwrap());
    }
    for (status, body, want) in [
        (
            200,
            json!({"uid": 41, "state": "confirmed"}),
            Ok(Some("confirmed".to_owned())),
        ),
        (404, json!({"code": "NOT_FOUND"}), Ok(None)),
        (
            200,
            json!({"uid": 40, "state": "confirmed"}),
            Err("EndpointAllFailed"),
        ),
    ] {
        let (url, _, seen) = endpoint(vec![(status, body.to_string())]).await;
        let got = node(&url).job_at(0, 41).await;
        let got = got.map_err(|e| SdkError::from(e).code());
        assert_eq!(got, want, "{status} {body}");
        assert_eq!(seen.lock().unwrap()[0].0, "GET /v1/jobs/41");
    }
}
