// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The state Committed (OPL-0005 (b); PQZ pool L4 Task 25): a burn of an `OFFCHAIN` token whose verdict request carries its own
//! signature, against a store double that keeps what it was handed and what `sdk.state` held at that moment. The holder's proof is no
//! part of it: statement and proof are bytes. The control of every rule is the same burn `at-send`.
use super::*;
use crate::confidential::pqz_pool::ask::{stored, Lean};
use scaas_rpc::verify::{self, StoreFuture, StoreReply, VerifyStore};
use scaas_rpc::FailureKind;
use std::sync::Mutex;

type W = [u8; 32];
const NATIVE: W = {
    let mut w = [0u8; 32];
    let mut i = 12;
    while i < 32 {
        w[i] = 0x33;
        i += 1;
    }
    w
};
const PROOF: &str = "0xb9b9b9b9";
const FEE: u8 = 7;

/// A mailbox of the verifier `NATIVE`: each row it was handed with `sdk.state` at that moment.
struct Shelf {
    state: Arc<Flaky>,
    put: Mutex<Vec<(Value, Value)>>,
    full: AtomicBool,
    answers: AtomicBool,
}

impl VerifyStore for Shelf {
    fn put_request<'a>(&'a self, row: &'a [u8], _: verify::Encoding) -> StoreFuture<'a, ()> {
        Box::pin(async {
            let s = self.state.get("sdk.state".into(), String::new()).await;
            let s = serde_json::from_slice(&s.unwrap().unwrap().bytes).unwrap();
            let row = serde_json::from_slice(row).unwrap();
            self.put.lock().unwrap().push((row, s));
            if self.full.load(SeqCst) {
                return Err(FailureKind::Http);
            }
            Ok(())
        })
    }
    fn results<'a>(&'a self, _: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply> {
        let rows = self.put.lock().unwrap();
        let of = rows.iter().rev().find(|(r, _)| {
            scaas_ua::facade::pqz_pool::pqz_request_id(&r["request"]).unwrap() == *id
        });
        let of = of.filter(|_| self.answers.load(SeqCst));
        let list: Vec<Value> = of
            .map(|(r, _)| result(&r["request"], id))
            .into_iter()
            .collect();
        let body = json!(list).to_string().into_bytes();
        Box::pin(async { Ok(verify::whole(body)) })
    }
}

/// The verifier's verdict on `r`, in the form of the service's own row.
fn result(r: &Value, id: &W) -> Value {
    let row = fake_chain::fake_verifier::lean()["answers"][0]["text"].clone();
    let mut v: Value = serde_json::from_str(row.as_str().unwrap()).unwrap();
    let of = |k: &str| {
        hex(&scaas_ua::keccak256(
            &unhex(r[k].as_str().unwrap()).unwrap(),
        ))
    };
    v["requestId"] = hex(id).into();
    v["writer"] = hex(&NATIVE).into();
    v["pqzVerdict"] = json!({"token": r["token"], "chainId": r["chainId"], "proofSystemId": hex(&[0x9c; 32]),
        "statementHash": of("statement"), "proofHash": of("proof"), "pqzVerifierEpoch": r["pqzVerifierEpoch"],
        "validUntil": r["verdictValidUntil"]});
    json!({"v": 1, "requestId": v["requestId"], "writer": v["writer"], "expiresAt": "1800090000", "result": v})
}

/// An SDK whose token is `OFFCHAIN` under `NATIVE` at epoch 7, that verifier's store configured.
async fn offchain() -> (T, Arc<Shelf>) {
    let t = setup(1, |p, _| p.registry = Some(OTHER.into())).await;
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_owned();
    {
        let mut c = t.chain.lock().unwrap();
        let mut epoch = [0u8; 32];
        let (slot, b, _) = crate::confidential::verdict::slot_of("pqzVerifierEpoch");
        epoch[31 - b] = 7;
        c.storage.insert((TOKEN.into(), hex(&slot)), hex(&epoch));
        for (label, w) in [("pqzVerifierUA", NATIVE), ("psid", [0x9c; 32])] {
            let slot = crate::confidential::verdict::slot_of(label).0;
            c.storage.insert((TOKEN.into(), hex(&slot)), hex(&w));
        }
        let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
        c.answers
            .push((TOKEN.into(), sel("poolPsid()"), hex(&[0x1a; 32])));
        c.answers.push((OTHER.into(), sel(auth), "0x".into()));
    }
    let shelf = Arc::new(Shelf {
        state: t.store.clone(),
        put: Mutex::default(),
        full: AtomicBool::new(false),
        answers: AtomicBool::new(false),
    });
    configure(&t.sdk, &shelf);
    (t, shelf)
}

fn configure(sdk: &Sdk, shelf: &Arc<Shelf>) {
    let mut lean = Lean::default();
    let store: Arc<dyn VerifyStore> = shelf.clone();
    lean.paths.stores.insert(NATIVE, vec![store]);
    sdk.lean
        .lock()
        .unwrap()
        .insert("local".into(), Arc::new(lean));
}

/// The burn of batch `batch`, its verdict request authenticated or `at-send`.
async fn burn(t: &T, batch: u64, at_request: bool) -> Result<Arc<Prepared>, SdkError> {
    let until = (t.chain.lock().unwrap().timestamp + 3600).to_string();
    let mut statement = vec![0u8; 700];
    statement[8 * 32 + 31] = FEE;
    let args = json!({"p": "1", "validUntilBlock": "1000000", "shieldIn": "0", "fromUA": ua(), "keyVersion": "0",
        "beneficiaryUA": hex(&[0; 32]), "ownTag": hex(&[9; 32]), "u": "0x0a0b", "vFrom": "0x0c0d"});
    let recipient = hex(&[0x77; 32]);
    let named = json!({"entry": "mtxUnshield", "args": args, "binding": hex(&[0x16; 32]), "amount": "4", "recipient": recipient});
    let me: W = unhex(&ua()).unwrap().try_into().unwrap();
    let mut verdict = stored(("local", TOKEN), named, (&statement, PROOF), &me);
    if !at_request {
        verdict = json!({"chain": "local", "token": TOKEN, "op": verdict["op"], "statement": verdict["statement"], "proof": PROOF});
    }
    let auth = scaas_ua::facade::pqz::pqz_auth_message(
        2,
        &statement,
        &unhex(PROOF).unwrap(),
        &Default::default(),
    );
    let z = hex(&[0; 32]);
    let none = json!({"pqzVerdict": {"token": ZERO, "chainId": "0", "proofSystemId": z, "statementHash": z, "proofHash": z,
        "pqzVerifierEpoch": "0", "validUntil": "0"}, "sig": {"keyData": "0x", "signature": "0x", "members": []}});
    let d = Draft {
        name: "UAPqzUnshield",
        kind: "pqz",
        message: json!({"from": ua(), "args": args, "amount": "4", "recipient": recipient, "proof": PROOF, "accHint": "0x",
            "batch": batch.to_string(), "validUntil": until, "mode": 0, "relayer": ZERO, "fee": "0", "feeRecipient": ZERO}),
        extra: json!({"pqzVerdict": none, "pqz_fee": FEE.to_string()}),
        owner: Some(("PqzAuth", "pqzAuth", auth.unwrap())),
        ..cancel(t, "token", TOKEN, "5", "0")
    };
    let from = unhex(&ua()).unwrap();
    let b = alloy::primitives::U256::from(batch);
    let lane = (d.contract, from.as_slice(), b, None);
    let r = Op::reads(&t.sdk, "local", "pqz", &d.signer, Some(lane)).await?;
    Op::build(&t.sdk, d, None, r, Some(verdict))
}

async fn submitted(t: &T, at_request: bool) -> String {
    let p = burn(t, 7, at_request).await.unwrap();
    let q = gateway_quote(t, &p).await;
    t.sdk.op().submit(p, q).await.unwrap()
}

const COMMITTED: OpState = OpState::InFlight {
    detail: InFlight::VerdictCommitted,
};

/// The row is on disk, Committed and with the request it is about to send, when that request leaves; it holds its lane from then on.
#[tokio::test(flavor = "multi_thread")]
async fn at_request_row_written_committed_before_the_request_leaves() {
    let (t, shelf) = offchain().await;
    let op = submitted(&t, true).await;
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 1, "one request, to the one store");
    let (row, state) = &put[0];
    let held = &state["ops"][0];
    assert_eq!(held["op"], op);
    assert_eq!(
        (&held["state"], &held["detail"]),
        (&json!("signed"), &json!("VerdictCommitted")),
        "written before it leaves"
    );
    let life = &held["verdict"]["asked"]["lives"][0];
    for k in ["expiresAt", "verdictValidUntil", "pqzAuth", "subject"] {
        assert_eq!(life["request"][k], row["request"][k], "{k}");
    }
    assert!(life["request"].get("proof").is_none(), "the proof once");
    assert_eq!(t.sdk.op().state(op.clone()).await.unwrap(), COMMITTED);
    assert_eq!(
        t.sdk.op().refusal(op.clone()).await.unwrap().as_deref(),
        Some("VerdictRefused")
    );
    assert!(
        t.chain.lock().unwrap().bodies.is_empty(),
        "nothing to a node"
    );
    // its nonce is held: another operation there, and the write of one, take nothing of it
    let d = cancel(&t, "token", TOKEN, "5", "0");
    let other = Draft {
        name: "UAMetaTransfer",
        message: json!({"from": ua(), "to": hex(&[0x77; 32]), "value": "4", "entryRef": hex(&[0; 32]), "batch": "7",
            "validUntil": d.message["validUntil"], "mode": 0, "relayer": ZERO, "fee": "0", "feeRecipient": ZERO}),
        ..d
    };
    assert_eq!(code(Op::prepare(&t.sdk, other).await), "LaneCommitted");
}

/// VS-0032: the row a store holds is the signed operation less its verdict: the eight envelope fields it was signed with, over the empty
/// hint, and its signature.
#[tokio::test(flavor = "multi_thread")]
async fn signed_form_row_carries_signed_form_over_empty_acc_hint() {
    let (t, shelf) = offchain().await;
    let op = submitted(&t, true).await;
    let r = state::row(&t.sdk, &op).await.unwrap();
    let row = shelf.put.lock().unwrap()[0].0.clone();
    let form = &row["signedForm"];
    assert_eq!(r.message["accHint"], "0x");
    let e = form["envelope"].as_object().unwrap();
    assert_eq!(e.len(), 8);
    for (k, v) in e {
        assert_eq!(*v, r.message[k], "{k}");
    }
    assert_eq!(form["auth"], r.verdict.as_ref().unwrap()["sig"]);
    let own = &r.verdict.as_ref().unwrap()["extra"]["pqzAuth"];
    assert_eq!(row["request"]["pqzAuth"], *own);
    let (form_of, sig) = (
        crate::confidential::pqz_pool::carrier::signed_form,
        &form["auth"],
    );
    assert_eq!(form_of("mtxUnshield", &r.message, sig).unwrap(), *form);
    let mut hinted = r.message.clone();
    hinted["accHint"] = json!("0x01");
    assert_eq!(code(form_of("mtxUnshield", &hinted, sig)), "Argument");
    assert_eq!(
        code(form_of("mtxPoolRagequit", &r.message, sig)),
        "Argument"
    );
}

/// Nothing drops a Committed row, whether its request left or not; the control: the same burn `at-send`.
#[tokio::test(flavor = "multi_thread")]
async fn drop_unsent_refuses_a_committed_row() {
    let (t, shelf) = offchain().await;
    shelf.full.store(true, SeqCst);
    let op = submitted(&t, true).await;
    let drop = t.sdk.op().drop_unsent(op.clone()).await;
    assert_eq!(code(drop), "Argument");
    assert_eq!(t.sdk.op().state(op).await.unwrap(), COMMITTED);
}

/// The built form is untouched: `at-send` stays Pending, asks no store, and is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn at_send_row_still_pending_and_droppable() {
    let (t, shelf) = offchain().await;
    let op = submitted(&t, false).await;
    let pending = OpState::InFlight {
        detail: InFlight::VerdictPending,
    };
    assert_eq!(t.sdk.op().state(op.clone()).await.unwrap(), pending);
    assert!(shelf.put.lock().unwrap().is_empty());
    t.sdk.op().drop_unsent(op.clone()).await.unwrap();
    assert!(state::row(&t.sdk, &op).await.is_err());
}

/// OPL-0005 (b)'s crash row: a new `Sdk` over the same store asks the same request, attaches its verdict and sends.
#[tokio::test(flavor = "multi_thread")]
async fn committed_resume_asks_the_same_request() {
    let (t, shelf) = offchain().await;
    shelf.full.store(true, SeqCst);
    let op = submitted(&t, true).await;
    let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    // nobody configured: nothing asked, nothing lost
    assert_eq!(again.op().resume().await.unwrap(), 0);
    assert_eq!(shelf.put.lock().unwrap().len(), 1);
    configure(&again, &shelf);
    shelf.full.store(false, SeqCst);
    // a minute on, a new request would name other times
    t.chain.lock().unwrap().timestamp += 60;
    assert_eq!(again.op().resume().await.unwrap(), 0);
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 2);
    assert_eq!(put[1].0, put[0].0, "the same request, its row with it");
    shelf.answers.store(true, SeqCst);
    assert_eq!(again.op().resume().await.unwrap(), 1);
    assert_eq!(shelf.put.lock().unwrap().len(), 2, "taken: not put again");
    let body: Value = serde_json::from_str(&bodies(&t, 1).await[0]).unwrap();
    let r = state::row(&again, &op).await.unwrap();
    assert_eq!(body["op"], r.op_json);
    let v = &body["op"]["args"]["pqz_verdict"];
    assert_eq!(v["validUntil"], put[0].0["request"]["verdictValidUntil"]);
    assert_eq!(body["op"]["args"]["pqz_fee"], FEE.to_string());
}
