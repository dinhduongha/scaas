// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The state Committed (OPL-0005 (b); PQZ pool L4 Task 25): a burn of an `OFFCHAIN` token whose verdict request carries its own
//! signature, against a store double that keeps what it was handed and what `sdk.state` held at that moment. The holder's proof is no
//! part of it: statement and proof are bytes. The control of every rule is the same burn `at-send`.
use super::*;
use crate::confidential::pqz_pool::ask::{stored, Ask, Lean};
use crate::confidential::pqz_pool::verifier::Direct as Endpoints;
use crate::config::{PqzSignerConfig, PqzStoreConfig};
use scaas_rpc::verify::{self, StoreFuture, StoreReply, VerifyClient, VerifyStore};
use scaas_rpc::FailureKind;
use std::sync::Mutex;

#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_http.rs"]
mod fake_http;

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
pub(crate) struct Shelf {
    state: Arc<dyn SecureStore>,
    pub(crate) put: Mutex<Vec<(Value, Value)>>,
    full: AtomicBool,
    pub(crate) answers: AtomicBool,
    /// the proof system its verdicts name; none: the doubles' own
    psid: Option<W>,
    /// what it answers is a refusal of this code
    refuses: Mutex<Option<&'static str>>,
}

impl VerifyStore for Shelf {
    fn put_request<'a>(&'a self, row: &'a [u8], _: verify::Encoding) -> StoreFuture<'a, ()> {
        Box::pin(async {
            let s = self.state.get("sdk.state".into(), String::new()).await;
            let s = serde_json::from_slice(&s.unwrap().unwrap().bytes).unwrap();
            let row: Value = serde_json::from_slice(row).unwrap();
            // the service skips another form without a word; here it is said
            let no = fake_chain::fake_verifier::lean_refusal(&row["request"]);
            assert_eq!(
                no, None,
                "no request of the service: {}",
                row["request"]["op"]
            );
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
        let named = |mut v: Value| {
            if let Some(psid) = self.psid {
                v["result"]["pqzVerdict"]["proofSystemId"] = hex(&psid).into();
            }
            v
        };
        let list: Vec<Value> = of
            .map(|(r, _)| named(result(&r["request"], id, *self.refuses.lock().unwrap())))
            .into_iter()
            .collect();
        let body = json!(list).to_string().into_bytes();
        Box::pin(async { Ok(verify::whole(body)) })
    }
}

/// The verifier's verdict on `r`, or its refusal `no`, in the form of the service's own row.
fn result(r: &Value, id: &W, no: Option<&str>) -> Value {
    let kind = if no.is_some() { 3 } else { 0 };
    let row = fake_chain::fake_verifier::lean()["answers"][kind]["text"].clone();
    let mut v: Value = serde_json::from_str(row.as_str().unwrap()).unwrap();
    let of = |k: &str| {
        hex(&scaas_ua::keccak256(
            &unhex(r[k].as_str().unwrap()).unwrap(),
        ))
    };
    v["requestId"] = hex(id).into();
    v["writer"] = hex(&NATIVE).into();
    if let Some(no) = no {
        v["refusal"] = json!({"error": no, "code": no, "detail": "why"});
        return json!({"v": 1, "requestId": v["requestId"], "writer": v["writer"], "expiresAt": "1800090000", "result": v});
    }
    // the pool's own relations are of its own proof system, a taxed payout's of another; step 1 is op 1's
    let entry = r["op"]["entry"].as_str().unwrap();
    let psid = match entry {
        "mtxPoolPayWithTax" => 0x1b,
        e if e.starts_with("mtxPool") && e != "mtxPoolDepositHidden" => 0x1a,
        _ => 0x9c,
    };
    let psid = hex(&[psid; 32]);
    v["pqzVerdict"] = json!({"token": r["token"], "chainId": r["chainId"], "proofSystemId": psid,
        "statementHash": of("statement"), "proofHash": of("proof"), "pqzVerifierEpoch": r["pqzVerifierEpoch"],
        "validUntil": r["verdictValidUntil"]});
    json!({"v": 1, "requestId": v["requestId"], "writer": v["writer"], "expiresAt": "1800090000", "result": v})
}

/// An SDK whose token is `OFFCHAIN` under `NATIVE` at epoch 7, that verifier's store configured.
async fn offchain() -> (T, Arc<Shelf>) {
    offchain_on(|_| {}).await
}

/// [`offchain`] on the chain profile that `edit` makes.
async fn offchain_on(edit: impl FnOnce(&mut ChainProfile)) -> (T, Arc<Shelf>) {
    let t = setup(1, |p, _| {
        p.registry = Some(OTHER.into());
        edit(p);
    })
    .await;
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
        for (view, psid) in [("poolPsid()", 0x1a), ("poolTaxPsid()", 0x1b)] {
            c.answers.push((TOKEN.into(), sel(view), hex(&[psid; 32])));
        }
        c.answers.push((OTHER.into(), sel(auth), "0x".into()));
    }
    let shelf = Shelf::over(t.store.clone(), None);
    configure(&t.sdk, &shelf);
    (t, shelf)
}

impl Shelf {
    pub(crate) fn over(state: Arc<dyn SecureStore>, psid: Option<W>) -> Arc<Shelf> {
        Arc::new(Shelf {
            state,
            put: Mutex::default(),
            full: AtomicBool::new(false),
            answers: AtomicBool::new(false),
            psid,
            refuses: Mutex::default(),
        })
    }
}

/// The one way to the verifier `NATIVE`: its store `shelf`.
pub(crate) fn configure(sdk: &Sdk, shelf: &Arc<Shelf>) {
    let mut lean = Lean::default();
    let store: Arc<dyn VerifyStore> = shelf.clone();
    lean.paths
        .stores
        .insert(NATIVE, vec![("shelf".into(), store)]);
    sdk.lean
        .lock()
        .unwrap()
        .insert("local".into(), Arc::new(lean));
}

/// The burn of batch `batch`, its verdict request authenticated or `at-send`.
async fn burn(t: &T, batch: u64, at_request: bool) -> Result<Arc<Prepared>, SdkError> {
    burn_until(t, batch, at_request, 1_000_000).await
}

/// [`burn`] whose proof's last block is `last`.
async fn burn_until(
    t: &T,
    batch: u64,
    at_request: bool,
    last: u64,
) -> Result<Arc<Prepared>, SdkError> {
    let until = (t.chain.lock().unwrap().timestamp + 3600).to_string();
    let statement = statement();
    let args = json!({"p": "1", "validUntilBlock": last.to_string(), "shieldIn": "0", "fromUA": ua(), "keyVersion": "0",
        "beneficiaryUA": hex(&[0; 32]), "ownTag": hex(&[9; 32]), "u": "0x0a0b", "vFrom": "0x0c0d"});
    let recipient = hex(&[0x77; 32]);
    let named = json!({"entry": "mtxUnshield", "args": args, "binding": hex(&[0x16; 32]), "amount": "4", "recipient": recipient});
    let me: W = unhex(&ua()).unwrap().try_into().unwrap();
    let mut verdict = stored(("local", TOKEN), named, (&statement, PROOF), &me).unwrap();
    if !at_request {
        let op = scaas_ua::facade::pqz_pool::pqz_verdict_op(&verdict["op"]).unwrap();
        verdict = json!({"chain": "local", "token": TOKEN, "op": op, "statement": verdict["statement"], "proof": PROOF});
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
    // as the debit's own prepare reads them; one the lane holds is never quoted anew
    let r = match r.committed.is_empty() {
        true => {
            let r = r.with_quote(&t.sdk, "local", &d.signer, d.contract).await?;
            r.with_check(&t.sdk, "local", &d.contract).await?
        }
        false => r,
    };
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

/// `sdk.state` as `state`, taken when `request` arrived, holds `op` Committed with that request: the row's request.
fn written(state: &Value, op: &str, request: &Value) -> Value {
    let held = &state["ops"][0];
    assert_eq!(held["op"], op);
    assert_eq!(
        (&held["state"], &held["detail"]),
        (&json!("signed"), &json!("VerdictCommitted")),
        "written before it leaves"
    );
    let life = &held["verdict"]["asked"]["lives"][0];
    for k in ["expiresAt", "verdictValidUntil", "subject"] {
        assert!(request[k].is_string(), "{k}");
        assert_eq!(life["request"][k], request[k], "{k}");
    }
    for k in ["pqzAuth", "poolAuth", "requestSig"] {
        assert_eq!(life["request"].get(k), request.get(k), "{k}");
    }
    life.clone()
}

/// The row is on disk, Committed and with the request it is about to send, when that request leaves, to an endpoint and to a store; it
/// holds its lane from then on.
#[tokio::test(flavor = "multi_thread")]
async fn at_request_row_written_committed_before_the_request_leaves() {
    // the first request of all leaves inside the round, to the signer's endpoint
    let (t, shelf, d) = Direct::world(true).await;
    *d.no.lock().unwrap() = Some("PENDING");
    let op = submitted(&t, true).await;
    let sent = (d.seen.lock().unwrap().len(), d.rows.lock().unwrap().len());
    assert_eq!(sent, (1, 1), "written before it leaves");
    let (request, state) = (
        d.seen.lock().unwrap()[0].clone(),
        d.rows.lock().unwrap()[0].clone(),
    );
    assert!(request["pqzAuth"].is_object());
    let life = written(&state, &op, &request);
    assert_eq!(life["asked"][0]["puts"], json!({}), "no store is due");
    assert_eq!((d.posts(), shelf.put.lock().unwrap().len()), (1, 0));

    let (t, shelf) = offchain().await;
    let op = submitted(&t, true).await;
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 1, "one request, to the one store");
    let (row, state) = &put[0];
    let life = written(state, &op, &row["request"]);
    assert!(life["request"].get("proof").is_none(), "the proof once");
    let put = &life["asked"][0]["puts"]["shelf"];
    assert_eq!(put["made"], false, "the put on the row before it is made");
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

/// The statement every burn here is proved over.
fn statement() -> Vec<u8> {
    let mut s = vec![0u8; 700];
    s[8 * 32 + 31] = FEE;
    s
}

mod view {
    use alloy::sol;
    sol! {
        struct PqzBurnArgs {
            uint64 p; uint256 validUntilBlock; uint256 shieldIn; bytes32 fromUA; uint64 keyVersion; bytes32 beneficiaryUA; bytes32 ownTag;
            bytes u; bytes vFrom;
        }
        function burnStatement(PqzBurnArgs b, uint256 amount, bytes32 recipient, bytes32 binding) external view returns (bytes);
    }
}

/// The verifier's own endpoint: it refuses with the code it holds, else grants. The requests it was posted, in their order.
struct Direct {
    /// `PENDING`: it took the request and has no result yet
    no: Mutex<Option<&'static str>>,
    /// a field of its verdict, changed
    edit: Mutex<Option<(String, Value)>>,
    seen: Mutex<Vec<Value>>,
    /// `sdk.state` as each of them arrived
    rows: Mutex<Vec<Value>>,
}

impl Direct {
    /// An `OFFCHAIN` token whose one signer has an endpoint and, `store`, a store too.
    async fn world(store: bool) -> (T, Arc<Shelf>, Arc<Direct>) {
        let (t, shelf) = offchain().await;
        let d = Arc::new(Direct {
            no: Mutex::new(Some("STATEMENT_MISMATCH")),
            edit: Mutex::default(),
            seen: Mutex::default(),
            rows: Mutex::default(),
        });
        let (of, disk) = (d.clone(), t.store.clone());
        let answer = move |m: &str, path: &str, body: &[u8]| {
            let r = match m {
                "POST" => {
                    let r: Value = serde_json::from_slice(body).unwrap();
                    if let Some((status, no)) = fake_chain::fake_verifier::lean_refusal(&r) {
                        return (status, no.to_string().into_bytes());
                    }
                    of.seen.lock().unwrap().push(r.clone());
                    let now = disk.puts.lock().unwrap().last().cloned();
                    let now = serde_json::from_slice(&now.unwrap()).unwrap();
                    of.rows.lock().unwrap().push(now);
                    r
                }
                _ => {
                    let l = of.seen.lock().unwrap();
                    let of = |r: &&Value| path.ends_with(&hex(&id_of(r)));
                    l.iter().find(of).unwrap().clone()
                }
            };
            let no = *of.no.lock().unwrap();
            // told before any record
            if let Some(no) = no.filter(|no| ["UNKNOWN_ENTRY", "BAD_REQUEST"].contains(no)) {
                let (status, b) = fake_chain::fake_verifier::lean_error(no);
                return (status, b.to_string().into_bytes());
            }
            if no == Some("PENDING") {
                return (202, json!({"status": "pending"}).to_string().into_bytes());
            }
            let mut row = result(&r, &id_of(&r), no);
            if let Some((k, v)) = of.edit.lock().unwrap().clone() {
                row["result"]["pqzVerdict"][k] = v;
            }
            (200, row["result"].to_string().into_bytes())
        };
        let (url, _) = fake_http::serve(Arc::new(answer)).await;
        let mut lean = Lean::default();
        let e = scaas_rpc::Endpoint::new(&url, scaas_rpc::Class::Named, None, None).unwrap();
        let l =
            scaas_rpc::NodeList::new(vec![e], scaas_rpc::Policy::Failover, 5_000, 5_000, 10_000);
        let client = VerifyClient::new(l.unwrap()).unwrap();
        let names = vec![url];
        let direct = Endpoints { names, client };
        lean.paths.endpoints.insert(NATIVE, direct);
        if store {
            let s: Arc<dyn VerifyStore> = shelf.clone();
            lean.paths.stores.insert(NATIVE, vec![("shelf".into(), s)]);
        }
        let mut m = t.sdk.lean.lock().unwrap();
        m.insert("local".into(), Arc::new(lean));
        drop(m);
        (t, shelf, d)
    }
    fn posts(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

fn id_of(r: &Value) -> W {
    scaas_ua::facade::pqz_pool::pqz_request_id(r).unwrap()
}

/// What the token's statement view answers from now on: these bytes, or a revert.
fn views(t: &T, to: Result<Vec<u8>, &'static str>) {
    use alloy::sol_types::{SolCall, SolValue};
    let sel = hex(&view::burnStatementCall::SELECTOR);
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, q| {
        let data = q["params"][0]["input"].as_str();
        if q["method"] != "eth_call" || !data.is_some_and(|d| d.starts_with(&sel)) {
            return None;
        }
        Some(match &to {
            Ok(b) => {
                json!({"result": hex(&alloy::primitives::Bytes::from(b.clone()).abi_encode())})
            }
            Err(why) => {
                json!({"error": {"code": 3, "message": format!("execution reverted: {why}")}})
            }
        })
    }));
}

/// The statement views asked of the chain: their calldata.
fn viewed(t: &T) -> Vec<String> {
    use alloy::sol_types::SolCall;
    let sel = hex(&view::burnStatementCall::SELECTOR);
    let all = t.chain.lock().unwrap().requests.clone();
    let of = |r: &String| {
        let q: Value = serde_json::from_str(r).ok()?;
        let d = q["params"][0]["input"].as_str()?.to_owned();
        d.starts_with(&sel).then_some(d)
    };
    all.iter().filter_map(of).collect()
}

/// `secs` on, and `blocks` more final.
fn later(t: &T, secs: u64, blocks: u64) {
    let mut c = t.chain.lock().unwrap();
    c.timestamp += secs;
    c.head += blocks;
    c.finalized += blocks;
}

/// PQP-0100: a statement a signer's endpoint does not find is read again by the next round, at a newer final block and by the
/// operation's own arguments; still the chain's, one new request goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_statement_still_the_chains_is_asked_once_more() {
    let (t, _, d) = Direct::world(false).await;
    views(&t, Ok(statement()));
    let op = submitted(&t, true).await;
    assert_eq!(
        (d.posts(), viewed(&t).len()),
        (1, 0),
        "nothing at the refusal"
    );
    // no newer final block: neither read nor asked, though another minute would give another request
    *d.no.lock().unwrap() = None;
    later(&t, 120, 0);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    assert_eq!((d.posts(), viewed(&t).len()), (1, 0));
    later(&t, 0, 1);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1, "sent");
    let seen = d.seen.lock().unwrap().clone();
    assert_eq!((seen.len(), viewed(&t).len()), (2, 1), "one new request");
    assert_ne!(id_of(&seen[1]), id_of(&seen[0]));
    for k in ["statement", "proof", "op", "pqzAuth"] {
        assert_eq!(seen[1][k], seen[0][k], "{k}");
    }
    // the calldata, by another encoder
    use alloy::sol_types::SolCall;
    let word = |b: u8| alloy::primitives::B256::from([b; 32]);
    let me: W = unhex(&ua()).unwrap().try_into().unwrap();
    let call = view::burnStatementCall {
        b: view::PqzBurnArgs {
            p: 1,
            validUntilBlock: alloy::primitives::U256::from(1_000_000),
            shieldIn: Default::default(),
            fromUA: me.into(),
            keyVersion: 0,
            beneficiaryUA: word(0),
            ownTag: word(9),
            u: vec![0x0a, 0x0b].into(),
            vFrom: vec![0x0c, 0x0d].into(),
        },
        amount: alloy::primitives::U256::from(4),
        recipient: word(0x77),
        binding: word(0x16),
    };
    assert_eq!(viewed(&t), [hex(&call.abi_encode())]);
    bodies(&t, 1).await;
    assert_eq!(t.sdk.op().refusal(op).await.unwrap(), None);
}

/// PQP-0100: another statement at the newer block, or a view that reverts: nobody is asked over it again, a restart included, and the
/// operation keeps its nonce and its state with a refusal that opens a payment's rebuild. The control: the test above.
#[tokio::test(flavor = "multi_thread")]
async fn a_moved_statement_is_asked_of_nobody_again() {
    let mut other = statement();
    other[699] ^= 1;
    let key = "AuditorKeyMoved(0x01, 1, 2)";
    for (to, why) in [
        (Ok(other), "StatementMoved".to_owned()),
        (
            Err(key),
            format!("StatementMoved: execution reverted: {key}"),
        ),
    ] {
        let (t, _, d) = Direct::world(false).await;
        views(&t, to);
        let op = submitted(&t, true).await;
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert!(!crate::op::row::refused(&row), "a refusal opens nothing");
        // the signer would grant now
        *d.no.lock().unwrap() = None;
        let lives = |r: &state::Row| {
            let v = &r.verdict.as_ref().unwrap()["asked"]["lives"];
            v.as_array().unwrap().len()
        };
        assert_eq!(lives(&row), 1);
        for _ in 0..3 {
            later(&t, 120, 1);
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0, "{why}");
            assert_eq!((d.posts(), viewed(&t).len()), (1, 1), "{why}");
            assert_eq!(t.sdk.op().state(op.clone()).await.unwrap(), COMMITTED);
            let said = t.sdk.op().refusal(op.clone()).await.unwrap().unwrap();
            assert_eq!(said, why);
            let row = state::row(&t.sdk, &op).await.unwrap();
            assert!(lives(&row) < 2, "a new request kept: {why}");
        }
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert!(crate::op::row::refused(&row), "{why}");
        assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing sent");
    }
}

/// PQP-0100: over a statement that moved, a request still open is not posted again to a signer that never answered it (one of a group's,
/// whose other said so). The control: the same row before the statement moved.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_request_over_a_moved_statement_is_not_posted_again() {
    for (moved, posts) in [(false, 2), (true, 1)] {
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = Some("BUSY");
        let op = submitted(&t, true).await;
        assert_eq!(d.posts(), 1);
        let row = state::row(&t.sdk, &op).await.unwrap();
        let mut pending = row.verdict.clone().unwrap();
        if moved {
            pending["asked"]["moved"] = "StatementMoved".into();
        }
        let a = Ask::open(&t.sdk, &row.chain, &row.message, &pending);
        let mut a = a.await.unwrap();
        assert!(a.round(&t.sdk).await.unwrap().is_none());
        assert_eq!(d.posts(), posts, "moved: {moved}");
    }
}

/// PQP-0100: where every endpoint of too many signers is on a release without the entry, the operation waits and says so by their names, and is
/// asked again. The control: a wrong request ends there.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_without_the_entry_is_waited_for() {
    let named = format!(
        "UNKNOWN_ENTRY: the services of {} do not serve mtxUnshield yet",
        hex(&NATIVE)
    );
    for (no, why, lands) in [
        ("UNKNOWN_ENTRY", named.as_str(), 1),
        ("BAD_REQUEST", "VerdictRefused", 0),
    ] {
        let (t, _, d) = Direct::world(false).await;
        *d.no.lock().unwrap() = Some(no);
        let op = submitted(&t, true).await;
        assert_eq!(d.posts(), 1);
        let said = async || t.sdk.op().refusal(op.clone()).await;
        assert_eq!(said().await.unwrap().as_deref(), Some(why));
        // in the same minute: nothing new to ask, and the same is said
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        assert_eq!(said().await.unwrap().as_deref(), Some(why));
        assert_eq!(d.posts(), 1, "{no}");
        *d.no.lock().unwrap() = None;
        later(&t, 120, 1);
        assert_eq!(t.sdk.op().resume().await.unwrap(), lands, "{no}");
        assert_eq!(d.posts(), 1 + lands as usize, "{no}");
    }
}

/// What another build kept of the asking is none: the row is asked anew.
#[tokio::test(flavor = "multi_thread")]
async fn an_asking_of_another_build_is_none() {
    let (t, _, d) = Direct::world(false).await;
    *d.no.lock().unwrap() = Some("BUSY");
    let op = submitted(&t, true).await;
    let row = state::row(&t.sdk, &op).await.unwrap();
    let mut pending = row.verdict.clone().unwrap();
    pending["asked"]["lives"][0]["asked"][0]["posted"] = 1.into();
    let a = Ask::open(&t.sdk, &row.chain, &row.message, &pending).await;
    let a = a.unwrap_or_else(|e| panic!("{e:?}")).kept().unwrap();
    assert_eq!(a["lives"].as_array().unwrap().len(), 1);
}

/// An endpoint that fails at the view is no revert: the round ends with nothing decided, and the next one reads it.
#[tokio::test(flavor = "multi_thread")]
async fn a_view_that_was_not_answered_decides_nothing() {
    let (t, _, d) = Direct::world(false).await;
    let op = submitted(&t, true).await;
    *d.no.lock().unwrap() = None;
    later(&t, 120, 1);
    t.chain.lock().unwrap().sim_down = true;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    t.chain.lock().unwrap().sim_down = false;
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert!(!crate::op::row::refused(&row));
    assert_eq!(d.posts(), 1);
    views(&t, Ok(statement()));
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    assert_eq!(d.posts(), 2);
}

/// PQP-0100: a store's refusal is anyone's. It selects no row of the table: no read of the chain, and what the round asks next is what a
/// silent store's asks. The control is that silent store.
#[tokio::test(flavor = "multi_thread")]
async fn a_stores_refusal_reads_no_statement() {
    let mut puts = vec![];
    for says in [None, Some("STATEMENT_MISMATCH")] {
        let (t, shelf) = offchain().await;
        *shelf.refuses.lock().unwrap() = says;
        shelf.answers.store(says.is_some(), SeqCst);
        let op = submitted(&t, true).await;
        for _ in 0..2 {
            later(&t, 120, 1);
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        }
        assert_eq!(viewed(&t).len(), 0, "{says:?}");
        assert_eq!(
            t.sdk.op().refusal(op).await.unwrap().as_deref(),
            Some("VerdictRefused")
        );
        puts.push(shelf.put.lock().unwrap().len());
    }
    assert!(puts[0] > 1, "a silent store is asked again");
    assert_eq!(puts[0], puts[1]);
}

/// PQP-0100: a valid verdict wins over every refusal, whenever it comes: after the endpoint's, and after the statement was found moved.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_after_the_refusal_is_used() {
    for moved in [false, true] {
        let (t, shelf, d) = Direct::world(true).await;
        let mut now = statement();
        now[699] ^= u8::from(moved);
        views(&t, Ok(now));
        *d.no.lock().unwrap() = Some("BUSY");
        let op = submitted(&t, true).await;
        let puts = shelf.put.lock().unwrap().len();
        assert_eq!((d.posts(), puts), (1, 1), "the endpoint first");
        *d.no.lock().unwrap() = Some("STATEMENT_MISMATCH");
        later(&t, 61, 0);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
        assert_eq!(d.posts(), 2, "its endpoint after a minute, refused");
        if moved {
            later(&t, 1, 1);
            assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
            let row = state::row(&t.sdk, &op).await.unwrap();
            assert!(crate::op::row::refused(&row));
        }
        shelf.answers.store(true, SeqCst);
        assert_eq!(t.sdk.op().resume().await.unwrap(), 1, "moved: {moved}");
        bodies(&t, 1).await;
        assert_eq!(d.posts(), 2);
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(row.refusal, None);
    }
}

/// A moved statement holds nothing for ever: past the operation's own `validUntil` at a final block its row is `Expired` as any other's,
/// its lane and its account are free, and the same burn starts anew on the same nonce. So does step 1 of a pool's hidden deposit, the
/// debit of the same facts; its row alone is written here, no proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_moved_operation_ends_and_starts_anew() {
    use crate::confidential::hold;
    use crate::op::row::pqz::{Class, Ends, Path, PoolRow};
    let (t, _, d) = Direct::world(false).await;
    views(&t, Err("AuditorKeyMoved(0x01, 1, 2)"));
    let op = submitted(&t, true).await;
    later(&t, 120, 1);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert!(crate::op::row::refused(&row));
    let step_one = state::Row {
        op: hex(&[0x51; 32]),
        entry: "mtxPoolDepositHidden".into(),
        pqz_pool: Some(PoolRow {
            class: Class::StepOne,
            group: "g".into(),
            path: Path::Gateway,
            relayer: None,
            door: None,
            ends: Ends::Shared,
            from: (0, 0),
            until: Some(1_000_000),
            n: 0,
            fee: 0,
            owes: (false, false),
            dead: false,
            variants: vec![],
        }),
        ..row.clone()
    };
    state::force(&t.sdk, &step_one).await.unwrap();
    let ops = [op.clone(), step_one.op.clone()];
    let me: W = unhex(&ua()).unwrap().try_into().unwrap();
    let token: [u8; 20] = unhex(TOKEN).unwrap().try_into().unwrap();
    let kept = async || {
        let lane = Some(alloy::primitives::U256::from(7));
        let h = hold::debit(&t.sdk, "local", (&token, "pqz"), &me, lane).await;
        h.unwrap().over(u64::MAX).0.len()
    };
    // at its last second it may still land: both hold the account, and the same burn again is this one
    let left = row.valid_until - t.chain.lock().unwrap().timestamp;
    later(&t, left, 1);
    for o in &ops {
        assert_eq!(t.sdk.op().state(o.clone()).await.unwrap(), COMMITTED);
    }
    assert_eq!(kept().await, 2);
    assert_eq!(submitted(&t, true).await, op, "the same operation");
    assert_eq!(d.posts(), 1);
    // the second after
    later(&t, 1, 1);
    for o in &ops {
        let s = t.sdk.op().state(o.clone()).await.unwrap();
        assert!(matches!(s, OpState::Expired { .. }), "{s:?}");
    }
    assert_eq!(kept().await, 0, "the account is free");
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    assert_eq!(d.posts(), 1, "an ended one is asked of nobody");
    *d.no.lock().unwrap() = None;
    let anew = submitted(&t, true).await;
    assert_ne!(anew, op);
    bodies(&t, 1).await;
    let new = state::row(&t.sdk, &anew).await.unwrap();
    assert_eq!((new.batch, new.nonce), (row.batch, row.nonce));
}

/// PQP-0143 point 3: a renewal goes on where the last request stopped. With requests shorter than the endpoints' turns, two endpoints that
/// take each and never answer, the store is reached over two renewals, and the operation lands once.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_goes_on_behind_the_endpoints_that_failed() {
    let (t, shelf) = offchain().await;
    let mut urls = vec![];
    let posts: [Arc<Mutex<usize>>; 2] = Default::default();
    for n in &posts {
        let n = n.clone();
        let answer = move |m: &str, _: &str, _: &[u8]| {
            *n.lock().unwrap() += usize::from(m == "POST");
            (202, br#"{"status":"pending"}"#.to_vec())
        };
        urls.push(fake_http::serve(Arc::new(answer)).await.0);
    }
    let e = urls
        .iter()
        .map(|u| scaas_rpc::Endpoint::new(u, scaas_rpc::Class::Named, None, None).unwrap());
    let l = scaas_rpc::NodeList::new(
        e.collect(),
        scaas_rpc::Policy::Failover,
        5_000,
        5_000,
        10_000,
    );
    let direct = Endpoints {
        client: VerifyClient::new(l.unwrap()).unwrap(),
        names: urls,
    };
    let mut lean = Lean::default();
    let store: Arc<dyn VerifyStore> = shelf.clone();
    lean.paths
        .stores
        .insert(NATIVE, vec![("shelf".into(), store)]);
    lean.paths.endpoints.insert(NATIVE, direct);
    lean.caps.insert(NATIVE, (7_856, 120, 600));
    let lean = Arc::new(lean);
    t.sdk.lean.lock().unwrap().insert("local".into(), lean);
    let asked = || {
        let puts = shelf.put.lock().unwrap().len();
        (*posts[0].lock().unwrap(), *posts[1].lock().unwrap(), puts)
    };
    submitted(&t, true).await;
    assert_eq!(asked(), (1, 0, 0));
    // each time past the request's expiry: no round finds it open a minute after it was taken
    later(&t, 120, 1);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    assert_eq!(asked(), (1, 1, 0));
    later(&t, 120, 1);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    assert_eq!(asked(), (1, 1, 1));
    shelf.answers.store(true, SeqCst);
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    bodies(&t, 1).await;
    assert_eq!(asked(), (1, 1, 1));
}

/// PQP-0143 point 2: a chain profile that names a store alone lands the operation through it, the row and its result as files.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_of_a_store_alone_lands_through_the_directory() {
    use scaas_rpc::verify::{listed, request_row, Mailbox};
    let (t, _) = offchain().await;
    let root = std::env::temp_dir().join(format!("scaas-sdk-mail-{}", std::process::id()));
    // the directory reads this machine's clock
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.chain.lock().unwrap().timestamp = now.unwrap().as_secs();
    let signer = PqzSignerConfig {
        ua: hex(&NATIVE),
        endpoints: vec![],
        stores: vec![PqzStoreConfig {
            name: "mail".into(),
            adapter: "dir".into(),
            place: root.to_str().unwrap().into(),
        }],
        sig_max: None,
        request_max_secs: None,
        valid_max_secs: None,
    };
    let lean = Lean::of(&[signer], |e| crate::list(e, scaas_rpc::Policy::Failover)).unwrap();
    let lean = Arc::new(lean);
    t.sdk.lean.lock().unwrap().insert("local".into(), lean);
    let op = submitted(&t, true).await;
    assert_eq!(t.sdk.op().state(op).await.unwrap(), COMMITTED);
    // the signer's side of the same directory
    let mail = scaas_rpc::verify_store::Dir::open(
        &root,
        scaas_rpc::verify_store::StoreLimits {
            request_json: 1 << 20,
            request_abi: 1 << 20,
            request_max_secs: 600,
            clock: Arc::new(|| 0),
        },
    )
    .unwrap();
    let rows = listed(&mail, &NATIVE, 9).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = request_row(&mail, &rows[0].row_id, |_| 1 << 20).await;
    let row: Value = serde_json::from_slice(&row.unwrap().unwrap().0).unwrap();
    let mut answer = result(&row["request"], &id_of(&row["request"]), None);
    answer["expiresAt"] = row["expiresAt"].clone();
    let answer = answer.to_string();
    mail.put_result(answer.as_bytes(), verify::Encoding::Json)
        .await
        .unwrap();
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    bodies(&t, 1).await;
    std::fs::remove_dir_all(root).unwrap();
}

#[path = "offchain_tests.rs"]
mod offchain;
