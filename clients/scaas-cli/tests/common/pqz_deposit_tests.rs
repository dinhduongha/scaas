// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's deposits through the binary (PQP-0091, PQP-0114, PQP-0116; PQZ pool L6 Task 6): the payee's terms are the confirmed
//! ones, the review is the SDK's, a no posts nothing, step 2 is asked for by itself and its states are answers. UNAUDITED.
use super::deposit_tests::{by_request, row};
use super::exit_tests::{posts, FAR};
use super::pqz_read_tests::{cmd, line, scan_req, V};
use super::pqz_receive_tests::world;
use super::pqz_view_key_tests::kems;
use super::pqz_world::{self as pqz, Served};
use super::read_tests::only;
use super::registry_world::*;
use super::zether_world::hex;
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

pub const PUBLIC: &str = "mtxPoolDepositPublic";
const STEP_ONE: &str = "mtxPoolDepositHidden";
const STEP_TWO: &str = "mtxPoolDepositComplete";

/// A served pool whose gateway takes `e`; the payee's payment KEM version 1 is listed.
pub fn taking(tag: &str, e: &[&str]) -> (World, Arc<Mutex<Served>>) {
    let (mut w, _r) = world(tag, &[1], None);
    w.base.extend(["--path", "Gateway"].map(String::from));
    let s = pqz::pool(&w, TOKEN);
    s.lock().unwrap().kems = kems(&[1]);
    pqz::lists(&w, TOKEN, e);
    (w, s)
}

pub fn key(w: &World) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": 0}})
}

/// A call whose flags are the fields of `req`, answered `answers`.
pub fn asked(w: &World, call: &str, req: &Value, answers: &str) -> Output {
    let mut a = vec!["confidential".to_string(), format!("pqz-anon-{call}")];
    a.extend(as_flags(req));
    w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), answers)
}

pub fn terms(w: &World, payee: &Value) -> Output {
    let r = json!({"chain": "local", "token": TOKEN, "payee": payee});
    asked(w, "payee-terms", &r, "")
}

/// The refusals of a payee's request, each with the payee it is of.
fn refused_payees(s: &Served) -> [(&'static str, Value, &'static str); 3] {
    let elsewhere = Served {
        token: "0x5ca00000000000000000000000000000000000c2".into(),
        ..Default::default()
    };
    let mut unlike = pqz::request(s, P256, 3);
    unlike["kemPkHash"] = json!(hex(&[7; 32]));
    let other = pqz::request(&elsewhere, P256, 3);
    let none = json!({"Published": {"ua": hex(&ua(P256))}});
    [
        (
            "another pool's request",
            by_request(&other),
            "AnonRequestForeign",
        ),
        (
            "another key than its hash's",
            by_request(&unlike),
            "KemHashMismatch",
        ),
        ("nothing published", none, "AnonRequestNone"),
    ]
}

/// A public deposit to a payee: its terms read first and handed back, shown and asked, posted once at a yes, its note the payee's. A
/// request replaced since the terms were confirmed, another pool's, one whose key is not its hash's, and a UA with none published are
/// refused by name, nothing asked or posted.
#[test]
fn a_public_pqz_deposit_pays_the_confirmed_terms() {
    let (w, s) = taking("pqz-dep-public", &[PUBLIC]);
    let ask = by_request(&pqz::request(&s.lock().unwrap(), P256, 3));
    let t = only(&terms(&w, &ask));
    assert_eq!((&t["k"], &t["kemVersion"]), (&json!(3), &json!(1)), "{t}");
    let paying = |payee: &Value, t: &Value| {
        json!({"seed": w.seed, "key": key(&w), "chain": "local", "token": TOKEN, "denomination": V.to_string(), "payee": payee,
            "confirmed": t, "valid_until_block": FAR})
    };
    let refused = refused_payees(&s.lock().unwrap());
    for (what, payee, name) in refused {
        assert_eq!(code(&terms(&w, &payee)), name, "{what}");
        let o = asked(&w, "deposit-public", &paying(&payee, &t), "y\n");
        assert_eq!(code(&o), name, "{what}: {}", err(&o));
        assert_eq!(out(&o), "", "{what}: asked");
    }
    let next = by_request(&pqz::request(&s.lock().unwrap(), P256, 4));
    let o = asked(&w, "deposit-public", &paying(&next, &t), "y\n");
    assert_eq!(code(&o), "Argument");
    let good = paying(&ask, &t);
    let o = asked(&w, "deposit-public", &good, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o)[0]["review"].clone();
    assert_eq!(row(&review, "payee.recipient"), t["recipient"]);
    assert_eq!(posts(&w), 0, "posted without a yes");
    let o = asked(&w, "deposit-public", &good, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    let (no, _) = s.lock().unwrap().land(&pqz::job(&w));
    let got = only(&cmd(&w, "scan", &["--req", &scan_req(&w, P256)]));
    let amount = json!({"Value": {"amount": V.to_string()}});
    assert_eq!(line(&got, no)["value"], amount, "the payee's: {got}");
}

/// A pool without association on a chain with the precompiles, whose hidden deposit, its signer's checks and step 2 the reference
/// table prices: it has no row of an ML-DSA check in software, and a step 1 without one is `GasUnquoted` (CLI-SDK-0009).
fn plain(w: &World, s: &Mutex<Served>) {
    pqz::precompile(w);
    let mut s = s.lock().unwrap();
    (s.association, s.step) = (0, 0);
}

pub fn hidden(w: &World) -> Value {
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let envelope = json!({"valid_until": now.as_secs() + 900, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null});
    json!({"seed": w.seed, "key": key(w), "key_version": 0, "chain": "local", "token": TOKEN, "amount": "1000",
        "valid_until_block": FAR, "envelope": envelope})
}

/// A hidden deposit whose step 2 does not fit the block, or that nothing would send, one to a payee it cannot pay and one on a token of
/// another set: refused by name, nothing proved, asked or posted. The control is
/// [`a_hidden_pqz_deposit_is_asked_step_by_step`].
#[test]
fn a_hidden_pqz_deposit_is_refused_before_its_step_one() {
    let (w, s) = taking("pqz-dep-refused", &[STEP_ONE]);
    plain(&w, &s);
    pqz::holds(&w, &mut s.lock().unwrap(), MLDSA65, 5000);
    let no = |what: &str, r: &Value, name: &str| {
        let o = asked(&w, "deposit-hidden", r, "y\n");
        assert_eq!(code(&o), name, "{what}: {}", err(&o));
        assert_eq!(out(&o), "", "{what}: asked");
    };
    let r = hidden(&w);
    no("no gateway lists step 2", &r, "SubmitPathNone");
    pqz::lists(&w, TOKEN, &[STEP_ONE, STEP_TWO]);
    let limit = std::mem::replace(&mut w.chain.lock().unwrap().block_gas_limit, 1_000_000);
    no("step 2 over the block", &r, "AnonDepositUnavailable");
    w.chain.lock().unwrap().block_gas_limit = limit;
    // taken before the calls: the chain answers from the same state
    let ask = by_request(&pqz::request(&s.lock().unwrap(), P256, 3));
    let payees = refused_payees(&s.lock().unwrap());
    let t = only(&terms(&w, &ask));
    for (what, payee, name) in payees {
        let mut r = r.clone();
        (r["payee"], r["confirmed"]) = (payee, t.clone());
        no(what, &r, name);
    }
    pqz::set_id(&w, TOKEN, &[9; 32]);
    no("another set", &r, "PqzSetMismatch");
    let c = w.chain.lock().unwrap();
    assert_eq!((c.bodies.len(), c.sent.len()), (0, 0));
}

/// The two transactions of a hidden deposit, each reviewed, asked and posted by itself: step 1's review says that a step 2 follows; step 2
/// is ready once step 1 is in a scan, is answered as out with its operation while it may land, and as landed once the note is made. No
/// state is an error, and none but the ready one sends.
#[test]
fn a_hidden_pqz_deposit_is_asked_step_by_step() {
    let (w, s) = taking("pqz-dep-hidden", &[STEP_ONE, STEP_TWO]);
    plain(&w, &s);
    pqz::holds(&w, &mut s.lock().unwrap(), MLDSA65, 5000);
    let r = hidden(&w);
    let o = asked(&w, "deposit-hidden", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o).pop().unwrap()["review"].clone();
    assert_eq!(row(&review, "request.amount"), "1000");
    assert!(
        row(&review, "step2").contains("a second transaction"),
        "{review}"
    );
    assert_eq!(posts(&w), 0, "posted without a yes");
    let o = asked(&w, "deposit-hidden", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);

    let mut scan: Value = serde_json::from_str(&scan_req(&w, MLDSA65)).unwrap();
    scan["signer"] = key(&w);
    let two = |no: u64, answer: &str| {
        let args = ["--req", &scan.to_string(), "--deposit-no", &no.to_string()];
        let head = ["confidential", "pqz-anon-deposit-complete"];
        let until = ["--valid-until-block", &FAR.to_string()];
        w.run(&[&head[..], &args, &until].concat(), answer)
    };
    assert_eq!(code(&two(0, "y\n")), "Argument", "no scan names it yet");
    let no = pqz::land_hidden(&w, &mut s.lock().unwrap(), &pqz::job(&w));
    pqz::later(&w);
    let own = scan.to_string();
    let got = only(&cmd(&w, "scan", &["--req", &own]));
    let n = line(&got, no);
    assert_eq!(n["state"], "Pending", "{got}");
    assert_eq!(n["value"], json!({"Value": {"amount": "1000"}}), "{got}");
    assert_eq!(code(&two(no + 1, "y\n")), "Argument", "no such deposit");
    let o = two(no, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o).pop().unwrap();
    assert_eq!(shown["entry"], STEP_TWO);
    assert_eq!(row(&shown["review"], "deposit"), no.to_string());
    assert_eq!(posts(&w), 1, "step 2 posted without a yes");
    let o = two(no, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 2);
    let op = lines(&o).pop().unwrap()["op"].clone();
    // its operation is out: named, nothing asked or sent again
    let v = only(&two(no, "y\n"));
    assert_eq!(v, json!({"step_two": {"Waits": {"op": op}}}));
    assert_eq!(posts(&w), 2, "sent again");
    pqz::completes(&mut s.lock().unwrap(), no, &pqz::job(&w));
    pqz::later(&w);
    assert_eq!(only(&two(no, "y\n")), json!({"step_two": "Landed"}));
    assert_eq!(posts(&w), 2);
    let got = only(&cmd(&w, "scan", &["--req", &own]));
    assert_eq!(line(&got, no)["state"], "Spendable", "{got}");
}
