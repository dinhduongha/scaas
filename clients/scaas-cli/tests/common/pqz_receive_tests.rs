// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's receive calls through the binary (PQP-0116, PQP-0126; PQZ pool L6 Task 5): each step shown with its terms and asked
//! on its own, a later one never sent on an answer another process was given, and a plan of this pool's alone. UNAUDITED.
use super::receive_tests::{paid, Live};
use super::registry_world::*;
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

/// The payment KEM family of the PQZ pool.
pub const FAMILY: u64 = 2;

pub fn world(tag: &str, versions: &[u64], request: Option<u64>) -> (World, Arc<Mutex<Registry>>) {
    let w = World::with(tag, |p| p["gas_opt_in"] = json!(["reference"]));
    let r = registry(&w);
    receiver_of(&w, &r, FAMILY, versions, request);
    pqz_world::token(&w, TOKEN);
    (w, r)
}

/// A call whose flags are the request's fields.
fn plan(w: &World, call: &str, req: &Value, answers: &str) -> Output {
    let mut a = vec!["confidential".to_string(), format!("pqz-anon-{call}")];
    a.extend(as_flags(req));
    w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), answers)
}

/// A call that takes the request whole, with its other flags.
pub fn on(w: &World, call: &str, more: &[&str], answers: &str) -> Output {
    let (call, req) = (format!("pqz-anon-{call}"), paid(w, 1, false).to_string());
    let head = ["confidential", &call, "--req", &req];
    w.run(&[&head, more].concat(), answers)
}

pub fn confirm_dedications(w: &World) {
    let o = on(w, "dedications-confirm", &["--entries", "[]"], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
}

fn sent(r: &Mutex<Registry>) -> Vec<&'static str> {
    r.lock().unwrap().sent.iter().map(|s| s.0).collect()
}

/// A first receive publishes its KEM record first: shown with the call's steps, its terms and the quote, and asked, before anything
/// is signed or sent; the request itself is asked for once the record is there.
#[test]
fn a_first_pqz_receive_asks_before_its_kem_record() {
    let (w, r) = world("pqz-rx-first", &[], None);
    let o = plan(&w, "request", &paid(&w, 1, false), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(err(&o).contains("nothing was signed or sent"));
    let v = lines(&o)[0].clone();
    assert_eq!(v["call"], "Request");
    assert_eq!(v["steps"].as_array().unwrap().len(), 2, "{v}");
    assert!(v["steps"][0]["PublishKem"].is_object(), "{v}");
    assert!(v["steps"][1]["Request"].is_object(), "{v}");
    assert!(v["terms"].is_array() && !v["review"].as_array().unwrap().is_empty());
    assert!(v["quote"]["gas_limit"].as_u64().unwrap() > 0, "{v}");
    assert!(sent(&r).is_empty());
    let o = plan(&w, "request", &paid(&w, 1, false), "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    assert_eq!(r.lock().unwrap().kem, [(FAMILY, 1)].into(), "the family");
    let v = lines(&o).pop().unwrap();
    assert!(v["sent"][0]["state"]["Landed"].is_object(), "{v}");
    let form: Value = serde_json::from_str(v["request"].as_str().unwrap()).unwrap();
    assert_eq!(form["kemVersion"], "0x0000000000000001");
    // the hash of the token's own instance: 64 bytes
    assert_eq!(form["aK"].as_str().unwrap().len(), 2 + 128, "{form}");
    assert!(v["owed"].is_null());
}

/// A republication declined once its KEM record landed: the record's operation and state, what payers by UA use till then, and a
/// signed request that anyone may still land.
#[test]
fn a_declined_pqz_republication_says_what_was_sent() {
    let declined = |w: &World| {
        let o = plan(w, "publish-kem", &paid(w, 7, true), "y\nn\n");
        assert_eq!(code(&o), "NotConfirmed", "{} {}", out(&o), err(&o));
        assert!(!err(&o).contains("nothing was signed"), "{}", err(&o));
        assert!(err(&o).contains("this step was not signed or sent"));
        let v = lines(&o).pop().unwrap()["receive"].clone();
        assert_eq!(v["ended"], "declined");
        assert!(v["step"]["PublishRequest"].is_object(), "{v}");
        let was = &v["sent"][0];
        assert!(was["op"].is_string() && was["state"]["Landed"].is_object());
        v["notice"].clone()
    };
    let (w, r) = world("pqz-rx-published", &[1], Some(1));
    confirm_dedications(&w);
    let n = declined(&w);
    assert_eq!((&n["published"], &n["pending"]), (&json!(1), &json!(false)));
    let by_ua = |n: &Value| n["by_ua"].as_str().unwrap().to_string();
    assert!(by_ua(&n).contains("under version 1"), "{n}");
    assert!(n["warning"].is_null());
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    let (w, r) = world("pqz-rx-pending", &[1], None);
    confirm_dedications(&w);
    r.lock().unwrap().fate = Fate::Waits;
    let o = plan(&w, "publish-request", &paid(&w, 1, false), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    // another transaction took the payer's nonce: the request stays signed, and is not there
    w.chain.lock().unwrap().tx_count += 1;
    r.lock().unwrap().fate = Fate::Lands;
    let n = declined(&w);
    let want = (&Value::Null, &json!(true));
    assert_eq!((&n["published"], &n["pending"]), want);
    assert!(by_ua(&n).contains("no request is published"), "{n}");
    let warning = n["warning"].as_str().unwrap();
    assert!(warning.contains("anyone may land it"), "{n}");
}

/// A KEM record that is not there refuses the receive, whose request waits for it, and names this pool's own next command; the last
/// step in flight ends `Ok` ([`a_declined_pqz_republication_says_what_was_sent`]).
#[test]
fn a_pqz_step_that_did_not_land_is_refused() {
    let (w, r) = world("pqz-rx-kem-lost", &[], None);
    let first = |w: &World| plan(w, "request", &paid(w, 1, false), "y\ny\n");
    let ended = |o: &Output| {
        assert_eq!(code(o), "WriteNotLanded", "{} {}", out(o), err(o));
        assert!(err(o).contains("setPaymentKemKey"), "{}", err(o));
        lines(o).pop().unwrap()["receive"].clone()
    };
    r.lock().unwrap().fate = Fate::Reverts;
    let v = ended(&first(&w));
    assert!(v["ended"]["state"]["Reverted"].is_object(), "{v}");
    let (w, r) = world("pqz-rx-kem-waits", &[], None);
    r.lock().unwrap().fate = Fate::Waits;
    let v = ended(&first(&w));
    assert!(v["ended"]["state"]["InFlight"].is_object(), "{v}");
    assert!(v["owed"].is_string(), "{v}");
    let next = v["next"].as_str().unwrap();
    assert!(next.contains("`confidential pqz-anon-receive-next`"), "{v}");
    let (w, _r) = world("pqz-rx-kem-there", &[], None);
    let o = first(&w);
    assert_eq!(code(&o), "Ok", "the landed control: {}", err(&o));
}

/// The step owed after a stop, in a new process: `receive-resume` has no confirmation there and sends nothing; `receive-next` shows
/// the step again and asks.
#[test]
fn an_owed_pqz_step_is_asked_again_in_a_new_process() {
    let (w, r) = world("pqz-rx-owed", &[1], Some(1));
    confirm_dedications(&w);
    let o = plan(&w, "publish-kem", &paid(&w, 7, true), "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let o = plan(&w, "receive-owed", &paid(&w, 1, false), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o)[0].clone();
    let owed = if v.is_array() { &v[0] } else { &v["value"][0] };
    let want = (&json!(7), &json!(false));
    assert_eq!((&owed["waits_for"], &owed["confirmed"]), want, "{v}");
    let group = owed["group"].as_str().unwrap().to_string();
    let o = on(&w, "receive-resume", &["--group", &group], "y\n");
    assert_eq!(code(&o), "ConfirmationMissing", "{}", err(&o));
    let shown = lines(&o)[0]["note"].as_str().unwrap().to_string();
    assert!(shown.contains("pqz-anon-receive-next"), "{shown}");
    assert_eq!(sent(&r), ["setPaymentKemKey"], "sent on no confirmation");
    let o = on(&w, "receive-next", &["--group", &group], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(err(&o).contains("this step was not signed or sent"));
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    r.lock().unwrap().fate = Fate::Waits;
    let o = on(&w, "receive-next", &["--group", &group], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["setPaymentKemKey", "setPaymentRequest"]);
}

/// In a session the plan is an object with its own rows and its quote; the other pool's submit refuses it and sends nothing; its own
/// sends it once, on the terms it was shown with, and the owed step goes by `receive-resume` in the process given the answer.
#[test]
fn a_sessions_pqz_plan_is_its_own_pools() {
    let (w, r) = world("pqz-rx-session", &[1], Some(1));
    confirm_dedications(&w);
    let made = |s: &mut Live| {
        let head = ["--as", "p", "confidential", "pqz-anon-publish-kem"];
        let mut make: Vec<String> = head.map(String::from).into();
        make.extend(as_flags(&paid(&w, 7, true)));
        s.say(json!(make), 1)[0]["receive"].clone()
    };
    let quote = json!([
        "--as",
        "q",
        "confidential",
        "pqz-anon-receive-quote",
        "--plan",
        "p"
    ]);
    let submit = |pool: &str| {
        let call = format!("{pool}-anon-receive-submit");
        json!(["confidential", call, "--plan", "p", "--quote", "q"])
    };
    let mut s = Live::new(&w);
    made(&mut s);
    s.say(quote.clone(), 1);
    assert_eq!(s.refused(submit("zether")), "PreparedUnknown");
    assert!(sent(&r).is_empty(), "the other pool's submit sent it");

    let mut s = Live::new(&w);
    let p = made(&mut s);
    for row in ["group", "call", "steps", "terms", "review"] {
        let got = s.say(json!(["anon-receive", row, "--plan", "p"]), 1);
        assert_eq!(got[0][row], p[row], "{row}");
    }
    s.say(quote, 1);
    let v = s.say(submit("pqz"), 2);
    assert_eq!(v[0]["terms"], p["terms"], "shown at the confirm");
    let got = v[1].clone();
    assert_eq!(got["owed"], p["group"], "{got}");
    assert!(got["state"].is_object(), "how its send went: {got}");
    let op = got["op"].as_str().unwrap().to_string();
    let landed = (0..300).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let v = s.say(json!(["op", "state", "--op", op]), 1);
        v[0].to_string().contains("Landed")
    });
    assert!(landed);
    let (req, group) = (paid(&w, 1, false).to_string(), p["group"].clone());
    let call = "pqz-anon-receive-resume";
    let resume = json!(["confidential", call, "--req", req, "--group", group]);
    let v = s.say(resume, 2);
    assert_eq!(v[0]["owed"]["confirmed"], true, "{}", v[0]);
    assert!(
        v[1]["op"].is_string() && !v[1]["state"].is_null(),
        "{}",
        v[1]
    );
    let again = s.refused(submit("pqz"));
    let once = ["PreparedUnknown", "PreparedStale"];
    assert!(once.contains(&again.as_str()), "submitted twice: {again}");
    assert_eq!(sent(&r)[0], "setPaymentKemKey");
}

/// A wallet restored on a chain that lists versions of its UA has no dedications: a request is refused by name until they are confirmed,
/// each entry printed before the answer and one flag, 1,025 of them refused.
#[test]
fn a_restored_wallets_pqz_request_waits_for_its_dedications() {
    let (w, r) = world("pqz-rx-restored", &[1, 7], None);
    let ask = || plan(&w, "request", &paid(&w, 1, false), "y\n");
    let o = ask();
    assert_eq!(code(&o), "KemDedicationsUnconfirmed", "{}", err(&o));
    let entry = json!({"chain_uid": fake_chain::uid(), "token": TOKEN, "version": 7}).to_string();
    let many: Vec<&str> = (0..1_025).flat_map(|_| ["--entries", &*entry]).collect();
    let o = on(&w, "dedications-confirm", &many, "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    let one = ["--entries", &format!("[{entry}]")];
    let o = on(&w, "dedications-confirm", &one, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o)[0].clone();
    assert_eq!(shown["dedications"][0]["version"], 7, "{shown}");
    assert_eq!(shown["dedications"][0]["token"], TOKEN);
    assert_eq!(code(&ask()), "KemDedicationsUnconfirmed", "kept on `n`");
    let o = on(&w, "dedications-confirm", &one, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    // version 7 is this token's own now
    assert_eq!(code(&ask()), "KemVersionDedicated");
    let o = plan(&w, "request", &paid(&w, 7, false), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(lines(&o).pop().unwrap()["request"].is_string());
    // a hidden payout is offered by a UA that has a key at the token's scope
    pqz_world::answer(
        &w,
        World::REGISTRY,
        pqz_world::selector("pqzKeyOf(bytes32)"),
        &[0; 128],
    );
    let mut hidden = paid(&w, 7, false);
    hidden["hidden_payout"] = json!(true);
    let o = plan(&w, "request", &hidden, "y\n");
    assert_eq!(code(&o), "PayoutBundleNotCurrent", "{}", err(&o));
    assert!(sent(&r).is_empty(), "a request is off chain");
}
