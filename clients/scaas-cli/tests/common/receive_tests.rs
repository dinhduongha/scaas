// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's receive calls through the binary (ZAP-0077, ZAP-0078, ZAP-0087; Zether pool L6 Task 5): each step shown with its terms
//! and asked on its own, a later one never sent on an answer another process was given. UNAUDITED.
use super::registry_world::*;
use super::*;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};

/// A world whose registry holds the receiver with its KEM `versions`, and the version of its published request.
pub fn world(tag: &str, versions: &[u64], request: Option<u64>) -> (World, Arc<Mutex<Registry>>) {
    let w = World::with(tag, |p| p["gas_opt_in"] = json!(["reference"]));
    let r = registry(&w);
    receiver(&w, &r, versions, request);
    (w, r)
}

/// A receive request paid for by the seed's own `evm` key.
pub fn paid(w: &World, version: u64, dedicated: bool) -> Value {
    let mut r = receive_request(&w.seed, version);
    r["payer"] = json!({"Native": {"seed": w.seed, "network": "evm", "index": 0}});
    if dedicated {
        r["dedicate"] = json!([]);
    }
    r
}

pub fn plan(w: &World, call: &str, req: &Value, answers: &str) -> Output {
    let mut a = vec!["confidential".to_string(), format!("zether-anon-{call}")];
    a.extend(as_flags(req));
    w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), answers)
}

/// A call that takes the request whole, with its other flags.
pub fn on(w: &World, call: &str, more: &[&str], answers: &str) -> Output {
    let (call, req) = (format!("zether-anon-{call}"), paid(w, 1, false).to_string());
    w.run(
        &[&["confidential", &call, "--req", &req], more].concat(),
        answers,
    )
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
fn a_first_receive_asks_before_its_kem_record() {
    let (w, r) = world("rx-first", &[], None);
    let o = plan(&w, "request", &paid(&w, 1, false), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(err(&o).contains("nothing was signed or sent"));
    let v = lines(&o)[0].clone();
    assert_eq!(v["call"], "Request");
    assert_eq!(v["steps"].as_array().unwrap().len(), 2, "{v}");
    assert!(
        v["steps"][0]["PublishKem"].is_object() && v["steps"][1]["Request"].is_object(),
        "{v}"
    );
    assert!(v["terms"].is_array() && !v["review"].as_array().unwrap().is_empty());
    assert!(v["quote"]["gas_limit"].as_u64().unwrap() > 0, "{v}");
    assert!(sent(&r).is_empty());
    let o = plan(&w, "request", &paid(&w, 1, false), "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    let v = lines(&o).pop().unwrap();
    assert!(v["sent"][0]["state"]["Landed"].is_object(), "{v}");
    let form: Value = serde_json::from_str(v["request"].as_str().unwrap()).unwrap();
    assert_eq!(form["kemVersion"], "0x0000000000000001");
    assert!(v["owed"].is_null());
}

/// A republication declined once its KEM record landed: the record's operation and state, what payers by UA use till then, and a
/// signed request that anyone may still land.
#[test]
fn a_declined_republication_says_what_was_sent() {
    let declined = |w: &World| {
        let o = plan(w, "publish-kem", &paid(w, 7, true), "y\nn\n");
        assert_eq!(code(&o), "NotConfirmed", "{} {}", out(&o), err(&o));
        assert!(
            !err(&o).contains("nothing was signed or sent"),
            "{}",
            err(&o)
        );
        assert!(err(&o).contains("this step was not signed or sent"));
        let v = lines(&o).pop().unwrap()["receive"].clone();
        assert_eq!(v["ended"], "declined");
        assert!(v["step"]["PublishRequest"].is_object(), "{v}");
        assert!(
            v["sent"][0]["op"].is_string() && v["sent"][0]["state"]["Landed"].is_object(),
            "{v}"
        );
        v["notice"].clone()
    };
    let (w, r) = world("rx-published", &[1], Some(1));
    confirm_dedications(&w);
    let n = declined(&w);
    assert_eq!((&n["published"], &n["pending"]), (&json!(1), &json!(false)));
    assert!(
        n["by_ua"].as_str().unwrap().contains("under version 1"),
        "{n}"
    );
    assert!(n["warning"].is_null());
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    let (w, r) = world("rx-pending", &[1], None);
    confirm_dedications(&w);
    r.lock().unwrap().fate = Fate::Waits;
    let o = plan(&w, "publish-request", &paid(&w, 1, false), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert!(v["sent"][0]["state"]["InFlight"].is_object(), "{v}");
    // another transaction took the payer's nonce: the request stays signed, and is not there
    w.chain.lock().unwrap().tx_count += 1;
    r.lock().unwrap().fate = Fate::Lands;
    let n = declined(&w);
    assert_eq!(
        (&n["published"], &n["pending"]),
        (&Value::Null, &json!(true))
    );
    assert!(
        n["by_ua"]
            .as_str()
            .unwrap()
            .contains("no request is published"),
        "{n}"
    );
    assert!(
        n["warning"]
            .as_str()
            .unwrap()
            .contains("anyone may land it"),
        "{n}"
    );
}

/// A step whose write is not there refuses the receive, as a registration's does: reverted, refused by its own simulation after its
/// `y`, or in flight where a later step waits for it. Landed, or the last one and in flight, it ends `Ok`.
#[test]
fn a_step_that_did_not_land_is_refused() {
    let ended = |o: &Output, entry: &str| {
        assert_eq!(code(o), "WriteNotLanded", "{} {}", out(o), err(o));
        assert!(err(o).contains(entry), "{}", err(o));
        lines(o).pop().unwrap()["receive"].clone()
    };
    let warned = |v: &Value| {
        let w = v["notice"]["warning"].as_str().unwrap_or_default();
        w.contains("a signed request did not land: anyone may land it")
    };
    // the KEM record of a first receive, whose request waits for it
    let (w, r) = world("rx-kem-lost", &[], None);
    let first = || plan(&w, "request", &paid(&w, 1, false), "y\ny\n");
    r.lock().unwrap().fate = Fate::Reverts;
    let v = ended(&first(), "setPaymentKemKey");
    assert!(v["ended"]["state"]["Reverted"].is_object(), "{v}");
    assert!(v["sent"][0]["op"].is_string() && v["ended"]["kept"].is_null());
    assert!(v["notice"].is_null(), "no request was signed: {v}");
    r.lock().unwrap().fate = Fate::Lands;
    let o = first();
    assert_eq!(code(&o), "Ok", "the landed control: {}", err(&o));
    let (w, r) = world("rx-kem-waits", &[], None);
    r.lock().unwrap().fate = Fate::Waits;
    let v = ended(
        &plan(&w, "request", &paid(&w, 1, false), "y\ny\n"),
        "setPaymentKemKey",
    );
    assert!(v["ended"]["state"]["InFlight"].is_object(), "{v}");
    assert!(v["owed"].is_string(), "{v}");
    assert!(v["next"]
        .as_str()
        .unwrap()
        .contains("zether-anon-receive-next"));

    // a request published, the last step
    let (w, r) = world("rx-request-lost", &[1], None);
    confirm_dedications(&w);
    let publish = |answer: &str| plan(&w, "publish-request", &paid(&w, 1, false), answer);
    r.lock().unwrap().fate = Fate::Reverts;
    let v = ended(&publish("y\n"), "setPaymentRequest");
    assert!(v["ended"]["state"]["Reverted"].is_object(), "{v}");
    assert!(warned(&v), "{v}");
    let (w, r) = world("rx-request-refused", &[1], None);
    confirm_dedications(&w);
    let publish = |answer: &str| plan(&w, "publish-request", &paid(&w, 1, false), answer);
    let o = publish("n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(lines(&o).pop().unwrap()["receive"]["notice"].is_null());
    // from the call after the quote's on, as many as the declined run made
    let n = r.lock().unwrap().called["setPaymentRequest"];
    r.lock().unwrap().refuse = Some(("setPaymentRequest", 2 * n + 1));
    let v = ended(&publish("y\n"), "setPaymentRequest");
    let refused = json!({"InFlight": {"detail": "SimRefused"}});
    assert_eq!(v["ended"]["state"], refused, "{v}");
    assert!(v["ended"]["refusal"].is_string(), "{v}");
    assert!(v["ended"]["kept"].as_str().unwrap().contains("op resend"));
    let saw = "the endpoint has seen the signed write";
    assert_eq!(v["ended"]["endpoint"], saw, "{v}");
    assert!(warned(&v), "{v}");
    assert!(sent(&r).is_empty());
    r.lock().unwrap().refuse = None;
    assert_eq!(code(&publish("y\n")), "PreparedStale", "it is kept");
}

/// The step owed after a stop, in a new process: `receive-resume` has no confirmation there and sends nothing; `receive-next` shows
/// the step again and asks.
#[test]
fn an_owed_step_is_asked_again_in_a_new_process() {
    let (w, r) = world("rx-owed", &[1], Some(1));
    confirm_dedications(&w);
    let o = plan(&w, "publish-kem", &paid(&w, 7, true), "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let mut a = vec![
        "confidential".to_string(),
        "zether-anon-receive-owed".into(),
    ];
    a.extend(as_flags(&paid(&w, 1, false)));
    let o = w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let owed = lines(&o)[0].clone();
    let owed = if owed.is_array() {
        owed
    } else {
        owed["value"].clone()
    };
    assert_eq!(
        (&owed[0]["waits_for"], &owed[0]["confirmed"]),
        (&json!(7), &json!(false)),
        "{owed}"
    );
    let group = owed[0]["group"].as_str().unwrap().to_string();
    let o = on(&w, "receive-resume", &["--group", &group], "y\n");
    assert_eq!(code(&o), "ConfirmationMissing", "{}", err(&o));
    assert_eq!(sent(&r), ["setPaymentKemKey"], "sent on no confirmation");
    let o = on(&w, "receive-next", &["--group", &group], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(err(&o).contains("this step was not signed or sent"));
    assert_eq!(sent(&r), ["setPaymentKemKey"]);
    // the step before by the list the answer names
    assert!(
        lines(&o)[0]["earlier"]
            .as_str()
            .unwrap()
            .contains("wallet history"),
        "{}",
        out(&o)
    );
    let ua = zether_world::hex(&ua(P256));
    let o = w.run(
        &[
            "wallet",
            "history",
            "--account",
            &ua,
            "--chain",
            "local",
            "--limit",
            "1",
        ],
        "",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let ops = lines(&o)[0]["ops"].clone();
    assert!(
        ops[0]["op"].is_string() && ops[0]["entry"] == "setPaymentKemKey",
        "{ops}"
    );
    r.lock().unwrap().fate = Fate::Waits;
    let o = on(&w, "receive-next", &["--group", &group], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["setPaymentKemKey", "setPaymentRequest"]);
}

/// A session of `w` that answers every confirm `y` (`--yes`), told one command at a time.
pub struct Live {
    child: std::process::Child,
    say: std::process::ChildStdin,
    out: BufReader<std::process::ChildStdout>,
}

impl Live {
    pub fn new(w: &World) -> Live {
        let on = |n: &str, t: &str| w.file(n, &format!("{t}\n"), 0o600);
        let mut child = Command::new("setsid")
            .args([
                "-w",
                "sh",
                "-c",
                "exec \"$0\" \"$@\" 3<\"$SCAAS_TEST_P\" 4<\"$SCAAS_TEST_Q\"",
                BIN,
            ])
            .args(&w.base)
            .args([
                "--unlock",
                &w.seed,
                "--passphrase-fd",
                "4",
                "--yes",
                "session",
            ])
            .env("SCAAS_TEST_P", on("p", PPASS))
            .env("SCAAS_TEST_Q", on("q", PASS))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (say, out) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        Live {
            child,
            say,
            out: BufReader::new(out),
        }
    }

    /// One command, and the `n` lines it prints.
    pub fn say(&mut self, line: Value, n: usize) -> Vec<Value> {
        writeln!(self.say, "{line}").unwrap();
        let mut one = || {
            let mut l = String::new();
            self.out.read_line(&mut l).unwrap();
            serde_json::from_str(&l).unwrap_or_else(|_| panic!("{line}: {l:?}"))
        };
        (0..n).map(|_| one()).collect()
    }

    /// The session's end: what its last command, `line`, was refused with.
    pub fn refused(mut self, line: Value) -> String {
        writeln!(self.say, "{line}").unwrap();
        drop(self.say);
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut self.out, &mut rest).unwrap();
        code(&self.child.wait_with_output().unwrap())
    }
}

/// In a session the plan is an object: its own rows, its quote, its submit on the terms it was shown with, once; the owed step goes by
/// `receive-resume` in the process that was given the answer.
#[test]
fn a_sessions_receive_goes_on_by_its_own_confirmation() {
    let (w, r) = world("rx-session", &[1], Some(1));
    confirm_dedications(&w);
    let mut s = Live::new(&w);
    let c = |call: &str, more: &[&str]| json!([&["confidential", call], more].concat());
    let mut make = vec![
        "--as".to_string(),
        "p".into(),
        "confidential".into(),
        "zether-anon-publish-kem".into(),
    ];
    make.extend(as_flags(&paid(&w, 7, true)));
    let p = s.say(json!(make), 1)[0]["receive"].clone();
    for (row, key) in [
        ("group", "group"),
        ("call", "call"),
        ("steps", "steps"),
        ("terms", "terms"),
        ("review", "review"),
    ] {
        let got = s.say(json!(["zether-anon-receive", row, "--plan", "p"]), 1);
        assert_eq!(got[0][key], p[key], "{row}");
    }
    let quote = json!([
        "--as",
        "q",
        "confidential",
        "zether-anon-receive-quote",
        "--plan",
        "p"
    ]);
    s.say(quote, 1);
    let submit = c(
        "zether-anon-receive-submit",
        &["--plan", "p", "--quote", "q"],
    );
    let v = s.say(submit.clone(), 2);
    assert_eq!(
        v[0]["terms"], p["terms"],
        "the terms are shown at the confirm"
    );
    let got = v[1].clone();
    let got = if got["op"].is_string() {
        got
    } else {
        got["value"].clone()
    };
    assert_eq!(got["owed"], p["group"], "{got}");
    assert!(got["state"].is_object(), "how its send went: {got}");
    let op = got["op"].as_str().unwrap().to_string();
    let landed = (0..300).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        s.say(json!(["op", "state", "--op", op]), 1)[0]
            .to_string()
            .contains("Landed")
    });
    assert!(landed);
    let (req, group) = (
        paid(&w, 1, false).to_string(),
        p["group"].as_str().unwrap().to_string(),
    );
    let v = s.say(
        c(
            "zether-anon-receive-resume",
            &["--req", &req, "--group", &group],
        ),
        2,
    );
    assert_eq!(v[0]["owed"]["confirmed"], true, "{}", v[0]);
    assert!(v[1].to_string().contains("\"op\""), "{}", v[1]);
    assert!(v[1].to_string().contains("\"state\""), "{}", v[1]);
    assert!(v[0]["note"].as_str().unwrap().contains("receive-next"));
    // its publication is there or on its way
    let again = s.refused(submit);
    assert!(
        ["PreparedUnknown", "PreparedStale"].contains(&again.as_str()),
        "submitted twice: {again}"
    );
    assert_eq!(sent(&r)[0], "setPaymentKemKey");
}

/// A wallet restored on a chain that lists versions of its UA has no dedications: a request is refused by name until they are
/// confirmed through the CLI.
#[test]
fn a_restored_wallets_request_waits_for_its_dedications() {
    let (w, r) = world("rx-restored", &[1], None);
    let o = plan(&w, "request", &paid(&w, 1, false), "y\n");
    assert_eq!(code(&o), "KemDedicationsUnconfirmed", "{}", err(&o));
    confirm_dedications(&w);
    let o = plan(&w, "request", &paid(&w, 1, false), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert!(v["request"].is_string(), "{v}");
    assert!(sent(&r).is_empty(), "the request is off chain");
}
