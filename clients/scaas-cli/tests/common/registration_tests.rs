// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The registration through the binary (ZAP-0077's registration rows, CLI-SDK-0030; Zether pool L6 Task 5): the review asks before a
//! signature exists, and a stop at a later write says what was signed and sent. UNAUDITED.
use super::registry_world::*;
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

const PLAIN: &str = r#"{"pqz_key":false,"kem":false}"#;
const POP_ONLY: &str =
    r#"{"pqz_key":false,"kem":false,"payment_kem":{"zether_pool":false,"pqz_pool":false}}"#;
const KEM: &str =
    r#"{"pqz_key":false,"kem":true,"payment_kem":{"zether_pool":false,"pqz_pool":false}}"#;

fn world(tag: &str) -> (World, Arc<Mutex<Registry>>) {
    let w = World::with(tag, |p| p["gas_opt_in"] = json!(["reference"]));
    let r = registry(&w);
    (w, r)
}

/// The same with a total gas cap under the one `register`: it is split into the PoP's and one write per payment KEM record.
fn split(tag: &str) -> (World, Arc<Mutex<Registry>>) {
    let (w, r) = world(tag);
    let shown = lines(&review(&w, ED25519, PLAIN));
    let whole = shown[0]["value"]["writes"][0]["gas"]["gas"]
        .as_u64()
        .unwrap();
    let up = json!({"caps": {"max_gas": whole - 1}}).to_string();
    let f = w.file("limits.json", &up, 0o600);
    let o = w.run(&["profile", "set-settings", "--file", &f], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    (w, r)
}

fn call(w: &World, call: &str, kind: u16, attrs: &str) -> Vec<String> {
    let key = json!({"Ua": {"seed": w.seed, "kind": kind, "account": 0, "index": 0}});
    let payer = json!({"Native": {"seed": w.seed, "network": "evm", "index": 0}});
    let (key, payer) = (key.to_string(), payer.to_string());
    [
        "account", call, "--key", &key, "--chain", "local", "--attrs", attrs, "--payer", &payer,
    ]
    .map(String::from)
    .to_vec()
}

pub fn review(w: &World, kind: u16, attrs: &str) -> Output {
    let a = call(w, "review-register", kind, attrs);
    w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), "")
}

fn register(w: &World, kind: u16, attrs: &str, answers: &str) -> Output {
    let a = call(w, "prepare-register", kind, attrs);
    w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), answers)
}

/// `[(entry, signatures still to make)]` of a review now.
fn left(w: &World, kind: u16, attrs: &str) -> Vec<(String, u64)> {
    let o = review(w, kind, attrs);
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o)[0]["value"].clone();
    let writes = v["writes"].as_array().unwrap().clone();
    let one = |w: &Value| {
        (
            w["entry"].as_str().unwrap().into(),
            w["signatures"].as_u64().unwrap(),
        )
    };
    writes.iter().map(one).collect()
}

fn e(s: &str, n: u64) -> (String, u64) {
    (s.into(), n)
}

/// The registration's detail a stopped command printed last.
fn detail(o: &Output) -> Value {
    let v = lines(o).pop().unwrap()["registration"].clone();
    assert!(v.is_object(), "no detail: {} {}", out(o), err(o));
    assert!(!err(o).contains("nothing was signed or sent"), "{}", err(o));
    v
}

fn row<'a>(review: &'a Value, name: &str) -> &'a str {
    let r = review.as_array().unwrap();
    let f = r.iter().find(|f| f["name"] == name);
    f.unwrap_or_else(|| panic!("no row {name}"))["value"]
        .as_str()
        .unwrap()
}

fn sent(r: &Mutex<Registry>) -> Vec<&'static str> {
    r.lock().unwrap().sent.iter().map(|s| s.0).collect()
}

/// The two payment KEM switches are the SDK's own and default as the SDK's, both on; one switched off is not carried.
#[test]
fn registration_switches_default_as_the_sdks() {
    let on = scaas_sdk::account::PaymentKemAttrs::default();
    assert!(on.zether_pool && on.pqz_pool);
    let (w, _r) = world("switches");
    let families = |attrs: &str| -> Vec<String> {
        let v = lines(&review(&w, ED25519, attrs))[0]["value"].clone();
        let r = v["writes"][0]["review"].as_array().unwrap().clone();
        let r = r.iter().filter(|f| {
            let n = f["name"].as_str().unwrap();
            n.starts_with("args.attrs.paymentKems[") && n.ends_with("].family")
        });
        r.map(|f| f["value"].as_str().unwrap().into()).collect()
    };
    assert_eq!(families(PLAIN), ["1", "2"]);
    assert_eq!(
        families(r#"{"pqz_key":false,"kem":false,"payment_kem":{"zether_pool":false}}"#),
        ["2"]
    );
    assert_eq!(
        families(r#"{"pqz_key":false,"kem":false,"payment_kem":{"pqz_pool":false}}"#),
        ["1"]
    );
    assert_eq!(families(POP_ONLY), [""; 0]);
}

/// The review and its quote first: answered `n`, no signature is made (a kept one would be missing from the next review) and nothing
/// is sent; the review's own command signs nothing either; `y` is the control.
#[test]
fn registration_review_asks_before_it_signs() {
    let (w, r) = split("reg-asks");
    let all = [
        e("register", 1),
        e("setPaymentKemKey", 1),
        e("setPaymentKemKey", 1),
    ];
    assert_eq!(left(&w, ED25519, PLAIN), all);
    let o = register(&w, ED25519, PLAIN, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(err(&o).contains("nothing was signed or sent"));
    assert_eq!(lines(&o).len(), 1, "one confirm, no detail");
    assert_eq!(left(&w, ED25519, PLAIN), all, "a signature was made");
    let o = register(&w, ED25519, PLAIN, "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let kept = [
        e("register", 1),
        e("setPaymentKemKey", 0),
        e("setPaymentKemKey", 0),
    ];
    assert_eq!(left(&w, ED25519, PLAIN), kept, "control: signed and kept");
    assert!(sent(&r).is_empty());
}

/// Every write is shown with its rows and its quote before the first answer: one `register`, a split, a missing part of the
/// expanded key, a hash-committed KEM key's fill. The key each family publishes is the wallet's own.
#[test]
fn every_registration_write_is_shown_before_the_answer() {
    let shown = |w: &World, kind: u16, attrs: &str| -> Vec<Value> {
        let o = register(w, kind, attrs, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        let v = lines(&o)[0].clone();
        let writes = v["writes"].as_array().unwrap().clone();
        for w in &writes {
            assert!(w["gas"]["gas"].as_u64().unwrap() > 0, "{w}");
            assert!(w["max_cost"].as_str().unwrap().parse::<u128>().unwrap() > 0);
            assert!(!w["review"].as_array().unwrap().is_empty());
        }
        writes
    };
    let entries = |v: &[Value]| -> Vec<String> {
        v.iter()
            .map(|w| w["entry"].as_str().unwrap().into())
            .collect()
    };
    let hash = |f: u8| {
        let k = wallet().payment_kem_key(ua(ED25519), f, 1).unwrap();
        zether_world::hex(&k.kem_pk_hash())
    };
    let (w, r) = world("reg-shown");
    let v = shown(&w, ED25519, PLAIN);
    assert_eq!(entries(&v), ["register"]);
    for (i, f) in [1u8, 2].into_iter().enumerate() {
        let at = format!("args.attrs.paymentKems[{i}]");
        assert_eq!(row(&v[0]["review"], &format!("{at}.version")), "1");
        assert_eq!(
            row(&v[0]["review"], &format!("kemPkHash.family{f}")),
            hash(f)
        );
    }
    r.lock().unwrap().families = 0b010;
    let o = register(&w, ED25519, PLAIN, "n\n");
    assert_eq!(lines(&o)[0]["familiesLeftOut"], json!([2]));
    r.lock().unwrap().cached = [0].into();
    assert_eq!(
        entries(&shown(&w, MLDSA65, POP_ONLY)),
        ["cacheExpandedKey", "register"]
    );
    {
        let mut r = r.lock().unwrap();
        (r.registered, r.committed) = (true, true);
    }
    assert_eq!(entries(&shown(&w, MLDSA65, KEM)), ["setKemKey"]);
    let (w, _r) = split("reg-shown-split");
    let v = shown(&w, ED25519, PLAIN);
    assert_eq!(
        entries(&v),
        ["register", "setPaymentKemKey", "setPaymentKemKey"]
    );
}

/// What is signed is the value that was shown: the PQZ proof is another at every run, so another review's could not be sent under
/// this one's hash. Nothing else of the call changes but the signatures.
#[test]
fn registration_signs_the_value_it_showed() {
    let (w, r) = world("reg-value");
    // a kind that may hold a PQZ key, its expanded key there already
    r.lock().unwrap().cached = [0, 1, 2].into();
    // one write: the payment KEM records would be writes of their own
    let one = POP_ONLY.replace("\"pqz_key\":false", "\"pqz_key\":true");
    let o = register(&w, MLDSA65, &one, "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o);
    let shown = v[0]["writes"][0]["review"].as_array().unwrap().clone();
    let asked = &v[1]["review"];
    let raw = r.lock().unwrap().sent[0].1.clone();
    let mut held = 0;
    for f in &shown {
        let (name, value) = (f["name"].as_str().unwrap(), f["value"].as_str().unwrap());
        if name == "args.pop" || name.ends_with(".sig.signature") {
            assert_ne!(row(asked, name), value, "{name} is not signed");
            continue;
        }
        assert_eq!(row(asked, name), value, "{name} changed since it was shown");
        if name.starts_with("args.") && value.starts_with("0x") && value.len() >= 66 {
            assert!(raw.contains(&value[2..]), "{name} is not what was sent");
            held += 1;
        }
    }
    assert!(held > 3, "{held}");
}

/// A write answered `n` ends the command with what was signed and sent: at the first write and at the split's second, with no
/// family carried, and for a fill, which carries no signature.
#[test]
fn a_declined_registration_write_says_what_was_signed() {
    let (w, r) = world("reg-n");
    let counts = |d: &Value| {
        let s = &d["signatures"];
        (
            s["proof_of_possession"].as_u64().unwrap(),
            s["payment_kem_records"].as_u64().unwrap(),
        )
    };
    let stop = |w: &World, kind: u16, attrs: &str, answers: &str| {
        let o = register(w, kind, attrs, answers);
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        detail(&o)
    };
    let d = stop(&w, ED25519, PLAIN, "y\nn\n");
    assert_eq!(
        (&d["write"], &d["ended"]),
        (&json!("register"), &json!("declined"))
    );
    assert_eq!(counts(&d), (1, 2));
    assert!(!d["signed"].as_str().unwrap().contains("was signed"), "{d}");
    // no family listed: no record; one: counted
    for (listed, n) in [(0b000, 0), (0b010, 1)] {
        // of its own: a record signed before is kept, and not signed again
        let (w, r) = world(&format!("reg-n-{n}"));
        r.lock().unwrap().families = listed;
        let d = stop(&w, ED25519, PLAIN, "y\nn\n");
        assert_eq!(counts(&d), (1, n));
        assert_eq!(
            d["signed"] == "no payment KEM record was signed",
            n == 0,
            "{d}"
        );
    }
    {
        let mut r = r.lock().unwrap();
        (r.registered, r.committed) = (true, true);
    }
    let d = stop(&w, MLDSA65, KEM, "y\nn\n");
    assert_eq!((&d["write"], counts(&d)), (&json!("setKemKey"), (0, 0)));
    assert_eq!(d["signed"], "nothing was signed");
    assert!(sent(&r).is_empty());
    let (w, r) = split("reg-n-split");
    let d = stop(&w, ED25519, PLAIN, "y\ny\nn\n");
    assert_eq!(
        (&d["write"], &d["dropped"]),
        (&json!("setPaymentKemKey"), &json!(["setPaymentKemKey"]))
    );
    assert_eq!(d["sent"][0]["entry"], "register");
    assert!(
        d["sent"][0]["op"].is_string() && d["sent"][0]["state"]["Landed"].is_object(),
        "{d}"
    );
    assert_eq!(sent(&r), ["register"], "the declined write was sent");
    // run again: only what the UA still misses, asked first, from the entries kept
    let o = register(&w, ED25519, PLAIN, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let v = lines(&o)[0]["writes"].clone();
    let shown: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (&w["entry"], &w["signatures"]))
        .collect();
    assert_eq!(shown, [(&json!("setPaymentKemKey"), &json!(0)); 2]);
    assert_eq!(sent(&r), ["register"], "sent without an answer");
    let o = register(&w, ED25519, PLAIN, "y\ny\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(
        sent(&r),
        ["register", "setPaymentKemKey", "setPaymentKemKey"]
    );
    assert!(left(&w, ED25519, PLAIN).is_empty());
}

/// No request before a write's `y` carries a signature of it; the simulation and the broadcast after it do.
#[test]
fn no_signature_leaves_before_a_writes_yes() {
    let (w, r) = world("reg-bytes");
    let carried = |w: &World| {
        let c = w.chain.lock().unwrap();
        let sig = record_signature(ED25519, 1);
        c.requests.iter().filter(|q| q.contains(&sig)).count()
    };
    let o = register(&w, ED25519, PLAIN, "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(r.lock().unwrap().called["register"] > 0, "it was quoted");
    assert_eq!(carried(&w), 0, "a signature before the answer");
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(carried(&w) >= 2);
    // the printed quote's limit is the transaction's: no second quote
    let gas = lines(&o)[1]["quote"]["gas_limit"].as_u64().unwrap();
    assert!(r.lock().unwrap().sent[0].1.contains(&format!("{gas:x}")));
}

/// A write refused at its quote, before its `y`: its code with the registration's detail. Refused by its own simulation after it:
/// kept under its operation, sent by `op resend` alone; the endpoint has seen a signed write, a fill has no signature to see.
#[test]
fn a_refused_registration_write_is_told_apart() {
    let (w, r) = world("reg-refused");
    r.lock().unwrap().refuse = Some(("register", 1));
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    assert_eq!(code(&o), "Revert", "{}", err(&o));
    let d = detail(&o);
    assert_eq!(
        (&d["write"], &d["ended"]),
        (&json!("register"), &json!("Revert"))
    );
    assert!(d["endpoint"].is_null() && d["sent"] == json!([]), "{d}");
    assert!(sent(&r).is_empty());
    // from the call after the quote's on
    let n = r.lock().unwrap().called["register"];
    r.lock().unwrap().refuse = Some(("register", 2 * n + 1));
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    assert_eq!(code(&o), "WriteNotLanded", "{}", err(&o));
    let d = detail(&o);
    assert_eq!(
        d["ended"]["state"],
        json!({"InFlight": {"detail": "SimRefused"}}),
        "{d}"
    );
    assert_eq!(d["endpoint"], "the endpoint has seen the signed write");
    assert!(d["ended"]["kept"].as_str().unwrap().contains("op resend"));
    assert!(d["dropped"].as_array().unwrap().is_empty());
    assert!(sent(&r).is_empty());
    r.lock().unwrap().refuse = None;
    let op = d["ended"]["op"].as_str().unwrap().to_string();
    // a quote is a session's object
    let resend = json!(["op", "resend", "--op", op, "--quote", "q0"]);
    let o = typed(&w, &[make(&w), quote(0), resend], "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["register"]);
    let (w, r) = world("reg-fill");
    {
        let mut r = r.lock().unwrap();
        (r.registered, r.committed) = (true, true);
    }
    // from the call after the quote's on, as many as a declined run made
    let o = register(&w, MLDSA65, KEM, "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let n = r.lock().unwrap().called["setKemKey"];
    r.lock().unwrap().refuse = Some(("setKemKey", 2 * n + 1));
    let o = register(&w, MLDSA65, KEM, "y\ny\n");
    assert_eq!(code(&o), "WriteNotLanded", "{}", err(&o));
    let d = detail(&o);
    assert_eq!(d["signed"], "nothing was signed", "{d}");
    assert!(d["endpoint"].is_null(), "{d}");
    // the way it names for one process: the same command again
    assert!(d["ended"]["kept"]
        .as_str()
        .unwrap()
        .contains("the same command again"));
    r.lock().unwrap().refuse = None;
    let o = register(&w, MLDSA65, KEM, "y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sent(&r), ["setKemKey"]);
}

/// A sent write as the SDK reports it: reverted or in flight, no later one is quoted; its record there, whoever landed it, the next
/// one is.
#[test]
fn the_next_registration_write_waits_for_the_record() {
    for (tag, fate, state) in [
        ("reg-reverted", Fate::Reverts, "Reverted"),
        ("reg-in-flight", Fate::Waits, "InFlight"),
        ("reg-other-sender", Fate::RevertsThere, "Landed"),
        ("reg-landed", Fate::Lands, "Landed"),
    ] {
        let (w, r) = split(tag);
        r.lock().unwrap().fate = fate;
        let o = register(&w, ED25519, PLAIN, "y\ny\nn\n");
        let d = detail(&o);
        let on = state == "Landed";
        assert_eq!(
            code(&o),
            if on { "NotConfirmed" } else { "WriteNotLanded" },
            "{tag}: {}",
            err(&o)
        );
        assert_eq!(
            d["write"],
            if on { "setPaymentKemKey" } else { "register" },
            "{tag}: {d}"
        );
        assert!(d["sent"][0]["op"].is_string(), "{tag}: {d}");
        assert!(d["sent"][0]["state"][state].is_object(), "{tag}: {d}");
        assert_eq!(
            r.lock().unwrap().called.contains_key("setPaymentKemKey"),
            on,
            "{tag}: quoted"
        );
        assert!(d["ended"]["kept"].is_null(), "{tag}: {d}");
        assert_eq!(sent(&r), ["register"], "{tag}");
    }
}

/// A record only a later endpoint of the list reports lands nothing: the write is in flight, and no later one is quoted.
#[test]
fn a_record_of_a_later_endpoint_lands_no_write() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let second = fake_chain::fake();
    let is = zether_world::hex(&scaas_ua::keccak256(b"isRegistered(bytes32)"))[..10].to_string();
    let there = (World::REGISTRY.to_string(), is, format!("0x{:064x}", 1));
    second.lock().unwrap().answers.push(there);
    let url = rt.block_on(fake_chain::serve(second));
    let w = World::with("reg-later", |p| {
        p["gas_opt_in"] = json!(["reference"]);
        p["rpc"].as_array_mut().unwrap().push(json!({"url": url}));
    });
    let r = registry(&w);
    r.lock().unwrap().record_unread = true;
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    // the only write: it may land on its own time
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert!(v["ops"][0]["state"]["InFlight"].is_object(), "{v}");
}

/// A fee read that fails: at the review nothing is signed; at a write's quote the signatures made are listed.
#[test]
fn a_failed_fee_read_says_what_was_signed() {
    let (w, r) = world("reg-fees");
    r.lock().unwrap().fees_fail = true;
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    assert_ne!(code(&o), "Ok");
    assert!(lines(&o).is_empty(), "{}", out(&o));
    {
        let mut r = r.lock().unwrap();
        (r.fees_fail, r.fees_fail_after_a_write) = (false, true);
    }
    let o = register(&w, ED25519, PLAIN, "y\ny\n");
    assert_ne!(code(&o), "Ok");
    let d = detail(&o);
    assert_eq!(d["ended"], json!(code(&o)));
    assert_eq!(
        d["signatures"],
        json!({"proof_of_possession": 1, "payment_kem_records": 2})
    );
    assert!(sent(&r).is_empty());
}

/// A session of `w` on a terminal of its own where `answers` are typed; its output is what [`World::run`] gives.
pub fn typed(w: &World, session: &[Value], answers: &str) -> Output {
    let words: String = session.iter().map(|l| format!("{l}\n")).collect();
    let on = |n: &str, t: &str| w.file(n, t, 0o600);
    let (s, p, q) = (
        on("s", &words),
        on("p", &format!("{PPASS}\n")),
        on("q", &format!("{PASS}\n")),
    );
    let (o, e) = (on("o", ""), on("e", ""));
    let args = [
        &w.base[..],
        &["--unlock", &w.seed, "--passphrase-fd", "4", "session"].map(String::from),
    ]
    .concat();
    let quoted: Vec<String> = args.iter().map(|a| format!("'{a}'")).collect();
    let line = format!(
        "'{BIN}' {} <'{s}' 3<'{p}' 4<'{q}' >'{o}' 2>'{e}'",
        quoted.join(" ")
    );
    let mut c = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin
        .as_mut()
        .unwrap()
        .write_all(answers.as_bytes())
        .unwrap();
    let status = c.wait().unwrap();
    let read = |f: &str| std::fs::read(f).unwrap();
    Output {
        status,
        stdout: read(&o),
        stderr: read(&e),
    }
}

/// The session's lines of a registration kept as `w`, its write `i` quoted as `q<i>` and submitted.
fn make(w: &World) -> Value {
    let mut l = vec!["--as".to_string(), "w".into()];
    l.extend(call(w, "prepare-register", ED25519, PLAIN));
    json!(l)
}

fn quote(i: usize) -> Value {
    let (q, w) = (format!("q{i}"), format!("w.{i}"));
    json!(["--as", q, "account", "quote-registry-write", "--write", w])
}

fn submit(i: usize) -> Value {
    let (q, w) = (format!("q{i}"), format!("w.{i}"));
    json!([
        "account",
        "submit-registry-write",
        "--write",
        w,
        "--quote",
        q
    ])
}

/// In a session a registration's writes keep what it signed and sent: a refused submit or quote of one, the first or a later one,
/// ends with the same detail as the one command.
#[test]
fn a_sessions_registration_writes_keep_their_context() {
    let (w, r) = split("reg-session");
    let o = typed(&w, &[make(&w), quote(0), submit(0)], "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let d = detail(&o);
    assert_eq!(
        (&d["write"], &d["signatures"]["payment_kem_records"]),
        (&json!("register"), &json!(2))
    );
    assert!(sent(&r).is_empty());
    // a quote refused, on the first and on a later one; the first's own is the control
    r.lock().unwrap().refuse = Some(("register", 0));
    let o = typed(&w, &[make(&w), quote(0)], "y\n");
    assert_eq!(code(&o), "Revert", "{}", err(&o));
    assert_eq!(detail(&o)["ended"], "Revert");
    r.lock().unwrap().refuse = Some(("setPaymentKemKey", 0));
    let o = typed(&w, &[make(&w), quote(0), submit(0), quote(1)], "y\ny\n");
    assert_eq!(code(&o), "Revert", "{}", err(&o));
    let d = detail(&o);
    assert_eq!(
        (&d["write"], &d["sent"][0]["entry"]),
        (&json!("setPaymentKemKey"), &json!("register"))
    );
    assert_eq!(sent(&r), ["register"]);
    r.lock().unwrap().refuse = None;
    // registered since: the two records, the second one declined
    let o = typed(
        &w,
        &[make(&w), quote(0), submit(0), quote(1), submit(1)],
        "y\ny\nn\n",
    );
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let d = detail(&o);
    assert!(d["sent"][0]["state"]["Landed"].is_object(), "{d}");
    assert_eq!(sent(&r), ["register", "setPaymentKemKey"]);
}
