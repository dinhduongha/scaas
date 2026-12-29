// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's exits through the binary (PQP-0114, PQP-0116; PQZ pool L6 Task 8): each asks with what it is about to prove or sign, a
//! no leaves nothing made, and a hidden exit that is refused starts no public one. UNAUDITED.
use super::deposit_tests::{by_request, row};
use super::exit_tests::{posts, FAR};
use super::pqz_deposit_tests::{asked, key, taking, terms, PUBLIC};
use super::pqz_read_tests::{line, scan_req, V};
use super::pqz_world as pqz;
use super::read_tests::only;
use super::registry_world::*;
use super::zether_world::hex;
use super::*;
use serde_json::json;

const EXIT: &str = "mtxPoolRagequit";

fn scan(w: &World, kind: u16) -> Value {
    serde_json::from_str(&scan_req(w, kind)).unwrap()
}

/// An own note's exit: a hidden one that does not fit the block is refused by name, nothing asked, and no public one begins; the public
/// one is a run of its own, shown and asked, posted once at a yes. In a block with room the hidden one is asked for too, and says so.
#[test]
fn a_pqz_exit_is_asked_and_a_refused_one_starts_no_other() {
    let (w, s) = taking("pqz-ex-own", &[EXIT]);
    pqz::precompile(&w);
    {
        // the hidden payout the reference table prices: an audited token, no `CREATOR`
        let mut s = s.lock().unwrap();
        s.creator = false;
        pqz::audited(&w, &mut s, ua(ED25519));
        pqz::holds(&w, &mut s, MLDSA65, 5000);
    }
    let no = pqz::deposited(&mut s.lock().unwrap(), V, None).0;
    let got = only(&asked(&w, "scan", &json!({"req": scan(&w, MLDSA65)}), ""));
    let note = line(&got, no)["id"].clone();
    let exit = |hidden: bool| {
        json!({"scan": scan(&w, MLDSA65), "key": key(&w), "note": note, "value": V.to_string(),
        "hidden": hidden, "valid_blocks": 100})
    };
    w.chain.lock().unwrap().block_gas_limit = 20_000_000;
    let o = asked(&w, "ragequit", &exit(true), "y\n");
    assert_eq!(code(&o), "GasAboveTxCap", "{}", err(&o));
    assert_eq!(
        (out(&o), posts(&w)),
        (String::new(), 0),
        "another exit begun"
    );
    let mut foreign = exit(false);
    foreign["scan"] = scan(&w, P256);
    let o = asked(&w, "ragequit", &foreign, "y\n");
    assert_eq!((code(&o), out(&o)), ("Argument".into(), String::new()));
    let o = asked(&w, "ragequit", &exit(false), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o)[0]["review"].clone();
    assert_eq!(row(&review, "value"), V.to_string());
    assert!(row(&review, "payout").contains("public units"), "{review}");
    assert_eq!(posts(&w), 0, "posted without a yes");
    let o = asked(&w, "ragequit", &exit(false), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    w.chain.lock().unwrap().block_gas_limit = 1 << 27;
    let o = asked(&w, "ragequit", &exit(true), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o)[0]["review"].clone();
    assert!(row(&review, "payout").contains("a credit"), "{review}");
    assert_eq!(posts(&w), 1);
}

/// The owner's half of a cooperative exit: the two terms are shown before a proof is made, a no leaves none, other terms than the
/// deposit's are refused, and a yes prints the handoff of just those terms, nothing sent. The depositor signs it from its file: one
/// changed by a byte is refused by name, a no posts nothing and a yes posts it once.
#[test]
fn a_cooperative_pqz_exit_proves_the_terms_it_shows() {
    let (w, s) = taking("pqz-ex-two", &[EXIT]);
    let no = {
        let mut s = s.lock().unwrap();
        let ask = pqz::request(&s, P256, 3);
        pqz::deposited(&mut s, V, Some(&ask)).0
    };
    let got = only(&asked(&w, "scan", &json!({"req": scan(&w, P256)}), ""));
    let note = line(&got, no)["id"].clone();
    let depositor = hex(&ua(MLDSA65));
    let prove = |value: &str, a: &str| {
        let r = json!({"scan": scan(&w, P256), "note": note, "valid_blocks": 100,
            "confirmed": {"depositor": depositor, "value": value}});
        asked(&w, "ragequit-prove", &r, a)
    };
    let before = w.asked();
    let o = prove(&V.to_string(), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "proved without an answer: {shown:?}");
    let terms = (&shown[0]["depositor"], &shown[0]["value"]);
    assert_eq!(terms, (&json!(depositor), &json!(V.to_string())));
    assert_eq!(w.asked(), before, "read before the answer");
    let o = prove("999", "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!out(&o).contains("\"proof\""));
    let o = prove(&V.to_string(), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let h = lines(&o).pop().unwrap();
    assert_eq!((&h["depositor"], &h["amount"]), terms);
    let proof = h["proof"].as_str().unwrap();
    assert!(proof.len() > 2);
    {
        let c = w.chain.lock().unwrap();
        assert_eq!((c.bodies.len(), c.sent.len()), (0, 0));
    }
    only(&asked(&w, "scan", &json!({"req": scan(&w, MLDSA65)}), ""));
    let sign = |h: &Value, a: &str| {
        let r = json!({"scan": scan(&w, MLDSA65), "key": key(&w), "value": V.to_string(),
            "handoff_file": w.file("handoff", &h.to_string(), 0o600)});
        asked(&w, "ragequit-sign", &r, a)
    };
    let mut bad = h.clone();
    let last = if proof.ends_with('0') { "1" } else { "0" };
    bad["proof"] = format!("{}{last}", &proof[..proof.len() - 1]).into();
    let o = sign(&bad, "y\n");
    assert_eq!(code(&o), "HandoffMismatch", "{}", err(&o));
    assert_eq!(out(&o), "", "asked of a handoff that fails");
    let o = sign(&h, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o)[0]["review"].clone();
    assert_eq!(row(&review, "value"), V.to_string());
    assert_eq!(posts(&w), 0, "posted without a yes");
    let o = sign(&h, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
}

/// The payer's opening made once more for its payee: asked first, a no reads nothing and a yes asks no node and sends nothing. Before the
/// wallet's first scan, and for a deposit that is none of its payments, it is refused by name.
#[test]
fn a_pqz_resend_asks_first_and_sends_nothing() {
    let (w, s) = taking("pqz-ex-resend", &[PUBLIC]);
    let ask = by_request(&pqz::request(&s.lock().unwrap(), P256, 3));
    let t = only(&terms(&w, &ask));
    let r = json!({"seed": w.seed, "key": key(&w), "chain": "local", "token": TOKEN, "denomination": V.to_string(), "payee": ask,
        "confirmed": t, "valid_until_block": FAR});
    let o = asked(&w, "deposit-public", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let (no, _) = s.lock().unwrap().land(&pqz::job(&w));
    pqz::later(&w);
    let sent = posts(&w);
    let again = |no: u64, a: &str| {
        let r = json!({"req": scan(&w, MLDSA65), "at": {"Deposit": {"deposit_no": no}}});
        let before = w.asked();
        let o = asked(&w, "resend-opening", &r, a);
        assert_eq!(w.asked(), before, "a node was asked: {}", err(&o));
        assert_eq!(posts(&w), sent, "sent");
        o
    };
    assert_eq!(code(&again(no, "y\n")), "Argument", "nothing scanned yet");
    only(&asked(&w, "scan", &json!({"req": scan(&w, MLDSA65)}), ""));
    let o = again(no, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "made without an answer: {shown:?}");
    assert_eq!(shown[0]["resend_opening"]["Deposit"]["deposit_no"], no);
    assert_eq!(code(&again(no + 1, "y\n")), "Argument", "no payment of it");
    let o = again(no, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1, "{v}");
    let form: Value = serde_json::from_str(v["opening"].as_str().unwrap()).unwrap();
    assert!(!form["depositNo"].is_null(), "{form}");
}
