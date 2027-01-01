// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The issuer's exclusion, the ASP's root and the auditor's read of a PQZ pool through the binary (PQP-0114, PQP-0116; PQZ pool L6
//! Task 10): each form of the exclusion is shown and asked by the path its kind has, and what an audit did not read is named, never a 0.
//! UNAUDITED.
use super::deposit_tests::row;
use super::issuer_tests::{issuer, native, run_on};
use super::pqz_deposit_tests::{asked, key};
use super::pqz_world::{self as pqz, Served};
use super::read_tests::only;
use super::registry_world::*;
use super::zether_world::hex;
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

const CASE: &str = "0xc5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5";

fn relay(w: &World) -> String {
    json!({"SelfRelay": {"payer": native(w)}}).to_string()
}

fn p256(w: &World) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": P256, "account": 0, "index": 0}})
}

/// A `CHAIN_DERIVED` PQZ pool of three deposits on a chain with a router (where `router`).
fn world(tag: &str, router: bool) -> (World, Arc<Mutex<Served>>) {
    let (w, _) = issuer(tag, router);
    let s = pqz::pool(&w, TOKEN);
    (0..3).for_each(|i| _ = pqz::deposited(&mut s.lock().unwrap(), 100 + i, None));
    (w, s)
}

fn exclusion(w: &World, key: Value, no: u64) -> Value {
    let until = w.chain.lock().unwrap().timestamp + 600;
    json!({"key": key, "chain": "local", "token": TOKEN, "deposit_no": no, "reference": CASE, "batch": "7",
        "envelope": {"valid_until": until, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null}})
}

fn exclude(w: &World, r: &Value, answer: &str) -> Output {
    run_on(w, &relay(w), "pqz-anon-exclude", r, answer)
}

fn sent(w: &World) -> usize {
    w.chain.lock().unwrap().sent.len()
}

/// Both forms of a holder's exclusion, a UA's through the router and a native key's own transaction: the deposit, the case and that it is
/// permanent are shown, and it is sent once, on `y` alone. What it cannot be is refused by name with nothing asked.
#[test]
fn a_pqz_exclusion_is_shown_and_asked_in_both_forms() {
    for router in [true, false] {
        let (w, s) = world(
            ["pqz-iss-native", "pqz-iss-router"][usize::from(router)],
            router,
        );
        let key = if router { p256(&w) } else { native(&w) };
        let good = exclusion(&w, key, 1);
        s.lock().unwrap().deposits[0].excluded = true;
        let with = |at: &str, v: Value| {
            let mut r = good.clone();
            *r.pointer_mut(at).unwrap() = v;
            r
        };
        for r in [
            with("/reference", json!(hex(&[0; 32]))),
            with("/envelope/fee", json!("1")),
            with("/deposit_no", json!(0)),
            with("/deposit_no", json!(9)),
        ] {
            let o = exclude(&w, &r, "y\n");
            assert_eq!(
                (code(&o), out(&o)),
                ("Argument".into(), String::new()),
                "{r}"
            );
        }
        let o = exclude(&w, &good, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        let v = lines(&o)[0]["review"].clone();
        assert_eq!(
            (row(&v, "depositNo"), row(&v, "ref")),
            ("1".into(), CASE.into())
        );
        let effect = row(&v, "effect");
        assert!(
            effect.contains("permanent") && effect.contains("only bars"),
            "{effect}"
        );
        assert_eq!(sent(&w), 0, "sent without a yes");
        s.lock().unwrap().association = 2;
        assert_eq!(
            code(&exclude(&w, &good, "y\n")),
            "Argument",
            "a pool under another mode"
        );
        s.lock().unwrap().association = 1;
        let o = exclude(&w, &good, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(sent(&w), 1);
        if !router {
            assert_eq!(
                code(&exclude(&w, &exclusion(&w, p256(&w), 1), "y\n")),
                "SubmitPathNone"
            );
        }
    }
}

/// The ASP's root: the token, the root and its number are shown, and it is posted on `y` alone to the gateway that lists the entry; a key
/// that is not the pool's ASP's and a pool under another mode are `Argument`, a chain whose gateways do not list it `SubmitPathNone`.
#[test]
fn a_pqz_asp_root_is_shown_and_asked() {
    let (w, s) = world("pqz-iss-root", false);
    let root = hex(&[0, 0, 0, 0, 0, 0, 0, 7].repeat(8));
    // the token takes a pool signature of a post-quantum key alone (CTR-PQZ-0012)
    let r = json!({"key": key(&w), "chain": "local", "token": TOKEN, "root": root, "valid_until_block": 1u64 << 40});
    let post = |r: &Value, a: &str| run_on(&w, "Gateway", "pqz-anon-post-asp-root", r, a);
    pqz::lists(&w, TOKEN, &["mtxPoolPostAspRoot"]);
    assert_eq!(
        code(&post(&r, "y\n")),
        "Argument",
        "a pool under another mode"
    );
    s.lock().unwrap().association = 2;
    assert_eq!(code(&post(&r, "y\n")), "Argument", "another's pool");
    s.lock().unwrap().asp_ua = ua(MLDSA65);
    let mut bad = r.clone();
    bad["root"] = json!(hex(&[0xff; 64]));
    assert_eq!(code(&post(&bad, "y\n")), "Argument", "no pool element");
    let posted = || w.chain.lock().unwrap().bodies.clone();
    pqz::lists(&w, TOKEN, &[]);
    assert_eq!(code(&post(&r, "y\n")), "SubmitPathNone");
    pqz::lists(&w, TOKEN, &["mtxPoolPostAspRoot"]);
    let o = post(&r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let v = lines(&o)[0]["review"].clone();
    assert_eq!(row(&v, "sequence"), "1");
    let word = alloy::primitives::U256::from_str_radix(&root[2..66], 16).unwrap();
    assert_eq!(row(&v, "root.w0"), word.to_string());
    assert!(posted().is_empty(), "posted without a yes");
    let o = post(&r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!((posted().len(), sent(&w)), (1, 0));
}

/// The auditor's read of the whole pool with its own key: each record at its place, the public amounts, and what was not read under the
/// SDK's name for why, never a 0 or a blank. The block its links are looked for from is an input without which nothing is asked; the
/// kept evidence is an answer of its own that asks no node.
#[test]
fn an_audit_names_what_it_did_not_read() {
    let (w, s) = world("pqz-iss-audit", false);
    {
        let mut s = s.lock().unwrap();
        pqz::audited(&w, &mut s, ua(MLDSA65));
        pqz::audited_spends(&w, &mut s);
    }
    let r = json!({"signer": {"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": 0}}, "chain": "local", "token": TOKEN,
        "from_block": 1});
    let mut none = r.clone();
    none.as_object_mut().unwrap().remove("from_block");
    let before = w.asked();
    assert_eq!(
        code(&asked(&w, "audit-scan", &none, "")),
        "Argument",
        "no block given"
    );
    assert_eq!(w.asked(), before, "asked a node without the block");
    let o = asked(&w, "audit-scan", &r, "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    let public = |n: u64| json!({"Public": {"amount": n.to_string()}});
    let deposits = v["deposits"].as_array().unwrap();
    let amounts: Vec<&Value> = deposits.iter().map(|d| &d["amount"]).collect();
    assert_eq!(amounts, [&public(100), &public(101), &public(102)]);
    let of = |k: &str| {
        let l = v["spends"].as_array().unwrap();
        l.iter().map(|x| x[k].clone()).collect::<Vec<_>>()
    };
    assert_eq!(of("amount"), [public(30), json!("Pending"), public(40)]);
    assert_eq!(of("link"), ["Pending", "Absent", "NotThisKey"]);
    let before = w.asked();
    let o = asked(&w, "audit-export", &r, "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let kept = lines(&o).pop().unwrap();
    assert_eq!(kept["links"], json!([]));
    assert_eq!(w.asked(), before, "the export asked a node");
    // an export goes back in by its file: the read is the scan's, and another version is refused by name with nothing asked
    let import = |item: &Value, more: &[(&str, &str)]| {
        let mut r = r.clone();
        r["item_file"] = json!(w.file("item", &item.to_string(), 0o600));
        more.iter().for_each(|(k, v)| r[*k] = json!(v));
        asked(&w, "audit-import", &r, "")
    };
    let o = import(&kept, &[]);
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let again = lines(&o).pop().unwrap();
    assert_eq!(
        (&again["deposits"], &again["spends"]),
        (&v["deposits"], &v["spends"])
    );
    let mut other = kept.clone();
    other["v"] = json!(1);
    let before = w.asked();
    let o = import(&other, &[]);
    assert_eq!(code(&o), "AuditExportVersion", "{}", err(&o));
    assert_eq!(w.asked(), before, "a node asked over another version");
    // from stdin no terminal can confirm: refused before the item is read where the flag makes it ask, and only there
    let from_stdin = |accept: &str| {
        let mut r = r.clone();
        (r["item_file"], r["accept_token_key_exposure"]) = (json!("-"), json!(accept));
        code(&asked(&w, "audit-import", &r, &kept.to_string()))
    };
    assert_eq!(from_stdin("true"), "NoTerminal");
    assert_eq!(from_stdin("false"), "Ok");
}

/// ABS-0017, CTR-PQZ-0037: the auditor's key of a token with its own key and no opening is exposed to the token's verifier. Without
/// the flag the scan is the SDK's refusal by name, with it the exposure is asked in words before anything is read, and the answer says
/// it; on another token the flag opens nothing and nothing is said.
#[test]
fn an_audit_never_accepts_an_exposed_key_by_itself() {
    let audited = |tag: &str| {
        let (w, s) = world(tag, false);
        pqz::audited(&w, &mut s.lock().unwrap(), ua(MLDSA65));
        let r = json!({"signer": {"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": 0}}, "chain": "local",
            "token": TOKEN, "from_block": 1});
        (w, r)
    };
    let with = |r: &Value, v: bool| {
        let mut r = r.clone();
        r["accept_token_key_exposure"] = json!(v);
        r
    };
    let answer = |o: &Output| lines(o).pop().unwrap();
    let (w, r) = audited("pqz-iss-registry");
    let o = asked(&w, "audit-scan", &with(&r, true), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(answer(&o)["key_exposure"], Value::Null, "a registry key");
    let (w, r) = audited("pqz-iss-exposed");
    pqz::own_key(&w, TOKEN);
    let scan = |r: &Value, a: &str| asked(&w, "audit-scan", r, a);
    for r in [&r, &with(&r, false)] {
        let o = scan(r, "y\n");
        assert_eq!(code(&o), "TokenKeyExposureNotAccepted", "{}", err(&o));
        assert!(!err(&o).contains("confirm?"), "asked: {}", err(&o));
    }
    let before = w.asked();
    let o = scan(&with(&r, true), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let said = lines(&o)[0].clone();
    assert_eq!(said["accept_token_key_exposure"], TOKEN);
    assert!(said["exposed"].as_str().unwrap().contains("verifier"));
    assert_eq!(w.asked(), before, "read before the answer");
    let o = scan(&with(&r, true), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = answer(&o);
    assert!(v["key_exposure"].as_str().unwrap().contains("verifier"));
    assert_eq!(v["deposits"].as_array().unwrap().len(), 3);
}

/// An auditor reads a balance entry by its place alone, which no flag says the kind of: each leg's amount, a 0 as 0, and a copy that
/// does not open as that, never a 0. One that is not there is refused by name. On an own-key token the acceptance is an input of its own:
/// left out it is refused by name, and given it is asked in words before anything is read, and handed on at a yes.
#[test]
fn an_auditor_reads_a_pqz_entry_by_its_place() {
    let read = |w: &World, n: u64, more: &[&str], a: &str| {
        let who =
            json!({"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": 0}}).to_string();
        let (from, n) = (hex(&ua(P256)), n.to_string());
        let head = [
            "confidential",
            "pqz-audit-read",
            "--auditor",
            &who,
            "--chain",
            "local",
            "--token",
            TOKEN,
            "--from-ua",
            &from,
            "--send-counter",
            &n,
        ];
        w.run(&[&head[..], more].concat(), a)
    };
    let audited = |tag: &str| {
        let (w, s) = world(tag, false);
        pqz::audited(&w, &mut s.lock().unwrap(), ua(MLDSA65));
        // the auditor's own key, the seed's of index 0
        pqz::held(&w, TOKEN, ua(MLDSA65), 0, 0);
        w
    };
    let w = audited("pqz-iss-entry");
    let to = [[0x71; 32], [0x72; 32], [0x73; 32]];
    // `recipient_reads`: of a payment with tax alone
    let leg = |i: usize, amount: Value| {
        let to = json!({"Account": {"ua": hex(&to[i])}});
        json!({"to": to, "amount": amount, "recipient_reads": null})
    };
    pqz::transferred(&w, TOKEN, (ua(P256), 0), &[(to[0], 1000, 0)]);
    // the last copy is made to another key
    let legs = [(to[0], 300, 0), (to[1], 0, 0), (to[2], 17, 7)];
    pqz::transferred(&w, TOKEN, (ua(P256), 1), &legs);
    let v = only(&read(&w, 0, &[], ""));
    assert_eq!(
        (&v["entry"], &v["auditor"]),
        (&json!("Single"), &json!(hex(&ua(MLDSA65))))
    );
    assert_eq!(v["legs"], json!([leg(0, json!("1000"))]));
    assert_eq!(
        (&v["tax"], &v["key_exposure"]),
        (&Value::Null, &Value::Null)
    );
    let v = only(&read(&w, 1, &[], ""));
    assert_eq!(v["entry"], "Multi");
    let want = [
        leg(0, json!("300")),
        leg(1, json!("0")),
        leg(2, Value::Null),
    ];
    assert_eq!(v["legs"], json!(want), "unreadable is not 0");
    let o = read(&w, 2, &[], "");
    assert_eq!(
        (code(&o), out(&o)),
        ("Argument".into(), String::new()),
        "none there"
    );
    let w = audited("pqz-iss-entry-own");
    pqz::own_key(&w, TOKEN);
    pqz::transferred(&w, TOKEN, (ua(P256), 0), &[(to[0], 1000, 0)]);
    let o = read(&w, 0, &[], "y\n");
    assert_eq!(code(&o), "TokenKeyExposureNotAccepted", "{}", err(&o));
    assert_eq!(out(&o), "", "asked");
    let accept = ["--accept-token-key-exposure", "true"];
    let before = w.asked();
    let o = read(&w, 0, &accept, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(lines(&o)[0]["exposed"]
        .as_str()
        .unwrap()
        .contains("verifier"));
    assert_eq!(w.asked(), before, "read before the answer");
    // accepted: the next check is of the key, and this token's registry holds none in its scope
    let o = read(&w, 0, &accept, "y\n");
    assert_eq!(code(&o), "LegKeyMismatch", "{}", err(&o));
}
