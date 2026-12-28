// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's entries sent by the user's own account through the binary (ZAP-0059 "The own account"; Zether pool L6 Task 26): chosen by
//! the user alone, the account asked by itself and the one printed the one passed. UNAUDITED.
use super::exit_tests::{key, once, FAR};
use super::issuer_tests::{issuer, run_on};
use super::pool_world::*;
use super::read_tests::*;
use super::withdraw_tests::*;
use super::zether_world::{be, hex, holds, taxed, ua as party, SELLER};
use super::*;
use serde_json::json;

/// The wallet's native account 0 as `--path` names it, and its address.
fn account(w: &World) -> (String, String) {
    let payer = json!({"Native": {"seed": w.seed, "network": "evm", "index": 0}});
    let path = json!({"SelfRelay": {"payer": payer}}).to_string();
    (path, format!("0x{}", &hex(&native(0))[26..]))
}

/// The accounts asked by their link, in order.
pub fn linked(o: &Output) -> Vec<String> {
    let l = lines(o).into_iter().filter(|l| l["link"].is_string());
    l.map(|l| l["payer"].as_str().unwrap().to_ascii_lowercase())
        .collect()
}

/// A pool whose chain profile lists no gateway, `--path` naming the wallet's own account.
fn alone(tag: &str) -> (Pool, String) {
    let mut p = Pool::new(tag, "lineage_bundle", &[]);
    holds(&p.w.chain, &p.token, 1000);
    let (path, own) = account(&p.w);
    *p.w.base.last_mut().unwrap() = path;
    (p, own)
}

/// The requests of the pool's entries over fresh notes, without the choice: each command, its request, whether the request carries it.
fn entries(p: &Pool) -> Vec<(&'static str, Value, bool)> {
    let scan: Value = serde_json::from_str(&scan_req(&p.w, &p.token)).unwrap();
    let at = || p.note(100).at;
    let withdraw = |hidden: bool| {
        let at = at();
        let mut r = p.ask(hidden, at, "30", "0");
        r["relayers"] = json!([]);
        r
    };
    vec![
        ("withdraw", withdraw(false), true),
        ("withdraw-hidden", withdraw(true), true),
        (
            "deposit-hidden",
            json!({"seed": p.w.seed, "account": 0, "chain": "local", "token": p.token, "amount": "100",
                "valid_until_block": FAR, "table_bits": 18, "bound_bits": 20}),
            true,
        ),
        (
            "ragequit",
            json!({"scan": scan, "key": key(&p.w, 0), "note": {"Root": {"root": at()}}, "value": "100", "valid_until_block": FAR}),
            false,
        ),
        (
            "deposit-public",
            json!({"seed": p.w.seed, "key": key(&p.w, 0), "chain": "local", "token": p.token, "denomination": "42",
                "valid_until_block": FAR}),
            false,
        ),
    ]
}

/// With no gateway each command sends from the account it was given: that address alone is asked, a no at either prompt sends nothing,
/// a yes to both sends once. An entry built for the account asks it before the review, the others after it.
#[test]
fn each_entry_is_sent_by_the_account_printed() {
    let (p, own) = alone("own-each");
    for (call, mut r, carried) in entries(&p) {
        if carried {
            r["own_account"] = json!(own);
        }
        let sent = p.sent();
        for no in ["n\n", "y\nn\n"] {
            let o = once(&p.w, call, &r, no);
            assert_eq!(code(&o), "NotConfirmed", "{call}: {}", err(&o));
            assert_eq!(p.sent(), sent, "{call}: sent at a no");
        }
        let o = once(&p.w, call, &r, "y\ny\n");
        op_of(&o);
        assert_eq!(linked(&o), std::slice::from_ref(&own), "{call}: asked once");
        assert_eq!(p.sent(), sent + 1, "{call}");
        let all = lines(&o);
        let at = |k: &str| all.iter().position(|l| !l[k].is_null()).unwrap();
        assert_eq!(at("link") < at("review"), carried, "{call}");
    }
    // the depositor's own account: the review names it already
    let native = json!({"Native": {"seed": p.w.seed, "network": "evm", "index": 0}});
    let (_, mut r, _) = entries(&p).pop().unwrap();
    (r["key"], r["denomination"]) = (native, json!("43"));
    let o = once(&p.w, "deposit-public", &r, "y\n");
    op_of(&o);
    assert!(linked(&o).is_empty(), "asked twice");
}

/// Without the choice each is `SubmitPathNone`, the two ways printed, the exit a refusal's, nothing sent or asked; the same code under
/// `--json`. Beside a relayer the choice is `Argument`.
#[test]
fn no_choice_is_no_path() {
    let (mut p, own) = alone("own-none");
    let path = p.w.base.pop().unwrap();
    p.w.base.push("Gateway".into());
    for json in [false, true] {
        if json {
            p.w.base.insert(0, "--json".into());
        }
        for (call, r, carried) in entries(&p) {
            let o = once(&p.w, call, &r, "y\ny\n");
            assert_eq!(code(&o), "SubmitPathNone", "{call}: {}", err(&o));
            assert_eq!(o.status.code(), Some(1), "{call}");
            let said = err(&o);
            for way in ["a gateway that lists the entry", "SelfRelay"] {
                assert!(said.contains(way), "{call}: {said}");
            }
            // named where the command has it
            assert_eq!(said.contains("--own-account"), carried, "{call}: {said}");
            assert!(linked(&o).is_empty(), "{call}: chosen for the user");
        }
    }
    p.w.base.remove(0);
    *p.w.base.last_mut().unwrap() = path;
    let mut r = p.ask(false, p.note(100).at, "30", "2");
    r["own_account"] = json!(own);
    let o = once(&p.w, "withdraw", &r, "y\ny\n");
    assert_eq!(code(&o), "Argument", "both named: {}", err(&o));
    assert_eq!(p.sent(), 0);
}

/// The account chosen is the one `--path` names: another one, or a path that names none, is refused before the link is asked and
/// anything is read or proved. The command that goes on is `each_entry_is_sent_by_the_account_printed`'s.
#[test]
fn an_account_the_path_does_not_name_is_refused_first() {
    let (mut p, own) = alone("own-path");
    let path = p.w.base.last().unwrap().clone();
    let other = path.replace("\"index\":0", "\"index\":1");
    assert_ne!(other, path);
    let mut all: Vec<(&str, Value)> = entries(&p)
        .into_iter()
        .filter(|(.., carried)| *carried)
        .map(|(call, mut r, _)| {
            r["own_account"] = json!(own);
            (call, r)
        })
        .collect();
    let scan: Value = serde_json::from_str(&scan_req(&p.w, &p.token)).unwrap();
    let r = json!({"scan": scan, "note": {"Root": {"root": 0}}, "payment": "p-1", "valid_blocks": 128, "own_account": own,
        "pay": {"Amounts": {"payee": hex(&party(SELLER)), "net": "500", "tax": "50", "class": 1}},
        "reference": {"pay_no": hex(&[9; 32]), "seal": "HandedOver", "without": false}});
    all.push(("tax-pay", json!({"req": r, "confirm": "a word"})));
    all.push(("withdraw-next", json!({"op": "x", "own_account": own})));
    for named in ["Gateway", &other] {
        *p.w.base.last_mut().unwrap() = named.into();
        let first = |o: Output, call: &str| {
            assert!(linked(&o).is_empty(), "{call} {named}: asked");
            assert_eq!(code(&o), "Argument", "{call} {named}: {}", err(&o));
            assert!(err(&o).contains("--path"), "{call} {named}: {}", err(&o));
        };
        for (call, r) in &all {
            first(once(&p.w, call, r, "y\ny\n"), call);
        }
        let revise = ["op", "revise", "--op", "x", "--own-account", &own];
        first(p.w.run(&revise, "y\ny\n"), "revise");
    }
}

/// The next attempt from the account: chosen by its option, asked by its link before the build; without the option no attempt.
#[test]
fn the_next_attempt_is_the_accounts_when_chosen() {
    let mut p = Pool::new("own-next", "lineage_bundle", &[2]);
    let at = p.note(100).at;
    let op = op_of(&once(&p.w, "withdraw", &p.ask(false, at, "30", "2"), "y\n"));
    let (path, own) = account(&p.w);
    *p.w.base.last_mut().unwrap() = path.clone();
    let o = p.session(&[next(&op)], "y\ny\n");
    assert_eq!(code(&o), "NoFreeRelayer", "{}", err(&o));
    assert!(err(&o).contains("--own-account"), "{}", err(&o));
    let mut line = next(&op);
    let more = ["--own-account", own.as_str()].map(Value::from);
    line.as_array_mut().unwrap().extend(more);
    let all = super::deposit_tests::prepared(line, &[quote(&path), submit("submit")]);
    let o = p.session(&all, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert_eq!((p.sent(), linked(&o)), (0, vec![own.clone()]));
    let o = p.session(&all, "y\ny\n");
    op_of(&o);
    assert_eq!((p.sent(), p.posts()), (1, vec![1]));
    assert_eq!(p.state(&op)["attempts"].as_array().unwrap().len(), 2);
}

/// The taxed payment: the review takes the choice with no question, the build asks the account before it reads.
#[test]
fn a_taxed_payment_is_sent_by_the_account_reviewed() {
    let (p, own) = alone("own-tax");
    emptied(&p.w, &p.token);
    taxed(&p.w.chain, &p.token);
    let at = p.note(1000).at;
    let scan: Value = serde_json::from_str(&scan_req(&p.w, &p.token)).unwrap();
    let mut r = json!({"scan": scan, "note": {"Root": {"root": at}}, "payment": "p-1", "valid_blocks": 128,
        "pay": {"Amounts": {"payee": hex(&party(SELLER)), "net": "500", "tax": "50", "class": 1}},
        "reference": {"pay_no": hex(&[9; 32]), "seal": "HandedOver", "without": false}});
    let o = once(&p.w, "tax-review", &json!({"req": r}), "");
    assert_eq!(code(&o), "SubmitPathNone", "{}", err(&o));
    r["own_account"] = json!(own);
    let v = only(&once(&p.w, "tax-review", &json!({"req": r}), ""));
    let q = json!({"req": r, "confirm": v["confirm"]});
    for no in ["n\n", "y\nn\n"] {
        let o = once(&p.w, "tax-pay", &q, no);
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert_eq!((p.sent(), linked(&o)), (0, vec![own.clone()]));
    }
    op_of(&once(&p.w, "tax-pay", &q, "y\ny\n"));
    assert_eq!(p.sent(), 1);
}

/// The ASP's root from the account `--path` names, on its link after the review.
#[test]
fn an_asp_root_is_sent_by_the_account() {
    let (w, token) = issuer("own-asp", false);
    named_asp(&w, &token);
    let (path, own) = account(&w);
    let r = json!({"key": key(&w, 0), "chain": "local", "token": token, "root": hex(&be(77)), "seq": 1, "valid_until_block": FAR});
    let post = |path: &str, a: &str| run_on(&w, path, "zether-anon-set-asp-root", &r, a);
    let sent = || w.chain.lock().unwrap().sent.len();
    assert_eq!(code(&post("Gateway", "y\ny\n")), "SubmitPathNone");
    let o = post(&path, "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert_eq!((sent(), linked(&o)), (0, vec![own]));
    op_of(&post(&path, "y\ny\n"));
    assert_eq!(sent(), 1);
    assert!(w.chain.lock().unwrap().bodies.is_empty());
}
