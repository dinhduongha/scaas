// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's payment with tax through the binary (PPX-0060, PPX-0030; PQZ pool L6 Task 26): its review before anything is proved, one
//! confirmation of every field of it before step A, what follows step A built from that word, and a changed value shown again. UNAUDITED.
use super::own_account_tests::linked;
use super::pqz_own_account_tests::{call, no, own, quoted};
use super::pqz_tax_tests::{
    field, file_of, kindOfCall, regulated, tax_account_of, ua as account, view,
};
use super::pqz_withdraw_tests::Ops;
use super::pqz_world as pqz;
use super::registry_world::{ua, ED25519, P256};
use super::withdraw_tests::{op_of, quote, review, submit};
use super::zether_world::{be, hex};
use super::*;
use alloy::sol_types::SolValue;
use serde_json::json;

/// The seller's tax accounts: the seed's keys of these indices, the second a later one.
const TAX: u32 = 2;
const LATER: u32 = 3;

/// The pool of `own` on a regulated token, the seller the seed's UA of [`P256`]. The taxed step B is priced by rows of the chain's own, in
/// the place of the reference table's: a figure measured again moves nothing here.
fn paying(tag: &str, fees: &[Value]) -> (Ops, String, String) {
    let (p, path, own) = own(tag, fees);
    let row = |kind: &str, regular: u64, state: u64| json!({"entry": "mtxPoolPayWithTax", "kind": kind, "variant": null, "fresh": true, "gas": regular + state, "regular": regular});
    let rows = [
        row("pqz.000", 14_400_000, 22_300_000),
        row("pqz.001", 14_400_000, 22_300_000),
        row("pqz.epoch", 5_000, 100_000),
    ];
    pqz::chain_profile(&p.w, |v| v["gas"] = json!({"base": rows, "verify": []}));
    regulated(&p.w);
    // a verifier of the registry's, an administrator
    pqz::answer(
        &p.w,
        TOKEN,
        pqz::selector("pqzVerifyConfig()"),
        &[0; 13 * 32],
    );
    pqz::answer(&p.w, TOKEN, pqz::selector("admin()"), &be(7));
    for i in [TAX, LATER] {
        pqz::held(&p.w, TOKEN, account(i), i, 1);
        let key = (account(i), [0x4b + i as u8; 20]);
        p.s.lock().unwrap().keys.push(key);
    }
    for who in [ua(P256), ua(ED25519), account(TAX), account(LATER)] {
        let c = kindOfCall { ua: who.into() };
        view(&p.w, World::REGISTRY, c, u32::from(P256).abi_encode());
    }
    tax_account_of(&p.w, ua(P256), account(TAX));
    (p, path, own)
}

/// 40 net and 4 tax of the note by an invoice nobody signed, whose reference has [`SALT`]; `id`: the caller's id of the payment.
fn payment(p: &Ops, id: &str, by: Value) -> Value {
    let invoice = json!({"chain_uid": fake_chain::uid(), "token": TOKEN, "to": hex(&ua(P256)), "payer": null, "amount": "40",
        "tax_rate_ppm": 100_000, "tax_amount": null, "valid_until": null,
        "reference": {"salt": SALT, "pay_no": hex(&[0x9a; 32])}});
    let pay = json!({"Invoice": {"invoice": {"invoice": invoice, "signed": null},
        "choice": {"price": null, "pay": {"Class": {"id": 1}}, "unsigned_confirmed": true}}});
    json!({"scan": p.req(), "note": p.note["id"], "position": p.note["position"], "payment": id,
        "terms": {"pay": pay, "reference": {"pay_no": null, "seal": "HandedOver", "without": false}},
        "by": by, "valid_blocks": 100, "after_blocks": 100})
}

/// The review of `r`, kept as `r`.
fn reviewed(p: &Ops, r: &Value, sink: &[&str]) -> Value {
    let f = p.w.file("req", &r.to_string(), 0o600);
    let mut l = vec!["--as", "r", "confidential", "pqz-anon-tax-review"];
    l.extend(["--req-file", &f]);
    l.extend(sink);
    json!(l)
}

fn pay() -> Value {
    json!(["confidential", "pqz-anon-tax-pay", "--review", "r"])
}

/// The salt is in no line of `o`.
fn quiet(o: &Output) {
    let said = out(o) + &err(o);
    assert!(!said.contains(&SALT[2..10]), "the salt is shown: {said}");
}

/// The review a build asked about, before its operation was there.
fn asked(o: &Output) -> Value {
    let all = lines(o);
    let of = all
        .iter()
        .find(|l| l["review"].is_array() && l["quote"].is_null());
    of.unwrap_or_else(|| panic!("nothing asked: {} {}", out(o), err(o)))
        .clone()
}

/// The account that sends is asked before the review, every field of the payment before step A is proved, and that it shows which deposit
/// paid by itself: a no to either builds nothing. The invoice's salt is in the file asked for alone. The reference once paid, another
/// payment of it is refused by the operation that did, until the caller hands it back; the program fills none in.
#[test]
fn a_taxed_pool_payment_is_asked_whole_before_step_a() {
    let (mut p, path, own) = paying("pqz-pool-tax", &[]);
    *p.w.base.last_mut().unwrap() = path.clone();
    let by = json!({"Own": {"account": own, "linked": false, "fee_b": "0"}});
    let r = payment(&p, "a", by.clone());
    let run = |r: &Value, sink: &[&str], more: &[Value], answers: &str| {
        p.session(&[&[reviewed(&p, r, sink)][..], more].concat(), answers)
    };
    let all = quoted(pay(), &path, submit("submit"));
    let of = |f: &str| json!(["pqz-anon-tax-review", f, "--review", "r"]);
    no(&run(&r, &[], &all, "n\n"), "NotConfirmed", "the account");
    let shown = [&[of("fields"), of("one-deposit")][..], &all].concat();
    let o = run(&r, &[], &shown, "y\nn\n");
    no(&o, "NotConfirmed", "the payment");
    assert!(err(&o).contains("nothing was proved"), "{}", err(&o));
    quiet(&o);
    let l = lines(&o);
    let made = l.iter().find(|l| l["handle"] == "r").unwrap();
    let rows = &l.iter().find(|l| l["fields"].is_array()).unwrap()["fields"];
    assert_eq!(&made["value"]["review"], rows);
    assert!(l
        .iter()
        .any(|l| l["one_deposit"] == true && l["review"].is_null()));
    let q = asked(&o);
    assert_eq!(&q["review"], rows, "what is asked is what was reviewed");
    for (k, v) in [
        ("payment.payee", hex(&ua(P256))),
        ("payment.taxAccount", hex(&account(TAX))),
        ("payment.net", "40".into()),
        ("payment.tax", "4".into()),
        ("note.change", "56".into()),
        ("transactions", "2".into()),
    ] {
        assert_eq!(field(rows, k), v, "{k}");
    }
    assert!(field(rows, "reference.salt").contains("has a salt"));
    let o = run(&r, &[], &all, "y\ny\nn\n");
    no(&o, "NotConfirmed", "the deposit");
    let built = lines(&o).iter().any(|l| !l["prepared"].is_null());
    assert!(!built, "built before its word: {}", out(&o));
    assert_eq!(p.sent(), 0);
    let f = p.w.dir.join("whole").to_str().unwrap().to_string();
    let o = run(&r, &["--out-file", &f], &all, "y\ny\ny\ny\n");
    let op = op_of(&o);
    quiet(&o);
    assert_eq!((linked(&o), p.sent()), (vec![own], 1));
    assert_eq!(
        field(&file_of(&f)["value"]["review"], "reference.salt"),
        SALT
    );

    let mut again = payment(&p, "b", by);
    for more in [&[][..], &["--stdout"]] {
        let o = run(&again, more, &[], "y\n");
        no(&o, "PayIdPaid", "the reference is paid");
        assert!(err(&o).contains(&op), "the operation is named: {}", err(&o));
    }
    again["paid_confirmed"] = json!([op]);
    let o = run(&again, &[], &[], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let rows = &lines(&o).pop().unwrap()["value"]["review"];
    // two rows have the name: that the reference is another payment's of this wallet, and of which operations
    let mut paid = (rows.as_array().unwrap().iter()).filter(|f| f["name"] == "warning.paid");
    assert!(
        paid.any(|f| f["value"].as_str().unwrap().contains(&op)),
        "{rows}"
    );
    assert_eq!(p.sent(), 1);
}

/// After step A landed its taxed step B is prepared from what was confirmed, with no question but its own submit's. A new read of the
/// seller's side waits for its word; what changed is a review once more, which is asked whole as the first one was.
#[test]
fn what_follows_step_a_is_the_word_given_or_asked_again() {
    let fees = json!({"fee": "2", "feeA": "2", "feeB": "3"});
    let (p, _, own) = paying("pqz-pool-tax-next", &[fees]);
    let by = json!({"Relayer": {"relayer": p.relayers(true)[0]}});
    let r = payment(&p, "a", by);
    let send = |l: Value| {
        let l = l.as_array().unwrap().iter().cloned();
        let l: Vec<Value> = [json!("--as"), json!("p")].into_iter().chain(l).collect();
        [json!(l), quote("Gateway"), submit("submit")]
    };
    let first = [&[reviewed(&p, &r, &[])][..], &send(pay())].concat();
    op_of(&p.session(&first, "y\ny\ny\n"));
    assert_eq!(p.posts(), [1]);
    let got = p.lands(0);
    let notes = got["notes"].as_array().unwrap();
    let nf = notes.iter().find_map(|n| n["spends"].get(0)).unwrap()["nullifier"].clone();

    let on = json!({"req": {"scan": p.req(), "nullifier": nf, "payment": "a", "payee": hex(&ua(P256)), "valid_blocks": 100}});
    let mut mine = on.clone();
    mine["req"]["by"] =
        json!({"Own": {"account": own, "linked": false, "fee_recipient": hex(&[0; 32])}});
    let o = p.session(&[call("tax-continue", &mine)], "n\n");
    no(&o, "NotConfirmed", "the account");
    assert_eq!(linked(&o), [own]);
    let goes_on = send(call("tax-continue", &on));
    let o = p.session(&goes_on, "n\n");
    no(&o, "NotConfirmed", "step B");
    assert_eq!(field(&review(&o), "payment.taxAccount"), hex(&account(TAX)));
    quiet(&o);

    tax_account_of(&p.w, ua(P256), account(LATER));
    let of = |name: &str, more: Value| {
        let mut r = json!({"scan": p.req(), "payment": "a", "payee": hex(&ua(P256))});
        r.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        p.session(&[call(name, &r)], "")
    };
    let o = of("tax-reread", json!({}));
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert!(
        v["changes"]
            .to_string()
            .contains(&hex(&account(LATER))[2..]),
        "{v}"
    );
    let wait = |what: &str| no(&p.session(&goes_on, ""), "TaxReadUnconfirmed", what);
    wait("before the word");
    let other = of("tax-confirm", json!({"confirm": hex(&[1; 32])}));
    assert_ne!(code(&other), "Ok");
    wait("another word");
    let o = of("tax-confirm", json!({"confirm": v["confirm"]}));
    assert_eq!(code(&o), "Ok", "{}", err(&o));

    let mut anew = vec![json!("--as"), json!("r")];
    let words = call("tax-continue", &on);
    anew.extend(words.as_array().unwrap().iter().cloned());
    let anew = [&[json!(anew)][..], &send(pay())].concat();
    let o = p.session(&anew, "n\n");
    no(&o, "NotConfirmed", "the changed payment");
    let rows = &asked(&o)["review"];
    assert_eq!(field(rows, "payment.taxAccount"), hex(&account(LATER)));
    assert!(field(rows, "reference.salt").contains("has a salt"));
    assert_eq!(p.posts(), [1]);
    let o = p.session(&anew, "y\ny\ny\n");
    op_of(&o);
    quiet(&o);
    assert_eq!(p.posts(), [2]);
}
