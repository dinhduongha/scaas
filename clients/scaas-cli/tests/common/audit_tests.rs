// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The auditor's route through the binary (ABS-0012, ABS-0016, ZTX-0032; Zether pool L6 Task 22): whom a payment names, the consent
//! to a token's auditor list and the holder's six entries, and an auditor's own reads. UNAUDITED.
use super::issuer_tests::{issuer, native, run_on, words};
use super::pool_world::{pool, taxed_spend};
use super::read_tests::requests;
use super::registry_world::P256;
use super::zether_world::{TOKEN, *};
use super::*;
use serde_json::json;

const LISTED: u32 = 6;

fn token_world(tag: &str) -> World {
    let w = World::with(tag, |p| p["gas"] = gas());
    state(&w.chain);
    w
}

fn by(w: &World, group: &str, call: &str, r: &Value, options: &[&str], answer: &str) -> Output {
    let mut a = vec![group.to_string(), call.into()];
    a.extend(as_flags(r));
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    w.by(options, &a, answer)
}

/// Public words, no seed open: the auditor of each transfer to build, how it was chosen in the SDK's own word, and its recipients.
#[test]
fn a_payments_auditor_is_told_with_its_word() {
    let w = token_world("aud-of");
    auditor_list(&w.chain, &[LISTED]);
    assign_auditor(&w.chain, BUYER, LISTED);
    let ask = |of: Value, check: u8| {
        let r = json!({"chain": "local", "token": TOKEN, "from_ua": hex(&ua(BUYER)), "to_uas": [hex(&ua(SELLER)), hex(&ua(TAX))],
            "auditor_of": of, "auditor_check": check});
        by(&w, "confidential", "zether-payment-auditors", &r, &[], "")
    };
    let listed = |a: u32| json!({"listed": {"ua": hex(&ua(a))}});
    for (of, auditor, chosen) in [
        (json!("sender"), LISTED, "sender:own"),
        (json!("recipient"), AUDITOR, "recipient:shared"),
        (listed(LISTED), LISTED, "listed"),
    ] {
        let o = ask(of, 0);
        assert_eq!(code(&o), "Ok", "{chosen}: {}", err(&o));
        let row = json!({"auditor_ua": hex(&ua(auditor)), "chosen": chosen, "to_uas": [hex(&ua(SELLER)), hex(&ua(TAX))]});
        assert_eq!(lines(&o).pop().unwrap(), json!([row]));
    }
    assert_eq!(code(&ask(listed(RELAYER), 0)), "AuditorNotListed");
    assert_eq!(code(&ask(json!("recipient"), 1)), "AuditorNotAssigned");
    assert_eq!(code(&ask(json!("sender"), 3)), "Argument");
    let r = json!({"chain": "local", "token": World::REGISTRY, "from_ua": hex(&ua(BUYER)), "to_uas": [hex(&ua(SELLER))],
        "auditor_check": 0});
    let o = by(&w, "confidential", "zether-payment-auditors", &r, &[], "");
    assert_eq!(code(&o), "TokenUncatalogued");
}

/// The consent to a token's list: what is signed is shown, a no signs nothing and asks the chain nothing.
#[test]
fn a_list_consent_is_shown_and_asked() {
    let w = token_world("aud-consent");
    let key = json!({"Ua": {"seed": w.seed, "kind": 0x0141, "account": AUDITOR, "index": 0}});
    let r = json!({"signer": key, "chain": "local", "token": TOKEN});
    let open = ["--unlock", &w.seed, "--passphrase-fd", "4"];
    let sign = |a: &str| {
        by(
            &w,
            "admin",
            "sign-zether-auditor-list-consent",
            &r,
            &open,
            a,
        )
    };
    requests(&w);
    let o = sign("n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert_eq!(lines(&o), [json!({"sign": r})]);
    assert!(requests(&w).is_empty(), "asked the chain before the answer");
    let o = sign("y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let made = lines(&o).pop().unwrap();
    assert!(made["signature"].as_str().unwrap().len() > 130, "{made}");
}

/// Each of the holder's six entries of the list is an operation like any other: its struct's fields reviewed, asked, and sent once.
#[test]
fn the_holders_list_entries_are_reviewed_and_asked() {
    let (w, token) = issuer("aud-holder", true);
    let until = w.chain.lock().unwrap().timestamp + 600;
    let (a, b) = (hex(&[0xa1; 32]), hex(&[0xb2; 32]));
    let relay = json!({"SelfRelay": {"payer": native(&w)}}).to_string();
    for (call, fields) in [
        (
            "ua-enrol-auditor-key",
            json!({"key": hex(&who(LISTED).1), "pop": "0x01"}),
        ),
        ("ua-enable-auditor", json!({"auditor_ua": a})),
        ("ua-disable-auditor", json!({"auditor_ua": a})),
        ("ua-set-ua-auditor", json!({"ua": b, "auditor_ua": a})),
        ("ua-set-ua-auditor-group", json!({"ua": b, "group": 7})),
        ("ua-set-group-auditor", json!({"group": 7, "auditor_ua": a})),
    ] {
        let mut r = json!({"signer": {"Ua": {"seed": w.seed, "kind": P256, "account": 0, "index": 0}}, "chain": "local",
            "batch": "7", "target": token,
            "envelope": {"valid_until": until, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null}});
        let all = r.as_object_mut().unwrap();
        all.extend(fields.as_object().unwrap().clone());
        let o = run_on(&w, &relay, call, &r, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{call}: {}", err(&o));
        let said = lines(&o).pop().unwrap()["review"].to_string();
        // the key's proof is an argument beside the signed struct, which the token verifies: the review has the struct's fields
        let signed = fields.as_object().unwrap().iter();
        for (k, v) in signed.filter(|(k, _)| *k != "pop") {
            let v = v.as_str().map_or(v.to_string(), str::to_owned);
            assert!(said.contains(&v), "{call}: {k} is not shown: {said}");
        }
        assert!(w.chain.lock().unwrap().sent.is_empty(), "{call}: sent");
    }
    assert_eq!(
        words("ua-enable-auditor", &json!({"target": token})).len(),
        4
    );
}

/// An auditor reads a balance entry by its place: what it is, whose copy it has and each leg's amount. A leg whose copy does not open
/// is told as that, beside those that do and beside a 0. An entry that opens, one that does not and one refused ask the same.
#[test]
fn an_auditor_reads_an_entry_by_its_place() {
    let w = token_world("aud-read");
    let open = ["--unlock", &w.seed, "--passphrase-fd", "4"];
    let to = |a: u32| json!({"Account": {"ua": hex(&ua(a))}});
    let single = [(SELLER, 1_000)];
    let several = [(SELLER, 1_000), (TAX, 0), (RELAYER, 7)];
    let paid = [(SELLER, 1_000), (TAX, 100)];
    for (n, (kind, legs)) in [
        ("Single", &single[..]),
        ("Multi", &several),
        ("Taxed", &paid),
    ]
    .into_iter()
    .enumerate()
    {
        let n = n as u64;
        entry(&w.chain, n, kind, legs);
        let read = |account: u32, bound: u32| {
            let r = json!({"seed": w.seed, "account": account, "chain": "local", "token": TOKEN, "from_ua": hex(&ua(BUYER)),
                "send_counter": n, "table_bits": 18, "bound_bits": bound});
            requests(&w);
            let o = by(&w, "confidential", "zether-audit-read", &r, &open, "");
            (o, requests(&w))
        };
        let (o, first) = read(AUDITOR, 18);
        assert_eq!(code(&o), "Ok", "{kind}: {}", err(&o));
        let v = lines(&o).pop().unwrap();
        assert_eq!(
            (&v["entry"], &v["auditor"]),
            (&json!(kind), &json!(hex(&ua(AUDITOR))))
        );
        assert_eq!(v["line"], json!({"Shared": {"epoch": 0}}));
        assert!(v["block"].is_u64() && v["block_hash"].is_string());
        let want: Vec<Value> = legs
            .iter()
            .map(|(a, x)| json!({"to": to(*a), "amount": x.to_string()}))
            .collect();
        assert_eq!(v["legs"], json!(want), "{kind}");
        assert_eq!(v["tax"].is_object(), kind == "Taxed");
        let (o, low) = read(AUDITOR, 9);
        assert_eq!(code(&o), "Ok", "{kind}: {}", err(&o));
        let mut want = want;
        want[0]["amount"] = Value::Null;
        assert_eq!(
            lines(&o).pop().unwrap()["legs"],
            json!(want),
            "{kind}: not opened"
        );
        let (o, other) = read(RELAYER, 18);
        assert_eq!((code(&o).as_str(), out(&o).as_str()), ("Argument", ""));
        assert!(first.len() > 5, "control: it reads");
        assert_eq!(first, low, "{kind}: a leg that does not open");
        assert_eq!(first, other, "{kind}: another's");
    }
}

/// The pool's auditor reads on past a record that is not its own: each stays at its position, named as refused with its public fields,
/// the ones after it told, a taxed payment by each of its legs. An auditor and a key that reads nothing ask the same.
#[test]
fn an_audit_scan_goes_on_past_a_refused_record() {
    let w = World::new("aud-scan");
    let token = pool(&w, "lineage_bundle", "final");
    pool_auditor(&w.chain, &token);
    let (nf, legs) = ([0x4e; 32], [(SELLER, 500), (TAX, 50)]);
    taxed_spend(&w, &token, &nf, &legs);
    let open = ["--unlock", &w.seed, "--passphrase-fd", "4"];
    let mut asked = vec![];
    for account in [AUDITOR, RELAYER] {
        let r = json!({"seed": w.seed, "account": account, "chain": "local", "token": token, "table_bits": 18, "bound_bits": 18});
        requests(&w);
        let o = by(&w, "confidential", "zether-anon-audit-scan", &r, &open, "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        asked.push(requests(&w));
        let v = lines(&o).pop().unwrap();
        let rows = v["deposits"].as_array().unwrap();
        let refused = rows.iter().position(|x| x["amount"] == "Refused").unwrap();
        assert!(rows[refused]["label"].is_string());
        assert!(
            rows[refused + 1..].iter().any(|x| x["amount"] != "Refused"),
            "ended at the first refused record"
        );
        let last = v["spends"].as_array().unwrap().last().unwrap().clone();
        assert_eq!((&last["nf"], &last["kind"]), (&json!(hex(&nf)), &json!(4)));
        let own: Vec<Value> = legs
            .iter()
            .map(|(a, x)| json!({"to": hex(&ua(*a)), "amount": {"Value": {"amount": x.to_string()}}}))
            .collect();
        let want = if account == AUDITOR {
            json!({"Taxed": {"legs": own}})
        } else {
            json!("Refused")
        };
        assert_eq!(last["payout"], want);
    }
    assert_eq!(asked[0], asked[1], "what opened is told by the requests");
}
