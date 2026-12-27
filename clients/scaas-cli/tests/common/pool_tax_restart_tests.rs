// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A taxed payment from the pool after a restart (the Zether L6 plan's Task 23; ZAP-0060, ZPX-0012, OPL-0008, ABS-0007). Every run of
//! `scaas` is a process of its own, which knows of the one before what the user profile and the chain tell it; what is refused is
//! counted at the gateways beside a payment that is posted. UNAUDITED.
use super::super::registry_world::{receiver, registry, ua, wallet, P256};
use super::super::zether_world::{add, holds, map_slot, payment, put, unhex};
use super::*;
use scaas_ua::facade::zether::USE_CONF;

type W = [u8; 32];

fn word(v: &Value) -> W {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}

/// The slot of `label` in the pool's pinned layout, and what a mapping's entry adds to its own.
fn pinned(label: &str) -> (W, u64) {
    let f = "/../../smartcontracts/evm/test/v2/layout/namespaces.json";
    let f = std::fs::read(format!("{}{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let pin = serde_json::from_slice::<Value>(&f).unwrap()["zetherPool"].clone();
    let i = pin["labels"].as_array().unwrap().iter();
    let i = i.clone().position(|l| l == label).unwrap();
    let at = |k: &str| pin[k][i].as_u64().unwrap();
    (add(&word(&pin["root"]), at("slots")), at("inner"))
}

/// The slot of `label`'s entry for `key`.
fn entry(label: &str, key: &W) -> W {
    let (slot, inner) = pinned(label);
    add(&map_slot(key, &slot), inner)
}

/// The object with the key `k` in `v`.
fn with_key<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) if m.contains_key(k) => Some(v),
        Value::Object(m) => m.values().find_map(|x| with_key(x, k)),
        _ => None,
    }
}

/// The payment the gateway `i` was sent last, written as the token writes it: the note spent, its change a leaf, the credit of each
/// leg and the tax record; final.
fn land(p: &Pool, i: usize) {
    let body: Value = serde_json::from_str(p.g[i].lock().unwrap().bodies.last().unwrap()).unwrap();
    let (a, w) = (
        with_key(&body, "splitMemo").unwrap(),
        with_key(&body, "nullifier").unwrap(),
    );
    let bytes = |v: &Value| unhex(v.as_str().unwrap());
    let num = |v: &Value| -> u64 { v.as_str().unwrap().parse().unwrap() };
    let point = |v: &Value| ["x0", "x1", "y0", "y1"].map(|k| bytes(&v[k])).concat();
    let (c, token) = (&p.w.chain, p.token.as_str());
    let nf = word(&w["nullifier"]);
    withdrawn(
        &p.w,
        token,
        &nf,
        &word(&w["changeLeaf"]),
        (0, num(&w["fee"])),
    );
    let at = entry("nullifiers[V]", &nf);
    let mut r = {
        let c = c.lock().unwrap();
        word(&json!(c.storage[&(token.to_owned(), hex(&at))]))
    };
    r[31] = 4;
    put(c, token, &at, &r);
    put(
        c,
        token,
        &entry("withdrawMemos[V]", &nf),
        &word(&w["wMemo"]),
    );
    let mut record = vec![0u8];
    for (who, leg) in [(SELLER, "net"), (TAX, "tax")] {
        let l = &a["credit"][leg];
        record.extend(wallet().zether_key(60, who, USE_CONF).unwrap().y());
        for x in [&l["c"], &a["credit"]["dW"], &l["cA"], &l["dA"]] {
            record.extend(point(x));
        }
    }
    let mut flags = u8::from(point(&a["credit"]["net"]["cA"]) != [0; 128]) << 1;
    let mut data = vec![0u8];
    for (flag, e, v) in [
        (4, "envelopePayee", "kemVersionPayee"),
        (8, "envelopeTax", "kemVersionTax"),
    ] {
        let e = bytes(&a[e]);
        if !e.is_empty() {
            flags |= flag;
            data.extend(e);
            data.extend(num(&w[v]).to_be_bytes());
        }
    }
    let (credit, envelopes) = ([0xd1; 20], [0xd2; 20]);
    {
        let mut c = c.lock().unwrap();
        c.code.insert(hex(&credit), hex(&record));
        c.code.insert(hex(&envelopes), hex(&data));
    }
    let (mut pointer, mut head, mut memo) = ([0; 32], [0; 32], [0; 32]);
    pointer[12..].copy_from_slice(&credit);
    (head[31], head[30]) = (1, flags);
    head[10..30].copy_from_slice(&envelopes);
    memo[8..].copy_from_slice(&bytes(&a["splitMemo"]));
    put(c, token, &entry("poolTaxCredits[V].pointer", &nf), &pointer);
    for (label, x) in [
        ("taxClass", head),
        ("payee", word(&w["payee"])),
        ("taxAccount", word(&w["taxAccount"])),
        ("feePayee", word(&w["feePayee"])),
        ("payId", word(&w["payId"])),
        ("splitMemo", memo),
    ] {
        let label = format!("poolTaxRecords[V].{label}");
        put(c, token, &entry(&label, &nf), &x);
    }
    later(p);
}

fn later(p: &Pool) {
    let mut c = p.w.chain.lock().unwrap();
    (c.finalized, c.head) = (c.finalized + 2, c.head + 2);
}

/// `r` built under the word its review prints and posted: its operation, and the digest a gateway names it by.
fn paid(p: &Pool, r: &Value) -> (String, String) {
    let word = reviewed(p, r)["confirm"].clone();
    let o = once(&p.w, "tax-pay", &json!({"req": r, "confirm": word}), "y\n");
    (op_of(&o), digest(&o))
}

/// The digest of the operation the build `o` showed to confirm.
fn digest(o: &Output) -> String {
    let all = lines(o);
    let asked = all.iter().find(|l| l["prepared"].is_string()).unwrap();
    asked["prepared"].as_str().unwrap().into()
}

/// The payment `id` of [`pay`] from the wallet's balance.
fn balance(p: &Pool, id: &str) -> Value {
    let now = p.w.chain.lock().unwrap().timestamp;
    let mut r = payment(&p.w.seed, id, now + 3_600);
    (r["token"], r["valid_until_block"]) = (json!(p.token), json!(1u64 << 40));
    r
}

/// The review of `r` from the balance, or its build under `word`.
fn from_balance(p: &Pool, r: &Value, word: Option<&str>) -> Output {
    let r = r.to_string();
    match word {
        None => {
            p.w.run(&["confidential", "zether-tax-review", "--payment", &r], "")
        }
        Some(word) => {
            let build = [
                "confidential",
                "prepare-zether-tax-payment",
                "--payment",
                &r,
            ];
            p.w.run(&[&build[..], &["--confirm", word]].concat(), "y\n")
        }
    }
}

/// Each of `all` is refused as `name`, with nothing shown to confirm, and no word that the payment was not made; what was posted is the
/// caller's to count.
fn refused(name: &str, all: &[Output]) {
    for o in all {
        let said = out(o) + &err(o);
        assert_eq!(
            (code(o).as_str(), o.status.code()),
            (name, Some(1)),
            "{said}"
        );
        assert!(!said.contains("\"review\""), "something was built: {said}");
        for no in [
            "not paid",
            "nothing",
            "not sent",
            "not signed",
            "failed",
            "cancel",
        ] {
            assert!(!said.to_lowercase().contains(no), "`{no}`: {said}");
        }
    }
}

/// Both routes' review and build of the payment `r`.
fn all_routes(p: &Pool, r: &Value) -> [Output; 4] {
    let b = balance(p, r["payment"].as_str().unwrap());
    [
        once(
            &p.w,
            "tax-pay",
            &json!({"req": r, "confirm": "0x00"}),
            "y\n",
        ),
        from_balance(p, &b, Some("0x00")),
        once(&p.w, "tax-review", &json!({"req": r}), ""),
        from_balance(p, &b, None),
    ]
}

/// The gateway `i` answers of the job `id` that it is `state`.
fn says(p: &Pool, i: usize, id: &str, state: &str) {
    let job = json!({"intent_id": id, "state": state, "reason": null});
    p.g[i].lock().unwrap().intent = Some((200, job));
}

/// Sent and not landed: the retry is the same two commands under the same id, by the next gateway; from another note or from the
/// balance it is `LaneCommitted`. A new process lists the attempts with what is proven of them as given, and no word of a gateway ends one:
/// after a dead job nothing more is built, and what was posted is still named as able to land.
#[test]
fn a_payment_from_a_note_is_one_under_its_id() {
    let (p, d) = world("pt-again", &[5, 6]);
    let other = p.note(1000);
    let r = pay(&p, &d, "p-1");
    let (op, id) = paid(&p, &r);
    assert_eq!(p.posts(), [1, 0]);
    says(&p, 0, &id, "queued");
    let st = p.state(&op);
    let of = |st: &Value| {
        let k = ["payout_proven", "change_proven", "dead"];
        (k.map(|k| st[k].clone()), st["landed"].clone())
    };
    let none = ([json!(false), json!(false), json!(false)], json!([]));
    assert_eq!(of(&st), none, "{st}");
    let a = &st["attempts"][0];
    assert_eq!((&a["op"], &a["job"]), (&json!(op), &json!("queued")));
    assert!(a["state"]["InFlight"].is_object(), "{a}");

    let b = balance(&p, "p-1");
    let second = json!({"req": pay(&p, &other, "p-1")});
    refused(
        "LaneCommitted",
        &[
            once(&p.w, "tax-review", &second, ""),
            from_balance(&p, &b, None),
            from_balance(&p, &b, Some("0x00")),
        ],
    );
    assert_eq!(p.posts(), [1, 0]);
    let live = format!("still able to land: relayer {}, fee 5", payee(0));
    assert_eq!(field(&reviewed(&p, &r), "live.0"), live);
    let (again, _) = paid(&p, &r);
    assert_eq!(p.posts(), [1, 1], "the retry is posted");

    says(&p, 0, &id, "dead");
    let st = p.state(&op);
    let mut dead = none;
    dead.0[2] = json!(true);
    assert_eq!(of(&st), dead, "{st}");
    let all = st["attempts"].as_array().unwrap();
    let ops: Vec<_> = all.iter().map(|a| a["op"].as_str().unwrap()).collect();
    assert_eq!(ops, [&op, &again]);
    assert!(all.iter().all(|a| a["state"]["InFlight"].is_object()));
    let v = reviewed(&p, &r);
    let live = field(&v, "warning.live");
    assert!(live.contains(&op) && live.contains(&again), "{live}");
    let q = json!({"req": r, "confirm": v["confirm"]});
    let o = once(&p.w, "tax-pay", &q, "y\n");
    refused("LaneCommitted", &[o]);
    let o = p.attempt(next(&op), "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert_eq!(p.posts(), [1, 1]);
}

/// Sent from the balance: from a note it may still land, then it landed, or its nonce is spent and no landing seen, each by its name
/// on both routes; another payment is posted from the note.
#[test]
fn a_payment_from_the_balance_is_not_made_from_a_note() {
    let (p, d) = world("pt-routes", &[5]);
    holds(&p.w.chain, &p.token, 1_000);
    p.g[0].lock().unwrap().gw = fake_chain::Gw::Queue;
    for (id, spent, name) in [("p-1", 1, "PaymentLanded"), ("p-2", 2, "PaymentNonceSpent")] {
        let (b, r) = (balance(&p, id), pay(&p, &d, id));
        let word = only(&from_balance(&p, &b, None))["confirm"].clone();
        let o = from_balance(&p, &b, word.as_str());
        op_of(&o);
        let posts = p.posts();
        let [build, _, review, _] = all_routes(&p, &r);
        refused("LaneCommitted", &[build, review]);
        {
            let mut c = p.w.chain.lock().unwrap();
            c.nonces.insert(p.token.clone(), spent);
            if name == "PaymentLanded" {
                let (digest, n) = (digest(&o), c.finalized);
                let log = fake_chain::executed_log(&p.token, &digest, n, false);
                c.logs.push(log);
            }
        }
        refused(name, &all_routes(&p, &r));
        assert_eq!(p.posts(), posts, "{id}: something was posted");
    }
    assert_eq!(p.posts(), [2], "one a payment");
    paid(&p, &pay(&p, &d, "p-3"));
    assert_eq!(p.posts(), [3]);
}

/// Landed: said by its name on both routes. On a user profile restored from the seed whose note is found after its spend was read, the
/// scan prints the payment with no detail and the replay recovers it: the parts `Unverified`, an envelope opened, one there is not, and one
/// that does not open again.
#[test]
fn a_payment_landed_is_replayed_after_a_restore() {
    let (mut p, _) = world("pt-replay", &[5]);
    let keys = registry(&p.w);
    let versions = |of: &[u64]| receiver(&p.w, &keys, of, None);
    versions(&[1]);
    // a note another account paid in, which only the seed's payment KEM key of version 1 finds
    let mine = handle(WORDS, ua(P256), &p.token);
    let payer = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    let theirs = (&handle(WORDS, payer, &p.token), &payer);
    let hash = mine.kem_pk_hash(1).unwrap();
    let ask = mine.issue_request(1, 1, &hash).unwrap();
    let d = deposited(&p.w, &p.token, theirs, V, Some(&ask), false);
    let mut r = pay(&p, &d, "p-1");
    r["reference"]["seal"] = json!("Payee");
    let (op, _) = paid(&p, &r);
    land(&p, 0);
    refused("PaymentLanded", &all_routes(&p, &r));
    let st = p.state(&op);
    assert_eq!(st["landed"], json!([op]), "{st}");
    assert!(st["attempts"][0]["state"]["Landed"].is_object(), "{st}");
    // the credit written names who was paid; the change is the payer's own, with no delivery to prove
    let proven = (&st["payout_proven"], &st["change_proven"]);
    assert_eq!(proven, (&json!(true), &json!(false)), "{st}");
    assert_eq!(p.posts(), [1]);

    let root = p.w.dir.join("again").to_str().unwrap().to_owned();
    protect(&root);
    p.w.base[2] = root;
    let import = "vault import-words --label m --words-fd 0 --vault-passphrase-fd 4";
    let import: Vec<_> = import.split(' ').collect();
    let o = p.w.by(&[], &import, &format!("{WORDS}\n"));
    p.w.seed = only(&o)["id"].as_str().unwrap().into();
    let read = |call: &str| only(&pool_cmd(&p.w, call, &["--req", &scan_req(&p.w, &p.token)]));
    let versions = |of: &[u64]| receiver(&p.w, &keys, of, None);
    versions(&[]);
    assert_eq!(read("scan")["paid"], json!([]), "control: not found yet");
    versions(&[1]);
    later(&p);
    let v = read("scan");
    let [one] = v["paid"].as_array().unwrap().as_slice() else {
        panic!("{v}")
    };
    assert_eq!(one["total"], json!({"Value": {"amount": "550"}}));
    assert_eq!(one.get("detail"), Some(&Value::Null), "{one}");
    let detail = |v: Value| v["paid"][0]["detail"].clone();
    let one = detail(read("replay"));
    let part = |n: &str| json!({"Unverified": {"amount": n}});
    assert_eq!((&one["net"], &one["tax"]), (&part("500"), &part("50")));
    assert_eq!(one["payee"], hex(&party(SELLER)));
    assert_eq!(one["tax_account"], hex(&party(TAX)));
    let reference = |v: &Value| v["payee_reference"]["Opened"]["reference"].clone();
    let had = reference(&one);
    assert_eq!(had["pay_no"], hex(&[9; 32]), "{one}");
    // the invoice's salt is on standard output only as asked for by name
    let held = had["salt"].as_str().unwrap();
    assert!(held.contains("has a salt"), "a salt printed: {held}");
    let asked = ["--req", &scan_req(&p.w, &p.token), "--stdout"];
    let whole = reference(&detail(only(&pool_cmd(&p.w, "replay", &asked))));
    let salt = whole["salt"].as_str().unwrap();
    assert!(salt.starts_with("0x") && salt.len() == 66, "{salt}");
    assert_eq!(one["tax_reference"], "NoEnvelope");
    // the seller's key of that version is the tax account's now
    {
        let mut c = p.w.chain.lock().unwrap();
        let of = |a: u32| hex(&party(a))[2..].to_owned();
        let at = |a: u32| {
            c.answers
                .iter()
                .position(|(_, d, r)| d.contains(&of(a)) && r.len() > 3_000)
        };
        let (seller, tax) = (at(SELLER).unwrap(), at(TAX).unwrap());
        c.answers[seller].2 = c.answers[tax].2.clone();
    }
    assert_eq!(detail(read("replay"))["payee_reference"], "Unavailable");
}

#[path = "pool_op_tests.rs"]
mod op;

#[path = "pool_preview_tests.rs"]
mod preview;

#[path = "pool_refusal_tests.rs"]
mod refusal;
