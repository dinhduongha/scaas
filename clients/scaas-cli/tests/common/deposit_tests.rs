// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The deposits through the binary (ZAP-0077; Zether pool L6 Task 6): the payee's terms are the confirmed ones, the review is the SDK's,
//! a no posts nothing; a group's deposit goes from its builder to its signers as named fields, one process a step. UNAUDITED.
use super::exit_tests::*;
use super::pool_world::*;
use super::read_tests::*;
use super::registration_tests::typed;
use super::registry_world::*;
use super::zether_world::{be, hex, holds, map_slot, put};
use super::*;
use serde_json::json;

pub fn row(review: &Value, name: &str) -> String {
    let all = review.as_array().unwrap();
    let f = all.iter().find(|f| f["name"] == name);
    f.unwrap_or_else(|| panic!("no row {name}: {review}"))["value"]
        .as_str()
        .unwrap()
        .into()
}

/// The payee: the seed's UA of index 1, its payment KEM version 1 published. Its request at `k`.
pub fn request(w: &World, token: &str, k: u32) -> Value {
    let payee = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    put(
        &w.chain,
        World::REGISTRY,
        &map_slot(&payee, &be(0)),
        &be(P256.into()),
    );
    let h = handle(WORDS, payee, token);
    h.issue_request(1, k, &h.kem_pk_hash(1).unwrap()).unwrap()
}

pub fn by_request(r: &Value) -> Value {
    json!({"Request": {"request": r.to_string()}})
}

pub fn terms(w: &World, token: &str, payee: &Value) -> Output {
    let p = payee.to_string();
    w.run(
        &[
            "confidential",
            "zether-anon-payee-terms",
            "--chain",
            "local",
            "--token",
            token,
            "--payee",
            &p,
        ],
        "",
    )
}

fn public(w: &World, token: &str, key: Value) -> Value {
    json!({"seed": w.seed, "key": key, "chain": "local", "token": token, "denomination": "42", "valid_until_block": FAR})
}

/// A public deposit to a payee: its terms read first and handed back, shown and asked, posted once at a yes. A request replaced since
/// the terms were confirmed, another pool's, one whose key is not its hash's, and a UA with none published are refused by name, nothing
/// asked or posted.
#[test]
fn a_public_deposit_pays_the_confirmed_terms() {
    let (w, token) = world("dep-public");
    let ask = request(&w, &token, 3);
    let t = only(&terms(&w, &token, &by_request(&ask)));
    assert_eq!((&t["k"], &t["kemVersion"]), (&json!(3), &json!(1)));
    let paying = |payee: &Value, t: &Value| {
        let mut r = public(&w, &token, key(&w, 0));
        r["payee"] = payee.clone();
        r["confirmed"] = t.clone();
        r
    };
    let good = paying(&by_request(&ask), &t);
    let elsewhere = request(&w, "0x5ca00000000000000000000000000000000000c1", 3);
    let mut unlike = ask.clone();
    unlike["kemPkHash"] = json!(hex(&[7; 32]));
    let none = json!({"Published": {"ua": t["recipient"]}});
    for (what, payee, name) in [
        (
            "another pool's request",
            by_request(&elsewhere),
            "AnonRequestForeign",
        ),
        (
            "another key than its hash's",
            by_request(&unlike),
            "KemHashMismatch",
        ),
        ("nothing published", none, "AnonRequestNone"),
    ] {
        assert_eq!(code(&terms(&w, &token, &payee)), name, "{what}");
        let o = once(&w, "deposit-public", &paying(&payee, &t), "y\n");
        assert_eq!(code(&o), name, "{what}");
        assert_eq!(out(&o), "", "{what}: asked");
    }
    // the payee's request is another than the one whose terms were confirmed
    let next = by_request(&request(&w, &token, 4));
    assert_eq!(
        code(&once(&w, "deposit-public", &paying(&next, &t), "y\n")),
        "Argument"
    );
    let o = once(&w, "deposit-public", &good, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o)[0]["review"].clone();
    assert_eq!(row(&review, "denomination"), "42");
    assert_eq!(row(&review, "payee.recipient"), t["recipient"]);
    assert_eq!(posts(&w), 0, "posted without a yes");
    let o = once(&w, "deposit-public", &good, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
}

/// A hidden deposit: the gateways with their payee and fee first, the review the SDK's, another fee than the gateway's refused.
#[test]
fn a_hidden_deposit_shows_the_sdks_fee_and_beneficiary() {
    let (w, token) = world("dep-hidden");
    holds(&w.chain, &token, 1000);
    let all = only(&w.run(
        &[
            "confidential",
            "zether-anon-relayers",
            "--chain",
            "local",
            "--token",
            &token,
        ],
        "",
    ));
    assert_eq!(
        (all.as_array().unwrap().len(), &all[0]["fee"]),
        (1, &json!("5"))
    );
    let r = json!({"seed": w.seed, "account": 0, "chain": "local", "token": token, "amount": "100", "valid_until_block": FAR,
        "relayer": all[0], "table_bits": 18, "bound_bits": 20});
    let mut other = r.clone();
    other["relayer"]["fee"] = json!("4");
    assert_eq!(code(&once(&w, "deposit-hidden", &other, "y\n")), "Argument");
    let o = once(&w, "deposit-hidden", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o).pop().unwrap()["review"].clone();
    assert_eq!(
        (row(&review, "fee"), row(&review, "request.amount")),
        ("5".into(), "100".into())
    );
    let to = all[0]["relayer"].as_str().unwrap();
    assert!(
        review.to_string().to_lowercase().contains(&to[26..]),
        "no beneficiary: {review}"
    );
    assert_eq!(posts(&w), 0);
    let o = once(&w, "deposit-hidden", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    // no gateway takes it
    w.chain.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = json!([]);
    let o = w.run(
        &[
            "confidential",
            "zether-anon-relayers",
            "--chain",
            "local",
            "--token",
            &token,
        ],
        "",
    );
    assert_eq!(code(&o), "SubmitPathNone");
}

/// The operation `p` prepared by `line`, then the session's lines after it.
pub fn prepared(line: Value, more: &[Value]) -> Vec<Value> {
    let mut l = vec![json!("--as"), json!("p")];
    l.extend(line.as_array().unwrap().iter().cloned());
    [&[json!(l)], more].concat()
}

fn quoted() -> Value {
    json!([
        "--as",
        "q",
        "op",
        "quote-with-gas",
        "--prepared",
        "p",
        "--path",
        "Gateway",
        "--gas",
        "3000000"
    ])
}

fn propose(w: &World, r: &Value, builder: Option<&str>, answer: &str) -> Output {
    let r = r.to_string();
    let mut a = vec!["confidential", "zether-anon-deposit-propose", "--req", &r];
    a.extend(builder.iter().flat_map(|b| ["--builder", b]));
    w.run(&a, answer)
}

/// An `msig`'s deposit to a payee, one process a step: built once its builder was told what its seed alone holds, attested by the
/// builder, checked by the cosigner, signed by both and posted once; the builder resends the opening it had sealed. A proposal whose
/// stated leaf was changed, and an attestation made for another deposit, are refused by name with nothing signed.
#[test]
fn an_msigs_deposit_goes_from_its_builder_to_its_signers() {
    let (w, token) = world("dep-msig");
    let me = msig(&w);
    let mut ids = [native(0), native(1)];
    ids.sort();
    let slot = |i: u32| {
        let at = ids.iter().position(|x| *x == native(i)).unwrap();
        (
            at,
            json!({"Member": {"index": at, "key": {"Native": {"seed": w.seed, "network": "evm", "index": i}}}}),
        )
    };
    let of = |slots: Value| json!({"Msig": {"ua": hex(&me), "slots": slots}});
    let ask = request(&w, &token, 3);
    let mut r = public(&w, &token, of(json!([])));
    r["payee"] = by_request(&ask);
    r["confirmed"] = only(&terms(&w, &token, &by_request(&ask)));
    let o = propose(&w, &r, None, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let told = out(&o);
    assert!(
        told.contains("seed alone will hold and recover the note") && !told.contains("salt"),
        "{told}"
    );
    let build = || {
        let o = propose(&w, &r, None, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        lines(&o).pop().unwrap()
    };
    let (other, built) = (build(), build());
    let record = |b: &Value| json!({"Deposit": {"deposit": {"denomination": "42", "payee": r["confirmed"], "valid_until_block": FAR, "built": b}}});
    let attest = |b: &Value| {
        let q = json!({"seed": w.seed, "key": {"Native": {"seed": w.seed, "network": "evm", "index": 0}}, "chain": "local",
            "token": token, "msig": hex(&me), "record": record(b)});
        let o = w.run(
            &[
                "confidential",
                "zether-anon-custody-attest",
                "--req",
                &q.to_string(),
            ],
            "y\n",
        );
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        lines(&o).pop().unwrap()
    };
    let check = |a: &Value| {
        let q = json!({"seed": w.seed, "chain": "local", "token": token, "msig": hex(&me), "record": record(&built), "attestation": a});
        w.run(
            &[
                "confidential",
                "zether-anon-custody-check",
                "--req",
                &q.to_string(),
            ],
            "",
        )
    };
    // the cosigner's own reading: the attestation of another deposit ends it here, and it approves nothing
    let o = check(&attest(&other));
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    let a = attest(&built);
    let v = only(&check(&a));
    assert_eq!(
        (&v["member"], &v["spends"], &v["recovers"]),
        (&json!(hex(&native(0))), &json!("Payee"), &json!("Member"))
    );
    let signer = |b: &Value, slots: Value| {
        let mut q = r.clone();
        (q["key"], q["group"], q["attestation"]) = (of(slots), b.clone(), a.clone());
        cmd("deposit-public", &q)
    };
    let mut changed = built.clone();
    changed["leaf"] = json!(hex(&be(7)));
    let sign = json!(["op", "member-sign", "--prepared", "p"]);
    let o = typed(
        &w,
        &prepared(
            signer(&changed, json!([slot(1).1])),
            std::slice::from_ref(&sign),
        ),
        "y\n",
    );
    assert_eq!(code(&o), "LeafMismatch", "{}", err(&o));
    assert!(!out(&o).contains("signature"));
    let o = typed(
        &w,
        &prepared(signer(&built, json!([slot(0).1])), &[sign]),
        "y\n",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let signed =
        json!({"Signed": {"index": slot(0).0, "member": lines(&o).pop().unwrap()["signature"]}});
    let submit = json!(["op", "submit", "--prepared", "p", "--quote", "q"]);
    let all = prepared(
        signer(&built, json!([signed, slot(1).1])),
        &[quoted(), submit],
    );
    let o = typed(&w, &all, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o).pop().unwrap()["review"].clone();
    assert_eq!(row(&review, "custody.member"), hex(&native(0)));
    assert_eq!(posts(&w), 0);
    let o = typed(&w, &all, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    let op = lines(&o).pop().unwrap()["op"].as_str().unwrap().to_owned();
    let d = landed(&w, &token, &me, 42, &built);
    {
        let mut c = w.chain.lock().unwrap();
        (c.finalized, c.head) = (c.finalized + 2, c.head + 2);
    }
    let state = only(&w.run(&["op", "state", "--op", &op], ""));
    assert!(state.to_string().contains("Landed"), "{state}");
    let own = json!({"seed": w.seed, "ua": hex(&me), "chain": "local", "token": token}).to_string();
    let at = d.at.to_string();
    // kept under its label until a scan has the position
    only(&pool_cmd(&w, "scan", &["--req", &own]));
    let o = w.run(
        &[
            "confidential",
            "zether-anon-resend-opening",
            "--req",
            &own,
            "--position",
            &at,
        ],
        "y\n",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o).pop().unwrap();
    assert!(
        v["opening"].is_string() && v.as_object().unwrap().len() == 1,
        "{v}"
    );
}

/// A `bls12381-multi` group's deposit: its terms and its builder's name, as not verified, stand in the review before the confirm; the
/// parts of two members land it once. A MuSig2 or FROST group's is refused by name with nothing built.
#[test]
fn a_bls_groups_deposit_shows_its_terms() {
    let (w, token) = world("dep-bls");
    let keys: Vec<[u8; 256]> = (0..3)
        .map(|a| {
            wallet()
                .ua_key(0x0121, a, 0)
                .unwrap()
                .key_data()
                .try_into()
                .unwrap()
        })
        .collect();
    let (kd, _) = scaas_ua::bls_multi::build_key_data_unweighted(&keys, 2).unwrap();
    let group = scaas_ua::derive_ua(0x0121, &kd, false).unwrap();
    put(
        &w.chain,
        World::REGISTRY,
        &map_slot(&group, &be(0)),
        &be(0x0121),
    );
    let member = |i: u32| json!({"BlsMulti": {"seed": w.seed, "account": i, "index": 0, "key_data": hex(&kd)}});
    let mut r = public(&w, &token, member(0));
    let o = propose(&w, &r, Some("Alice"), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    r["group"] = lines(&o).pop().unwrap();
    let part = |i: u32| {
        let mut r = r.clone();
        r["key"] = member(i);
        let sign = json!([
            "op",
            "bls-multi-part",
            "--prepared",
            "p",
            "--member",
            member(i).to_string()
        ]);
        let o = typed(&w, &prepared(cmd("deposit-public", &r), &[sign]), "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let v = lines(&o);
        let review = v[v.len() - 2]["review"].to_string();
        assert!(
            review.contains("Alice (named by the proposal, not verified)"),
            "{review}"
        );
        assert!(review.contains("group.terms"), "{review}");
        v.last().unwrap()["value"].clone()
    };
    let parts = json!([part(0), part(1)]).to_string();
    let submit = json!([
        "op",
        "submit-bls-multi",
        "--prepared",
        "p",
        "--quote",
        "q",
        "--parts",
        parts,
        "--surplus",
        "false"
    ]);
    let all = prepared(cmd("deposit-public", &r), &[quoted(), submit]);
    assert_eq!(code(&typed(&w, &all, "n\n")), "NotConfirmed");
    assert_eq!(posts(&w), 0);
    let o = typed(&w, &all, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    for kind in [0x0110, 0x0111, 0x0112, 0x0113] {
        let q = public(
            &w,
            &token,
            json!({"Ua": {"seed": w.seed, "kind": kind, "account": 0, "index": 0}}),
        );
        assert_eq!(
            code(&once(&w, "deposit-public", &q, "y\n")),
            "KindUnavailable",
            "{kind:#x}"
        );
        let o = propose(&w, &q, None, "y\n");
        assert_eq!(code(&o), "KindUnavailable", "{kind:#x} proposed");
        assert!(!out(&o).contains("salt"));
    }
}
