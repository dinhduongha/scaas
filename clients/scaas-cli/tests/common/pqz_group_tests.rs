// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An `msig`'s deposit into a PQZ pool and its custody records through the binary (PQP-0090, PQP-0112, PQP-0116; PQZ pool L6 Tasks 4, 6
//! and 8 over Task 20's calls): built once its builder was told what its seed alone holds, attested by the member that built it,
//! checked and signed by a cosigner, one process a step. UNAUDITED.
use super::deposit_tests::{by_request, prepared, quoted, row};
use super::exit_tests::{posts, FAR};
use super::pqz_deposit_tests::{hidden, taking, terms, PUBLIC};
use super::pqz_read_tests::{cmd, line, V};
use super::pqz_receive_tests::FAMILY;
use super::pqz_world as pqz;
use super::read_tests::{msig_of, only};
use super::registration_tests::typed;
use super::registry_world::*;
use super::zether_world::{be, hex};
use super::*;
use serde_json::json;

/// The seed's ML-DSA-65 key `i`, a member of [`group`]: its id and its key data.
fn member(i: u32) -> ([u8; 32], Vec<u8>) {
    let w = wallet();
    let k = w.ua_key(MLDSA65, 0, i).unwrap();
    (k.ua().unwrap(), k.key_data())
}

fn member_key(w: &World, i: u32) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": i}})
}

/// An `msig` 2 of 2 of [`member`] 0 and 1, which may hold a PQZ key, both registered; its PQZ payment KEM version 1 is published.
fn group(w: &World) -> [u8; 32] {
    let all = [0, 1].map(member);
    let me = msig_of(w, [0, 1].map(|i| (MLDSA65, all[i].0)), FAMILY as u8);
    for (id, data) in &all {
        let call = [&pqz::selector("registrationOf(bytes32)")[..], id].concat();
        let head = [MLDSA65.into(), 0x40, data.len() as u64].map(be).concat();
        let pad = vec![0; data.len().next_multiple_of(32) - data.len()];
        let out = [&head[..], data, &pad].concat();
        let mut c = w.chain.lock().unwrap();
        c.answers
            .push((World::REGISTRY.into(), hex(&call), hex(&out)));
    }
    me
}

/// The place of the member `i` in the `msig`: its members stand in the order of their ids.
fn place(i: u32) -> usize {
    usize::from(member(i).0 > member(1 - i).0)
}

fn slot(w: &World, i: u32) -> Value {
    json!({"Member": {"index": place(i), "key": member_key(w, i)}})
}

fn signer(me: &[u8; 32], slots: Value) -> Value {
    json!({"Msig": {"ua": hex(me), "slots": slots}})
}

fn call(w: &World, name: &str, req: &Value, answer: &str) -> Output {
    let cmd = format!("pqz-anon-{name}");
    // a custody record holds the deposit's salt: by its file
    let (flag, req) = match name.starts_with("custody") {
        true => ("--req-file", w.file("req", &req.to_string(), 0o600)),
        false => ("--req", req.to_string()),
    };
    w.run(&["confidential", &cmd, flag, &req], answer)
}

/// What a call that went through printed last.
fn last(o: &Output) -> Value {
    assert_eq!(code(o), "Ok", "{}", err(o));
    lines(o).pop().unwrap()
}

/// `record` of `me` as the member 0 attests it.
fn attest(w: &World, me: &[u8; 32], record: &Value) -> Value {
    json!({"seed": w.seed, "key": member_key(w, 0), "chain": "local", "token": TOKEN, "msig": hex(me), "record": record})
}

fn check(w: &World, me: &[u8; 32], record: &Value, a: &Value) -> Value {
    json!({"seed": w.seed, "chain": "local", "token": TOKEN, "msig": hex(me), "record": record, "attestation": a})
}

/// An `msig`'s deposit to a payee: nothing is read or built before its builder's answer; the cosigner's check refuses the attestation
/// of another deposit, and approves nothing; a deposit changed after it was attested is signed by none; both signatures land it once.
#[test]
fn a_pqz_msigs_deposit_goes_from_its_builder_to_its_signers() {
    let (w, s) = taking("pqz-grp-public", &[PUBLIC]);
    let me = group(&w);
    let ask = by_request(&pqz::request(&s.lock().unwrap(), P256, 3));
    let t = only(&terms(&w, &ask));
    let r = json!({"seed": w.seed, "key": signer(&me, json!([])), "chain": "local", "token": TOKEN, "denomination": V.to_string(),
        "payee": ask, "confirmed": t, "valid_until_block": FAR});
    let before = w.asked();
    let o = call(&w, "deposit-public-propose", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let told = out(&o);
    assert!(told.contains("seed alone will hold and recover"), "{told}");
    assert!(!told.contains("salt"), "built without an answer: {told}");
    assert_eq!(w.asked(), before, "read before the answer");
    let build = |r: &Value| {
        let mut r = r.clone();
        r["group"] = last(&call(&w, "deposit-public-propose", &r, "y\n"));
        r
    };
    let mut other = r.clone();
    other["denomination"] = json!((V + 1).to_string());
    let (built, other) = (build(&r), build(&other));
    let record = |r: &Value| json!({"DepositPublic": {"deposit": r}});
    let attested = |r: &Value| {
        let q = attest(&w, &me, &record(r));
        last(&call(&w, "custody-attest", &q, "y\n"))
    };
    let look = |a: &Value| call(&w, "custody-check", &check(&w, &me, &record(&built), a), "");
    let o = look(&attested(&other));
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    let a = attested(&built);
    let v = only(&look(&a));
    assert_eq!(
        (&v["member"], &v["spends"], &v["recovers"]),
        (&json!(hex(&member(0).0)), &json!("Payee"), &json!("Member"))
    );
    let deposit = |r: &Value, slots: Value| {
        let mut r = r.clone();
        (r["key"], r["attestation"]) = (signer(&me, slots), a.clone());
        let mut c = vec!["confidential".to_string(), "pqz-anon-deposit-public".into()];
        c.extend(as_flags(&r));
        json!(c)
    };
    let sign = json!(["op", "member-sign", "--prepared", "p"]);
    let signs = |r: &Value, i: u32| {
        let line = deposit(r, json!([slot(&w, i)]));
        typed(&w, &prepared(line, std::slice::from_ref(&sign)), "y\n")
    };
    let mut changed = built.clone();
    changed["group"]["salt"] = json!(hex(&[7; 16]));
    let o = signs(&changed, 1);
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    assert!(!out(&o).contains("signature"), "{}", out(&o));
    let theirs = last(&signs(&built, 1))["signature"].clone();
    let theirs = json!({"Signed": {"index": place(1), "member": theirs}});
    let submit = json!(["op", "submit", "--prepared", "p", "--quote", "q"]);
    let all = prepared(
        deposit(&built, json!([theirs, slot(&w, 0)])),
        &[quoted(), submit],
    );
    let o = typed(&w, &all, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o).pop().unwrap()["review"].clone();
    assert_eq!(row(&review, "custody.member"), hex(&member(0).0));
    assert_eq!(posts(&w), 0);
    let op = last(&typed(&w, &all, "y\n"))["op"].clone();
    assert_eq!(posts(&w), 1);
    let (no, _) = s.lock().unwrap().land(&pqz::job(&w));
    pqz::later(&w);
    let state = only(&w.run(&["op", "state", "--op", op.as_str().unwrap()], ""));
    assert!(state.to_string().contains("Landed"), "{state}");
    // the note is the payee's
    let own = json!({"seed": w.seed, "ua": hex(&ua(P256)), "chain": "local", "token": TOKEN});
    let got = only(&cmd(&w, "scan", &["--req", &own.to_string()]));
    let amount = json!({"Value": {"amount": V.to_string()}});
    assert_eq!(line(&got, no)["value"], amount, "{got}");
}

/// The proposal of a hidden deposit is asked with what its builder will hold, before anything is read; the own account's confirmation
/// is no field of it; a wallet without the group's PQZ key proves nothing. (A wallet that holds it: the SDK's `cosign_tests`.)
#[test]
fn a_hidden_pqz_proposal_is_told_and_asked_first() {
    let (w, _s) = taking("pqz-grp-hidden", &[PUBLIC]);
    let me = group(&w);
    let mut r = hidden(&w);
    r["key"] = signer(&me, json!([]));
    let before = w.asked();
    let o = call(&w, "deposit-hidden-propose", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let told = lines(&o).pop().unwrap();
    let said = told["told"].as_str().unwrap();
    assert!(said.contains("seed alone will hold and recover"), "{told}");
    assert_eq!(told["propose"]["amount"], "1000");
    let mut linked = r.clone();
    linked["own_link"] = json!({"payer": hex(&[1; 20])});
    let o = call(&w, "deposit-hidden-propose", &linked, "y\n");
    assert_eq!((code(&o), out(&o)), ("Argument".into(), String::new()));
    assert!(err(&o).contains("own_link"), "{}", err(&o));
    assert_eq!(w.asked(), before, "read before the answer");
    let o = call(&w, "deposit-hidden-propose", &r, "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!out(&o).contains("\"proof\""), "{}", out(&o));
}

/// A member's attestation of a payment KEM version: the record as its seed rebuilt it is shown first, a no leaves none, a yes gives the
/// one a cosigner's check takes. A record of another seed, and a text other than the one shown, are refused with nothing signed.
#[test]
fn a_pqz_attestation_shows_the_record_and_asks() {
    let (w, _s) = taking("pqz-grp-attest", &[PUBLIC]);
    let me = group(&w);
    let of = |ua: [u8; 32]| {
        let k = wallet().payment_kem_key(ua, FAMILY as u8, 1).unwrap();
        json!({"KemVersion": {"version": 1, "kem_pk": hex(&k.kem_pk()), "kem_pk_hash": hex(&k.kem_pk_hash())}})
    };
    let q = attest(&w, &me, &of(me));
    let o = call(&w, "custody-attest", &q, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o).pop().unwrap()["attest"].clone();
    let who = json!(hex(&member(0).0));
    assert_eq!((&shown["member"], &shown["role"]), (&who, &json!(2)));
    assert!(shown["record"].is_object(), "{shown}");
    assert!(
        !out(&o).contains("signature"),
        "signed before the answer: {}",
        out(&o)
    );
    let foreign = attest(&w, &me, &of(ua(P256)));
    let o = call(&w, "custody-attest", &foreign, "y\n");
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    assert_eq!(out(&o), "", "asked over a record this seed did not build");
    let mut told = q.clone();
    told["confirmed"] = json!("{}");
    let o = call(&w, "custody-attest", &told, "y\n");
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    assert!(!out(&o).contains("signature"), "{}", out(&o));
    let a = last(&call(&w, "custody-attest", &q, "y\n"));
    assert_eq!((&a["member"], &a["role"]), (&who, &json!(2)));
    let v = only(&call(&w, "custody-check", &check(&w, &me, &of(me), &a), ""));
    assert_eq!(v["member"], who);
}

/// A custody check prints the attesting member, or none where the version's member is not verified; it approves only where the request
/// says so, and then asks; an attestation of another record is refused by name.
#[test]
fn a_pqz_custody_check_names_a_member_or_none() {
    let (w, s) = taking("pqz-grp-check", &[PUBLIC]);
    let me = group(&w);
    let seed = wallet();
    let k = seed.payment_kem_key(me, FAMILY as u8, 1).unwrap();
    let read = scaas_ua::facade::pqz_pool::PqzPoolIssueRead {
        kem_pk_hash: k.kem_pk_hash(),
        record: None,
        reads_agreed: true,
    };
    let token = s.lock().unwrap().pool_token();
    let ask = seed.pqz_pool_spend(me).unwrap();
    let ask = ask.issue_request(&token, 1, 3, &read, None).unwrap();
    let version = json!({"KemVersion": {"version": 1, "kem_pk": hex(&k.kem_pk()), "kem_pk_hash": hex(&k.kem_pk_hash())}});
    let request = json!({"Request": {"seq": 0, "kem_version": 1, "kem_pk_hash": hex(&[0; 32]), "k": 3, "a_k": ask["aK"]}});
    let made = |r: &Value| last(&call(&w, "custody-attest", &attest(&w, &me, r), "y\n"));
    let (of_version, of_request) = (made(&version), made(&request));
    let look = |r: &Value, a: &Value, approve: bool, answer: &str| {
        let mut q = check(&w, &me, r, a);
        q["approve"] = json!(approve);
        call(&w, "custody-check", &q, answer)
    };
    let named = |o: &Output| last(o)["member"].clone();
    let who = json!(hex(&member(0).0));
    let none = named(&look(&request, &of_request, false, ""));
    assert_eq!(none, Value::Null, "no attestation of the version is kept");
    let v = only(&look(&version, &of_version, false, ""));
    assert_eq!(v["member"], who);
    assert_eq!(v["ragequits"], "Nobody", "{v}");
    let o = look(&version, &of_request, false, "");
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    let o = look(&version, &of_version, true, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let none = named(&look(&request, &of_request, false, ""));
    assert_eq!(none, Value::Null, "neither the check nor a no keeps one");
    assert_eq!(named(&look(&version, &of_version, true, "y\n")), who);
    assert_eq!(named(&look(&request, &of_request, false, "")), who);
}

/// A record above what one argument carries goes by its file or by stdin, whole: the check answers over it as over a short one. One above
/// what a command prints is refused, and the own account's confirmation is no input by a file either.
#[test]
fn a_record_above_one_argument_goes_by_its_file() {
    let (w, _s) = taking("pqz-grp-long", &[PUBLIC]);
    let me = group(&w);
    let k = wallet().payment_kem_key(me, FAMILY as u8, 1).unwrap();
    let version = json!({"KemVersion": {"version": 1, "kem_pk": hex(&k.kem_pk()), "kem_pk_hash": hex(&k.kem_pk_hash())}});
    let a = last(&call(
        &w,
        "custody-attest",
        &attest(&w, &me, &version),
        "y\n",
    ));
    let mut q = check(&w, &me, &version, &a);
    assert_eq!(code(&call(&w, "custody-check", &q, "")), "Ok", "control");
    q["attestation"]["signature"] = json!(hex(&vec![0; ARG_MAX / 2]));
    assert!(q.to_string().len() > ARG_MAX);
    let o = call(&w, "custody-check", &q, "");
    assert_eq!(code(&o), "CustodyAttestationRefused", "{}", err(&o));
    let line = ["confidential", "pqz-anon-custody-check", "--req-file", "-"];
    let open = ["--yes", "--unlock", &w.seed, "--passphrase-fd", "4"];
    let o = w.by(&open, &line, &q.to_string());
    assert_eq!(code(&o), "CustodyAttestationRefused", "stdin: {}", err(&o));
    q["attestation"]["signature"] = json!(hex(&vec![0; OUTPUT_MAX / 2]));
    let o = call(&w, "custody-check", &q, "");
    assert_eq!(code(&o), "FileTooLarge", "{}", err(&o));
    let mut r = hidden(&w);
    r["own_link"] = json!({"payer": hex(&[1; 20])});
    let f = w.file("own", &r.to_string(), 0o600);
    let line = [
        "confidential",
        "pqz-anon-deposit-hidden-propose",
        "--req-file",
        &f,
    ];
    let o = w.run(&line, "y\n");
    assert_eq!((code(&o), out(&o)), ("Argument".into(), String::new()));
    assert!(err(&o).contains("own_link"), "{}", err(&o));
}
