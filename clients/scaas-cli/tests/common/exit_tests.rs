// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The exits, the resend and the custody attestation through the binary (ZAP-0077; Zether pool L6 Task 8): each asks with what it is
//! about to prove or sign, and a no leaves nothing made. A command that proves loads the reference string of its own process first.
//! UNAUDITED.
use super::deposit_tests::{prepared, quoted, row};
use super::pool_world::*;
use super::read_tests::*;
use super::registration_tests::typed;
use super::registry_world::*;
use super::zether_world::{be, hex, map_slot, put, unhex};
use super::*;
use serde_json::json;
use std::io::{BufRead, BufReader};

pub const FAR: u64 = 1 << 40;

/// The vectors' reference string on a port of its own.
pub fn transcript() -> (String, String) {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
    );
    let b = std::fs::read(p).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let sha = hex(&scaas_ua::sha256(&b));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            while r.read_line(&mut line).unwrap_or(0) > 2 {
                line.clear();
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                b.len()
            );
            let _ = s.write_all(head.as_bytes()).and_then(|()| s.write_all(&b));
        }
    });
    (url, sha)
}

/// A world with a pool, the reference string's source and a gateway that takes the deposits and the ragequit.
pub fn world(tag: &str) -> (World, String) {
    let (url, sha) = transcript();
    let mut w = World::with(tag, |p| {
        p["gas_opt_in"] = json!(["reference"]);
        p["zether_pool"] = json!({"transcript": [{"url": url}], "transcript_sha256": sha, "valid_blocks": [64, 128]});
    });
    let r = registry(&w);
    receiver(&w, &r, &[1], None);
    let token = pool(&w, "lineage_bundle", "final");
    w.chain.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = json!([{"token": token, "design": "zether",
        "relayer": format!("0x{}{}", "00".repeat(12), "77".repeat(20)), "fee_min": {"deposit_hidden": "5"}, "fee0_entries": ["mtxPoolDepositPublic", "mtxPoolRagequit"]}]);
    w.base.extend(["--path", "Gateway"].map(String::from));
    (w, token)
}

pub fn key(w: &World, index: u32) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": P256, "account": 0, "index": index}})
}

/// The command `call` of the request `r`, one process.
pub fn once(w: &World, call: &str, r: &Value, answers: &str) -> Output {
    let a = cmd(call, r);
    let a: Vec<&str> = a
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    w.run(&a, answers)
}

/// The same as a session's line.
pub fn cmd(call: &str, r: &Value) -> Value {
    let mut a = vec!["confidential".to_string(), format!("zether-anon-{call}")];
    a.extend(as_flags(r));
    json!(a)
}

pub fn posts(w: &World) -> usize {
    w.chain.lock().unwrap().bodies.len()
}

/// An own note's exit: refused by name where no source of the reference string is named, shown and asked, nothing posted at a no, posted once at a yes.
#[test]
fn an_exit_is_asked_and_sent_once() {
    let (w, token) = world("ex-own");
    let me = ua(P256);
    let d = deposited(
        &w,
        &token,
        (&handle(WORDS, me, &token), &me),
        V,
        None,
        false,
    );
    let scan: Value = serde_json::from_str(&scan_req(&w, &token)).unwrap();
    let r = json!({"scan": scan, "key": key(&w, 0), "note": {"Root": {"root": d.at}}, "value": "1000", "valid_until_block": FAR});
    // another value than the note's, or none given: nothing is asked, signed or posted
    for value in [json!("999"), Value::Null] {
        let mut r = r.clone();
        match value.is_null() {
            true => drop(r.as_object_mut().unwrap().remove("value")),
            false => r["value"] = value,
        }
        let o = once(&w, "ragequit", &r, "y\n");
        assert_eq!(code(&o), "Argument", "{}", err(&o));
        assert_eq!((lines(&o).len(), posts(&w)), (0, 0), "{r}");
    }
    let o = once(&w, "ragequit", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let review = lines(&o).pop().unwrap()["review"].to_string();
    assert!(review.contains("\"1000\""), "{review}");
    assert_eq!(posts(&w), 0, "posted without an answer");
    let o = once(&w, "ragequit", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(lines(&o).pop().unwrap()["op"].is_string());
    assert_eq!(posts(&w), 1);
    let w = World::new("ex-no-source");
    let r = json!({"scan": {"seed": w.seed, "ua": hex(&me), "chain": "local", "token": token}, "key": key(&w, 0),
        "note": {"Root": {"root": d.at}}, "value": "1000", "valid_until_block": FAR});
    assert_eq!(code(&once(&w, "ragequit", &r, "y\n")), "PoolTranscript");
}

/// The cooperative exit, one process a step: the owner proves over the two terms it was shown, the depositor signs the handoff. A no
/// leaves no proof; other terms, and a handoff changed by one byte, are refused by name with nothing asked further or posted.
#[test]
fn a_cooperative_exit_takes_two_processes() {
    let (w, token) = world("ex-two");
    let me = ua(P256);
    let payer = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    put(
        &w.chain,
        World::REGISTRY,
        &map_slot(&payer, &be(0)),
        &be(P256.into()),
    );
    let mine = handle(WORDS, me, &token);
    let ask = mine
        .issue_request(1, 1, &mine.kem_pk_hash(1).unwrap())
        .unwrap();
    let d = deposited(
        &w,
        &token,
        (&handle(WORDS, payer, &token), &payer),
        V,
        Some(&ask),
        false,
    );
    let scan =
        |ua: &[u8; 32]| json!({"seed": w.seed, "ua": hex(ua), "chain": "local", "token": token});
    let terms = |v: &str| json!({"depositor": hex(&payer), "value": v});
    let prove = |v: &str| json!({"scan": scan(&me), "note": {"Root": {"root": d.at}}, "confirmed": terms(v), "valid_until_block": FAR});
    let o = once(&w, "ragequit-prove", &prove("1000"), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o).pop().unwrap();
    assert_eq!(
        (&shown["depositor"], &shown["value"]),
        (&json!(hex(&payer)), &json!("1000"))
    );
    assert!(!out(&o).contains("\"proof\""), "proved without an answer");
    assert_eq!(
        code(&once(&w, "ragequit-prove", &prove("999"), "y\n")),
        "Argument"
    );
    let o = once(&w, "ragequit-prove", &prove("1000"), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let handoff = lines(&o).pop().unwrap();
    assert_eq!(
        (&handoff["amount"], &handoff["leafIndex"]),
        (&json!(1000), &json!(d.at))
    );
    let sign = |h: &Value, a: &str| {
        let r = json!({"scan": scan(&payer), "key": key(&w, 1), "handoff": h, "value": "1000"});
        once(&w, "ragequit-sign", &r, a)
    };
    let mut bad = handoff.clone();
    let p = bad["proof"].as_str().unwrap().to_owned();
    let last = if p.ends_with('0') { "1" } else { "0" };
    bad["proof"] = json!(format!("{}{last}", &p[..p.len() - 1]));
    let o = sign(&bad, "y\n");
    assert_eq!(code(&o), "HandoffMismatch", "{}", err(&o));
    assert!(!out(&o).contains("\"review\""), "asked over another proof");
    assert_eq!(code(&sign(&handoff, "n\n")), "NotConfirmed");
    assert_eq!(posts(&w), 0);
    let o = sign(&handoff, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
}

/// The exit of an `msig`'s deposit to itself (ZAP-0053), one process a step: the builder proves, each of two members prepares the one
/// operation from the same handoff, is shown where the note goes and the blocks left, and signs it; it lands once. A handoff whose
/// proof has one byte changed is refused by name with nothing shown or signed.
#[test]
fn an_msigs_deposit_leaves_by_its_members() {
    let (w, token) = world("ex-msig");
    let me = msig(&w);
    let d = deposited(
        &w,
        &token,
        (&handle(WORDS, me, &token), &me),
        V,
        None,
        false,
    );
    let scan = json!({"seed": w.seed, "ua": hex(&me), "chain": "local", "token": token});
    let r = json!({"scan": scan, "note": {"Root": {"root": d.at}}, "confirmed": {"depositor": hex(&me), "value": "1000"},
        "valid_until_block": FAR});
    let o = once(&w, "ragequit-prove", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let handoff = lines(&o).pop().unwrap();
    let exit = |h: &Value, slots: Value| {
        let r = json!({"scan": scan, "key": {"Msig": {"ua": hex(&me), "slots": slots}}, "handoff": h, "value": "1000"});
        cmd("ragequit-sign", &r)
    };
    let sign = |h: &Value, i: u32, a: &str| {
        let sign = json!(["op", "member-sign", "--prepared", "p"]);
        typed(&w, &prepared(exit(h, json!([slot(&w, i).1])), &[sign]), a)
    };
    let mut bad = handoff.clone();
    let p = bad["proof"].as_str().unwrap().to_owned();
    let last = if p.ends_with('0') { "1" } else { "0" };
    bad["proof"] = json!(format!("{}{last}", &p[..p.len() - 1]));
    let o = sign(&bad, 1, "y\n");
    assert_eq!(code(&o), "HandoffMismatch", "{}", err(&o));
    let said = out(&o);
    assert!(
        !said.contains("signature") && !said.contains("\"review\""),
        "{said}"
    );
    let o = sign(&handoff, 1, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(!out(&o).contains("signature"), "signed without a yes");
    let mut made = vec![];
    for i in [0, 1] {
        let o = sign(&handoff, i, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let all = lines(&o);
        let asked = all.iter().find(|l| l["review"].is_array()).unwrap();
        assert!(row(&asked["review"], "payout").contains("the group's own"));
        assert_eq!(row(&asked["review"], "bound"), FAR.to_string());
        assert!(asked["review"].to_string().contains(" left at block "));
        made.push((asked["op"].clone(), all[all.len() - 1]["signature"].clone()));
    }
    assert_eq!(made[0].0, made[1].0, "one operation for every signer");
    assert_eq!(posts(&w), 0, "nothing sent before the submit");
    let signed = json!({"Signed": {"index": slot(&w, 0).0, "member": made[0].1}});
    let submit = json!(["op", "submit", "--prepared", "p", "--quote", "q"]);
    let all = prepared(
        exit(&handoff, json!([signed, slot(&w, 1).1])),
        &[quoted(), submit],
    );
    let o = typed(&w, &all, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(posts(&w), 1);
    let op = lines(&o).pop().unwrap()["op"].as_str().unwrap().to_owned();
    let nf = unhex(handoff["nullifier"].as_str().unwrap())
        .try_into()
        .unwrap();
    spent(&w, &token, &nf, 2, 0, V);
    {
        let mut c = w.chain.lock().unwrap();
        (c.finalized, c.head) = (c.finalized + 2, c.head + 2);
    }
    let state = only(&w.run(&["op", "state", "--op", &op], ""));
    assert!(state.to_string().contains("Landed"), "{state}");
    assert_eq!(posts(&w), 1);
}

/// A resend asks first; a position with no payment of this wallet's is refused by name. (An opening resent is read in the deposits'
/// tests: only a deposit of this wallet keeps one.)
#[test]
fn a_resend_asks_first() {
    let (w, token) = world("ex-resend");
    let req = scan_req(&w, &token);
    let run = |a: &str| {
        w.run(
            &[
                "confidential",
                "zether-anon-resend-opening",
                "--req",
                &req,
                "--position",
                "0",
            ],
            a,
        )
    };
    // before the wallet's first scan of the pool, and after it
    for scanned in [false, true] {
        if scanned {
            let o = w.run(&["confidential", "zether-anon-scan", "--req", &req], "");
            assert_eq!(code(&o), "Ok", "{}", err(&o));
        }
        let asked = w.asked();
        assert_eq!(code(&run("n\n")), "NotConfirmed");
        assert_eq!(w.asked(), asked, "read before the answer");
        let o = run("y\n");
        assert_eq!(code(&o), "Argument", "scanned {scanned}: {}", err(&o));
        assert_eq!(w.asked(), asked, "asked of a node with nothing to resend");
        assert_eq!(posts(&w), 0);
    }
}

/// A member's attestation: the record as its seed rebuilt it is shown first, a no leaves none, a yes gives the one a cosigner's check
/// takes; a record of another seed, a text other than the one shown and a role's record changed are refused with nothing asked or
/// signed.
#[test]
fn an_attestation_shows_the_record_and_asks() {
    let w = World::new("ex-attest");
    let token = pool(&w, "lineage_bundle", "final");
    let me = msig(&w);
    let k = wallet().payment_kem_key(me, 1, 1).unwrap();
    let record = json!({"KemVersion": {"version": 1, "kem_pk": hex(&k.kem_pk()), "kem_pk_hash": hex(&k.kem_pk_hash())}});
    let req = |record: &Value| {
        json!({"seed": w.seed, "key": {"Native": {"seed": w.seed, "network": "evm", "index": 0}}, "chain": "local", "token": token,
            "msig": hex(&me), "record": record})
    };
    let run = |r: &Value, a: &str| {
        w.run(
            &[
                "confidential",
                "zether-anon-custody-attest",
                "--req",
                &r.to_string(),
            ],
            a,
        )
    };
    let o = run(&req(&record), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o).pop().unwrap()["attest"].clone();
    assert_eq!(
        (&shown["member"], &shown["role"]),
        (&json!(hex(&native(0))), &json!(2))
    );
    assert!(
        !out(&o).contains("signature"),
        "signed before the answer: {}",
        out(&o)
    );
    let other = wallet().payment_kem_key(ua(P256), 1, 1).unwrap();
    let foreign = json!({"KemVersion": {"version": 1, "kem_pk": hex(&other.kem_pk()), "kem_pk_hash": hex(&other.kem_pk_hash())}});
    let o = run(&req(&foreign), "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert_eq!(out(&o), "", "asked over a record this seed did not build");
    let mut told = req(&record);
    told["confirmed"] = json!("{}");
    let o = run(&told, "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!out(&o).contains("signature"));
    let o = run(&req(&record), "y\n");
    let a = only(&Output {
        stdout: out(&o).lines().last().unwrap().into(),
        ..o
    });
    assert_eq!(
        (&a["member"], &a["role"]),
        (&json!(hex(&native(0))), &json!(2))
    );
    let check = json!({"seed": w.seed, "chain": "local", "token": token, "msig": hex(&me), "record": record, "attestation": a});
    let v = only(&w.run(
        &[
            "confidential",
            "zether-anon-custody-check",
            "--req",
            &check.to_string(),
        ],
        "",
    ));
    assert_eq!(v["member"], hex(&native(0)));
}
