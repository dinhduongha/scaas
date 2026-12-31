// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's reading commands through the binary (PQP-0116, PQP-0117, PQP-0122; PQZ pool L6 Task 4): each state and amount as the
//! SDK names it, an ASP's list from a file, an opening taken with no request after it, the availability as the SDK answers it.
//! UNAUDITED.
use super::pqz_receive_tests::world;
use super::pqz_view_key_tests::kems;
use super::pqz_world::{self as pqz, Served};
use super::read_tests::{back, keep, only, requests, REREADS};
use super::registry_world::*;
use super::zether_world::hex;
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

pub const V: u64 = 1000;

pub fn scan_req(w: &World, kind: u16) -> String {
    json!({"seed": w.seed, "ua": hex(&ua(kind)), "chain": "local", "token": TOKEN}).to_string()
}

pub fn cmd(w: &World, call: &str, args: &[&str]) -> Output {
    let call = format!("pqz-anon-{call}");
    w.run(&[&["confidential", &call], args].concat(), "")
}

/// A call whose flags are the fields of `req`.
fn by_fields(w: &World, call: &str, req: &str) -> Output {
    let a = as_flags(&serde_json::from_str(req).unwrap());
    cmd(w, call, &a.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The line of the deposit `no`.
pub fn line(v: &Value, no: u64) -> Value {
    let mut all = v["notes"].as_array().unwrap().iter();
    let of = all.find(|n| n["deposit_no"] == no);
    of.cloned().unwrap_or(Value::Null)
}

/// A world whose seed's ML-DSA-65 UA holds one public deposit of [`V`] in the pool, and nothing scanned yet.
fn holding(tag: &str) -> (World, Arc<Mutex<Served>>, (u64, u32)) {
    let (w, _r) = world(tag, &[1], None);
    let s = pqz::pool(&w, TOKEN);
    let d = pqz::deposited(&mut s.lock().unwrap(), V, None);
    (w, s, d)
}

/// The scan prints a note with its state and its amount under the SDK's names; the notes are the last scan's, read from no node; the
/// user's own whole read says the same.
#[test]
fn a_pqz_scan_prints_the_notes_and_the_notes_ask_nothing() {
    let (w, _s, (no, at)) = holding("pqz-rd-scan");
    let req = scan_req(&w, MLDSA65);
    let none = only(&by_fields(&w, "notes", &req));
    let first = (&none["block"], &none["notes"]);
    assert_eq!(first, (&Value::Null, &json!([])));
    let got = only(&cmd(&w, "scan", &["--req", &req]));
    let n = line(&got, no);
    assert_eq!(
        (&n["state"], &n["position"]),
        (&json!("Spendable"), &json!(at)),
        "{got}"
    );
    let amount = json!({"Value": {"amount": "1000"}});
    assert_eq!((&n["value"], &n["live_value"]), (&amount, &amount));
    assert!(
        got.get("older_root").is_none() && got.get("asp_files_refused").is_none(),
        "{got}"
    );
    requests(&w);
    assert_eq!(only(&by_fields(&w, "notes", &req)), got);
    let asked = requests(&w);
    let of_pool = |r: &String| r.to_lowercase().contains(&TOKEN[2..]);
    assert!(!asked.iter().any(of_pool), "the notes asked a node");
}

/// The lists of a `NAMED_ASP` pool from files: a newer list that is missing, too large or malformed is refused alone, by its file and
/// code, and the scan runs: the older list's note is spendable using an older root, with what that means; no older list, no verified
/// witness. A list named by the request and one from a file are not both taken.
#[test]
fn a_pqz_asp_list_file_is_refused_alone() {
    let cases = [
        (Some("FileUnreadable"), true, "SpendableOlderRoot"),
        (Some("FileTooLarge"), true, "SpendableOlderRoot"),
        (Some("AspListRefused"), true, "SpendableOlderRoot"),
        (Some("FileUnreadable"), false, "NoVerifiedWitness"),
        (Some("FileTooLarge"), false, "NoVerifiedWitness"),
        (Some("AspListRefused"), false, "NoVerifiedWitness"),
        (None, true, "Spendable"),
    ];
    for (i, (bad, held, state)) in cases.into_iter().enumerate() {
        let (w, _r) = world(&format!("pqz-rd-asp-{i}"), &[1], None);
        let s = pqz::pool(&w, TOKEN);
        let (no, old, new) = {
            let mut s = s.lock().unwrap();
            (s.association, s.asp_ua) = (2, [7; 32]);
            let (no, _) = pqz::deposited(&mut s, V, None);
            let own = pqz::label(&s, no);
            let (one, two, nine) = (
                pqz::label(&s, 101),
                pqz::label(&s, 102),
                pqz::label(&s, 109),
            );
            let old = pqz::asp_list(&s, &[(0, &one), (7, if held { &own } else { &nine })]);
            let new = pqz::asp_list(&s, &[(0, &two), (3, &own)]);
            s.asp = vec![old.1.clone(), new.1.clone()];
            (no, old.0, new.0)
        };
        let at = |n: &str| w.dir.join(n).to_str().unwrap().to_owned();
        let (older, newer) = (at("older"), at("newer"));
        std::fs::write(&older, &old).unwrap();
        match bad {
            Some("FileUnreadable") => {}
            Some("FileTooLarge") => {
                // the valid list, and more after it than a list may have
                std::fs::write(&newer, &new).unwrap();
                let f = std::fs::File::options().write(true).open(&newer);
                f.unwrap().set_len(680_001).unwrap();
            }
            Some(_) => std::fs::write(&newer, &new[..67]).unwrap(),
            None => std::fs::write(&newer, &new).unwrap(),
        }
        // the refused one first: it stops nothing after it
        let req = scan_req(&w, MLDSA65);
        let args = ["--req", &req, "--asp-file", &newer, "--asp-file", &older];
        let got = only(&cmd(&w, "scan", &args));
        assert_eq!(line(&got, no)["state"], state, "{i}: {got}");
        let refused = bad.map(|c| json!([{"file": newer, "code": c}]));
        assert_eq!(got.get("asp_files_refused"), refused.as_ref(), "{i}");
        let risk = got["older_root"].as_str().unwrap_or("");
        assert_eq!(
            risk.contains("at risk"),
            state == "SpendableOlderRoot",
            "{i}: {got}"
        );
        if i == 0 {
            let mut both: Value = serde_json::from_str(&req).unwrap();
            both["asp"] = json!({"limit": 1000, "lists": []});
            let both = both.to_string();
            let o = cmd(&w, "scan", &["--req", &both, "--asp-file", &older]);
            assert_eq!(code(&o), "Argument", "{}", err(&o));
        }
    }
}

/// PQP-0117's Change of 2026-12-27 through the binary: a spend record that does not read leaves its line `Waiting`, with no amount and
/// no word of another read, and asks what one that reads asks, in this process and in the next on the same user profile.
#[test]
fn a_pqz_line_that_does_not_read_waits_and_says_no_more() {
    let (mut w, s, (no, at)) = holding("pqz-rd-waits");
    let req = scan_req(&w, MLDSA65);
    let nf = pqz::nullifier(&s.lock().unwrap(), no);
    let head = {
        let c = w.chain.lock().unwrap();
        (c.finalized, c.head)
    };
    keep(&w, "reads");
    keep(&w, "not");
    let mut sent = vec![];
    // a ragequit of the note ends its line; a withdraw cannot leave its change at the leaf it spends, and no public word says otherwise
    for (name, kind, change) in [("reads", 2, 0), ("not", 1, at)] {
        back(&mut w, name);
        {
            let mut c = w.chain.lock().unwrap();
            (c.finalized, c.head) = head;
            let mut s = s.lock().unwrap();
            s.spends.clear();
            pqz::spent(&mut s, &nf, kind, change, V);
        }
        requests(&w);
        for _ in 0..2 {
            let o = cmd(&w, "scan", &["--req", &req]);
            let got = only(&o);
            sent.push(requests(&w));
            let n = line(&got, no);
            if kind == 2 {
                assert!(
                    n.is_null() || n["position"].is_null(),
                    "the control reads: {n}"
                );
            } else {
                assert_eq!(n["state"], "Waiting", "{got}");
                assert_eq!(n["live_value"], "Unknown");
                let said = format!("{}{}", out(&o), err(&o)).to_lowercase();
                for r in REREADS {
                    assert!(!said.contains(r), "{r}: {said}");
                }
            }
            pqz::later(&w);
        }
    }
    assert!(!sent[0].is_empty());
    assert_eq!(sent[0], sent[2], "this scan");
    assert_eq!(sent[1], sent[3], "the next one");
}

/// An opening resent by its payer (PQP-0039): merged or refused, the binary asks the chain the same and nothing after its answer.
#[test]
fn a_pqz_import_asks_the_same_whatever_it_took() {
    let (mut w, _r) = world("pqz-rd-import", &[1], None);
    let s = pqz::pool(&w, TOKEN);
    let (no, opening) = {
        let mut s = s.lock().unwrap();
        s.kems = kems(&[1]);
        let ask = pqz::request(&s, P256, 1);
        let (no, at) = pqz::deposited(&mut s, V, Some(&ask));
        let word = |n: u64| format!("0x{n:016x}");
        let d = &mut s.deliveries[0].delivery;
        let opening = json!({"chainUid": fake_chain::uid(), "token": TOKEN, "depositNo": word(no),
            "leafIndex": format!("0x{at:08x}"), "kemVersion": word(1), "kemCt": hex(&d.kemCt), "sealedNote": hex(&d.sealedNote)});
        // the chain's own copy no longer opens
        let mut bad = d.sealedNote.to_vec();
        bad[0] ^= 1;
        d.sealedNote = bad.into();
        (no, opening)
    };
    let mut other = opening.clone();
    other["leafIndex"] = json!("0x00000005");
    let req = scan_req(&w, P256);
    let got = only(&cmd(&w, "scan", &["--req", &req]));
    assert!(line(&got, no).is_null(), "its delivery is lost: {got}");
    keep(&w, "took");
    keep(&w, "refused");
    let mut sent = vec![];
    for (name, opening) in [("took", &opening), ("refused", &other)] {
        back(&mut w, name);
        requests(&w);
        let args = ["--req", &req, "--opening", &opening.to_string()];
        let o = cmd(&w, "import-opening", &args);
        sent.push(requests(&w));
        if name == "took" {
            let n = only(&o);
            assert_eq!(n["deposit_no"], no, "{n}");
            assert_eq!(n["value"], json!({"Value": {"amount": "1000"}}));
            assert_eq!(n["state"], "Revocable", "the depositor can take it back");
        } else {
            assert_eq!(code(&o), "OpeningRefused", "{}", err(&o));
            assert_eq!(out(&o), "");
        }
    }
    assert!(!sent[0].is_empty());
    assert_eq!(sent[0], sent[1]);
}

/// Whether a hidden deposit is taken now: the SDK's four parts as it gives them, for a token whose step 2 fits, one whose step 2 the
/// block does not take, and one whose verifier no signer list reaches from this configuration.
#[test]
fn the_pqz_availability_is_the_sdks_answer() {
    let (w, _r) = world("pqz-rd-fits", &[1], None);
    let s = pqz::pool(&w, TOKEN);
    let ask = || cmd(&w, "availability", &["--chain", "local", "--token", TOKEN]);
    let want = |available, entry: Option<&str>, unreached| json!({"available": available, "entry": entry, "quorum": null, "unreached": unreached});
    assert_eq!(only(&ask()), want(true, None, false));
    let limit = std::mem::replace(&mut w.chain.lock().unwrap().block_gas_limit, 1_000_000);
    let entry = Some("mtxPoolDepositComplete");
    assert_eq!(only(&ask()), want(false, entry, false));
    w.chain.lock().unwrap().block_gas_limit = limit;
    {
        let mut s = s.lock().unwrap();
        (s.association, s.step) = (0, 0);
    }
    pqz::offchain(&w, TOKEN, [0x77; 20]);
    assert_eq!(only(&ask()), want(false, entry, true));
}

/// The other reads answer by name: a payee with no published request, the versions of the seed's own UA with the payment notice.
#[test]
fn the_other_pqz_reads_answer_by_name() {
    let (w, s, _) = holding("pqz-rd-other");
    s.lock().unwrap().kems = kems(&[1]);
    let payee = hex(&ua(P256));
    let args = ["--chain", "local", "--payee", &payee, "--token", TOKEN];
    let o = cmd(&w, "published-request", &args);
    assert_eq!(code(&o), "AnonRequestNone", "{}", err(&o));
    let r = receive_request(&w.seed, 1).to_string();
    let v = only(&by_fields(&w, "versions", &r));
    let listed = v["versions"].as_array().unwrap();
    assert_eq!((listed.len(), &listed[0]["version"]), (1, &json!(1)), "{v}");
    assert!(!v["notice"].is_null(), "{v}");
}

/// PQP-0143 point 7: a holder's own read on a token of its own key without the opening. Left out, the holder's word on that key's
/// exposure is the SDK's refusal by name and nothing is asked; given, it is asked in words, the token and the chain named, before a node is
/// asked anything; a no reads nothing. No file of the command line gives it.
#[test]
fn a_holders_read_never_accepts_an_exposed_key_by_itself() {
    let (w, _s, _) = holding("pqz-rd-exposed");
    pqz::own_key(&w, TOKEN);
    pqz::set_id(&w, TOKEN, &pqz_ffi::stmt::PQZL_ID);
    let who = json!({"Ua": {"seed": w.seed, "kind": MLDSA65, "account": 0, "index": 0}});
    let uid = fake_chain::uid();
    let accept = json!({"chain_uid": uid, "token": TOKEN});
    let req = |more: Value| {
        let mut r = json!({"signer": who, "chain": "local", "token": TOKEN, "key_version": 0});
        r.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        as_flags(&r)
    };
    // the environment is not the holder
    std::env::set_var("SCAAS_ACCEPT_TOKEN_KEY_EXPOSURE", accept.to_string());
    let received = json!({"handled": 0, "payers": 0});
    // accepted: a balance checks the key next, and this token's registry holds none in its scope; the payments received are of the
    // registry's own versions, and there is none
    for (call, more, then) in [
        ("pqz-balance", json!({}), "LegKeyMismatch"),
        ("pqz-balance-all", json!({}), "LegKeyMismatch"),
        ("pqz-received", received, "Ok"),
    ] {
        let run = |accept: Option<&Value>, answer: &str| {
            let mut more = more.clone();
            if let Some(a) = accept {
                more["accept_token_key_exposure"] = a.clone();
            }
            let a = [&["confidential".into(), call.into()][..], &req(more)].concat();
            w.run(&a.iter().map(String::as_str).collect::<Vec<_>>(), answer)
        };
        let o = run(None, "y\n");
        let said = err(&o);
        assert_eq!(code(&o), "TokenKeyExposureNotAccepted", "{call}: {said}");
        assert!(!said.contains("confirm?"), "{call}: asked: {said}");
        let before = w.asked();
        let o = run(Some(&accept), "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{call}: {}", err(&o));
        let said = lines(&o)[0].clone();
        assert_eq!(said["accept_token_key_exposure"], accept, "{call}");
        assert!(said["exposed"].as_str().unwrap().contains("verifier"));
        assert_eq!(w.asked(), before, "{call}: read before the answer");
        let o = run(Some(&accept), "y\n");
        assert_eq!(code(&o), then, "{call}: {}", err(&o));
        assert!(w.asked() > before, "{call}: no node was asked");
    }
}
