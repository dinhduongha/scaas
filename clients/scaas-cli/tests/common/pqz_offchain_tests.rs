// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What one party signs for an operation of an `OFFCHAIN` PQZ token that another holds, through the binary (PQP-0143 point 4, PQP-0172): the
//! request printed before the question, nothing signed at a no, and a refusal that prints nothing to confirm; and the registration of a
//! scoped key, whose writes another server posts (PQP-0143 point 7). UNAUDITED.
use super::deposit_tests::row;
use super::exit_tests::{posts, FAR};
use super::pqz_deposit_tests::{asked, hidden, key, plain, taking};
use super::pqz_read_tests::scan_req;
use super::pqz_withdraw_tests::{word, Ops};
use super::pqz_world as pqz;
use super::registry_world::*;
use super::withdraw_tests::op_of;
use super::zether_world::{hex, unhex};
use super::*;
use serde_json::json;

const VERIFIER: &str = "0x0909090909090909090909090909090909090909";

/// The verifier's one signer takes its requests in a directory that this machine's processes share: it.
fn by_mail(w: &World) -> std::path::PathBuf {
    let mail = w.dir.join("mail");
    std::fs::create_dir(&mail).unwrap();
    pqz::chain_profile(w, |c| {
        c["pqz_signers"] = json!([{"ua": word(VERIFIER), "stores": [{"name": "mail", "adapter": "dir", "place": mail}]}]);
    });
    let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    let auth = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
    let row = (World::REGISTRY.into(), auth, "0x".into());
    w.chain.lock().unwrap().answers.push(row);
    mail
}

/// The requests put in `mail`.
fn requests(mail: &std::path::Path) -> Vec<Value> {
    let Ok(d) = std::fs::read_dir(mail.join("requests")) else {
        return vec![];
    };
    let of = |f: std::fs::DirEntry| serde_json::from_slice(&std::fs::read(f.path()).unwrap());
    d.map(|f| of(f.unwrap()).unwrap()).collect()
}

/// A withdraw to another UA waits for that UA's signature, handed over and back as files; the recipient is shown the request it signs, and
/// the verifier is asked once the spender attached the answer.
#[test]
fn a_handed_payout_is_printed_before_it_is_signed() {
    let p = Ops::new("pqz-oc-payout", true, &[json!({"fee": "2"})]);
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    let mail = by_mail(&p.w);
    let rows = || requests(&mail).len();

    let recipient = hex(&ua(P256));
    let mut r = p.ask("30", &p.by("2"));
    r["payout"] = json!({"Public": {"recipient": recipient}});
    let op = op_of(&p.withdraw(&r, "y\n"));
    let o = asked(&p.w, "payout-handoff", &json!({"op": op}), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let handoff = lines(&o).pop().unwrap();
    assert_eq!(handoff["entry"], "mtxPoolWithdraw");

    let sign = |h: &Value, kind: u16, a: &str| {
        let mut req: Value = serde_json::from_str(&scan_req(&p.w, kind)).unwrap();
        req["signer"] = json!({"Ua": {"seed": p.w.seed, "kind": kind, "account": 0, "index": 0}});
        let file = p.w.file("handoff", &h.to_string(), 0o600);
        asked(
            &p.w,
            "payout-auth",
            &json!({"req": req, "handoff_file": file}),
            a,
        )
    };
    // another party's, and one that is not what the chain and the proof hold: nothing is shown to confirm
    let mut other = handoff.clone();
    other["pqz_verifier_epoch"] = json!(41);
    for (what, o) in [
        ("another UA", sign(&handoff, ED25519, "y\n")),
        ("another epoch", sign(&other, P256, "y\n")),
    ] {
        assert_eq!(
            (code(&o), out(&o)),
            ("HandoffMismatch".into(), String::new()),
            "{what}: {}",
            err(&o)
        );
    }
    let o = sign(&handoff, P256, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "signed without a yes: {shown:?}");
    let request = &shown[0]["verifier_request"];
    for (k, v) in [
        ("subject", &recipient),
        ("recipient", &recipient),
        ("token", &TOKEN.to_lowercase()),
    ] {
        assert_eq!(request["terms"][k], json!(v), "{k}");
    }
    assert_eq!(request["terms"]["linksRecipient"], true);
    let learns = request["learns"].as_str().unwrap();
    assert!(
        learns.contains("it links the recipient to the withdraw"),
        "{learns}"
    );

    let o = sign(&handoff, P256, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let all = lines(&o);
    let (shown, signed) = (&all[0]["verifier_request"], &all[1]);
    assert_eq!(signed["expires_at"], shown["expires_at"], "the times shown");
    assert_eq!(signed["verdict_valid_until"], shown["verdict_valid_until"]);

    let attach = |a: &str| asked(&p.w, "payout-attach", &json!({"op": op, "auth": signed}), a);
    let o = attach("n\n");
    assert_eq!(
        (code(&o), rows()),
        ("NotConfirmed".into(), 0),
        "{}",
        err(&o)
    );
    let o = attach("y\n");
    assert_eq!((code(&o), rows()), ("Ok".into(), 1), "{}", err(&o));
    assert_eq!(p.posts(), [0], "sent without a verdict");
}

/// A step 2 that a submitter made of this wallet's deposit is printed before the depositor's signature is asked, and a no signs nothing. The
/// submitter's proof is the one of the wallet's own step 2, taken from the request its verifier was put.
#[test]
fn a_handed_step_two_is_printed_before_it_is_signed() {
    let entries = ["mtxPoolDepositHidden", "mtxPoolDepositComplete"];
    let (w, s) = taking("pqz-oc-handed", &entries);
    plain(&w, &s);
    pqz::holds_apart(&w, &mut s.lock().unwrap(), MLDSA65, 5000, [9; 20]);
    let mail = by_mail(&w);
    let put = |entry: &str| {
        let all = requests(&mail).into_iter().map(|r| r["request"].clone());
        let mut of = all.filter(|r| r["op"]["entry"] == entry);
        of.next().unwrap_or_else(|| panic!("no request of {entry}"))
    };
    let mut r = hidden(&w);
    let of = json!({"chain_uid": fake_chain::uid(), "token": TOKEN});
    r["accept_token_key_exposure"] = of;
    let o = asked(&w, "deposit-hidden", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let first = put(entries[0]);
    let no = pqz::land_hidden(&w, &mut s.lock().unwrap(), &first["op"]["args"]);
    pqz::later(&w);
    let mut scan: Value = serde_json::from_str(&scan_req(&w, MLDSA65)).unwrap();
    scan["signer"] = key(&w);
    let o = asked(&w, "scan", &json!({"req": scan}), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let two = json!({"req": scan, "deposit_no": no, "valid_until_block": FAR});
    let o = asked(&w, "deposit-complete", &two, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let made = put(entries[1]);
    let n = &made["op"]["args"]["n"];
    let raw = |v: &Value| unhex(v.as_str().unwrap());
    let hash = |v: &Value| hex(&scaas_ua::keccak256(&raw(v)));
    // VS-0007: a request's `uint256` is its decimal digits; a handoff names the leaf by its 64 bytes
    let half = |k: &str| {
        let digits = n["leaf"][k].as_str().unwrap();
        let word = alloy::primitives::U256::from_str_radix(digits, 10).unwrap();
        word.to_be_bytes::<32>()
    };
    let leaf = [half("w0"), half("w1")].concat();
    let h = json!({"deposit_no": no, "leaf": hex(&leaf), "valid_until_block": FAR, "statement": made["statement"],
        "proof": made["proof"], "statement_hash": hash(&made["statement"]), "proof_hash": hash(&made["proof"]),
        "verifier": word(VERIFIER), "pqz_verifier_epoch": made["pqzVerifierEpoch"], "signers": [], "verdict_valid_until": null,
        "origin": "job 1"});
    let file = w.file("handoff", &h.to_string(), 0o600);
    let ask = json!({"req": scan, "handoff_file": file});
    let o = asked(&w, "request-auth", &ask, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "signed without a yes: {shown:?}");
    let terms = &shown[0]["verifier_request"]["terms"];
    assert_eq!(terms["entry"], entries[1]);
    assert_eq!(terms["subject"], json!(hex(&ua(MLDSA65))));
    let o = asked(&w, "request-auth", &ask, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let all = lines(&o);
    assert_eq!((all.len(), &all[1]["origin"]), (2, &json!("job 1")));
    assert_eq!(posts(&w), 0, "sent without a verdict");
}

/// The depositor's side of a step 2 goes the same way: a handoff of no deposit of this wallet is refused by name, nothing shown or signed.
#[test]
fn a_handed_step_two_of_another_is_refused_by_name() {
    let p = Ops::new("pqz-oc-step", true, &[json!({"fee": "2"})]);
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    let h = json!({"deposit_no": 41, "leaf": hex(&[1; 64]), "valid_until_block": 900, "statement": "0x01", "proof": "0x01",
        "statement_hash": hex(&[2; 32]), "proof_hash": hex(&[3; 32]), "verifier": word(VERIFIER), "pqz_verifier_epoch": 1,
        "signers": [], "verdict_valid_until": null, "origin": "job 1"});
    let file = p.w.file("handoff", &h.to_string(), 0o600);
    let mut req = p.req();
    req["signer"] = key(&p.w);
    let o = asked(
        &p.w,
        "request-auth",
        &json!({"req": req, "handoff_file": file}),
        "y\n",
    );
    let said = (code(&o), out(&o));
    assert_eq!(
        said,
        ("HandoffMismatch".into(), String::new()),
        "{}",
        err(&o)
    );
}

/// A scoped key's registration is shown with who has to post its writes and asked before it is signed; what the command prints is the
/// call's own answer, read again by its id, and nothing is sent here.
#[test]
fn a_scoped_key_registration_is_shown_and_given() {
    let w = World::new("pqz-oc-scoped");
    let _r = registry(&w);
    let zero = |n: usize| format!("0x{}", "0".repeat(64 * n));
    let empty = format!("0x{:064x}{:064x}", 32, 0);
    for (view, out) in [
        ("isRegistered(bytes32)", format!("0x{:064x}", 1)),
        ("pqzScopedKeyLatest(bytes32,address)", zero(1)),
        ("pqzScopedKeyAt(bytes32,address,uint64)", zero(3)),
        ("pqzScopedPopOf(bytes32,address,uint64)", empty),
    ] {
        let at = fake_chain::keccak_hex(view.as_bytes())[..10].to_owned() + &hex(&ua(MLDSA65))[2..];
        w.chain
            .lock()
            .unwrap()
            .answers
            .push((World::REGISTRY.into(), at, out));
    }
    let r = json!({"signer": key(&w), "chain": "local", "valid_until_block": 100_000});
    let run = |call: &str, r: &Value, a: &str| {
        let mut c = vec!["account".to_owned(), call.to_owned()];
        c.extend(as_flags(r));
        w.run(&c.iter().map(String::as_str).collect::<Vec<_>>(), a)
    };
    let o = run("sign-pqz-scoped-key", &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "signed without a yes: {shown:?}");
    let who = row(&shown[0]["review"], "postedBy");
    assert!(
        who.contains("your application's own server has to post"),
        "{who}"
    );
    let o = run("sign-pqz-scoped-key", &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let made = lines(&o).pop().unwrap();
    assert_eq!(
        (&made["stage"], &made["job"]["entry"]),
        (&json!("Record"), &json!("setPqzScopedKey"))
    );
    let o = run(
        "pqz-scoped-key-registration",
        &json!({"id": made["id"]}),
        "",
    );
    assert_eq!(lines(&o).pop().unwrap(), made, "{}", err(&o));
    let c = w.chain.lock().unwrap();
    assert_eq!((c.sent.len(), c.bodies.len()), (0, 0));
}

/// VS-0062, PQP-0114: what the verifier learns of an operation, as its line and as the row's data, is printed before the question, and at
/// a no nobody was asked: the verifier's endpoint took no connection.
#[test]
fn what_the_verifier_learns_is_printed_before_it_is_asked() {
    let p = Ops::new(
        "pqz-oc-row",
        false,
        &[json!({"fee": "2", "feeA": "2", "feeB": "3"})],
    );
    let verifier = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    verifier.set_nonblocking(true).unwrap();
    let url = format!("http://{}", verifier.local_addr().unwrap());
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    pqz::chain_profile(&p.w, |v| {
        v["pqz_signers"] = json!([{"ua": word(VERIFIER), "endpoints": [{"url": url}]}]);
    });
    let o = p.withdraw(&p.ask("30", &p.by("2")), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "{shown:?}");
    let review = &shown[0]["review"];
    assert!(
        row(review, "verifier.learns").contains("verifier"),
        "{review}"
    );
    let told: Value = serde_json::from_str(&row(review, "verifier.row")).unwrap();
    assert_eq!(
        (&told["asks"], &told["address"]),
        // a gateway relays it and signs nothing of the wallet's: the recipient is the party (VS-0003)
        (&json!("recipient"), &json!(["own-device"]))
    );
    let has = |k: &str, x: &str| told[k].as_array().unwrap().contains(&json!(x));
    assert!(
        has("named", "args.w.nullifier") && has("hidden", "source-deposit"),
        "{told}"
    );
    assert!(verifier.accept().is_err(), "asked before the answer");
    assert_eq!(p.posts(), [0]);
}
