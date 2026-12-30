// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What one party signs for an operation of an `OFFCHAIN` PQZ token that another holds, through the binary (PQP-0143 point 4, PQP-0172): the
//! request printed before the question, nothing signed at a no, and a refusal that prints nothing to confirm. UNAUDITED.
use super::pqz_deposit_tests::asked;
use super::pqz_read_tests::scan_req;
use super::pqz_withdraw_tests::{word, Ops};
use super::pqz_world as pqz;
use super::registry_world::*;
use super::withdraw_tests::op_of;
use super::zether_world::hex;
use super::*;
use serde_json::json;

const VERIFIER: &str = "0x0909090909090909090909090909090909090909";

/// A withdraw to another UA waits for that UA's signature, handed over and back as files; the recipient is shown the request it signs, and
/// the verifier is asked once the spender attached the answer.
#[test]
fn a_handed_payout_is_printed_before_it_is_signed() {
    let p = Ops::new("pqz-oc-payout", true, &[json!({"fee": "2"})]);
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    let mail = p.w.dir.join("mail");
    std::fs::create_dir(&mail).unwrap();
    pqz::chain_profile(&p.w, |c| {
        c["pqz_signers"] = json!([{"ua": word(VERIFIER), "stores": [{"name": "mail", "adapter": "dir", "place": mail}]}]);
    });
    let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    let auth = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
    p.w.chain
        .lock()
        .unwrap()
        .answers
        .push((World::REGISTRY.into(), auth, "0x".into()));
    let rows = || {
        let d = std::fs::read_dir(mail.join("requests"));
        d.map_or(0, Iterator::count)
    };

    let recipient = hex(&ua(P256));
    let mut r = p.ask("30", &p.by("2"));
    r["payout"] = json!({"Public": {"recipient": recipient}});
    let op = op_of(&p.withdraw(&r, "y\n"));
    let o = asked(&p.w, "payout-handoff", &json!({"op": op}), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let handoff = lines(&o).pop().unwrap();
    assert_eq!(handoff["entry"], "mtxPoolWithdraw");

    let sign = |h: &Value, kind: u16, a: &str| {
        let req: Value = serde_json::from_str(&scan_req(&p.w, kind)).unwrap();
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

/// The depositor's side of a step 2 goes the same way: a handoff of no deposit of this wallet is refused by name, nothing shown or signed.
#[test]
fn a_handed_step_two_of_another_is_refused_by_name() {
    let p = Ops::new("pqz-oc-step", true, &[json!({"fee": "2"})]);
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    let h = json!({"deposit_no": 41, "leaf": hex(&[1; 64]), "valid_until_block": 900, "statement": "0x01", "proof": "0x01",
        "statement_hash": hex(&[2; 32]), "proof_hash": hex(&[3; 32]), "verifier": word(VERIFIER), "pqz_verifier_epoch": 1,
        "signers": [], "verdict_valid_until": null, "origin": "job 1"});
    let file = p.w.file("handoff", &h.to_string(), 0o600);
    let o = asked(
        &p.w,
        "request-auth",
        &json!({"req": p.req(), "handoff_file": file}),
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
