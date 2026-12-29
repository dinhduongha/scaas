// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ pool operation's state through `op` (PQP-0116 "When an operation ends", OPL-0008; PQZ pool L6 Task 11): each end is told as the
//! SDK names it, one that may still land never as over whatever a gateway says, and no command takes one back. The three transactions of
//! one withdraw are rows of one operation in `pqz_withdraw_tests`. UNAUDITED.
use super::deposit_tests::prepared;
use super::exit_tests::FAR;
use super::issuer_tests::run_on;
use super::pqz_deposit_tests::key;
use super::pqz_read_tests::{cmd, line, scan_req, V};
use super::pqz_withdraw_tests::{next, Ops};
use super::pqz_world as pqz;
use super::read_tests::only;
use super::registry_world::*;
use super::withdraw_tests::{found, op_of, quote};
use super::zether_world::{hex, unhex};
use super::*;
use serde_json::json;
use std::time::Duration;

fn op_state(p: &Ops, op: &str) -> Value {
    only(&p.w.run(&["op", "state", "--op", op], ""))
}

fn live(v: &Value) -> bool {
    v["InFlight"].is_object()
}

fn body(p: &Ops, i: usize, n: usize) -> Value {
    serde_json::from_str(&p.g[i].lock().unwrap().bodies[n]).unwrap()
}

/// The withdraw `n` the first gateway was sent is on the chain.
fn lands(p: &Ops, i: usize, n: usize) {
    let v = body(p, i, n);
    let entry = found(&v, "entry").unwrap().as_str().unwrap().to_owned();
    let args = found(&v, "args").unwrap();
    pqz::spends(&p.w, &mut p.s.lock().unwrap(), &entry, args);
    pqz::later(&p.w);
}

/// Each end of a withdraw, told by `op state` as the SDK names it: landed; consumed by the depositor's exit, the note no longer the
/// owner's; expired after its last block. Until then it is in flight, also where its gateway calls the job dead.
#[test]
fn each_end_of_a_pqz_withdraw_is_told_by_its_name() {
    let p = Ops::new("pqz-op-ends", true, &[json!({"fee": "2"})]);
    // a note another account paid in: its exit revokes it
    let (given, mine) = {
        let mut s = p.s.lock().unwrap();
        let to = pqz::request(&s, P256, 3);
        let given = pqz::deposited(&mut s, 100, Some(&to)).0;
        (given, pqz::deposited(&mut s, 100, None).0)
    };
    pqz::later(&p.w);
    let theirs: Value = serde_json::from_str(&scan_req(&p.w, P256)).unwrap();
    let scan = |r: &Value| only(&cmd(&p.w, "scan", &["--req", &r.to_string()]));
    let of = |r: Value, no: u64| {
        let note = line(&scan(&r), no);
        let mut q = p.ask("30", &p.by("2"));
        (q["scan"], q["note"], q["position"]) = (r, note["id"].clone(), note["position"].clone());
        p.withdraw(&q, "y\n")
    };
    let runs = [
        p.withdraw(&p.ask("30", &p.by("2")), "y\n"),
        of(theirs.clone(), given),
        of(p.req(), mine),
    ];
    let [paid, revoked, late] = runs.each_ref().map(op_of);
    assert_eq!(p.posts(), [3]);
    for (op, o) in [&paid, &revoked, &late].into_iter().zip(&runs) {
        // under the job's own id: the SDK takes no other's word
        let id = lines(o).into_iter().find(|l| l["prepared"].is_string());
        let id = id.unwrap()["prepared"].clone();
        let dead = json!({"intent_id": id, "state": "dead", "reason": "POOL_REPROVE"});
        p.g[0].lock().unwrap().intent = Some((200, dead));
        let read = p.state(op);
        assert_eq!(read["dead"], true, "the gateway's word is read: {read}");
        let v = op_state(&p, op);
        assert!(live(&v), "a gateway's word ended it: {v}");
    }
    p.g[0].lock().unwrap().intent = None;
    lands(&p, 0, 0);
    assert!(op_state(&p, &paid)["Landed"].is_object());
    let st = p.state(&paid);
    assert!(st["state"]["Landed"].is_object(), "{st}");
    let job = body(&p, 0, 1);
    let nf = found(&job, "nullifier").unwrap();
    let nf = [
        unhex(&hex(&pqz::word_at(&nf["w0"]))),
        unhex(&hex(&pqz::word_at(&nf["w1"]))),
    ]
    .concat();
    pqz::spent(&mut p.s.lock().unwrap(), &nf, 2, 0, 100);
    pqz::later(&p.w);
    let got = scan(&theirs);
    let left = got["notes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["state"] == "Spendable")
        .count();
    assert_eq!(left, 0, "{got}");
    let v = op_state(&p, &revoked);
    assert!(v["Consumed"].is_object(), "{v}");
    let until = p.state(&late)["attempts"][0]["valid_until_block"]
        .as_u64()
        .unwrap();
    let to = |n: u64| {
        let mut c = p.w.chain.lock().unwrap();
        (c.finalized, c.head) = (n, n);
    };
    to(until);
    assert!(live(&op_state(&p, &late)));
    to(until + 1);
    let v = op_state(&p, &late);
    assert!(v["Expired"].is_object(), "{v}");
}

/// Two attempts of one withdraw are both in flight until one lands: that one landed, the other consumed, and the withdraw is over.
#[test]
fn two_pqz_attempts_are_live_until_one_lands() {
    let p = Ops::new(
        "pqz-op-two",
        true,
        &[json!({"fee": "2"}), json!({"fee": "5"})],
    );
    let one = op_of(&p.withdraw(&p.ask("30", &p.by("2")), "y\n"));
    let two = op_of(&p.attempt(next(&one), "y\n"));
    assert_eq!(p.posts(), [1, 1]);
    assert!([&one, &two].iter().all(|op| live(&op_state(&p, op))));
    lands(&p, 1, 0);
    assert!(op_state(&p, &one)["Consumed"].is_object());
    assert!(op_state(&p, &two)["Landed"].is_object());
    let st = p.state(&one);
    assert!(st["state"]["Landed"].is_object(), "{st}");
    assert_eq!((&st["owes"], &st["dead"]), (&json!([]), &json!(false)));
}

/// An ASP's post is landed once its root has the sequence, and consumed where another root took it.
#[test]
fn a_pqz_asp_post_is_told_by_its_sequence() {
    let p = Ops::new("pqz-op-asp", true, &[json!({"fee": "2"})]);
    {
        let mut s = p.s.lock().unwrap();
        (s.association, s.asp_ua) = (2, ua(MLDSA65));
    }
    p.g[0].lock().unwrap().gw_info["chains"][0]["pool_tokens"][0]["fee0_entries"] =
        json!(["mtxPoolPostAspRoot"]);
    let root = |n: u8| hex(&[0, 0, 0, 0, 0, 0, 0, n].repeat(8));
    let post = |n: u8| {
        let r = json!({"key": key(&p.w), "chain": "local", "token": TOKEN, "root": root(n), "valid_until_block": 1u64 << 40});
        op_of(&run_on(
            &p.w,
            "Gateway",
            "pqz-anon-post-asp-root",
            &r,
            "y\n",
        ))
    };
    let takes = |n: u8| {
        let mut s = p.s.lock().unwrap();
        s.asp.push(pqz::digest(&unhex(&root(n))));
        s.nonce += 1;
        drop(s);
        pqz::later(&p.w);
    };
    let lost = post(5);
    assert!(live(&op_state(&p, &lost)));
    // the ASP's post from another device, under the same nonce
    takes(6);
    let v = op_state(&p, &lost);
    assert!(v["Consumed"].is_object(), "{v}");
    let won = post(7);
    assert!(live(&op_state(&p, &won)));
    takes(7);
    let v = op_state(&p, &won);
    assert!(v["Landed"].is_object(), "{v}");
}

/// A gateway that does not answer within the wait: the operation is printed with no word that it is over and the run ends well, for it
/// may land; `op resume` sends the cut one again, the same bytes, and nothing that was sent.
#[test]
fn a_pqz_send_without_an_answer_is_not_told_as_failed() {
    let p = Ops::new("pqz-op-wait", true, &[json!({"fee": "2"})]);
    // longer than the wait of 30 s
    p.g[0].lock().unwrap().on_body = Some(|c, _| {
        c.on_body = None;
        tokio::task::block_in_place(|| std::thread::sleep(Duration::from_secs(35)));
    });
    let o = p.withdraw(&p.ask("30", &p.by("2")), "y\n");
    let said = (out(&o) + &err(&o)).to_lowercase();
    for no in ["fail", "cancel", "error", "expired", "consumed"] {
        assert!(!said.contains(no), "`{no}`: {said}");
    }
    let op = op_of(&o);
    let last = lines(&o).pop().unwrap();
    assert!(last["state"].as_str().unwrap().contains("not reported yet"));
    assert!(live(&op_state(&p, &op)));
    assert_eq!(p.posts(), [1]);
    let resumed = || only(&p.w.run(&["op", "resume"], ""));
    assert_eq!((resumed(), p.posts()), (json!({"resumed": 1}), vec![2]));
    assert_eq!(body(&p, 0, 0), body(&p, 0, 1));
    assert_eq!((resumed(), p.posts()), (json!({"resumed": 0}), vec![2]));
}

/// A withdraw held by its gateway: no command takes it back (`Argument`, nothing sent, the row as it was). `op resend` asks and sends the
/// same bytes to the gateway. The user's own account cannot send what was proved for a relayer: no quote of the withdraw is made for that
/// account, and with another operation's quote `op resend`, `op resend-imported` and `op resend-linked` are refused by name, with nothing
/// asked and nothing sent; the refusal names the next attempt, which is the way to that account.
#[test]
fn a_pqz_operation_is_sent_again_and_never_taken_back() {
    // without association: the withdraw the reference table prices for the user's own account
    let p = Ops::on("pqz-op-again", &[json!({"fee": "2"})], |_, s| {
        (s.association, s.step) = (0, 0)
    });
    let mut call = vec!["confidential".to_string(), "pqz-anon-withdraw".into()];
    call.extend(as_flags(&p.ask("30", &p.by("2"))));
    let call = json!(call);
    let handed = [json!(["op", "hand-off", "--prepared", "p"])];
    let o = p.session(&prepared(call.clone(), &handed), "y\n");
    assert_eq!(
        (code(&o), p.posts()),
        ("Argument".into(), vec![0]),
        "{}",
        err(&o)
    );
    let op = op_of(&p.withdraw(&p.ask("30", &p.by("2")), "y\n"));
    let was = p.state(&op);
    let o = p.w.run(&["op", "drop-unsent", "--op", &op], "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert_eq!((p.state(&op), p.posts()), (was, vec![1]));
    let again = |of: &Value, quote: Value, how: &str, more: &[&str], answers: &str| {
        let line = [&["op", how, "--op", &op, "--quote", "q"], more].concat();
        p.session(&prepared(of.clone(), &[quote, json!(line)]), answers)
    };
    let count = || (p.sent(), p.posts()[0]);
    for (a, name, posts) in [("n\n", "NotConfirmed", 1), ("y\n", "Ok", 2)] {
        let o = again(&call, quote("Gateway"), "resend", &[], a);
        assert_eq!(
            (code(&o), count()),
            (name.into(), (0, posts)),
            "{}",
            err(&o)
        );
    }
    let (own, _) = p.own();
    let o = again(&call, quote(&own), "resend", &[], "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(err(&o).contains("op quote"), "{}", err(&o));
    // a quote says its path alone: one of a deposit, which that account may send
    let mut deposit = vec!["confidential".to_string(), "pqz-anon-deposit-public".into()];
    deposit.extend(as_flags(
        &json!({"seed": p.w.seed, "key": key(&p.w), "chain": "local", "token": TOKEN,
        "denomination": V.to_string(), "valid_until_block": FAR}),
    ));
    let deposit = json!(deposit);
    let by_own = json!([
        "--as",
        "q",
        "op",
        "quote-with-gas",
        "--prepared",
        "p",
        "--path",
        own,
        "--gas",
        "1000000"
    ]);
    // no answer is given: a command that asked would end `NotConfirmed`
    for (how, more) in [
        ("resend", vec![]),
        ("resend-imported", vec!["--contract", TOKEN]),
        ("resend-linked", vec![]),
    ] {
        let o = again(&deposit, by_own.clone(), how, &more, "");
        assert_eq!(code(&o), "Argument", "{how}: {}", err(&o));
        assert!(
            err(&o).contains("pqz-anon-withdraw-next"),
            "{how}: {}",
            err(&o)
        );
        let asked = lines(&o);
        let asked = asked
            .iter()
            .any(|l| l["resend"].is_string() || l["link"].is_string());
        assert!(!asked, "{how} asked: {}", out(&o));
        assert_eq!(count(), (0, 2), "{how}");
    }
    assert!(live(&op_state(&p, &op)));
}
