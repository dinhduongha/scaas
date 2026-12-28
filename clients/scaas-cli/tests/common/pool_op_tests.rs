// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A pool operation's state through `op` (the Zether L6 plan's Task 11; ZAP-0077 "When an operation ends", OPL-0008): each end is told
//! as the SDK names it, one that may still land never as over, and no command takes one back. A taxed payment from the pool is a
//! withdraw and is among the cases. UNAUDITED.
use super::super::super::exit_tests::cmd;
use super::super::super::registration_tests::typed;
use super::super::super::zether_world::be;
use super::*;
use std::time::Duration;

fn op_state(p: &Pool, op: &str) -> Value {
    only(&p.w.run(&["op", "state", "--op", op], ""))
}

fn live(v: &Value) -> bool {
    v["InFlight"].is_object()
}

/// `amount` of the note `d` to `to` by the first gateway at `fee`, to its own keys where `hidden`.
pub(super) fn ask(
    p: &Pool,
    hidden: bool,
    d: &Deposit,
    to: u8,
    (amount, fee): (&str, &str),
) -> Value {
    let scan: Value = serde_json::from_str(&scan_req(&p.w, &p.token)).unwrap();
    let mut r = json!({"scan": scan, "note": {"Root": {"root": d.at}}, "position": d.at, "recipient": hex(&[to; 32]), "amount": amount,
        "relayers": [{"gateway": 0, "relayer": payee(0), "fee": fee}], "valid_blocks": 128});
    if hidden {
        let k = wallet().zether_key(60, 0, USE_CONF).unwrap();
        (r["recipient"], r["y_rcpt"]) = (json!(hex(&k.ua())), json!(hex(&k.y())));
    } else {
        r["leg"] = json!("Public");
    }
    r
}

fn name(hidden: bool) -> &'static str {
    ["withdraw", "withdraw-hidden"][usize::from(hidden)]
}

/// The body `n` the gateway `i` was sent.
fn body(p: &Pool, i: usize, n: usize) -> Value {
    serde_json::from_str(&p.g[i].lock().unwrap().bodies[n]).unwrap()
}

fn nullifier_of(b: &Value) -> W {
    word(&with_key(b, "nullifier").unwrap()["nullifier"])
}

/// The withdraw `b` of `amount`, written as the token writes it, a hidden one of [`ask`] with its credit; final.
fn land_withdraw(p: &Pool, b: &Value, (amount, fee): (u64, u64)) {
    let (c, token, nf) = (&p.w.chain, p.token.as_str(), nullifier_of(b));
    let leaf = word(&with_key(b, "changeLeaf").unwrap()["changeLeaf"]);
    withdrawn(&p.w, token, &nf, &leaf, (amount, fee));
    if let Some(credit) = with_key(b, "cW") {
        let at = entry("nullifiers[V]", &nf);
        let mut r = word(&json!(
            c.lock().unwrap().storage[&(token.to_owned(), hex(&at))]
        ));
        r[31] = 3;
        put(c, token, &at, &r);
        let memo = word(&with_key(b, "wMemo").unwrap()["wMemo"]);
        put(c, token, &entry("withdrawMemos[V]", &nf), &memo);
        let mut record = vec![0u8];
        record.extend(wallet().zether_key(60, 0, USE_CONF).unwrap().y());
        for k in ["cW", "dW", "cWa", "dWa"] {
            for x in ["x0", "x1", "y0", "y1"] {
                record.extend(unhex(credit[k][x].as_str().unwrap()));
            }
        }
        let at = [0xc7; 20];
        c.lock().unwrap().code.insert(hex(&at), hex(&record));
        let mut pointer = [0; 32];
        pointer[12..].copy_from_slice(&at);
        put(c, token, &entry("poolCredits[V].pointer", &nf), &pointer);
    }
    later(p);
}

/// Each end of a withdraw, told by `op state` as the SDK names it and over its attempts by the withdraw's own command: landed, a public
/// payout unproven, also for two withdraws of one note that differ in the recipient alone; consumed by the depositor's exit, the note
/// revoked; expired at its block. Until then each is in flight.
#[test]
fn each_end_of_a_withdraw_is_told_by_its_name() {
    let p = Pool::new("op-ends", "creator_bundle", &[2]);
    // a note another account paid in: its exit revokes it
    let payer = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    let mine = handle(WORDS, ua(P256), &p.token);
    let ask1 = mine
        .issue_request(1, 1, &mine.kem_pk_hash(1).unwrap())
        .unwrap();
    let theirs = (&handle(WORDS, payer, &p.token), &payer);
    let given = deposited(&p.w, &p.token, theirs, 100, Some(&ask1), false);
    let (d, e) = (p.note(100), p.note(100));
    let made: Vec<_> = [(&d, 0x77), (&d, 0x78), (&given, 0x77), (&e, 0x77)]
        .map(|(n, to)| {
            let r = ask(&p, false, n, to, ("30", "2"));
            op_of(&once(&p.w, "withdraw", &r, "y\n"))
        })
        .into();
    assert_eq!(p.posts(), [4]);
    for op in &made {
        assert!(live(&op_state(&p, op)));
    }
    land_withdraw(&p, &body(&p, 0, 0), (30, 2));
    for op in &made[..2] {
        assert!(op_state(&p, op)["Landed"].is_object());
        let st = p.state(op);
        assert_eq!(
            (&st["landed"], &st["payout_proven"]),
            (&json!([op]), &json!(false)),
            "{st}"
        );
    }
    let scan = json!([
        "confidential",
        "zether-anon-scan",
        "--req",
        scan_req(&p.w, &p.token)
    ]);
    let listed = |v: &Value| {
        let all = v["notes"].as_array().unwrap();
        all.iter().any(|n| n["root"] == given.at)
    };
    assert!(listed(
        &lines(&p.session(std::slice::from_ref(&scan), ""))[2]
    ));
    spent(&p.w, &p.token, &nullifier_of(&body(&p, 0, 2)), 2, 0, 100);
    later(&p);
    // told by the scan that finds it alone
    let next = json!([
        "subscription",
        "next",
        "--subscription",
        "s",
        "--timeout-ms",
        "5000"
    ]);
    let o = typed(
        &p.w,
        &[json!(["--as", "s", "sdk", "subscribe"]), scan, next],
        "",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let all = lines(&o);
    assert!(!listed(&all[1]), "{}", all[1]);
    let told = with_key(&all[2], "change").unwrap_or_else(|| panic!("{}", all[2]));
    assert_eq!(
        (&told["note"]["Root"]["root"], &told["change"]),
        (&json!(given.at), &json!("Revoked"))
    );
    assert!(op_state(&p, &made[2])["Consumed"].is_object());
    let st = p.state(&made[2]);
    assert!(st["state"]["Consumed"].is_object(), "{st}");
    let of = ["landed", "payout_proven", "change_proven"].map(|k| st[k].clone());
    assert_eq!(of, [json!([]), json!(false), json!(false)], "{st}");
    assert!(live(&op_state(&p, &made[3])), "neither fact is its own");
    // at its last block, then after it
    let until = p.state(&made[3])["attempts"][0]["valid_until_block"].clone();
    let to = |n: u64| {
        let mut c = p.w.chain.lock().unwrap();
        (c.finalized, c.head) = (n, n);
    };
    to(until.as_u64().unwrap());
    assert!(live(&op_state(&p, &made[3])));
    to(until.as_u64().unwrap() + 1);
    assert!(op_state(&p, &made[3])["Expired"].is_object());
}

/// Two attempts of one hidden withdraw are both in flight until one lands: that one landed, its payout proven by the credit; the other
/// consumed.
#[test]
fn two_attempts_are_live_until_one_lands() {
    let p = Pool::new("op-two", "lineage_bundle", &[2, 5]);
    let d = p.note(100);
    let mut r = ask(&p, true, &d, 0, ("30", "2"));
    r["relayers"] = json!([{"gateway": 0, "relayer": payee(0), "fee": "2"}, {"gateway": 1, "relayer": payee(1), "fee": "5"}]);
    let one = op_of(&once(&p.w, name(true), &r, "y\n"));
    let two = op_of(&p.attempt(next(&one), "y\n"));
    assert_eq!(p.posts(), [1, 1]);
    assert!([&one, &two].iter().all(|op| live(&op_state(&p, op))));
    assert_eq!(p.state(&one)["payout_proven"], json!(false));
    land_withdraw(&p, &body(&p, 1, 0), (0, 5));
    assert!(op_state(&p, &one)["Consumed"].is_object());
    assert!(op_state(&p, &two)["Landed"].is_object());
    let st = p.state(&one);
    assert_eq!(
        (&st["landed"], &st["payout_proven"]),
        (&json!([two]), &json!(true)),
        "{st}"
    );
}

/// An ASP's post whose sequence another root took is consumed. One whose slot left the ring is not told as landed: consumed, and `op refusal` says that the sequence passed; one whose own
/// event a node serves landed.
#[test]
fn an_asp_post_out_of_the_ring_is_told_as_passed() {
    let p = Pool::new("op-asp", "lineage_bundle", &[2]);
    named_asp(&p.w, &p.token);
    let listed = json!(["mtxPoolSetAspRoot"]);
    p.g[0].lock().unwrap().gw_info["chains"][0]["pool_tokens"][0]["fee0_entries"] = listed;
    let post = |root: u64| {
        let key = json!({"Ua": {"seed": p.w.seed, "kind": P256, "account": 0, "index": 0}});
        let r = json!({"key": key, "chain": "local", "token": p.token, "root": hex(&be(root)), "seq": 1, "valid_until_block": 1u64 << 40});
        let mut a = vec!["admin".to_owned(), "zether-anon-set-asp-root".into()];
        a.extend(as_flags(&r));
        let a: Vec<_> = a.iter().map(String::as_str).collect();
        op_of(&p.w.run(&a, "y\n"))
    };
    let why = |op: &str| only(&p.w.run(&["op", "refusal", "--op", op], ""))["refusal"].clone();
    let (other, lost, seen) = (post(5), post(6), post(7));
    assert!([&lost, &seen].iter().all(|op| live(&op_state(&p, op))));
    // another root took the sequence, its slot still in the ring
    posted(&p.w, &p.token, &[be(8)]);
    later(&p);
    assert!(op_state(&p, &other)["Consumed"].is_object());
    assert_ne!(why(&other), "sequence passed");
    let ring: Vec<W> = (0..30).map(|i| be(100 + i)).collect();
    posted(&p.w, &p.token, &ring);
    {
        let mut c = p.w.chain.lock().unwrap();
        let at = (p.token.clone(), hex(&pinned("aspSeq").0));
        let mut seq = word(&json!(c.storage[&at]));
        assert_eq!(seq[16..24], 30u64.to_be_bytes());
        seq[23] = 31;
        c.storage.insert(at, hex(&seq));
        let n = c.finalized;
        let mut log = fake_chain::executed_log(&p.token, &hex(&[0; 32]), n, false);
        let topic = scaas_ua::keccak256(b"PoolAspRoot(bytes32,uint64)");
        log["topics"] = json!([hex(&topic)]);
        log["data"] = json!(hex(&[be(7), be(1)].concat()));
        c.logs.push(log);
    }
    later(&p);
    assert!(op_state(&p, &lost)["Consumed"].is_object());
    assert_eq!(why(&lost), "sequence passed");
    assert!(op_state(&p, &seen)["Landed"].is_object());
    assert_ne!(why(&seen), "sequence passed");
}

/// A gateway that does not answer within the wait, and one that answers an error: the operation is printed with no word that it is over
/// and the run ends well, for it may land; `op resume` sends the cut one again, the same bytes, and nothing that was sent.
#[test]
fn a_send_without_an_answer_is_not_told_as_failed() {
    let (p, d) = world("op-wait", &[5]);
    let open = |o: &Output| {
        let said = (out(o) + &err(o)).to_lowercase();
        for no in ["fail", "cancel", "error", "expired", "consumed"] {
            assert!(!said.contains(no), "`{no}`: {said}");
        }
        op_of(o)
    };
    // longer than the wait of 30 s
    p.g[0].lock().unwrap().on_body = Some(|c, _| {
        c.on_body = None;
        // the other gateways of this runtime go on
        tokio::task::block_in_place(|| std::thread::sleep(Duration::from_secs(35)));
    });
    let r = ask(&p, false, &d, 0x77, ("30", "5"));
    let o = once(&p.w, "withdraw", &r, "y\n");
    let op = open(&o);
    let last = lines(&o).pop().unwrap();
    assert!(last["state"].as_str().unwrap().contains("not reported yet"));
    assert!(live(&op_state(&p, &op)));
    assert_eq!(p.posts(), [1]);
    let resumed = || only(&p.w.run(&["op", "resume"], ""));
    assert_eq!((resumed(), p.posts()), (json!({"resumed": 1}), vec![2]));
    assert_eq!(body(&p, 0, 0), body(&p, 0, 1));
    assert_eq!((resumed(), p.posts()), (json!({"resumed": 0}), vec![2]));
    p.g[0].lock().unwrap().gw = fake_chain::Gw::Down;
    let r = pay(&p, &p.note(1000), "p-1");
    let word = reviewed(&p, &r)["confirm"].clone();
    let o = once(&p.w, "tax-pay", &json!({"req": r, "confirm": word}), "y\n");
    let paid = open(&o);
    assert_eq!(p.posts(), [3]);
    for op in [op, paid] {
        assert!(live(&op_state(&p, &op)));
        assert!(live(&p.state(&op)["state"]));
    }
}

/// A withdraw and a taxed payment, each held by its gateway: no command takes one back (`Argument`, nothing sent, the row as it was).
/// `op resend` asks and sends the same bytes to the gateway; from the user's own account it and `op resend-imported` are refused by
/// name, and `op resend-linked` names the payer, asks, and sends on a yes alone.
#[test]
fn a_pool_operation_is_sent_again_and_never_taken_back() {
    let (p, d) = world("op-again", &[5]);
    let r = ask(&p, false, &d, 0x77, ("30", "5"));
    let mut t = pay(&p, &p.note(1000), "p-1");
    // the form whose gas is measured
    t["reference"]["seal"] = json!("HandedOver");
    let word = reviewed(&p, &t)["confirm"].clone();
    let t = json!({"req": t, "confirm": word});
    let own = json!({"SelfRelay": {"payer": {"Native": {"seed": p.w.seed, "network": "evm", "index": 0}}}}).to_string();
    let payer = format!("0x{}", &hex(&native(0))[26..]);
    let mut sends = 0;
    for (i, (call, q)) in [("withdraw", &r), ("tax-pay", &t)].into_iter().enumerate() {
        let handed = [json!(["op", "hand-off", "--prepared", "p"])];
        let o = p.session(&prepared(cmd(call, q), &handed), "y\n");
        assert_eq!(code(&o), "Argument", "{call}: {}", err(&o));
        assert_eq!(p.posts(), [2 * i]);
        let op = op_of(&once(&p.w, call, q, "y\n"));
        assert_eq!(p.posts(), [2 * i + 1]);
        let was = p.state(&op);
        let o = p.w.run(&["op", "drop-unsent", "--op", &op], "y\n");
        assert_eq!(code(&o), "Argument", "{call}: {}", err(&o));
        assert_eq!(p.state(&op), was);

        // the quote's own operation says the path alone
        let again = |path: &str, how: &str, more: &[&str], answers: &str| {
            let line = [&["op", how, "--op", &op, "--quote", "q"], more].concat();
            p.session(
                &prepared(cmd("withdraw", &r), &[quote(path), json!(line)]),
                answers,
            )
        };
        let count = || (p.sent(), p.posts()[0]);
        let o = again("Gateway", "resend", &[], "n\n");
        assert_eq!(
            (code(&o), count()),
            ("NotConfirmed".into(), (sends, 2 * i + 1))
        );
        let o = again("Gateway", "resend", &[], "y\n");
        assert_eq!(
            (code(&o), count()),
            ("Ok".into(), (sends, 2 * i + 2)),
            "{}",
            err(&o)
        );
        for (how, more) in [
            ("resend", vec![]),
            ("resend-imported", vec!["--contract", p.token.as_str()]),
        ] {
            let o = again(&own, how, &more, "y\n");
            assert_eq!(code(&o), "ConfirmationMissing", "{call} {how}: {}", err(&o));
        }
        for (answers, name) in [("y\nn\n", "NotConfirmed"), ("y\ny\n", "Ok")] {
            let o = again(&own, "resend-linked", &[], answers);
            assert_eq!(code(&o), name, "{call}: {}", err(&o));
            let all = lines(&o);
            let link = all.iter().find(|l| l["link"].is_string());
            let shown = &link.expect("no link shown")["payer"];
            assert_eq!(shown.as_str().unwrap().to_ascii_lowercase(), payer);
            sends += usize::from(name == "Ok");
            assert_eq!(count(), (sends, 2 * i + 2), "{call} {answers:?}");
        }
        assert!(live(&op_state(&p, &op)));
    }
}
