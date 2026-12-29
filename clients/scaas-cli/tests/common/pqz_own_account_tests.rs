// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's entries sent by the user's own account through the binary (PQP-0093 "The own account"; PQZ pool L6 Task 29): chosen by
//! the user alone, the account asked by itself before anything is proved for it and the one printed the one passed. UNAUDITED.
use super::deposit_tests::{prepared, row};
use super::exit_tests::FAR;
use super::fake_chain::Gw;
use super::issuer_tests::run_on;
use super::own_account_tests::linked;
use super::pqz_deposit_tests::{asked, key};
use super::pqz_read_tests::line;
use super::pqz_withdraw_tests::{next, word, Ops, TREASURY};
use super::pqz_world as pqz;
use super::read_tests::{native, only};
use super::registration_tests::typed;
use super::registry_world::*;
use super::withdraw_tests::{found, op_of, review, submit};
use super::zether_world::hex;
use super::*;
use serde_json::json;

/// A pool whose entries the reference table prices, in blocks with room, and the user's own account: `--path`, its address. Who may send
/// is asked here, not the gas: an app's figure beside a proof's calldata is over 2^24 alone, so the chain names a larger cap.
pub fn own(tag: &str, fees: &[Value]) -> (Ops, String, String) {
    let p = Ops::on(tag, fees, |w, s| {
        s.creator = false;
        pqz::precompile(w);
        pqz::audited(w, s, ua(ED25519));
        s.link = false;
        pqz::holds(w, s, P256, 1000);
    });
    pqz::holds(&p.w, &mut p.s.lock().unwrap(), MLDSA65, 5000);
    pqz::chain_profile(&p.w, |v| v["tx_gas_cap"] = json!(1u64 << 26));
    p.w.chain.lock().unwrap().block_gas_limit = 1 << 27;
    pqz::later(&p.w);
    let (path, own) = p.own();
    (p, path, own)
}

fn on(p: &mut Ops, path: &str) {
    *p.w.base.last_mut().unwrap() = path.into();
}

/// `entry` is what the first gateway sends for nothing.
fn lists(p: &Ops, entry: &str) {
    let mut g = p.g[0].lock().unwrap();
    g.gw_info["chains"][0]["pool_tokens"][0]["fee0_entries"] = json!([entry]);
}

pub fn call(name: &str, r: &Value) -> Value {
    let mut c = vec!["confidential".to_string(), format!("pqz-anon-{name}")];
    c.extend(as_flags(r));
    json!(c)
}

/// `line` prepared, quoted at an app's figure for the account of `path`, then `then`.
pub fn quoted(line: Value, path: &str, then: Value) -> Vec<Value> {
    let words = [
        "--as",
        "q",
        "op",
        "quote-with-gas",
        "--prepared",
        "p",
        "--path",
        path,
        "--gas",
        "8000000",
    ];
    prepared(line, &[json!(words), then])
}

fn payer(p: &Ops) -> Value {
    json!({"Native": {"seed": p.w.seed, "network": "evm", "index": 0}})
}

fn public(p: &Ops) -> Value {
    json!({"seed": p.w.seed, "key": key(&p.w), "chain": "local", "token": TOKEN, "denomination": "42", "batch": "1",
        "valid_until_block": FAR})
}

fn hidden(p: &Ops) -> Value {
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let envelope = json!({"valid_until": now.as_secs() + 900, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null});
    json!({"seed": p.w.seed, "key": key(&p.w), "key_version": 0, "chain": "local", "token": TOKEN, "amount": "1000",
        "valid_until_block": FAR, "envelope": envelope})
}

/// Of a note of its own.
fn exit(p: &Ops, hidden: bool) -> Value {
    json!({"scan": p.req(), "key": key(&p.w), "note": fresh(p)["id"], "value": "100", "hidden": hidden,
        "valid_blocks": 100})
}

fn fresh(p: &Ops) -> Value {
    let no = pqz::deposited(&mut p.s.lock().unwrap(), 100, None).0;
    pqz::later(&p.w);
    line(&p.scan(), no)
}

fn by_own(own: &str) -> Value {
    json!({"Own": {"account": own, "linked": false}})
}

fn with(r: &Value, more: &[(&str, Value)]) -> Value {
    let mut r = r.clone();
    for (k, v) in more {
        r[*k] = v.clone();
    }
    r
}

pub fn no(o: &Output, name: &str, what: &str) {
    assert_eq!(code(o), name, "{what}: {} {}", out(o), err(o));
}

/// With no gateway each command sends from the account it was given: that address alone is asked, a no at either prompt sends nothing, a
/// yes to both sends once, and the review holds the SDK's lines of the account. An entry built for the account asks it before the build;
/// a public deposit, which names none, at its linked submit; it goes on a nonce batch of its own, the hidden one's step 1 not landed.
#[test]
fn each_pqz_entry_is_sent_by_the_account_printed() {
    let (p, path, own) = own("pqz-own-each", &[]);
    let n = fresh(&p);
    let spend = with(
        &p.ask("30", &by_own(&own)),
        &[
            ("note", n["id"].clone()),
            ("position", n["position"].clone()),
        ],
    );
    let built = [
        ("withdraw", spend),
        (
            "ragequit",
            with(&exit(&p, false), &[("own_account", json!(own))]),
        ),
        (
            "deposit-hidden",
            with(
                &hidden(&p),
                &[("payer", payer(&p)), ("own_steps", json!("Both"))],
            ),
        ),
    ];
    for (name, r) in &built {
        let sent = p.sent();
        let run = |a: &str| p.session(&quoted(call(name, r), &path, submit("submit")), a);
        for a in ["n\n", "y\nn\n"] {
            no(&run(a), "NotConfirmed", name);
            assert_eq!(p.sent(), sent, "{name}: sent at a no");
        }
        let o = run("y\ny\n");
        op_of(&o);
        assert_eq!(linked(&o), std::slice::from_ref(&own), "{name}: asked once");
        assert_eq!(p.sent(), sent + 1, "{name}");
        let shown = review(&o);
        assert_eq!(row(&shown, "own-account").to_lowercase(), own, "{name}");
        row(&shown, "own-account.stands");
    }
    let sent = p.sent();
    let run = |how: &str, a: &str| {
        p.session(
            &quoted(call("deposit-public", &public(&p)), &path, submit(how)),
            a,
        )
    };
    no(&run("submit", "y\ny\n"), "ConfirmationMissing", "not asked");
    for a in ["n\n", "y\nn\n"] {
        no(&run("submit-linked", a), "NotConfirmed", "deposit-public");
    }
    assert_eq!(p.sent(), sent);
    let o = run("submit-linked", "y\ny\n");
    op_of(&o);
    assert_eq!(linked(&o), [own]);
    row(&review(&o), "self-relay");
    assert_eq!(p.sent(), sent + 1);
}

/// Without the choice each is `SubmitPathNone`, the two ways told with that command's own input for the account, nothing asked, proved or
/// sent; the same code under `--json`. A step 1 of the own account whose envelope names a relayer is `Argument`.
#[test]
fn no_choice_is_no_pqz_path() {
    let (mut p, path, own) = own("pqz-own-none", &[]);
    let all = [
        ("withdraw", p.ask("30", &p.by("2")), Some("`--by`")),
        ("ragequit", exit(&p, false), Some("`--own-account <")),
        ("deposit-hidden", hidden(&p), Some("`--own-steps`")),
        ("deposit-public", public(&p), None),
    ];
    for json in [false, true] {
        if json {
            p.w.base.insert(0, "--json".into());
        }
        for (name, r, input) in &all {
            let o = asked(&p.w, name, r, "y\ny\n");
            no(&o, "SubmitPathNone", name);
            assert_eq!(
                (o.status.code(), out(&o)),
                (Some(1), String::new()),
                "{name}"
            );
            let said = err(&o);
            for way in ["a gateway that lists the entry", "SelfRelay"] {
                assert!(said.contains(way), "{name}: {said}");
            }
            assert_eq!(
                said.contains(": `--path`"),
                input.is_none(),
                "{name}: {said}"
            );
            assert!(said.contains(input.unwrap_or("")), "{name}: {said}");
        }
    }
    p.w.base.remove(0);
    on(&mut p, &path);
    let mut r = with(
        &hidden(&p),
        &[("payer", payer(&p)), ("own_steps", json!("Both"))],
    );
    r["envelope"]["relayer"] = json!(own);
    no(
        &asked(&p.w, "deposit-hidden", &r, "y\ny\n"),
        "Argument",
        "both named",
    );
    assert_eq!(p.sent(), 0);
}

/// Refused before anything is read, asked or proved: an account `--path` does not name, `Anyone` with no account there, and a request that
/// says itself that the link was shown.
#[test]
fn a_pqz_account_not_chosen_at_the_prompt_is_refused_first() {
    let (mut p, path, own) = own("pqz-own-path", &[json!({"fee": "2"})]);
    let other = path.replace("\"index\":0", "\"index\":1");
    assert_ne!(other, path);
    let nf = json!(hex(&[7; 64]));
    let owed = |by: Value| json!({"req": p.req(), "nullifier": nf, "by": by, "valid_blocks": 300});
    let told = json!({"Own": {"account": own, "linked": true}});
    let spends = |by: &Value| {
        [
            ("withdraw", p.ask("30", by)),
            ("withdraw-next", json!({"op": "x", "by": by})),
            ("withdraw-owed", owed(by.clone())),
        ]
    };
    let account = [("own_account", json!(own))];
    let steps = |s: &str| [("payer", payer(&p)), ("own_steps", json!(s))];
    let word = json!(hex(&[7; 32]));
    let handoff = json!({"chain_uid": word, "token": TOKEN, "depositor": word, "deposit_no": 0, "leaf_index": 0, "nullifier": nf,
        "payout": 1, "amount": "1", "key_version": 0, "salt": hex(&[7; 16]), "openings_hash": word, "valid_until_block": FAR,
        "proof": "0x00"});
    let handed = json!({"scan": p.req(), "key": key(&p.w), "value": "1",
        "handoff_file": p.w.file("handoff", &handoff.to_string(), 0o600)});
    let mut all = spends(&by_own(&own)).to_vec();
    all.extend([
        ("ragequit", with(&exit(&p, false), &account)),
        ("ragequit-sign", with(&handed, &account)),
        ("deposit-hidden", with(&hidden(&p), &steps("One"))),
        ("deposit-hidden", with(&hidden(&p), &steps("Both"))),
        (
            "deposit-complete",
            with(
                &json!({"req": p.req(), "deposit_no": 0, "valid_until_block": FAR}),
                &account,
            ),
        ),
    ]);
    let anyone = |l: bool| ("withdraw-owed", owed(json!({"Anyone": {"linked": l}})));
    let mut told = spends(&told).to_vec();
    told.push(anyone(true));
    let anyone = anyone(false);
    let before = p.w.asked();
    let first = |p: &Ops, (name, r): &(&str, Value), why: &str| {
        let o = asked(&p.w, name, r, "y\ny\n");
        no(&o, "Argument", name);
        assert!(err(&o).contains(why), "{name}: {}", err(&o));
        assert_eq!(out(&o), "", "{name}: asked");
    };
    for named in ["Gateway", &other] {
        on(&mut p, named);
        all.iter().for_each(|c| first(&p, c, "--path"));
    }
    on(&mut p, "Gateway");
    first(&p, &anyone, "--path");
    on(&mut p, &path);
    told.iter().for_each(|c| first(&p, c, "never an input"));
    assert_eq!((p.w.asked(), p.sent()), (before, 0));
}

/// The account for step 2 alone: step 1 goes to its gateway, which does not take step 2, and step 2 goes from the account once it is
/// chosen again, asked by its link and its review.
#[test]
fn a_hidden_pqz_deposits_step_two_goes_from_the_account_alone() {
    let (mut p, path, own) = own("pqz-own-two", &[json!({"fee": "2"})]);
    lists(&p, "mtxPoolDepositHidden");
    let r = hidden(&p);
    no(
        &asked(&p.w, "deposit-hidden", &r, "y\ny\n"),
        "SubmitPathNone",
        "not chosen",
    );
    let r = with(&r, &[("payer", payer(&p)), ("own_steps", json!("Two"))]);
    no(
        &asked(&p.w, "deposit-hidden", &r, "n\n"),
        "NotConfirmed",
        "step 1",
    );
    assert_eq!((p.sent(), p.posts()), (0, vec![0]));
    let o = asked(&p.w, "deposit-hidden", &r, "y\ny\n");
    op_of(&o);
    assert_eq!(linked(&o), std::slice::from_ref(&own));
    assert_eq!(
        (p.sent(), p.posts()),
        (0, vec![1]),
        "step 1 is the gateway's"
    );
    let body: Value = serde_json::from_str(&p.g[0].lock().unwrap().bodies[0]).unwrap();
    let args = found(&body, "args").unwrap();
    let at = pqz::land_hidden(&p.w, &mut p.s.lock().unwrap(), args);
    pqz::later(&p.w);

    let scan = with(&p.req(), &[("signer", key(&p.w))]);
    let two = json!({"req": scan, "deposit_no": at, "valid_until_block": FAR});
    only(&asked(&p.w, "scan", &json!({"req": scan}), ""));
    let o = asked(&p.w, "deposit-complete", &two, "y\ny\n");
    no(&o, "SubmitPathNone", "step 2");
    assert!(err(&o).contains("`--own-account <"), "{}", err(&o));
    on(&mut p, &path);
    let two = with(&two, &[("own_account", json!(own))]);
    let run = |a: &str| {
        let open = [call("scan", &json!({"req": scan}))];
        let then = quoted(call("deposit-complete", &two), &path, submit("submit"));
        typed(&p.w, &[&open[..], &then].concat(), a)
    };
    for a in ["n\n", "y\nn\n"] {
        no(&run(a), "NotConfirmed", "step 2");
        assert_eq!(p.sent(), 0);
    }
    let o = run("y\ny\n");
    op_of(&o);
    assert_eq!(linked(&o), std::slice::from_ref(&own));
    assert_eq!(row(&review(&o), "own-account").to_lowercase(), own);
    assert_eq!((p.sent(), p.posts()), (1, vec![1]));
}

/// An exit a gateway was given goes from the user's own account on its link alone: `op resend` sends nothing, `op resend-linked` prints
/// the account, asks, and sends at a yes.
#[test]
fn a_pqz_exit_given_to_a_gateway_is_resent_by_the_account_printed() {
    let (p, path, own) = own("pqz-own-resend", &[json!({"fee": "2"})]);
    lists(&p, "mtxPoolRagequit");
    let op = op_of(&asked(&p.w, "ragequit", &exit(&p, true), "y\n"));
    assert_eq!((p.sent(), p.posts()), (0, vec![1]));
    // a quote says its path alone: one of a deposit
    let again = |how: &str, a: &str| {
        let then = json!(["op", how, "--op", op, "--quote", "q"]);
        p.session(&quoted(call("deposit-public", &public(&p)), &path, then), a)
    };
    no(&again("resend", "y\ny\n"), "ConfirmationMissing", "resend");
    let o = again("resend-linked", "n\n");
    no(&o, "NotConfirmed", "the resend");
    let shown = lines(&o).into_iter().find(|l| l["resend"].is_string());
    let earlier = shown.unwrap()["earlier"].clone();
    assert!(
        earlier.as_str().unwrap().contains("a gateway among them"),
        "{earlier}"
    );
    let o = again("resend-linked", "y\nn\n");
    no(&o, "NotConfirmed", "the account");
    assert_eq!(linked(&o), std::slice::from_ref(&own));
    assert_eq!((p.sent(), p.posts()), (0, vec![1]));
    let o = again("resend-linked", "y\ny\n");
    assert_eq!((op_of(&o), linked(&o)), (op, vec![own]));
    assert_eq!((p.sent(), p.posts()), (1, vec![1]));
}

/// Every gateway refused its attempt, which may still land: the next one is `NoFreeRelayer`, the account named with this command's input and not taken, also where
/// `--path` is that account's. Chosen, the account is asked before the build; the attempt is one of the same withdraw, and the same
/// account sends it again with no second question of its link. Another account of the user's cannot: its bytes name the first.
#[test]
fn the_next_pqz_attempt_is_the_accounts_when_chosen() {
    let (mut p, path, own) = own("pqz-own-next", &[json!({"fee": "2"})]);
    p.g[0].lock().unwrap().gw = Gw::Refuse;
    let op = op_of(&p.withdraw(&p.ask("30", &p.by("2")), "y\n"));
    on(&mut p, &path);
    let o = p.session(&[next(&op)], "y\ny\n");
    no(&o, "NoFreeRelayer", "not chosen");
    assert!(
        err(&o).contains("The other way") && err(&o).contains("`--by`"),
        "{}",
        err(&o)
    );
    assert!(linked(&o).is_empty(), "chosen for the user");
    // `op revise` takes no sender for this pool: refused with the way on, no question asked that no answer could help
    let flags = json!({"op": op, "change": "4", "own_account": own});
    let mut revise = vec!["op".to_string(), "revise".into()];
    revise.extend(as_flags(&flags));
    let o = p.session(&[json!(revise)], "y\ny\n");
    no(&o, "Argument", "revise");
    let said = err(&o);
    assert!(
        said.contains("`confidential pqz-anon-withdraw-next --by`"),
        "{said}"
    );
    assert!(
        linked(&o).is_empty() && !said.contains("confirm?"),
        "asked: {said}"
    );
    let mine = call("withdraw-next", &json!({"op": op, "by": by_own(&own)}));
    let run = |a: &str| p.session(&quoted(mine.clone(), &path, submit("submit")), a);
    no(&run("n\n"), "NotConfirmed", "the account");
    let o = run("y\nn\n");
    no(&o, "NotConfirmed", "the attempt");
    assert_eq!(
        lines(&o).pop().unwrap()["withdraw"]["attempts"][0]["op"],
        json!(op)
    );
    assert_eq!((p.sent(), p.posts()), (0, vec![1]));
    let o = run("y\ny\n");
    let second = op_of(&o);
    assert_eq!(linked(&o), std::slice::from_ref(&own));
    let shown = review(&o);
    for n in ["own-account", "own-account.gateway", "live.0.first"] {
        row(&shown, n);
    }
    assert_eq!((p.sent(), p.posts()), (1, vec![1]));
    assert_eq!(p.state(&op)["attempts"].as_array().unwrap().len(), 2);
    let again = |by: &str, how: &str, more: &[&str], a: &str| {
        let then = [&["op", how, "--op", &second, "--quote", "q"], more].concat();
        let deposit = call("deposit-public", &public(&p));
        p.session(&quoted(deposit, by, json!(then)), a)
    };
    let o = again(&path, "resend", &[], "y\n");
    assert_eq!(op_of(&o), second);
    assert!(linked(&o).is_empty(), "asked twice");
    assert_eq!((p.sent(), p.posts()), (2, vec![1]));
    let other = path.replace("\"index\":0", "\"index\":1");
    for (how, more) in [
        ("resend", &[][..]),
        ("resend-imported", &["--contract", TOKEN]),
        ("resend-linked", &[]),
    ] {
        let o = again(&other, how, more, "y\ny\n");
        assert!(
            lines(&o).iter().all(|l| l["resend"].is_null()),
            "{how} asked"
        );
        no(&o, "Argument", how);
        assert!(
            err(&o).contains("pqz-anon-withdraw-next"),
            "{how}: {}",
            err(&o)
        );
    }
    assert_eq!((p.sent(), p.posts()), (2, vec![1]));
}

/// One command each, `--path` the account: quoted by the reference table's rows and sent once at a yes to both. The ASP's root names no
/// account in its request, so its link is asked after the review.
#[test]
fn each_pqz_entry_of_the_account_is_one_command() {
    let (mut p, path, own) = own("pqz-own-one", &[]);
    on(&mut p, &path);
    let n = fresh(&p);
    let spend = [
        ("note", n["id"].clone()),
        ("position", n["position"].clone()),
    ];
    let steps = [("payer", payer(&p)), ("own_steps", json!("Both"))];
    let account = [("own_account", json!(own))];
    for (i, (name, r)) in [
        ("withdraw", with(&p.ask("30", &by_own(&own)), &spend)),
        // the reference table has no row of a public one here
        ("ragequit", with(&exit(&p, true), &account)),
        ("deposit-hidden", with(&hidden(&p), &steps)),
        ("deposit-public", public(&p)),
    ]
    .iter()
    .enumerate()
    {
        no(&asked(&p.w, name, r, "y\nn\n"), "NotConfirmed", name);
        assert_eq!(p.sent(), i, "{name}: sent at a no");
        let o = asked(&p.w, name, r, "y\ny\n");
        op_of(&o);
        assert_eq!(linked(&o), std::slice::from_ref(&own), "{name}");
        assert_eq!(p.sent(), i + 1, "{name}");
    }
}

/// The ASP's root from the account of `--path`, on its link after the review; with no gateway that lists it and no such path, none.
#[test]
fn a_pqz_asp_root_is_sent_by_the_account_printed() {
    let (p, path, own) = own("pqz-own-asp", &[]);
    {
        let mut s = p.s.lock().unwrap();
        (s.association, s.asp_ua) = (2, ua(MLDSA65));
        // the one the reference table measured the entry at
        s.step = 0;
    }
    let root = hex(&[0, 0, 0, 0, 0, 0, 0, 7].repeat(8));
    let r = json!({"key": key(&p.w), "chain": "local", "token": TOKEN, "root": root, "valid_until_block": FAR});
    let post = |path: &str, a: &str| run_on(&p.w, path, "pqz-anon-post-asp-root", &r, a);
    no(&post("Gateway", "y\ny\n"), "SubmitPathNone", "not chosen");
    let o = post(&path, "y\nn\n");
    no(&o, "NotConfirmed", "the account");
    assert_eq!((p.sent(), linked(&o)), (0, vec![own]));
    op_of(&post(&path, "y\ny\n"));
    assert_eq!(p.sent(), 1);
}

/// What a spend owes from the account: bound to it, or to nobody, whose transaction asks the account of `--path` before the build and again
/// at its submit. The second is sent again by another account of the user's on that one's own link alone.
#[test]
fn what_a_pqz_spend_owes_goes_from_the_account_printed() {
    let fees = json!({"fee": "2", "feeA": "2", "feeB": "3"});
    let (mut p, path, own) = own("pqz-own-owed", std::slice::from_ref(&fees));
    let to = pqz::payout_request(&p.s.lock().unwrap(), P256, 3).to_string();
    let mut r = p.ask("30", &json!({"Relayer": {"relayer": p.relayers(true)[0]}}));
    r["payout"] = json!({"Hidden": {"request": to}});
    op_of(&p.withdraw(&r, "y\n"));
    let got = p.lands(0);
    let notes = got["notes"].as_array().unwrap();
    let nf = notes.iter().find_map(|n| n["spends"].get(0)).unwrap()["nullifier"].clone();
    on(&mut p, &path);
    // the fee is the first spend's: whom it pays is confirmed with it
    let owed = |by: &str, more: Value| {
        let mut b = json!({"linked": false, "fee_recipient": word(TREASURY)});
        b.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let r = json!({"req": p.req(), "nullifier": nf, "by": {by: b}, "valid_blocks": 300});
        call("withdraw-owed", &r)
    };
    let mine = owed("Own", json!({"account": own}));
    let run =
        |line: &Value, how: &str, a: &str| p.session(&quoted(line.clone(), &path, submit(how)), a);
    for a in ["n\n", "y\nn\n"] {
        no(&run(&mine, "submit", a), "NotConfirmed", "bound");
    }
    assert_eq!(p.sent(), 0);
    let o = run(&mine, "submit", "y\ny\n");
    op_of(&o);
    assert_eq!((linked(&o), p.sent()), (vec![own.clone()], 1));
    let anyone = owed("Anyone", json!({}));
    no(
        &run(&anyone, "submit", "y\ny\n"),
        "ConfirmationMissing",
        "unbound",
    );
    no(
        &run(&anyone, "submit-linked", "y\ny\nn\n"),
        "NotConfirmed",
        "unbound",
    );
    assert_eq!(p.sent(), 1);
    let o = run(&anyone, "submit-linked", "y\ny\ny\n");
    let op = op_of(&o);
    assert_eq!((linked(&o), p.sent()), (vec![own.clone(), own], 2));
    let second = path.replace("\"index\":0", "\"index\":1");
    let again = |how: &str, a: &str| {
        let then = json!(["op", how, "--op", op, "--quote", "q"]);
        p.session(
            &quoted(call("deposit-public", &public(&p)), &second, then),
            a,
        )
    };
    no(
        &again("resend", "y\ny\n"),
        "ConfirmationMissing",
        "another account",
    );
    assert_eq!(p.sent(), 2);
    let o = again("resend-linked", "y\ny\n");
    op_of(&o);
    assert_eq!(linked(&o), [format!("0x{}", &hex(&native(1))[26..])]);
    assert_eq!((p.sent(), p.posts()), (3, vec![1]));
}
