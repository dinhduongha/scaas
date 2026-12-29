// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Before the confirmation (BCF-0001, BCF-0003, BCF-0005; PQZ pool L6 Task 12): of every PQZ pool class whose `prepare` decrypts, a
//! preview the SDK refuses and one the holder refuses ask the nodes and the gateway the same, and leave nothing in the user profile nor
//! in its export. An outcome more is a line of [`classes`], over the one recorder. UNAUDITED.
use super::exit_tests::FAR;
use super::pqz_deposit_tests::key;
use super::pqz_read_tests::{cmd, line, scan_req};
use super::pqz_withdraw_tests::Ops;
use super::pqz_world as pqz;
use super::read_tests::{back, export, keep, only, requests, stored};
use super::registry_world::*;
use super::withdraw_tests::op_of;
use super::zether_world::hex;
use super::*;
use serde_json::json;

/// What the node and the gateway were asked since the last look: destination, method and parameters, in one order.
fn asked(p: &Ops) -> Vec<String> {
    let mut all = requests(&p.w);
    let mut g = p.g[0].lock().unwrap();
    let reads = std::mem::take(&mut g.gateway_gets);
    all.extend((0..reads).map(|_| "gateway: GET its announcement".to_owned()));
    all.extend(g.intent_gets.drain(..).map(|x| format!("gateway: GET {x}")));
    let posts = std::mem::take(&mut g.gw_paths);
    let bodies = g.bodies.drain(..);
    all.extend(
        posts
            .iter()
            .zip(bodies)
            .map(|(to, b)| format!("gateway: POST {to} {b}")),
    );
    all.sort();
    all
}

/// One command of the holder's: its request, and that request with one figure the SDK refuses, by its name.
struct Class {
    call: &'static str,
    good: Value,
    refused: Vec<(&'static str, Value)>,
}

/// The holder is asked over what was prepared; the exit's proof is asked for before it is made.
fn asks(c: &Class) -> bool {
    c.call != "ragequit-prove"
}

fn once(p: &Ops, c: &Class, r: &Value, answer: &str) -> Output {
    super::pqz_deposit_tests::asked(&p.w, c.call, r, answer)
}

/// A pool each class can be asked in: a note of the wallet's own, one of another depositor's, a spend that owes its step B, a balance.
fn classes(tag: &str) -> (Ops, Vec<Class>) {
    let fees = json!({"fee": "2", "feeA": "2", "feeB": "3"});
    // every class at a variant the reference table prices: an audited token without the link, no `CREATOR`
    let mut p = Ops::on(tag, std::slice::from_ref(&fees), |w, s| {
        s.creator = false;
        pqz::precompile(w);
        pqz::audited(w, s, ua(ED25519));
        s.link = false;
        pqz::holds(w, s, P256, 1000);
    });
    p.w.chain.lock().unwrap().block_gas_limit = 1 << 27;
    p.g[0].lock().unwrap().gw_info["chains"][0]["pool_tokens"][0]["fee0_entries"] = json!([
        "mtxPoolRagequit",
        "mtxPoolDepositHidden",
        "mtxPoolDepositComplete"
    ]);
    let (given, own, to) = {
        let mut s = p.s.lock().unwrap();
        pqz::holds(&p.w, &mut s, MLDSA65, 5000);
        let request = pqz::request(&s, P256, 3);
        let given = pqz::deposited(&mut s, 100, Some(&request)).0;
        let own = pqz::deposited(&mut s, 100, None).0;
        (given, own, pqz::payout_request(&s, P256, 4).to_string())
    };
    pqz::later(&p.w);
    let with = |r: &Value, k: &str, v: Value| {
        let mut r = r.clone();
        r[k] = v;
        r
    };
    let absent = || json!({"Leaf": {"index": 77}});
    let owing = p.relayers(true)[0].clone();
    let hides = |mut r: Value| {
        r["payout"] = json!({"Hidden": {"request": to}});
        r
    };
    let by = json!({"Relayer": {"relayer": owing}});
    // the spend is on the chain alone, as another device of the holder's left it: what is asked of an operation of this user profile
    // follows from the request, no outcome of a preview
    keep(&p.w, "whole");
    op_of(&p.withdraw(&hides(p.ask("30", &by)), "y\n"));
    back(&mut p.w, "whole");
    let scan = p.lands(0);
    let nf = scan["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|n| n["spends"].get(0));
    let nf = nf.unwrap_or_else(|| panic!("no spend: {scan}"))["nullifier"].clone();
    let n = line(&scan, own);
    let of = |mut r: Value| {
        (r["note"], r["position"]) = (n["id"].clone(), n["position"].clone());
        r
    };
    let (public, hidden) = (of(p.ask("30", &p.by("2"))), hides(of(p.ask("30", &by))));
    // what the note does not cover, and a note there is not
    let of_note = |r: &Value| {
        vec![
            ("Argument", with(r, "amount", json!("999"))),
            ("Argument", with(r, "note", absent())),
        ]
    };
    let owed = json!({"req": p.req(), "nullifier": nf, "by": "Relayer", "valid_blocks": 300});
    let other = hex(&[0x2a; 64]);
    let exit = json!({"scan": p.req(), "key": key(&p.w), "note": n["id"], "value": "100", "hidden": false,
        "valid_blocks": 100});
    let theirs: Value = serde_json::from_str(&scan_req(&p.w, P256)).unwrap();
    let mine = only(&cmd(&p.w, "scan", &["--req", &theirs.to_string()]));
    let terms = |v: &str| json!({"depositor": hex(&ua(MLDSA65)), "value": v});
    let prove = json!({"scan": theirs, "note": line(&mine, given)["id"], "confirmed": terms("100"), "valid_blocks": 100});
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let envelope = json!({"valid_until": now.as_secs() + 900, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null});
    let into = json!({"seed": p.w.seed, "key": key(&p.w), "key_version": 0, "chain": "local", "token": TOKEN, "amount": "1000",
        "valid_until_block": FAR, "envelope": envelope});
    let all = [
        ("withdraw", public.clone(), of_note(&public)),
        ("withdraw", hidden.clone(), of_note(&hidden)),
        (
            "withdraw-owed",
            owed.clone(),
            vec![("Argument", with(&owed, "nullifier", json!(other)))],
        ),
        (
            "ragequit",
            exit.clone(),
            vec![
                ("Argument", with(&exit, "note", absent())),
                ("Argument", with(&exit, "value", json!("999"))),
            ],
        ),
        (
            "ragequit",
            with(&exit, "hidden", json!(true)),
            [("note", absent()), ("value", json!("999"))]
                .map(|(k, v)| ("Argument", with(&with(&exit, "hidden", json!(true)), k, v)))
                .into(),
        ),
        (
            "ragequit-prove",
            prove.clone(),
            vec![("Argument", with(&prove, "confirmed", terms("999")))],
        ),
        (
            "deposit-hidden",
            into.clone(),
            vec![("Argument", with(&into, "amount", json!("50000")))],
        ),
    ];
    let all = all.map(|(call, good, refused)| Class {
        call,
        good,
        refused,
    });
    (p, all.into())
}

/// BCF-0003 at the CLI: each class asks the same whether the SDK refuses its preview or the holder does, on the user profile as it stood
/// before either; a confirmed one asks more (the control). A refused one is told by its code on this device alone.
#[test]
fn every_outcome_of_a_pqz_preview_asks_the_same() {
    let (mut p, all) = classes("pqz-pv-trace");
    let was = p.w.base[2].clone();
    for (n, c) in all.iter().enumerate() {
        // the outcome that is no refusal: the holder's no, or the answer of a call that asks nothing after it prepared
        let mut runs = vec![match asks(c) {
            true => ("n\n", "NotConfirmed", &c.good),
            false => ("y\n", "Ok", &c.good),
        }];
        runs.extend(c.refused.iter().map(|(name, r)| ("y\n", *name, r)));
        if asks(c) {
            runs.push(("y\n", "Ok", &c.good));
        }
        let mut traces = vec![];
        p.w.base[2] = was.clone();
        (0..runs.len()).for_each(|i| keep(&p.w, &format!("{n}-{i}")));
        for (i, (answer, want, r)) in runs.iter().enumerate() {
            back(&mut p.w, &format!("{n}-{i}"));
            asked(&p);
            let o = once(&p, c, r, answer);
            assert_eq!(code(&o), *want, "{} {i}: {}", c.call, err(&o));
            if c.refused.iter().any(|(name, _)| name == want) {
                assert_eq!(o.status.code(), Some(1));
                assert!(
                    !out(&o).contains("\"review\""),
                    "{} {i}: {}",
                    c.call,
                    out(&o)
                );
            }
            traces.push(asked(&p));
        }
        let sent = asks(c).then(|| traces.pop().unwrap());
        assert!(traces[0].len() > 1, "{}: nothing asked", c.call);
        for (i, t) in traces.iter().enumerate() {
            let more: Vec<_> = t.iter().filter(|x| !traces[0].contains(x)).collect();
            let less: Vec<_> = traces[0].iter().filter(|x| !t.contains(x)).collect();
            let same = *t == traces[0];
            assert!(
                same,
                "{} {i}: the outcome shows in the requests: {more:?} {less:?}",
                c.call
            );
        }
        if let Some(sent) = sent {
            let posted = |t: &[String]| t.iter().any(|x| x.starts_with("gateway: POST"));
            assert!(
                posted(&sent) && !posted(&traces[0]),
                "{}: the control",
                c.call
            );
        }
    }
}

/// BCF-0005 at the CLI: after a preview answered `n` the user profile holds what it held after one the SDK refused, and so does its
/// export; a submitted one is in both (the control).
#[test]
fn cancelled_pqz_pool_preview_leaves_nothing_cli() {
    let (mut p, all) = classes("pqz-pv-left");
    let was = p.w.base[2].clone();
    for (i, c) in all.iter().enumerate().filter(|(_, c)| asks(c)) {
        // a user profile of its own: the operations another class sent are followed beside it
        p.w.base[2] = was.clone();
        keep(&p.w, &format!("of-{i}"));
        back(&mut p.w, &format!("of-{i}"));
        let root = std::path::PathBuf::from(&p.w.base[2]);
        let (name, bad) = &c.refused[0];
        let runs = [
            ("y\n", *name, bad),
            ("n\n", "NotConfirmed", &c.good),
            ("y\n", "Ok", &c.good),
        ];
        let held = runs.map(|(answer, want, r)| {
            let o = once(&p, c, r, answer);
            assert_eq!(code(&o), want, "{}: {}", c.call, err(&o));
            (stored(&root), export(&p.w, &format!("{i}-{want}")))
        });
        assert_eq!(held[1], held[0], "{}", c.call);
        assert_ne!(held[2].0, held[0].0, "{}: the control", c.call);
        assert_ne!(held[2].1, held[0].1, "{}: the control", c.call);
    }
}
