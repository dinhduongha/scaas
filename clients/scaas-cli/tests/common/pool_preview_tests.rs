// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Before the confirmation (BCF-0001, BCF-0003, BCF-0005; the Zether L6 plan's Task 12): of every pool class whose `prepare` decrypts,
//! a preview the SDK refuses and one the holder refuses ask the nodes and the gateways the same, and leave nothing in the user profile nor
//! in its export. An outcome more is a line of [`classes`], over the one recorder. UNAUDITED.
use super::super::super::exit_tests::FAR;
use super::super::super::zether_world::be;
use super::op::ask;
use super::*;

/// What the node and the gateway were asked since the last look: destination, method and parameters, in one order.
fn asked(p: &Pool) -> Vec<String> {
    let mut all = requests(&p.w);
    let mut g = p.g[0].lock().unwrap();
    let reads = std::mem::take(&mut g.gateway_gets);
    all.extend((0..reads).map(|_| "gateway: GET its announcement".to_owned()));
    all.extend(g.intent_gets.drain(..).map(|x| format!("gateway: GET {x}")));
    let posts = std::mem::take(&mut g.gw_paths);
    all.extend(
        posts
            .iter()
            .zip(g.bodies.drain(..))
            .map(|(to, b)| format!("gateway: POST {to} {b}")),
    );
    all
}

/// One command of the holder's: its request, and that request with one figure the SDK refuses, by its name.
struct Class {
    call: &'static str,
    good: Value,
    refused: Vec<(&'static str, Value)>,
}

/// A pool each class can be asked in: a note of 1,000 of the wallet's own, one of another depositor's, a balance of 1,000.
fn classes(tag: &str) -> (Pool, Vec<Class>) {
    let (p, d) = world(tag, &[5]);
    holds(&p.w.chain, &p.token, 1_000);
    p.g[0].lock().unwrap().gw_info["chains"][0]["pool_tokens"][0]["fee_min"]["deposit_hidden"] =
        json!("5");
    let other = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    put(
        &p.w.chain,
        World::REGISTRY,
        &map_slot(&other, &be(0)),
        &be(P256.into()),
    );
    let mine = handle(WORDS, ua(P256), &p.token);
    let request = mine
        .issue_request(1, 1, &mine.kem_pk_hash(1).unwrap())
        .unwrap();
    let theirs = (&handle(WORDS, other, &p.token), &other);
    let given = deposited(&p.w, &p.token, theirs, V, Some(&request), false);
    let with = |r: &Value, k: &str, v: Value| {
        let mut r = r.clone();
        r[k] = v;
        r
    };
    let absent = || json!({"Root": {"root": 77}});
    // what the note does not cover, and a note there is not
    let of_note = |r: &Value| {
        vec![
            ("Argument", with(r, "amount", json!("999"))),
            ("Argument", with(r, "note", absent())),
        ]
    };
    let (public, hidden) = (
        ask(&p, false, &d, 0x77, ("30", "5")),
        ask(&p, true, &d, 0, ("30", "5")),
    );
    let key = json!({"Ua": {"seed": p.w.seed, "kind": P256, "account": 0, "index": 0}});
    let exit = json!({"scan": public["scan"], "key": key, "note": {"Root": {"root": d.at}}, "value": "1000", "valid_until_block": FAR});
    let terms = |v: &str| json!({"depositor": hex(&other), "value": v});
    let prove = json!({"scan": public["scan"], "note": {"Root": {"root": given.at}}, "confirmed": terms("1000"), "valid_until_block": FAR});
    let into = json!({"seed": p.w.seed, "account": 0, "chain": "local", "token": p.token, "amount": "100", "valid_until_block": FAR,
        "relayer": {"gateway": 0, "relayer": payee(0), "fee": "5"}, "table_bits": 18, "bound_bits": 20});
    let pays = pay(&p, &d, "p-1");
    let mut above = pays.clone();
    above["pay"]["Amounts"]["net"] = json!("5000");
    above["pay"]["Amounts"]["tax"] = json!("500");
    let word = reviewed(&p, &pays)["confirm"].clone();
    let build = |r: &Value| json!({"req": r, "confirm": word});
    let class = |call, good: Value, refused| Class {
        call,
        good,
        refused,
    };
    let all = vec![
        class("withdraw", public.clone(), of_note(&public)),
        class("withdraw-hidden", hidden.clone(), of_note(&hidden)),
        class(
            "ragequit",
            exit.clone(),
            vec![
                ("Argument", with(&exit, "note", absent())),
                ("Argument", with(&exit, "value", json!("999"))),
            ],
        ),
        class(
            "ragequit-prove",
            prove.clone(),
            vec![("Argument", with(&prove, "confirmed", terms("999")))],
        ),
        class(
            "deposit-hidden",
            into.clone(),
            vec![("Argument", with(&into, "amount", json!("5000")))],
        ),
        class(
            "tax-review",
            json!({"req": pays}),
            vec![("BALANCE_BELOW_TOTAL", json!({"req": above}))],
        ),
        class(
            "tax-pay",
            build(&pays),
            vec![("BALANCE_BELOW_TOTAL", build(&above))],
        ),
    ];
    (p, all)
}

/// Whether the holder is asked over what was prepared; the exit's proof is asked for before it is made, a review asks nothing.
fn asks(c: &Class) -> bool {
    !["ragequit-prove", "tax-review"].contains(&c.call)
}

/// BCF-0003 at the CLI: each class asks the same whether the SDK refuses its preview or the holder does, on the user profile as it stood
/// before either; a confirmed one asks more (the control). A refused one is told by its code on this device alone.
#[test]
fn every_outcome_of_a_preview_asks_the_same() {
    let (mut p, all) = classes("pv-trace");
    let was = p.w.base[2].clone();
    for c in &all {
        // the outcome that is no refusal: the holder's no, or the answer of a call that asks nothing after it prepared
        let mut runs = vec![if asks(c) {
            ("n\n", "NotConfirmed", &c.good)
        } else {
            ("y\n", "Ok", &c.good)
        }];
        runs.extend(c.refused.iter().map(|(name, r)| ("y\n", *name, r)));
        if asks(c) {
            runs.push(("y\n", "Ok", &c.good));
        }
        let mut traces = vec![];
        p.w.base[2] = was.clone();
        for i in 0..runs.len() {
            keep(&p.w, &format!("{}-{i}", c.call));
        }
        for (i, (answer, want, r)) in runs.iter().enumerate() {
            back(&mut p.w, &format!("{}-{i}", c.call));
            asked(&p);
            let o = once(&p.w, c.call, r, answer);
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
            assert!(
                *t == traces[0],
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

/// The files of the directory `d`: their paths and lengths.
fn stored(d: &std::path::Path) -> Vec<(String, u64)> {
    let mut all = vec![];
    for e in std::fs::read_dir(d).unwrap() {
        let e = e.unwrap();
        match e.metadata().unwrap() {
            m if m.is_dir() => all.extend(stored(&e.path())),
            m => all.push((e.path().to_string_lossy().into_owned(), m.len())),
        }
    }
    all.sort();
    all
}

/// The length of the user profile's export, and what its preview lists.
fn export(p: &Pool, name: &str) -> (u64, String) {
    let file = p.w.dir.join(format!("{name}.scaasx"));
    let (x, dd) = (file.to_str().unwrap(), p.w.base[2].as_str());
    let make = [
        "--data-dir",
        dd,
        "--profile-passphrase-fd",
        "3",
        "profile",
        "export",
        "--path",
        x,
        "--confirm-name-fd",
        "4",
        "--export-passphrase-fd",
        "5",
    ];
    let o = run_fds(&make, "", &[], &[PPASS, "default", XPASS]);
    assert!(o.status.success(), "{}", err(&o));
    let list = [
        "--json",
        "--data-dir",
        dd,
        "profile",
        "import-preview",
        "--path",
        x,
        "--export-passphrase-fd",
        "3",
    ];
    let o = run_fds(&list, "", &[], &[XPASS]);
    assert!(o.status.success(), "{}", err(&o));
    (std::fs::metadata(&file).unwrap().len(), out(&o))
}

/// BCF-0005 at the CLI: after a preview answered `n` the user profile holds what it held after one the SDK refused, and so does its export; a
/// submitted one is in both (the control).
#[test]
fn cancelled_pool_preview_leaves_nothing_cli() {
    let (p, all) = classes("pv-left");
    let root = std::path::PathBuf::from(&p.w.base[2]);
    for c in all.iter().filter(|c| asks(c)) {
        let (name, bad) = &c.refused[0];
        let runs = [
            ("y\n", *name, bad),
            ("n\n", "NotConfirmed", &c.good),
            ("y\n", "Ok", &c.good),
        ];
        let held = runs.map(|(answer, want, r)| {
            let o = once(&p.w, c.call, r, answer);
            assert_eq!(code(&o), want, "{}: {}", c.call, err(&o));
            (stored(&root), export(&p, &format!("{}-{want}", c.call)))
        });
        assert_eq!(held[1], held[0], "{}", c.call);
        assert_ne!(held[2].0, held[0].0, "{}: the control", c.call);
        assert_ne!(held[2].1, held[0].1, "{}: the control", c.call);
    }
}
