// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraws through the binary (ZAP-0059, ZAP-0077; Zether pool L6 Task 7): each attempt is shown and asked, a self-relay by its
//! link too, a later attempt with the earlier ones beside it; a revision is the user's own figures. UNAUDITED.
use super::deposit_tests::{by_request, prepared, request, row, terms};
use super::exit_tests::{cmd, once, transcript};
use super::fake_chain::{fake, serve, uid, Fake, Gw, CHAIN_ID};
use super::pool_world::*;
use super::read_tests::*;
use super::registration_tests::typed;
use super::registry_world::*;
use super::zether_world::{hex, unhex};
use super::*;
use scaas_ua::facade::zether::USE_CONF;
use serde_json::json;
use std::sync::{Arc, OnceLock};

/// A pool of the history `name` and the gateways of it, the one of index `i` paid at [`payee`]`(i)`.
pub struct Pool {
    pub w: World,
    pub token: String,
    pub g: Vec<Fake>,
}

pub fn payee(i: usize) -> String {
    format!(
        "0x{}{}",
        "00".repeat(12),
        format!("{:02x}", 0x11 * (i + 1)).repeat(20)
    )
}

impl Pool {
    /// Gateways at `fees`, none of which gets an attempt landed; a registered recipient of the change.
    pub fn new(tag: &str, name: &str, fees: &[u64]) -> Pool {
        static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
        let rt = RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap());
        let g: Vec<Fake> = fees.iter().map(|_| fake()).collect();
        let urls: Vec<Value> = g
            .iter()
            .map(|g| json!({"url": rt.block_on(serve(g.clone()))}))
            .collect();
        let (url, sha) = transcript();
        let mut w = World::with(tag, |p| {
            p["gateways"] = json!(urls);
            p["gas_opt_in"] = json!(["reference"]);
            p["zether_pool"] = json!({"transcript": [{"url": url}], "transcript_sha256": sha, "valid_blocks": [64, 128]});
        });
        let r = registry(&w);
        receiver(&w, &r, &[1], None);
        let token = pool(&w, name, "final");
        w.base.extend(["--path", "Gateway"].map(String::from));
        let p = Pool { w, token, g };
        for (i, f) in fees.iter().enumerate() {
            p.takes(i, *f);
        }
        p
    }

    pub fn takes(&self, i: usize, fee: u64) {
        let fee = fee.to_string();
        let pool = json!({"token": self.token, "design": "zether", "relayer": payee(i),
            "fee_min": {"withdraw": fee, "withdraw_hidden": fee}, "fee0_entries": ["mtxPoolDepositPublic", "mtxPoolRagequit"]});
        let mut g = self.g[i].lock().unwrap();
        g.gw = Gw::Refuse;
        g.gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": format!("evm:{CHAIN_ID}"), "chain_uid": uid(),
            "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }

    /// A note of `v` of the wallet's own.
    pub fn note(&self, v: u64) -> Deposit {
        let me = ua(P256);
        deposited(
            &self.w,
            &self.token,
            (&handle(WORDS, me, &self.token), &me),
            v,
            None,
            false,
        )
    }

    /// `amount` of the note `d`, by the first gateway at `fee`.
    pub fn ask(&self, hidden: bool, at: u64, amount: &str, fee: &str) -> Value {
        let scan: Value = serde_json::from_str(&scan_req(&self.w, &self.token)).unwrap();
        let mut r = json!({"scan": scan, "note": {"Root": {"root": at}}, "position": at, "recipient": hex(&[0x77; 32]), "amount": amount,
            "relayers": [{"gateway": 0, "relayer": payee(0), "fee": fee}], "valid_blocks": 128});
        if hidden {
            let k = wallet().zether_key(60, 0, USE_CONF).unwrap();
            (r["recipient"], r["y_rcpt"]) = (json!(hex(&k.ua())), json!(hex(&k.y())));
        } else {
            r["leg"] = json!("Public");
        }
        r
    }

    /// The same, `change` of it paid to another owner.
    fn paying(&self, hidden: bool, d: &Deposit, amount: &str, fee: &str, change: &str) -> Value {
        let to = by_request(&request(&self.w, &self.token, 3));
        let mut r = self.ask(hidden, d.at, amount, fee);
        r["confirmed"] = only(&terms(&self.w, &self.token, &to));
        (r["payee"], r["change"]) = (to, json!(change));
        r
    }

    /// `lines` in a session that opened the pool, with the reference string.
    pub fn session(&self, lines: &[Value], answers: &str) -> Output {
        let open = [
            json!([
                "confidential",
                "zether-anon-scan",
                "--req",
                scan_req(&self.w, &self.token)
            ]),
            json!([
                "confidential",
                "zether-anon-load-reference",
                "--chain",
                "local"
            ]),
        ];
        typed(&self.w, &[&open[..], lines].concat(), answers)
    }

    /// The attempt `line` prepares, quoted by its gateway and submitted.
    pub fn attempt(&self, line: Value, answers: &str) -> Output {
        self.session(
            &prepared(line, &[quote("Gateway"), submit("submit")]),
            answers,
        )
    }

    pub fn state(&self, op: &str) -> Value {
        let o = self.session(
            &[json!([
                "confidential",
                "zether-anon-withdraw-state",
                "--op",
                op
            ])],
            "",
        );
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        lines(&o).pop().unwrap()
    }

    pub fn posts(&self) -> Vec<usize> {
        self.g
            .iter()
            .map(|g| g.lock().unwrap().bodies.len())
            .collect()
    }

    pub fn sent(&self) -> usize {
        self.w.chain.lock().unwrap().sent.len()
    }
}

pub fn quote(path: &str) -> Value {
    json!([
        "--as",
        "q",
        "op",
        "quote",
        "--prepared",
        "p",
        "--path",
        path
    ])
}

pub fn submit(call: &str) -> Value {
    json!(["op", call, "--prepared", "p", "--quote", "q"])
}

pub fn next(op: &str) -> Value {
    json!(["confidential", "zether-anon-withdraw-next", "--op", op])
}

fn revise(op: &str, with: [&str; 2]) -> Value {
    json!(["op", "revise", "--op", op, with[0], with[1]])
}

fn name(hidden: bool) -> &'static str {
    ["withdraw", "withdraw-hidden"][usize::from(hidden)]
}

pub fn op_of(o: &Output) -> String {
    assert_eq!(code(o), "Ok", "{}", err(o));
    lines(o).pop().unwrap()["op"].as_str().unwrap().to_owned()
}

/// The review last shown for a confirm.
pub fn review(o: &Output) -> Value {
    let all = lines(o);
    let of = all
        .iter()
        .rev()
        .find(|l| l["review"].is_array() && l["quote"].is_object());
    of.unwrap_or_else(|| panic!("nothing asked: {} {}", out(o), err(o)))["review"].clone()
}

/// Both withdraws: the gateways with their fee, the review the SDK's, nothing posted at a no, one post at a yes. The next gateway's
/// attempt shows its own fee and asks again: a no posts nothing, names that attempt alone and prints the earlier one as it stands; a yes
/// adds it to the operation. `--yes` answers it, as every confirm but a seed's.
#[test]
fn each_attempt_of_a_withdraw_is_asked() {
    for hidden in [false, true] {
        let mut p = Pool::new("wd-asked", "lineage_bundle", &[2, 5, 6]);
        let d = p.note(100);
        let h = hidden.to_string();
        let args = [
            "confidential",
            "zether-anon-withdraw-relayers",
            "--chain",
            "local",
            "--token",
            &p.token,
            "--hidden",
            &h,
        ];
        let all = only(&p.w.run(&args, ""));
        let fees: Vec<&Value> = all.as_array().unwrap().iter().map(|r| &r["fee"]).collect();
        assert_eq!(fees, ["2", "5", "6"]);
        let r = p.ask(hidden, d.at, "30", "2");
        let o = once(&p.w, name(hidden), &r, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert_eq!(
            (row(&review(&o), "fee"), row(&review(&o), "request.amount")),
            ("2".into(), "30".into())
        );
        assert_eq!(p.posts(), [0, 0, 0], "posted without a yes");
        let op = op_of(&once(&p.w, name(hidden), &r, "y\n"));
        assert_eq!(p.posts(), [1, 0, 0]);
        let o = p.attempt(next(&op), "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert_eq!(row(&review(&o), "fee"), "5", "the new fee");
        let e = err(&o);
        assert!(
            e.contains("this next attempt") && !e.contains("nothing was signed or sent"),
            "{e}"
        );
        let earlier = lines(&o).pop().unwrap()["withdraw"].clone();
        assert_eq!(
            (&earlier["attempts"][0]["op"], &earlier["dead"]),
            (&json!(op), &json!(false))
        );
        assert_eq!(p.posts(), [1, 0, 0], "posted without a yes");
        op_of(&p.attempt(next(&op), "y\n"));
        assert_eq!(p.posts(), [1, 1, 0]);
        let st = p.state(&op);
        assert_eq!(
            st["attempts"].as_array().unwrap().len(),
            2,
            "one operation: {st}"
        );
        p.w.base.insert(0, "--yes".into());
        op_of(&p.attempt(next(&op), ""));
        assert_eq!(p.posts(), [1, 1, 1]);
        let o = p.attempt(next(&op), "");
        assert_eq!(code(&o), "NoFreeRelayer", "{}", err(&o));
    }
}

/// A withdraw the user's own account sends (ZAP-0059): the account is shown beside it and asked by itself after the review, a no there
/// sends nothing, a yes sends it from that account and to no gateway. `op submit` of one is refused by name; `op submit-linked` and `op
/// resend-linked` ask the same.
#[test]
fn a_self_relay_is_asked_by_its_link() {
    let mut p = Pool::new("wd-self", "lineage_bundle", &[2]);
    let d = p.note(100);
    let r = p.ask(false, d.at, "30", "2");
    let by = |p: &Pool| {
        json!({"SelfRelay": {"payer": {"Native": {"seed": p.w.seed, "network": "evm", "index": 0}}}}).to_string()
    };
    let own = by(&p);
    let payer = format!("0x{}", &hex(&native(0))[26..]);
    let linked = |o: &Output| {
        let l = lines(o).into_iter().rev().find(|l| l["link"].is_string());
        l.unwrap_or_else(|| panic!("no link shown: {}", out(o)))["payer"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
    };
    let line = || cmd("withdraw", &r);
    let o = p.session(&prepared(line(), &[quote(&own), submit("submit")]), "y\n");
    assert_eq!(code(&o), "ConfirmationMissing", "{}", err(&o));
    let o = p.session(
        &prepared(line(), &[quote("Gateway"), submit("submit-linked")]),
        "y\n",
    );
    assert_eq!(code(&o), "Argument", "a gateway sends it: {}", err(&o));
    let o = p.session(
        &prepared(line(), &[quote(&own), submit("submit-linked")]),
        "y\nn\n",
    );
    assert_eq!(
        (code(&o), linked(&o)),
        ("NotConfirmed".into(), payer.clone()),
        "{}",
        err(&o)
    );
    *p.w.base.last_mut().unwrap() = own.clone();
    let o = once(&p.w, "withdraw", &r, "y\nn\n");
    assert_eq!(
        (code(&o), linked(&o)),
        ("NotConfirmed".into(), payer.clone()),
        "{}",
        err(&o)
    );
    assert_eq!(
        (p.sent(), p.posts()),
        (0, vec![0]),
        "sent without the link confirmed"
    );
    let o = once(&p.w, "withdraw", &r, "y\ny\n");
    op_of(&o);
    assert_eq!(
        (linked(&o), p.sent(), p.posts()),
        (payer.clone(), 1, vec![0])
    );
    // one its gateway holds, sent by the account instead
    let p = Pool::new("wd-resend", "lineage_bundle", &[2]);
    let d = p.note(100);
    let r = p.ask(false, d.at, "30", "2");
    let own = by(&p);
    let op = op_of(&once(&p.w, "withdraw", &r, "y\n"));
    let resend = json!(["op", "resend-linked", "--op", op, "--quote", "q"]);
    let again = |a: &str| {
        p.session(
            &prepared(cmd("withdraw", &r), &[quote(&own), resend.clone()]),
            a,
        )
    };
    let o = again("y\nn\n");
    assert_eq!(
        (code(&o), linked(&o)),
        ("NotConfirmed".into(), payer),
        "{}",
        err(&o)
    );
    assert_eq!(p.sent(), 0);
    let o = again("y\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!((p.sent(), p.posts()), (1, vec![1]));
}

/// The chosen change (ZAP-0059): passed as the user named it, so a gateway whose fee does not leave it is `Argument` with nothing sent
/// or proposed. `op revise` takes the user's other change or payout for the same operation, shows both outputs, the fee and the earlier
/// attempt, and asks.
#[test]
fn a_chosen_change_is_the_users_to_revise() {
    for hidden in [false, true] {
        for (with, outputs) in [
            (["--change", "4"], ("91", "4")),
            (["--payout", "88"], ("88", "7")),
        ] {
            let p = Pool::new("wd-change", "creator_bundle", &[2, 5]);
            let d = p.note(100);
            let five = p.paying(hidden, &d, "91", "2", "4");
            assert_eq!(
                code(&once(&p.w, name(hidden), &five, "y\n")),
                "Argument",
                "91 + 2 leaves 7"
            );
            let op = op_of(&once(
                &p.w,
                name(hidden),
                &p.paying(hidden, &d, "91", "2", "7"),
                "y\n",
            ));
            assert_eq!(p.posts(), [1, 0]);
            let o = p.attempt(next(&op), "y\n");
            assert_eq!(code(&o), "Argument", "{}", err(&o));
            assert!(!out(&o).contains("\"review\""), "another change proposed");
            let o = p.attempt(revise(&op, with), "n\n");
            assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
            let shown = review(&o);
            assert_eq!(
                (
                    row(&shown, "request.amount"),
                    row(&shown, "change"),
                    row(&shown, "fee")
                ),
                (outputs.0.into(), outputs.1.into(), "5".into())
            );
            assert_eq!(row(&shown, "live.0.change"), "7");
            let earlier = lines(&o).pop().unwrap()["withdraw"].clone();
            assert_eq!(
                (
                    &earlier["attempts"][0]["op"],
                    earlier["attempts"].as_array().unwrap().len()
                ),
                (&json!(op), 1)
            );
            assert_eq!(p.posts(), [1, 0]);
            op_of(&p.attempt(revise(&op, with), "y\n"));
            assert_eq!(p.posts(), [1, 1]);
            let st = p.state(&op);
            let of = |i: usize| (&st["attempts"][i]["amount"], &st["attempts"][i]["change"]);
            assert_eq!(
                (of(0), of(1)),
                (
                    (&json!("91"), &json!("7")),
                    (&json!(outputs.0), &json!(outputs.1))
                )
            );
        }
    }
}

/// `op revise` takes the operation its flag names, the other left as it was. Its refusal is `Argument` by name whatever the cause; the
/// withdraw's own command is named as the way on only where the SDK's state says a job of the operation read `dead`, never for amounts
/// that do not add up or a landed operation, and that command is then a new operation.
#[test]
fn a_revision_names_its_operation_and_its_way_on() {
    let p = Pool::new("wd-dead", "creator_bundle", &[2, 5]);
    let (d, e) = (p.note(100), p.note(100));
    let mut ops = vec![];
    for d in [&d, &e] {
        let o = once(&p.w, "withdraw", &p.paying(false, d, "91", "2", "7"), "y\n");
        let of = lines(&o)
            .into_iter()
            .find(|l| l["prepared"].is_string())
            .unwrap();
        ops.push((op_of(&o), of["prepared"].as_str().unwrap().to_owned()));
    }
    let [(one, id), (two, _)] = &ops[..] else {
        panic!()
    };
    let other = p.state(two);
    let refused = |o: &Output, way: bool| {
        assert_eq!(code(o), "Argument", "{}", err(o));
        assert_eq!(out(o).contains("zether-anon-withdraw"), way, "{}", out(o));
        assert!(!out(o).contains("\"review\""), "{}", out(o));
    };
    refused(&p.attempt(revise(one, ["--change", "6"]), "y\n"), false);
    // read `dead` between the quote and the submit: refused there, nothing added
    let job = json!({"intent_id": id, "state": "dead", "reason": "POOL_REPROVE"});
    let g = p.g[0].clone();
    p.w.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, q| {
        if q["method"] == "eth_getBalance" {
            g.lock().unwrap().intent = Some((200, job.clone()));
        }
        None
    }));
    let told = json!([
        "wallet",
        "balances",
        "--id",
        format!("0x{}", &hex(&native(0))[26..]),
        "--chain",
        "local"
    ]);
    let line = revise(one, ["--change", "4"]);
    let o = p.session(
        &prepared(line.clone(), &[quote("Gateway"), told, submit("submit")]),
        "y\n",
    );
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(out(&o).contains("\"native\""), "not between: {}", out(&o));
    assert_eq!(p.posts(), [2, 0]);
    let st = p.state(one);
    assert_eq!(
        (
            st["attempts"].as_array().unwrap().len(),
            &st["attempts"][0]["change"]
        ),
        (1, &json!("7"))
    );
    let o = p.attempt(revise(one, ["--payout", "88"]), "y\n");
    refused(&o, true);
    let still = lines(&o).pop().unwrap()["withdraw"].clone();
    assert_eq!(
        (&still["dead"], &still["attempts"][0]["op"]),
        (&json!(true), &json!(one))
    );
    assert_eq!(p.state(two), other, "the other operation moved");
    // the way on: a new operation
    p.takes(0, 5);
    let new = op_of(&once(
        &p.w,
        "withdraw",
        &p.paying(false, &d, "88", "5", "7"),
        "y\n",
    ));
    assert_eq!(p.posts().iter().sum::<usize>(), 3);
    assert_ne!(p.state(&new)["group"], st["group"]);
    // the other one, still live: the control, then landed
    op_of(&p.attempt(revise(two, ["--change", "4"]), "y\n"));
    assert_eq!(p.state(two)["attempts"].as_array().unwrap().len(), 2);
    let sent = p.g[0].lock().unwrap().bodies[1].clone();
    let sent: Value = serde_json::from_str(&sent).unwrap();
    let of = |k: &str| -> [u8; 32] {
        unhex(found(&sent, k).unwrap().as_str().unwrap())
            .try_into()
            .unwrap()
    };
    withdrawn(&p.w, &p.token, &of("nullifier"), &of("changeLeaf"), (91, 2));
    {
        let mut c = p.w.chain.lock().unwrap();
        (c.finalized, c.head) = (c.finalized + 2, c.head + 2);
    }
    refused(&p.attempt(revise(two, ["--change", "4"]), "y\n"), false);
}

/// The value under the key `k` anywhere in `v`.
pub fn found<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.get(k).or_else(|| m.values().find_map(|x| found(x, k))),
        Value::Array(a) => a.iter().find_map(|x| found(x, k)),
        _ => None,
    }
}

/// ZAP-0059 "The own account": the confirmation of the account that sends is never an input, nor its field where `--path` names it: no
/// such flag is listed, and one given, alone or in the request's JSON, is `Argument` by its name. `--own-account` is listed where the
/// request carries the choice, in the PQZ pool not before that choice has its prompt (its L6 Task 29).
#[test]
fn the_accounts_confirmation_is_no_input() {
    let w = World::with("own-flag", |_| ());
    let all = commands();
    let flags = |cmd: &str| {
        let all = all["commands"].as_array().unwrap();
        let c = all.iter().find(|c| c["command"] == cmd).expect(cmd);
        c["flags"].to_string()
    };
    let link = json!({"payer": "0x00"}).to_string();
    for (cmd, no, yes) in [
        ("confidential zether-anon-withdraw", "own_link", true),
        ("confidential zether-anon-withdraw-hidden", "own_link", true),
        ("confidential zether-anon-deposit-hidden", "own_link", true),
        ("confidential zether-anon-ragequit", "own_account", false),
        (
            "confidential zether-anon-ragequit-sign",
            "own_account",
            false,
        ),
        ("admin zether-anon-set-asp-root", "own_account", false),
        ("confidential pqz-anon-deposit-hidden", "own_steps", false),
        ("confidential pqz-anon-deposit-hidden", "own_link", false),
        ("confidential pqz-anon-ragequit", "own_account", false),
        ("confidential pqz-anon-ragequit", "own_link", false),
    ] {
        assert!(!flags(cmd).contains(no), "{cmd} lists {no}");
        assert_eq!(flags(cmd).contains("own_account"), yes, "{cmd}");
        let flag = format!("--{}", no.replace('_', "-"));
        let mut args: Vec<&str> = cmd.split(' ').collect();
        args.extend([flag.as_str(), &link]);
        let o = w.run(&args, "");
        assert_eq!(code(&o), "Argument", "{cmd}: {}", err(&o));
        assert!(err(&o).contains(no), "{cmd}: {}", err(&o));
    }
    for cmd in ["zether-anon-tax-review", "zether-anon-tax-pay"] {
        let req = json!({"own_link": {"payer": "0x00"}}).to_string();
        let o = w.run(&["confidential", cmd, "--req", &req], "");
        assert_eq!(code(&o), "Argument", "{cmd}: {}", err(&o));
        assert!(err(&o).contains("own_link"), "{cmd}: {}", err(&o));
    }
}
