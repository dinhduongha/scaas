// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's withdraws through the binary (PQP-0092, PQP-0093, PQP-0116; PQZ pool L6 Task 7): each attempt is shown and asked, a
//! later one with the earlier ones beside it; a revision is the user's own figures; what a spend owes is one transaction a command, and
//! its states are answers. A relayer sends each here, the user's own account in `pqz_own_account_tests`. UNAUDITED.
use super::deposit_tests::{by_request, prepared, row};
use super::fake_chain::{fake, serve, uid, Fake, Gw, CHAIN_ID};
use super::pqz_deposit_tests::asked;
use super::pqz_read_tests::{cmd, line, scan_req};
use super::pqz_view_key_tests::kems;
use super::pqz_world::{self as pqz, Served};
use super::read_tests::{native, only};
use super::registration_tests::typed;
use super::registry_world::*;
use super::withdraw_tests::{found, op_of, payee, quote, review, submit};
use super::zether_world::{hex, unhex};
use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex, OnceLock};

/// The account a gateway's fees are paid to.
pub const TREASURY: &str = "0xfefefefefefefefefefefefefefefefefefefefe";

/// A pool in which the seed's ML-DSA-65 UA has one note of 100, over gateways with a lane each.
pub struct Ops {
    pub w: World,
    pub s: Arc<Mutex<Served>>,
    pub g: Vec<Fake>,
    pub note: Value,
}

fn lane(i: usize) -> String {
    format!("0x{}", &payee(i)[26..])
}

impl Ops {
    pub fn new(tag: &str, creator: bool, fees: &[Value]) -> Ops {
        Ops::on(tag, fees, |_, s| s.creator = creator)
    }

    /// `edit`: the pool before the note is in it.
    pub fn on(tag: &str, fees: &[Value], edit: impl FnOnce(&World, &mut Served)) -> Ops {
        static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
        let rt = RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap());
        let g: Vec<Fake> = fees.iter().map(|_| fake()).collect();
        let url = |g: &Fake| json!({"url": rt.block_on(serve(g.clone()))});
        let urls: Vec<Value> = g.iter().map(url).collect();
        let mut w = World::with(tag, |p| {
            p["gas_opt_in"] = json!(["reference"]);
            p["gateways"] = json!(urls);
        });
        let r = registry(&w);
        receiver_of(&w, &r, 2, &[1], None);
        w.base.extend(["--path", "Gateway"].map(String::from));
        let s = pqz::pool(&w, TOKEN);
        let no = {
            let mut s = s.lock().unwrap();
            s.kems = kems(&[1]);
            edit(&w, &mut s);
            pqz::deposited(&mut s, 100, None).0
        };
        let mut o = Ops {
            w,
            s,
            g,
            note: Value::Null,
        };
        for (i, f) in fees.iter().enumerate() {
            o.takes(i, f.clone());
        }
        o.note = line(&o.scan(), no);
        assert_eq!(o.note["state"], "Spendable");
        o
    }

    /// The gateway `i` takes a withdraw at the fees `f` and holds its job; none of them lands by itself.
    pub fn takes(&self, i: usize, f: Value) {
        let pool = json!({"token": TOKEN, "design": "pqz", "relayers": [lane(i)], "fee_min": f, "release_margin_blocks": 8,
            "fee0_entries": []});
        let mut g = self.g[i].lock().unwrap();
        g.gw = Gw::Queue;
        g.gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": format!("evm:{CHAIN_ID}"), "chain_uid": uid(),
            "family": "evm", "routes": ["ops"], "fee_recipient": TREASURY, "pool_tokens": [pool]}]});
    }

    pub fn req(&self) -> Value {
        serde_json::from_str(&scan_req(&self.w, MLDSA65)).unwrap()
    }

    pub fn scan(&self) -> Value {
        only(&cmd(&self.w, "scan", &["--req", &self.req().to_string()]))
    }

    pub fn relayers(&self, hidden: bool) -> Value {
        let r = json!({"req": self.req(), "hidden": hidden});
        only(&asked(&self.w, "withdraw-relayers", &r, ""))
    }

    /// `amount` of the note to an account, `by` its sender.
    pub fn ask(&self, amount: &str, by: &Value) -> Value {
        json!({"scan": self.req(), "note": self.note["id"], "position": self.note["position"], "amount": amount, "by": by,
            "payout": {"Public": {"recipient": hex(&[0x77; 32])}}, "valid_blocks": 100})
    }

    /// The first gateway at `fee`.
    pub fn by(&self, fee: &str) -> Value {
        json!({"Relayer": {"relayer": {"relayer": lane(0), "fee_recipient": word(TREASURY), "fee": fee}}})
    }

    /// The same, `change` of it paid to another owner.
    pub fn paying(&self, amount: &str, fee: &str, change: &str) -> Value {
        let to = by_request(&pqz::request(&self.s.lock().unwrap(), P256, 3));
        let t = json!({"chain": "local", "token": TOKEN, "payee": to});
        let mut r = self.ask(amount, &self.by(fee));
        r["confirmed"] = only(&asked(&self.w, "payee-terms", &t, ""));
        (r["payee"], r["change"]) = (to, json!(change));
        r
    }

    pub fn withdraw(&self, r: &Value, answers: &str) -> Output {
        asked(&self.w, "withdraw", r, answers)
    }

    /// `lines` in a session that opened the pool.
    pub fn session(&self, lines: &[Value], answers: &str) -> Output {
        let req = self.req().to_string();
        let open = [json!(["confidential", "pqz-anon-scan", "--req", req])];
        typed(&self.w, &[&open[..], lines].concat(), answers)
    }

    /// The attempt `line` prepares, quoted by its gateway and submitted.
    pub fn attempt(&self, line: Value, answers: &str) -> Output {
        let more = [quote("Gateway"), submit("submit")];
        self.session(&prepared(line, &more), answers)
    }

    pub fn state(&self, op: &str) -> Value {
        let call = json!(["confidential", "pqz-anon-withdraw-state", "--op", op]);
        let o = self.session(&[call], "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        lines(&o).pop().unwrap()
    }

    pub fn posts(&self) -> Vec<usize> {
        let n = |g: &Fake| g.lock().unwrap().bodies.len();
        self.g.iter().map(n).collect()
    }

    /// The user's own account as the sender, and its address.
    pub fn own(&self) -> (String, String) {
        let path = json!({"SelfRelay": {"payer": {"Native": {"seed": self.w.seed, "network": "evm", "index": 0}}}});
        (path.to_string(), format!("0x{}", &hex(&native(0))[26..]))
    }

    pub fn sent(&self) -> usize {
        self.w.chain.lock().unwrap().sent.len()
    }

    /// The transaction the gateway `i` was sent last is on the chain, final and scanned.
    pub fn lands(&self, i: usize) -> Value {
        let body = self.g[i].lock().unwrap().bodies.last().unwrap().clone();
        let v: Value = serde_json::from_str(&body).unwrap();
        let of = |k: &str| found(&v, k).unwrap();
        let entry = of("entry").as_str().unwrap();
        pqz::spends(&self.w, &mut self.s.lock().unwrap(), entry, of("args"));
        pqz::later(&self.w);
        self.scan()
    }

    /// What the spend `nf` owes, sent `by`.
    pub fn owed(&self, nf: &Value, by: Value, answers: &str) -> Output {
        let r = json!({"req": self.req(), "nullifier": nf, "by": by, "valid_blocks": 300});
        asked(&self.w, "withdraw-owed", &r, answers)
    }
}

pub fn word(a: &str) -> String {
    format!("0x{}{}", "00".repeat(12), &a[2..])
}

pub fn next(op: &str) -> Value {
    json!(["confidential", "pqz-anon-withdraw-next", "--op", op])
}

fn revise(op: &str, with: [&str; 2]) -> Value {
    json!(["op", "revise", "--op", op, with[0], with[1]])
}

fn fee(f: u64) -> Value {
    json!({"fee": f.to_string()})
}

/// The gateways with their fee; the review the SDK's, nothing posted at a no, one post at a yes. The next gateway's attempt shows its own
/// fee and the earlier one's, and asks again: a no posts nothing, names that attempt alone and prints the earlier one as it stands; a yes
/// adds it to the operation, and `--yes` answers it as every confirm but a seed's. Each gateway refuses at its intake and holds its attempt
/// all the same: with none left the command names the block at which one is free, and from there the first one's turn comes again.
#[test]
fn each_attempt_of_a_pqz_withdraw_is_asked() {
    let mut p = Ops::new("pqz-wd-asked", true, &[fee(2), fee(5), fee(6)]);
    let all = p.relayers(false);
    let fees: Vec<&Value> = all.as_array().unwrap().iter().map(|r| &r["fee"]).collect();
    assert_eq!(fees, ["2", "5", "6"]);
    for g in &p.g {
        g.lock().unwrap().gw = Gw::Refuse;
    }
    let r = p.ask("30", &json!({"Relayer": {"relayer": all[0]}}));
    let o = p.withdraw(&r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = review(&o);
    for (n, v) in [
        ("fee", "2"),
        ("request.amount", "30"),
        ("transactions", "1"),
        ("change", "68"),
    ] {
        assert_eq!(row(&shown, n), v, "{n}");
    }
    assert_eq!(row(&shown, "feeRecipient"), word(TREASURY));
    assert_eq!(p.posts(), [0, 0, 0], "posted without a yes");
    let op = op_of(&p.withdraw(&r, "y\n"));
    assert_eq!(p.posts(), [1, 0, 0]);
    let o = p.attempt(next(&op), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = review(&o);
    assert_eq!(row(&shown, "fee"), "5", "the new fee");
    assert_eq!(row(&shown, "live.0.fee"), "2");
    let e = err(&o);
    assert!(e.contains("this next attempt"), "{e}");
    assert!(!e.contains("nothing was signed or sent"), "{e}");
    let earlier = lines(&o).pop().unwrap()["withdraw"].clone();
    let first = (&earlier["attempts"][0]["op"], &earlier["dead"]);
    assert_eq!(first, (&json!(op), &json!(false)));
    assert_eq!(p.posts(), [1, 0, 0], "posted without a yes");
    // the later ones' last block is a later one
    pqz::later(&p.w);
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
    let last = p.state(&op)["attempts"][0]["valid_until_block"].as_u64();
    let free = last.unwrap() + 1;
    let o = p.attempt(next(&op), "");
    assert_eq!(code(&o), "NoFreeRelayer", "{}", err(&o));
    assert!(err(&o).contains(&format!("block {free} ")), "{}", err(&o));
    assert_eq!(p.posts(), [1, 1, 1]);
    {
        let mut c = p.w.chain.lock().unwrap();
        (c.finalized, c.head) = (free, free);
    }
    op_of(&p.attempt(next(&op), ""));
    assert_eq!(p.posts(), [2, 1, 1], "the first one's again");
}

/// The chosen change (PQP-0093): passed as the user named it, so a gateway whose fee does not leave it is `Argument` with nothing sent
/// or proposed. `op revise` takes the user's other change or payout for the same operation, shows both outputs, the fee and the earlier
/// attempt, and asks. Once a job of it read `dead`, `op revise` is refused by name with the pool's own withdraw command as the way on.
#[test]
fn a_chosen_pqz_change_is_the_users_to_revise() {
    for (with, outputs) in [
        (["--change", "4"], ("91", "4")),
        (["--payout", "88"], ("88", "7")),
    ] {
        let p = Ops::new("pqz-wd-change", true, &[fee(2), fee(5)]);
        let o = p.withdraw(&p.paying("91", "2", "4"), "y\n");
        assert_eq!(code(&o), "Argument", "91 + 2 leaves 7");
        let o = p.withdraw(&p.paying("91", "2", "7"), "y\n");
        let op = op_of(&o);
        assert_eq!(p.posts(), [1, 0]);
        let o1 = p.attempt(next(&op), "y\n");
        assert_eq!(code(&o1), "Argument", "{}", err(&o1));
        assert!(!out(&o1).contains("\"review\""), "another change proposed");
        let o1 = p.attempt(revise(&op, with), "n\n");
        assert_eq!(code(&o1), "NotConfirmed", "{}", err(&o1));
        let shown = review(&o1);
        for (n, v) in [
            ("request.amount", outputs.0),
            ("change", outputs.1),
            ("fee", "5"),
            ("live.0.change", "7"),
        ] {
            assert_eq!(row(&shown, n), v, "{n}");
        }
        let earlier = lines(&o1).pop().unwrap()["withdraw"].clone();
        assert_eq!(earlier["attempts"][0]["op"], json!(op));
        assert_eq!(p.posts(), [1, 0]);
        if with[0] == "--payout" {
            let mut all = lines(&o).into_iter();
            let id = all.find(|l| l["prepared"].is_string()).unwrap()["prepared"].clone();
            let job = json!({"intent_id": id, "state": "dead", "reason": "POOL_REPROVE"});
            p.g[0].lock().unwrap().intent = Some((200, job));
            let o = p.attempt(revise(&op, with), "y\n");
            assert_eq!(code(&o), "Argument", "{}", err(&o));
            let last = lines(&o).pop().unwrap();
            assert_eq!(last["withdraw"]["dead"], true);
            assert_eq!(
                last["next"],
                "a new withdraw: `confidential pqz-anon-withdraw`"
            );
            assert_eq!(p.posts(), [1, 0]);
            continue;
        }
        op_of(&p.attempt(revise(&op, with), "y\n"));
        assert_eq!(p.posts(), [1, 1]);
        let st = p.state(&op);
        let of = |i: usize| {
            (
                st["attempts"][i]["amount"].as_str(),
                st["attempts"][i]["change"].as_str(),
            )
        };
        assert_eq!(
            (of(0), of(1)),
            ((Some("91"), Some("7")), (Some("91"), Some("4")))
        );
    }
}

/// A hidden payout in two transactions on a token with the auditor link: every fee and the three transactions are in its review. What it
/// owes is prepared one a command, the link then step B, each asked by itself, none sent at a no; the fee fixed below every quote is that
/// state with the SDK's exits and none taken. The three rows are one operation's, and `Landed` ends it.
#[test]
fn what_a_pqz_spend_owes_is_one_transaction_a_command() {
    let fees = json!({"feeA": "2", "feeB": "3", "feeL": "1"});
    let p = Ops::on("pqz-wd-owed", std::slice::from_ref(&fees), |w, s| {
        pqz::audited(w, s, ua(ED25519));
        // step B is made to the recipient's key as the last scan holds it
        pqz::holds(w, s, P256, 1000);
    });
    let all = p.relayers(true);
    let mut r = p.ask("30", &json!({"Relayer": {"relayer": all[0]}}));
    let to = pqz::payout_request(&p.s.lock().unwrap(), P256, 3).to_string();
    r["payout"] = json!({"Hidden": {"request": to}});
    let o = p.withdraw(&r, "y\n");
    let op = op_of(&o);
    let shown = review(&o);
    for (n, v) in [
        ("fee", "2"),
        ("feeB", "3"),
        ("feeL", "1"),
        ("transactions", "3"),
        ("change", "64"),
    ] {
        assert_eq!(row(&shown, n), v, "{n}");
    }
    let got = p.lands(0);
    let own = got["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|n| n["spends"].get(0));
    let nf = own.unwrap_or_else(|| panic!("no spend: {got}"))["nullifier"].clone();
    // every gateway asks more than the link's fixed fee
    p.takes(0, json!({"feeA": "2", "feeB": "9", "feeL": "9"}));
    let v = only(&p.owed(&nf, json!("Relayer"), "y\n"));
    let exits = v["owed"]["FeeBelowEveryQuote"]["exits"].as_array().unwrap();
    assert!(exits.contains(&json!("Wait")) && exits.len() > 1, "{v}");
    assert_eq!((p.posts(), p.sent()), (vec![1], 0), "an exit taken unasked");
    p.takes(0, fees);
    for (entry, posts) in [("mtxPoolLink", 1), ("mtxPoolWithdrawStepB", 2)] {
        let o = p.owed(&nf, json!("Relayer"), "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{entry}: {} {}", out(&o), err(&o));
        assert_eq!(lines(&o).pop().unwrap()["entry"], entry);
        assert_eq!(p.posts(), [posts], "{entry} posted without a yes");
        op_of(&p.owed(&nf, json!("Relayer"), "y\n"));
        assert_eq!(p.posts(), [posts + 1]);
        p.lands(0);
    }
    let v = only(&p.owed(&nf, json!("Relayer"), "y\n"));
    assert_eq!(v, json!({"owed": "Landed"}));
    assert_eq!(p.posts(), [3]);
    let st = p.state(&op);
    let entries: Vec<&Value> = st["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| &a["entry"])
        .collect();
    // by what each is, not by when it landed
    assert_eq!(
        entries,
        [
            "mtxPoolWithdrawStepA",
            "mtxPoolWithdrawStepB",
            "mtxPoolLink"
        ],
        "{st}"
    );
}

/// A landed link proved again (PFS-0030): asked with what handing it over shows, nothing proved, written or sent at a no; at a yes one
/// item for the auditor, whole in the new file named or on stdout where that is asked for, sent nowhere. A token that takes each proof on chain has none, and a
/// stored ciphertext that is not the wallet's gives none: that refusal follows the answer, so no proof came before it.
#[test]
fn a_landed_pqz_link_is_proved_again_when_asked() {
    let fees = [json!({"fee": "2", "feeL": "1"})];
    let mut p = Ops::on("pqz-wd-link", &fees, |w, s| {
        pqz::audited(w, s, ua(ED25519));
    });
    let by = json!({"Relayer": {"relayer": p.relayers(false)[0]}});
    op_of(&p.withdraw(&p.ask("30", &by), "y\n"));
    let scan = p.lands(0);
    let mut notes = scan["notes"].as_array().unwrap().iter();
    let nf = notes.find_map(|n| n["spends"].get(0)).unwrap()["nullifier"].clone();
    op_of(&p.owed(&nf, json!("Relayer"), "y\n"));
    // the user profile as it is before the landed link is read
    let before = ["one", "two"].map(|n| {
        let to = p.w.dir.join(n).to_str().unwrap().to_string();
        let mut cp = std::process::Command::new("cp");
        assert!(cp
            .args(["-a", &p.w.base[2], &to])
            .status()
            .unwrap()
            .success());
        to
    });
    p.lands(0);
    let landed = {
        let body = p.g[0].lock().unwrap().bodies.last().unwrap().clone();
        let v: Value = serde_json::from_str(&body).unwrap();
        found(&v, "args").unwrap().clone()
    };
    let prove = |p: &Ops, file: Option<&str>, a: &str| {
        let mut r = json!({"req": p.req(), "nullifier": nf});
        match file {
            Some(f) => r["out_file"] = json!(f),
            None => r["stdout"] = json!(true),
        }
        asked(&p.w, "link-proof", &r, a)
    };
    let none = |o: &Output, name: &str| {
        assert_eq!(code(o), name, "{}", err(o));
        assert!(!out(o).contains("\"links\""), "proved: {}", out(o));
    };
    let o = prove(&p, None, "y\n");
    none(&o, "Argument");
    assert_eq!(out(&o), "", "asked of a token that has no link to prove");
    pqz::by_verdict(&p.w, TOKEN);

    let r = json!({"req": p.req(), "nullifier": nf});
    let o = asked(&p.w, "link-proof", &r, "y\n");
    none(&o, "Argument");
    assert_eq!(out(&o), "", "on stdout without being told to");
    let file = p.w.dir.join("item").to_str().unwrap().to_string();
    let seen = |p: &Ops| {
        let g = p.g[0].lock().unwrap();
        p.w.asked() + g.requests.len() + g.gw_paths.len()
    };
    none(&prove(&p, Some(&file), "n\n"), "NotConfirmed");
    let at = seen(&p);
    let o = prove(&p, Some(&file), "n\n");
    let declined = seen(&p) - at;
    none(&o, "NotConfirmed");
    let shown = lines(&o);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert_eq!(row(&shown[0]["link_proof"], "auditor"), hex(&ua(ED25519)));
    assert!(row(&shown[0]["link_proof"], "reveals").contains("tied"));
    assert!(std::fs::metadata(&file).is_err(), "written at a no");

    let at = seen(&p);
    let o = prove(&p, Some(&file), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(seen(&p) - at, declined, "the item was sent");
    assert_eq!(lines(&o).pop().unwrap(), json!({"file": file}));
    let kept = std::fs::read(&file).unwrap();
    let o = prove(&p, Some(&file), "y\n");
    none(&o, "Argument");
    assert_eq!(
        (out(&o), std::fs::read(&file).unwrap()),
        ("".into(), kept.clone())
    );
    let o = prove(&p, None, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let items = [
        serde_json::from_slice(&kept).unwrap(),
        lines(&o).pop().unwrap(),
    ];
    for item in &items {
        let all = item["links"].as_array().unwrap();
        assert_eq!(all.len(), 1);
        let op = &all[0]["op"];
        assert_eq!(op["linkHash"], landed["l"]["linkHash"]);
        assert_eq!(op["relayer"], hex(&[0; 20]), "no landing can name it");
        assert_eq!(op["validUntilBlock"].to_string().trim_matches('"'), "0");
        assert_ne!(all[0]["proof"], landed["proof"]);
    }
    assert_ne!(items[0]["links"][0]["proof"], items[1]["links"][0]["proof"]);
    assert_eq!((p.posts(), p.sent()), (vec![2], 0));
    // the audit takes the item by its file, its links as they are: the SDK refuses the same link given twice. What a verified link
    // reads is the SDK's own test (`audit_world_tests.rs`)
    let import = |item: &str| {
        let r = json!({"signer": {"Ua": {"seed": p.w.seed, "kind": MLDSA65, "account": 0, "index": 0}}, "chain": "local",
            "token": TOKEN, "from_block": 1, "item_file": item});
        asked(&p.w, "audit-import", &r, "")
    };
    let mut twice = items[0].clone();
    twice["links"] = json!([items[0]["links"][0], items[0]["links"][0]]);
    let at = seen(&p);
    none(
        &import(&p.w.file("twice", &twice.to_string(), 0o600)),
        "Argument",
    );
    assert_eq!(seen(&p), at, "a node asked over an item that is refused");
    let o = import(&file);
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(
        lines(&o).pop().unwrap()["spends"].as_array().unwrap().len(),
        1
    );

    // read by a user profile that has not read it yet: under an auditor the scan does not hold, a state and no item
    let [one, two] = before;
    let epoch = |e: u32| {
        for x in &mut p.s.lock().unwrap().spends {
            x.link.auditorEpoch = e;
        }
    };
    epoch(5);
    p.w.base[2] = one;
    let late = p.w.dir.join("late").to_str().unwrap().to_string();
    let o = prove(&p, Some(&late), "y\n");
    assert_eq!(only(&o), json!({"link": "Waits"}));
    assert!(
        std::fs::metadata(&late).is_err(),
        "a state in the item's file"
    );
    epoch(0);
    // another ciphertext under the landed link
    let blob = p.s.lock().unwrap().spends.last().unwrap().link.blob;
    {
        let mut c = p.w.chain.lock().unwrap();
        let code = c.code.get_mut(&hex(blob.as_slice())).unwrap();
        let mut b = unhex(code);
        b[1] ^= 1;
        *code = hex(&b);
    }
    p.w.base[2] = two;
    none(&prove(&p, None, "n\n"), "NotConfirmed");
    none(&prove(&p, None, "y\n"), "Argument");
}
