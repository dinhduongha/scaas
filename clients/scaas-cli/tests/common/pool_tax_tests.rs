// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payment with tax from the pool through the binary (ZPX-0012 to ZPX-0015; Zether pool L6 Task 21): the review reads and shows, the
//! build takes the word it printed and nothing else, the user's own account sends it by its link alone. UNAUDITED.
use super::deposit_tests::{prepared, row};
use super::exit_tests::once;
use super::pool_world::*;
use super::read_tests::*;
use super::withdraw_tests::*;
use super::zether_world::{hex, taxed, ua as party, SELLER, TAX};
use super::*;
use serde_json::json;

/// A pool of a token with tax terms, its gateways at `fees`, and a note of 1,000.
fn world(tag: &str, fees: &[u64]) -> (Pool, Deposit) {
    let p = Pool::new(tag, "lineage_bundle", fees);
    emptied(&p.w, &p.token);
    taxed(&p.w.chain, &p.token);
    for (i, f) in fees.iter().enumerate() {
        fee(&p, i, *f);
    }
    let d = p.note(1000);
    (p, d)
}

fn fee(p: &Pool, i: usize, least: u64) {
    let mut g = p.g[i].lock().unwrap();
    g.gw_info["chains"][0]["pool_tokens"][0]["fee_min"]["pay_with_tax"] = json!(least.to_string());
}

/// 500 net and 50 tax to the seller in class 1 under the payment's id `id`, from the note `d`.
fn pay(p: &Pool, d: &Deposit, id: &str) -> Value {
    let scan: Value = serde_json::from_str(&scan_req(&p.w, &p.token)).unwrap();
    json!({"scan": scan, "note": {"Root": {"root": d.at}}, "payment": id, "valid_blocks": 128,
        "pay": {"Amounts": {"payee": hex(&party(SELLER)), "net": "500", "tax": "50", "class": 1}},
        "reference": {"pay_no": hex(&[9; 32]), "seal": "PayeeAndTaxAccount", "without": false}})
}

fn reviewed(p: &Pool, r: &Value) -> Value {
    only(&once(&p.w, "tax-review", &json!({"req": r}), ""))
}

fn field(v: &Value, name: &str) -> String {
    row(&v["fields"], name)
}

/// The review prints the SDK's rows, the change and its payee and the warning on few deposits among them, says that the reference has
/// a salt and shows it only where asked; nothing is posted. The build takes the word from `--confirm` alone, also under `--yes`; asked,
/// a no posts nothing and a yes posts once. A gateway's other fee has another word. A next attempt is the same two commands:
/// `zether-anon-withdraw-next` on it is refused by name, and nothing is built in its place.
#[test]
fn a_taxed_payment_is_built_on_the_words_of_its_review() {
    let (mut p, d) = world("pt-word", &[5, 6]);
    let mut r = pay(&p, &d, "p-1");
    r["least_deposits"] = json!(2);
    let v = reviewed(&p, &r);
    assert_eq!(
        (field(&v, "payment.payee"), field(&v, "payment.taxAccount")),
        (hex(&party(SELLER)), hex(&party(TAX)))
    );
    assert_eq!(
        (field(&v, "fee"), field(&v, "change"), field(&v, "payee")),
        ("5".into(), "445".into(), "self".into())
    );
    assert!(v.to_string().contains("warning.deposits"), "{v}");
    assert!(field(&v, "reference.salt").contains("has a salt"), "{v}");
    let word = v["confirm"].as_str().unwrap().to_owned();
    let build = |p: &Pool, word: &str, a: &str| {
        once(&p.w, "tax-pay", &json!({"req": r, "confirm": word}), a)
    };
    p.w.base.insert(0, "--yes".into());
    let o = build(&p, "another word", "");
    p.w.base.remove(0);
    assert_eq!(code(&o), "TaxReadUnconfirmed", "{}", err(&o));
    fee(&p, 0, 7);
    fee(&p, 1, 7);
    assert_eq!(
        code(&build(&p, &word, "y\n")),
        "TaxReadUnconfirmed",
        "another fee"
    );
    fee(&p, 0, 5);
    fee(&p, 1, 6);
    let o = build(&p, &word, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(row(&review(&o), "reference.salt").contains("has a salt"));
    assert_eq!(p.posts(), [0, 0]);
    let op = op_of(&build(&p, &word, "y\n"));
    assert_eq!(p.posts(), [1, 0]);
    let o = p.attempt(next(&op), "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!out(&o).contains("\"review\""));
    assert_eq!(
        (
            p.posts(),
            p.state(&op)["attempts"].as_array().unwrap().len()
        ),
        (vec![1, 0], 1)
    );
    // the same id: the next attempt, on a word of its own
    let again = reviewed(&p, &r)["confirm"].as_str().unwrap().to_owned();
    assert_ne!(again, word);
    assert_eq!(
        code(&build(&p, &word, "y\n")),
        "TaxReadUnconfirmed",
        "the first attempt's word"
    );
    op_of(&build(&p, &again, "y\n"));
    assert_eq!(
        (
            p.posts(),
            p.state(&op)["attempts"].as_array().unwrap().len()
        ),
        (vec![1, 1], 2)
    );
    let o = once(&p.w, "tax-review", &json!({"req": r}), "");
    let said = out(&o) + &err(&o);
    assert!(
        said.contains("warning.live") || code(&o) == "NoFreeRelayer",
        "{said}"
    );
}

/// A list of the ASP's that `tax-pay` could not read is named by its file and code before anything is asked.
#[test]
fn a_refused_asp_list_of_a_payment_is_named_first() {
    let (mut p, d) = world("pt-asp", &[]);
    let mut r = pay(&p, &d, "p-1");
    let payer = json!({"Native": {"seed": p.w.seed, "network": "evm", "index": 0}});
    *p.w.base.last_mut().unwrap() = json!({"SelfRelay": {"payer": payer}}).to_string();
    r["own_account"] = json!(format!("0x{}", &hex(&native(0))[26..]));
    let line = super::exit_tests::cmd("tax-pay", &json!({"req": r, "confirm": "a word"}));
    let mut a: Vec<&str> = line
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let missing = p.w.dir.join("no-list").to_str().unwrap().to_owned();
    a.extend(["--asp-file", missing.as_str()]);
    let o = p.w.run(&a, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let l = lines(&o);
    let refused = json!([{"file": missing, "code": "FileUnreadable"}]);
    assert_eq!(l[0]["asp_files_refused"], refused, "{}", out(&o));
    assert!(l[1]["link"].is_string(), "then it is asked: {}", out(&o));
}

/// The user's own account sends it through the linked submit alone, on the payer shown; with no gateway that takes the entry there is
/// neither a review nor a build.
#[test]
fn a_taxed_payment_of_ones_own_account_names_its_payer() {
    let (mut p, d) = world("pt-self", &[5]);
    let mut r = pay(&p, &d, "p-1");
    // the form whose gas is measured
    r["reference"]["seal"] = json!("HandedOver");
    let word = reviewed(&p, &r)["confirm"].clone();
    let own = json!({"SelfRelay": {"payer": {"Native": {"seed": p.w.seed, "network": "evm", "index": 0}}}}).to_string();
    let q = json!({"req": r, "confirm": word});
    let line = super::exit_tests::cmd("tax-pay", &q);
    let o = p.session(&prepared(line, &[quote(&own), submit("submit")]), "y\n");
    assert_eq!(code(&o), "ConfirmationMissing", "{}", err(&o));
    *p.w.base.last_mut().unwrap() = own;
    let o = once(&p.w, "tax-pay", &q, "y\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let link = lines(&o)
        .into_iter()
        .rev()
        .find(|l| l["link"].is_string())
        .expect("no link shown");
    let payer = format!("0x{}", &hex(&native(0))[26..]);
    assert_eq!(link["payer"].as_str().unwrap().to_ascii_lowercase(), payer);
    assert_eq!((p.sent(), p.posts()), (0, vec![0]));
    op_of(&once(&p.w, "tax-pay", &q, "y\ny\n"));
    assert_eq!((p.sent(), p.posts()), (1, vec![0]));
    p.g[0].lock().unwrap().gw_info["chains"][0]["pool_tokens"] = json!([]);
    let o = once(&p.w, "tax-review", &json!({"req": pay(&p, &d, "p-2")}), "");
    assert_eq!(code(&o), "SubmitPathNone", "{}", err(&o));
}

#[path = "pool_tax_restart_tests.rs"]
mod restart;
