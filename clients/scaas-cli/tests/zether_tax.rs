// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from a Zether balance through the binary (the Zether L6 plan's Part E, Tasks 19 and 20; ZTX-0005, ZTX-0021,
//! ABS-0007), on the SDK tests' fake chain and gateway (local only) with the token of `common/zether_world.rs`. What is said not to
//! be sent is counted there, beside a control that sends; no run shows a reference's salt but one that asks for it by `--stdout`.
//! UNAUDITED.
#![cfg(feature = "dev-chain-profiles")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use alloy::primitives::B256;
use alloy::sol_types::SolCall;
use fake_chain::Fake;
use scaas_sdk::confidential::{ZetherTaxPayment, ZetherTaxReview};
use scaas_ua::pay::{meta_pay_id_v3, PayMeta};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use zether_prover::state::ROOT;
use zether_world::{add, be, hex, map_slot, put, ua, unhex};
use zether_world::{AUDITOR, BUYER, RELAYER, SELLER, TAX, TOKEN};

#[path = "../../scaas-sdk/tests/common/fake_chain.rs"]
mod fake_chain;
#[path = "common/zether_world.rs"]
mod zether_world;

const BIN: &str = env!("CARGO_BIN_EXE_scaas");
const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
/// The amounts' reference number, as `zether_world::payment` has it.
const PAY_NO: [u8; 32] = [9; 32];

/// A user profile with the seed [`WORDS`] on one fake chain whose token takes a taxed payment.
struct World {
    // the fake chain is served on it
    _rt: tokio::runtime::Runtime,
    chain: Fake,
    dir: std::path::PathBuf,
    base: Vec<String>,
    seed: String,
    until: u64,
}

impl World {
    const REGISTRY: &'static str = "0x5ca00000000000000000000000000000000000e0";
    const FACTORY: &'static str = "0x5ca00000000000000000000000000000000000f0";

    fn new(tag: &str) -> World {
        World::priced(tag, zether_world::gas())
    }

    /// [`Self::new`] on a chain with the gas rows `gas`.
    fn priced(tag: &str, gas: Value) -> World {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let chain = fake_chain::fake();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.unwrap().as_secs();
        {
            let mut c = chain.lock().unwrap();
            c.gw_info["chains"][0]["chain_uid"] = json!(fake_chain::uid());
            c.timestamp = now;
        }
        zether_world::state(&chain);
        let (rpc, gw) = rt.block_on(async {
            let gw = fake_chain::serve(chain.clone()).await;
            (fake_chain::serve(chain.clone()).await, gw)
        });
        let dir = std::env::temp_dir().join(format!("scaas-cli-ztax-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pass"), "river-otter-7\n").unwrap();
        let profile = json!({"chain_profiles": [{"key": "local", "family": "Evm", "chain_id": fake_chain::CHAIN_ID,
            "chain_uid": fake_chain::uid(), "rpc": [{"url": rpc}], "gateways": [{"url": gw}], "finality": "Finalized",
            "tx_gas_cap": 16777216, "registry": World::REGISTRY, "factory": World::FACTORY, "router": null,
            "max_valid_secs": null, "gas": gas}]});
        let at = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        std::fs::write(at("chains"), profile.to_string()).unwrap();
        let (root, chains) = (at("root"), at("chains"));
        let base = ["--json", "--data-dir", &root, "--chain-profiles", &chains];
        let mut w = World {
            _rt: rt,
            chain,
            base: base.map(String::from).to_vec(),
            dir,
            seed: String::new(),
            until: now + 3_600,
        };
        let protect = [
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ];
        let o = w.scaas(&[], &protect, "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        w.base
            .extend(["--profile-passphrase-fd", "3"].map(String::from));
        let import = "vault import-words --label m --words-fd 0 --vault-passphrase-fd 4";
        let import: Vec<_> = import.split(' ').collect();
        let o = w.scaas(&[], &import, &format!("{WORDS}\n"));
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        w.seed = last(&o)["id"].as_str().unwrap().into();
        w
    }

    /// `scaas <options> <args>` with no terminal, the user profile's passphrase on descriptor 3 and the seed's, the same, on 4.
    /// No run but one with `--stdout` shows a reference's salt.
    fn scaas(&self, options: &[&str], args: &[&str], stdin: &str) -> Output {
        let mut c = Command::new("setsid");
        c.args([
            "-w",
            "sh",
            "-c",
            "exec \"$0\" \"$@\" 3<\"$SCAAS_TEST_PASS\" 4<\"$SCAAS_TEST_PASS\"",
        ])
        .arg(BIN)
        .args(&self.base)
        .args(options)
        .args(args)
        .env("SCAAS_TEST_PASS", self.dir.join("pass"))
        .env("XDG_DATA_HOME", self.dir.join("data"))
        .env("XDG_CONFIG_HOME", self.dir.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut p = c.spawn().unwrap();
        // one refused before it reads has closed it
        let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
        let o = p.wait_with_output().unwrap();
        if !args.contains(&"--stdout") {
            assert!(
                !lines(&o).iter().any(shows_salt),
                "the salt is shown: {args:?} {}",
                out(&o)
            );
            assert!(
                !err(&o).contains("\"salt\""),
                "the salt is shown: {args:?} {}",
                err(&o)
            );
        }
        o
    }

    /// [`Self::scaas`] with the seed open, by the gateway.
    fn by(&self, options: &[&str], args: &[&str], stdin: &str) -> Output {
        let open = ["--unlock", &self.seed, "--passphrase-fd", "4"];
        self.scaas(&[&open, options].concat(), args, stdin)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.by(&[], args, "")
    }

    /// A path in the world's directory with nothing there.
    fn new_path(&self) -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.dir.join(format!("f{n}")).to_str().unwrap().into()
    }

    /// `v` in a file of the owner's alone.
    fn file(&self, v: &Value) -> String {
        use std::os::unix::fs::OpenOptionsExt;
        let f = self.new_path();
        let mut o = std::fs::OpenOptions::new();
        let mut to = o.write(true).create_new(true).mode(0o600).open(&f).unwrap();
        to.write_all(v.to_string().as_bytes()).unwrap();
        f
    }

    /// The answer of `args` as it is written to a new file.
    fn written(&self, options: &[&str], args: &[&str]) -> Value {
        let f = self.new_path();
        let o = self.by(options, &[args, &["--out-file", &f]].concat(), "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(last(&o), json!({ "file": f }));
        serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap()
    }

    /// 500 net and 50 tax to the seller, `id` on the lane `batch`.
    fn payment(&self, id: &str, batch: &str) -> Value {
        let mut p = zether_world::payment(&self.seed, id, self.until);
        p["batch"] = batch.into();
        p
    }

    /// An invoice of the seller's over 500 and 10 %, with `more` flags.
    fn invoice(&self, more: &[&str]) -> Value {
        let no = hex(&PAY_NO);
        let args = [
            &["confidential", "zether-tax-invoice", "--seed", &self.seed][..],
            &["--account", "1", "--chain", "local", "--token", TOKEN],
            &["--amount", "500", "--tax-rate-ppm", "100000"],
            &["--pay-no", &no],
            more,
        ];
        self.written(&["--yes"], &args.concat())
    }

    /// The payment `id` of `invoice`.
    fn paying(&self, id: &str, batch: &str, invoice: &Value) -> Value {
        let mut p = self.payment(id, batch);
        p["pay"] = json!({"Invoice": {"invoice": invoice,
            "choice": {"price": null, "pay": null, "unsigned_confirmed": invoice["signed"].is_null()}}});
        p["reference"]["pay_no"] = Value::Null;
        p
    }

    /// How `p` is given to a command: one that holds a salt from a file, any other inline.
    fn given(&self, p: &Value) -> [String; 2] {
        match p["pay"]["Invoice"].is_object() {
            true => ["--payment-file".into(), self.file(p)],
            false => ["--payment".into(), p.to_string()],
        }
    }

    fn review(&self, p: &Value, more: &[&str]) -> Output {
        let [flag, v] = self.given(p);
        let args = ["confidential", "zether-tax-review", &flag, &v];
        self.run(&[&args, more].concat())
    }

    /// The review of `p` as printed.
    fn reviewed(&self, p: &Value, more: &[&str]) -> Value {
        let o = self.review(p, more);
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        last(&o)
    }

    /// The word the review of `p` prints.
    fn word(&self, p: &Value) -> String {
        self.reviewed(p, &[])["confirm"].as_str().unwrap().into()
    }

    fn build(&self, options: &[&str], p: &Value, word: &str, answer: &str) -> Output {
        let [flag, v] = self.given(p);
        let args = [
            "confidential",
            "prepare-zether-tax-payment",
            &flag,
            &v,
            "--confirm",
            word,
        ];
        self.by(&[&["--path", "Gateway"], options].concat(), &args, answer)
    }

    /// `p` reviewed, built by the word printed, answered `y` and sent: its operation, and what the gateway got.
    fn sent(&self, p: &Value) -> (String, Value) {
        let before = self.sends();
        let o = self.build(&[], p, &self.word(p), "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(self.sends(), before + 1, "one send");
        let body = self.chain.lock().unwrap().bodies.last().unwrap().clone();
        (
            last(&o)["op"].as_str().unwrap().into(),
            serde_json::from_str(&body).unwrap(),
        )
    }

    /// Everything a gateway or a node was sent.
    fn sends(&self) -> usize {
        let c = self.chain.lock().unwrap();
        c.bodies.len() + c.sent.len()
    }

    /// How many requests the chain's node and gateway were sent.
    fn asked(&self) -> usize {
        let c = self.chain.lock().unwrap();
        c.requests.len() + c.gw_paths.len() + c.gateway_gets
    }

    /// How many reads of what a payment is built from were made: each asks the token's classes once.
    fn reads(&self) -> usize {
        let sel = hex(&zether_world::confTaxClassesCall::SELECTOR);
        let c = self.chain.lock().unwrap();
        c.requests.iter().filter(|r| r.contains(&sel)).count()
    }

    /// `to` answers `call` with the word `w` from now on; `unanswered` takes the last such answer back.
    fn answers(&self, to: &str, call: Vec<u8>, w: [u8; 32]) {
        let mut c = self.chain.lock().unwrap();
        c.answers.insert(0, (to.into(), hex(&call), hex(&w)));
    }

    fn unanswered(&self) {
        self.chain.lock().unwrap().answers.remove(0);
    }

    /// The seller's tax account is account `a`.
    fn tax_account(&self, a: u32) {
        let seller = B256::from(ua(SELLER));
        let call = zether_world::taxAccountOfCall { seller };
        self.answers(TOKEN, call.abi_encode(), ua(a));
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn lines(o: &Output) -> Vec<Value> {
    let of = |l: &str| serde_json::from_str(l).unwrap();
    out(o).lines().map(of).collect()
}

fn last(o: &Output) -> Value {
    lines(o).pop().unwrap_or_else(|| panic!("{}", err(o)))
}

/// The code of a refusal, `Ok` without one.
fn code(o: &Output) -> String {
    if o.status.success() {
        return "Ok".into();
    }
    let e = err(o);
    // a prompt answered before it is on the same line
    let l = e.lines().last().unwrap();
    let v: Value = serde_json::from_str(&l[l.find('{').unwrap()..]).unwrap();
    v["error"].as_str().unwrap().into()
}

/// Whether `v` has the salt of a reference: a record's `salt`, or a reviewed field's value.
fn shows_salt(v: &Value) -> bool {
    let hexed = |v: &Value| v.as_str().is_some_and(|s| s.starts_with("0x"));
    match v {
        Value::Object(m) => {
            let field =
                v["name"] == "reference.salt" && (hexed(&v["value"]) || hexed(&v["display"]));
            field || m.get("salt").is_some_and(hexed) || m.values().any(shows_salt)
        }
        Value::Array(a) => a.iter().any(shows_salt),
        _ => false,
    }
}

/// The value of the row `k` of `rows`.
fn row(rows: &Value, k: &str) -> Option<String> {
    let r = rows.as_array().unwrap().iter().find(|f| f["name"] == k)?;
    Some(r["value"].as_str().unwrap().into())
}

fn word32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

/// The commitment of a reference.
fn pay_id(salt: &str, pay_no: &str) -> String {
    let of = PayMeta {
        salt: word32(salt),
        pay_no: word32(pay_no),
        save: false,
        schema: 0,
        body: vec![],
    };
    hex(&meta_pay_id_v3(&of).unwrap())
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

/// The flags of `scaas <cmd>` as `scaas commands` lists them.
fn flags(cmd: &str) -> BTreeSet<String> {
    let o = Command::new(BIN).args(["--json", "commands"]).output();
    let all = last(&o.unwrap());
    let all = all["commands"].as_array().unwrap();
    let c = all.iter().find(|c| c["command"] == cmd).unwrap();
    serde_json::from_value(c["flags"].clone()).unwrap()
}

/// `names` as [`flags`] answers them.
fn set<'a>(names: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    names.into_iter().map(String::from).collect()
}

/// `b` as a Solidity `bytes` of the token's at `slot`.
fn put_long(c: &Fake, slot: &[u8; 32], b: &[u8]) {
    put(c, TOKEN, slot, &be(2 * b.len() as u64 + 1));
    let data = scaas_ua::keccak256(slot);
    for (i, x) in (0..).zip(b.as_chunks::<32>().0) {
        put(c, TOKEN, &add(&data, i), x);
    }
}

/// What the token stores at `slot`.
fn word_at(c: &Fake, slot: &[u8; 32]) -> [u8; 32] {
    let c = c.lock().unwrap();
    let w = c.storage.get(&(TOKEN.to_owned(), hex(slot)));
    w.map_or([0; 32], |w| word32(w))
}

/// Part E's frame: the flags are the SDK call's named inputs, a record's file form beside its flag; a record is the SDK's named
/// fields, none added, renamed or defaulted.
#[test]
fn payment_flags_are_the_calls_inputs() {
    let sinks = ["out_file", "stdout"];
    let review = ["payment", "reported", "payment_file"];
    assert_eq!(
        flags("confidential zether-tax-review"),
        set([&review[..], &sinks].concat())
    );
    assert_eq!(
        flags("confidential prepare-zether-tax-payment"),
        set(["payment", "confirm", "payment_file"])
    );
    let w = World::new("fields");
    let p = w.payment("a", "0");
    let of: ZetherTaxPayment = serde_json::from_value(p.clone()).unwrap();
    let of = serde_json::to_value(of).unwrap();
    assert_eq!(keys(&p), keys(&of), "the SDK's fields");
    assert_eq!(code(&w.review(&p, &[])), "Ok", "control");
    let before = w.asked();
    let mut more = p.clone();
    more["note"] = "x".into();
    assert_eq!(code(&w.review(&more, &[])), "Argument", "an unknown field");
    for k in ["batch", "auditor_check", "reference", "valid_until_block"] {
        let mut less = p.clone();
        less.as_object_mut().unwrap().remove(k);
        assert_eq!(code(&w.review(&less, &[])), "Argument", "no {k}");
    }
    assert_eq!(w.asked(), before, "nothing read");
}

/// The review prints what the SDK gives, the salt alone held back, and sends nothing: its word is over the fields and the changes
/// of the whole answer, and what is printed without a sink is that answer but for the salt.
#[test]
fn review_printed_as_given() {
    let w = World::new("review");
    let mut p = w.payment("a", "0");
    p["hidden_fee"] = json!({"payee": hex(&ua(RELAYER)), "amount": "5"});
    (p["auditor"], p["auditor_of"]) = ("include".into(), "recipient".into());
    p["auditor_check"] = 2.into();
    let bare = w.reviewed(&p, &[]);
    let args = ["confidential", "zether-tax-review", "--payment"];
    let whole = w.written(&[], &[&args[..], &[&p.to_string()]].concat());
    let of: ZetherTaxReview = serde_json::from_value(whole.clone()).unwrap();
    let digest = scaas_ua::keccak256(&serde_json::to_vec(&(&of.fields, &of.changes)).unwrap());
    assert_eq!(of.confirm, hex(&digest), "the word is over the answer");
    for (k, want) in [
        ("payment.payee", hex(&ua(SELLER))),
        ("payment.net", "500".into()),
        ("payment.tax", "50".into()),
        ("payment.taxAccount", hex(&ua(TAX))),
        ("payment.taxClass", "1".into()),
        ("payment.hiddenFee", "5".into()),
        ("payment.hiddenFeePayee", hex(&ua(RELAYER))),
        ("auditor", "include".into()),
        ("auditor.ua", hex(&ua(AUDITOR))),
        ("auditor.chosen", "recipient:shared".into()),
        ("auditor.check", "2".into()),
        ("envelope.payee", hex(&ua(SELLER))),
        ("envelope.payee.kemVersion", "1".into()),
        ("envelope.taxAccount", hex(&ua(TAX))),
        ("envelope.taxAccount.kemVersion", "1".into()),
        ("reference.payNo", hex(&PAY_NO)),
    ] {
        assert_eq!(row(&bare["fields"], k), Some(want), "{k}");
    }
    let held = row(&bare["fields"], "reference.salt").unwrap();
    assert!(held.contains("has a salt"), "{held}");
    // the salt put back, the printed review is the whole one
    let mut again = bare.clone();
    let mut its = whole["fields"].as_array().unwrap().iter();
    let at = its.position(|f| f["name"] == "reference.salt").unwrap();
    let field = whole["fields"][at].clone();
    assert_eq!(
        field["value"].as_str().unwrap().len(),
        66,
        "control: it is there"
    );
    again["fields"][at] = field;
    assert_eq!(again, whole);
    assert_eq!(w.sends(), 0, "a review sends nothing");
    w.sent(&p);
}

/// The build takes the word from `--confirm` alone, under `--yes` too, and asks before it sends. The job has the struct's fields under
/// `op.args.args` and the auditor and the proof beside it (ZTX-0021).
#[test]
fn built_on_the_printed_word_alone() {
    let w = World::new("build");
    let p = w.payment("a", "0");
    let none = [
        "confidential",
        "prepare-zether-tax-payment",
        "--payment",
        &p.to_string(),
    ];
    let o = w.by(&["--yes", "--path", "Gateway"], &none, "");
    assert_eq!(code(&o), "Argument", "no word: {}", out(&o));
    let word = w.word(&p);
    let mut other = p.clone();
    other["pay"]["Amounts"]["net"] = "510".into();
    other["pay"]["Amounts"]["tax"] = "51".into();
    let before = w.asked();
    for options in [&[][..], &["--yes"]] {
        for (what, p, word) in [
            ("a word of nothing", &p, &hex(&[1; 32])),
            ("an empty word", &p, &String::new()),
            ("another payment's word", &other, &word),
        ] {
            let o = w.build(options, p, word, "y\n");
            assert_eq!(code(&o), "TaxReadUnconfirmed", "{what}: {}", err(&o));
            assert_eq!(out(&o), "", "{what}: nothing is asked");
        }
        let o = w.by(&[options, &["--path", "Gateway"]].concat(), &none, "y\n");
        assert_eq!(code(&o), "Argument", "no word: {}", out(&o));
    }
    assert_eq!((w.asked(), w.sends()), (before, 0), "nothing read or sent");

    let o = w.build(&[], &p, &word, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = last(&o);
    assert_eq!(shown["entry"], "mtxConfidentialPayWithTax");
    assert!(shown["quote"].is_object(), "{shown}");
    assert_eq!(row(&shown["review"], "payment.net"), Some("500".into()));
    assert_eq!(w.sends(), 0, "sent on n");
    let o = w.build(&[], &p, &word, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(w.sends(), 1, "control: sent once on y");
    let q = w.payment("b", "1");
    let o = w.build(&["--yes"], &q, &w.word(&q), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(w.sends(), 2, "control: `--yes` answers the confirm");

    let job: Value = serde_json::from_str(&w.chain.lock().unwrap().bodies[0]).unwrap();
    assert_eq!(job["op"]["entry"], "mtxConfidentialPayWithTax");
    let beside = keys(&job["op"]["args"]);
    let of = keys(&job["op"]["args"]["args"]);
    let sender = "accSeq sendCounter validUntilBlock salt beneficiaryUA yFrom dOut cDeb sealedMemo net tax relayFee";
    let terms = "taxClass taxRateLo taxFloor taxRateHi taxCap minAmt feeRateLo feeFloor";
    let reference = "payId envelopePayee kemVersionPayee envelopeTax kemVersionTax";
    let want = [sender, terms, reference].join(" ");
    assert_eq!(of, want.split(' ').collect());
    for k in ["args", "auditorUA", "auditorCheck", "proof"] {
        assert!(beside.contains(k), "{k} is beside the struct: {beside:?}");
        assert!(!of.contains(k), "{k} is in the struct");
    }
    assert!(beside.is_disjoint(&of), "a field of the struct is flat");
}

/// Part E's frame, "The review and the build's confirm carry a `salt` too": both name every field but the salt, which is only in the
/// sink the caller names; what is confirmed and what is signed are the same with a sink and without one.
#[test]
fn salt_only_in_the_sink_asked_for() {
    let w = World::new("salt");
    let p = w.payment("a", "0");
    let bare = w.review(&p, &[]);
    let args = [
        "confidential",
        "zether-tax-review",
        "--payment",
        &p.to_string(),
    ];
    let f = w.new_path();
    let filed = w.run(&[&args[..], &["--out-file", &f]].concat());
    let whole: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let salt = row(&whole["fields"], "reference.salt").unwrap();
    assert_eq!(salt.len(), 66);
    let said = |o: &Output| (out(o) + &err(o)).contains(&salt[2..]);
    let asked = w.review(&p, &["--stdout"]);
    assert!(said(&asked), "control: standard output asked for by name");
    assert_eq!(last(&asked), whole);
    assert!(!said(&bare), "the review prints the salt");
    assert!(!said(&filed), "the answer that names the file has the salt");
    assert_eq!(last(&filed), json!({ "file": f }));
    assert_eq!(last(&bare)["confirm"], whole["confirm"], "one digest");

    // what the build shows and signs is of this salt, whichever review gave the word
    let id = pay_id(&salt, &hex(&PAY_NO));
    for v in [&last(&bare), &whole] {
        let word = v["confirm"].as_str().unwrap();
        let o = w.build(&[], &p, word, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(!said(&o), "the confirm prints the salt");
        let rows = &last(&o)["review"];
        assert!(row(rows, "reference.salt").unwrap().contains("has a salt"));
        assert_eq!(row(rows, "reference.payNo"), Some(hex(&PAY_NO)));
        assert_eq!(row(rows, "args.payId"), Some(id.clone()));
    }
    let (_, job) = w.sent(&p);
    assert_eq!(job["op"]["args"]["args"]["payId"], id);
}

/// A signer's review of a prepared payment is a confirm as the build's is: the salt is in none of them.
#[test]
fn prepared_payment_shows_no_salt_in_a_session() {
    let w = World::new("handed");
    let p = w.payment("a", "0");
    let (word, text) = (w.word(&p), p.to_string());
    let c = ["confidential", "prepare-zether-tax-payment"];
    let build = [
        &["--as", "p"],
        &c[..],
        &["--payment", &text, "--confirm", &word],
    ]
    .concat();
    let member = json!({"Ua": {"seed": w.seed, "kind": 256, "account": 0, "index": 0}});
    for (group, call, more) in [
        ("prepared", "review", vec![]),
        ("op", "hand-off", vec![]),
        ("op", "member-sign", vec![]),
        (
            "op",
            "bls-multi-part",
            vec!["--member".to_owned(), member.to_string()],
        ),
    ] {
        let mut of = vec![
            group.to_owned(),
            call.into(),
            "--prepared".into(),
            "p".into(),
        ];
        of.extend(more);
        let text = format!("{}\n{}\n", json!(build), json!(of));
        let o = w.by(&["--yes"], &["session"], &text);
        let shown = lines(&o);
        assert_eq!(shown[0]["handle"], "p", "{}", err(&o));
        let rows = &shown.get(1).unwrap_or_else(|| panic!("{}", err(&o)))["review"];
        let held = row(rows, "reference.salt").unwrap();
        assert!(held.contains("has a salt"), "{group} {call}");
    }
}

/// ZTX-0003: a payment that pays an invoice comes from a file; the invoice's signature is checked before anything is read, and the
/// reference paid is the invoice's.
#[test]
fn invoice_paid_from_a_file() {
    let w = World::new("invoice");
    let signed = w.invoice(&["--sign", "true"]);
    let p = w.paying("a", "0", &signed);
    let before = w.asked();
    let mut bad = p.clone();
    bad["pay"]["Invoice"]["invoice"]["invoice"]["amount"] = "499".into();
    assert_eq!(code(&w.review(&bad, &[])), "QrSignatureInvalid");
    let o = w.build(&["--yes"], &bad, &hex(&[1; 32]), "");
    assert_eq!(code(&o), "QrSignatureInvalid");
    assert_eq!(w.asked(), before, "nothing read");
    let v = w.reviewed(&p, &[]);
    assert!(w.asked() > before, "control: a good one is read for");
    for (k, want) in [
        ("payment.net", "500"),
        ("payment.tax", "50"),
        ("invoice", "signed"),
        ("reference.payNo", &hex(&PAY_NO)),
    ] {
        assert_eq!(row(&v["fields"], k).as_deref(), Some(want), "{k}");
    }
    let (_, job) = w.sent(&p);
    let salt = &signed["invoice"]["reference"]["salt"];
    let id = pay_id(salt.as_str().unwrap(), &hex(&PAY_NO));
    assert_eq!(job["op"]["args"]["args"]["payId"], id);
    // one for another payer, and none but the caller's word that it is unsigned
    let other = hex(&ua(RELAYER));
    let theirs = w.invoice(&["--sign", "false", "--payer", &other]);
    let o = w.review(&w.paying("b", "1", &theirs), &[]);
    assert_eq!(code(&o), "QrPayerMismatch");
    let ours = w.invoice(&["--sign", "false", "--payer", &hex(&ua(BUYER))]);
    let v = w.reviewed(&w.paying("c", "1", &ours), &[]);
    assert_eq!(row(&v["fields"], "invoice"), Some("NOT SIGNED".into()));
}

/// A reference already paid is shown with the operations it names, inside the word: only a build under that word passes. A payment whose
/// review was before the other's send is `PreparedStale` at its own.
#[test]
fn paid_reference_is_named_or_stale() {
    let w = World::new("paid");
    let invoice = w.invoice(&["--sign", "true"]);
    let (a, b) = (w.paying("a", "0", &invoice), w.paying("b", "1", &invoice));
    let c = w.payment("c", "2");
    let (word, mut text) = (w.word(&b), String::new());
    for (n, p) in [("a", &a), ("b", &b), ("c", &c)] {
        let [flag, v] = w.given(p);
        let build = "prepare-zether-tax-payment";
        let word = w.word(p);
        for l in [
            json!(["--as", n, "confidential", build, flag, v, "--confirm", word]),
            json!([
                "--as",
                format!("q{n}"),
                "op",
                "quote",
                "--prepared",
                n,
                "--path",
                "Gateway"
            ]),
        ] {
            text += &format!("{l}\n");
        }
    }
    for n in ["a", "c", "b"] {
        let l = json!(["op", "submit", "--prepared", n, "--quote", format!("q{n}")]);
        text += &format!("{l}\n");
    }
    let o = w.by(&["--yes"], &["session"], &text);
    assert_eq!(code(&o), "PreparedStale", "{}", err(&o));
    assert_eq!(w.sends(), 2, "the first, and the one of another reference");
    let ops: Vec<Value> = lines(&o)
        .into_iter()
        .filter(|l| l["op"].is_string())
        .collect();
    assert_eq!(ops.len(), 2, "{ops:?}");
    let v = w.reviewed(&b, &[]);
    let paid = row(&v["fields"], "warning.paid").unwrap();
    assert!(paid.contains(ops[0]["op"].as_str().unwrap()), "{paid}");
    assert!(!paid.contains(ops[1]["op"].as_str().unwrap()), "{paid}");
    let o = w.build(&["--yes"], &b, &word, "");
    assert_eq!(code(&o), "TaxReadUnconfirmed", "the word before it");
    assert_eq!(w.sends(), 2);
    w.sent(&b);
}

/// Each refusal by its name through the binary beside the same payment without the one thing that is wrong; none sends.
#[test]
fn refusals_by_name() {
    let mut gas = zether_world::gas();
    gas["base"].as_array_mut().unwrap().push(json!({"entry": "mtxConfidentialPayWithTax", "kind": "zether",
        "variant": "legs-2.bounds-2-0.audited.envelopes-2", "gas": 10_000_000, "fresh": true, "regular": 4_000_000}));
    let w = World::priced("refusals", gas);
    let review = |id: &str, change: &dyn Fn(&mut Value)| {
        let mut p = w.payment(id, "0");
        change(&mut p);
        code(&w.review(&p, &[]))
    };
    assert_eq!(review("good", &|_| ()), "Ok", "control");
    let tax = |t: &'static str| move |p: &mut Value| p["pay"]["Amounts"]["tax"] = t.into();
    assert_eq!(review("low", &tax("49")), "TAX_BELOW_FLOOR");
    assert_eq!(review("high", &tax("51")), "TAX_ABOVE_CAP");
    let other = |p: &mut Value| p["token"] = TOKEN.replace("c1", "c2").into();
    assert_eq!(review("token", &other), "TokenUncatalogued");

    let id = B256::from(ua(SELLER));
    let call = zether_world::paymentKemCountCall { ua: id, family: 1 };
    w.answers(World::REGISTRY, call.abi_encode(), [0; 32]);
    assert_eq!(review("key", &|_| ()), "PAY_ENVELOPE_NO_KEY");
    w.unanswered();
    assert_eq!(review("published", &|_| ()), "Ok", "control");

    let listed =
        |a: u32| move |p: &mut Value| p["auditor_of"] = json!({"listed": {"ua": hex(&ua(a))}});
    assert_eq!(review("listed", &listed(RELAYER)), "AuditorNotListed");
    assert_eq!(review("shared", &listed(AUDITOR)), "Ok", "control");
    // the token has a list, and the relayer's account is the seller's own auditor
    let mut modes = word_at(&w.chain, &ROOT);
    modes[31 - 26] = 1;
    put(&w.chain, TOKEN, &ROOT, &modes);
    let entry = map_slot(&ua(RELAYER), &add(&ROOT, 20));
    put(&w.chain, TOKEN, &entry, &be(1));
    let y = w.chain.lock().unwrap().code[&hex(&[0x90 + RELAYER as u8; 20])].clone();
    put_long(&w.chain, &add(&entry, 1), &unhex(&y)[1..]);
    let own = map_slot(&ua(SELLER), &add(&ROOT, 21));
    put(&w.chain, TOKEN, &own, &ua(RELAYER));
    let checked = |of: &'static str| {
        move |p: &mut Value| (p["auditor_check"], p["auditor_of"]) = (2.into(), of.into())
    };
    assert_eq!(review("sender's", &checked("sender")), "AuditorNotAssigned");
    assert_eq!(review("payee's", &checked("recipient")), "Ok", "control");

    // what its review showed no longer fits, or is not covered: refused at the build
    let good = w.payment("good", "0");
    let word = w.word(&good);
    let block = |n| w.chain.lock().unwrap().block_gas_limit = n;
    block(9_300_000);
    let long = "TX_EXCEEDS_CHAIN_LIMIT";
    assert_eq!(code(&w.review(&good, &[])), long);
    assert_eq!(code(&w.build(&["--yes"], &good, &word, "")), long);
    block(60_000_000);
    let mut much = w.payment("much", "0");
    much["pay"]["Amounts"]["net"] = "1500".into();
    much["pay"]["Amounts"]["tax"] = "150".into();
    let more = w.word(&much);
    let o = w.build(&["--yes"], &much, &more, "");
    assert_eq!(code(&o), "BALANCE_BELOW_TOTAL");
    // the balance's 1,000 received a second time, not rolled over
    let account = map_slot(&ua(BUYER), &add(&ROOT, 8));
    for i in 0..2 {
        let data = scaas_ua::keccak256(&add(&account, i));
        let point = (0..4).map(|k| word_at(&w.chain, &add(&data, k)));
        put_long(
            &w.chain,
            &add(&account, i + 2),
            &point.collect::<Vec<_>>().concat(),
        );
    }
    let mut counters = word_at(&w.chain, &add(&account, 4));
    counters[23] += 1;
    put(&w.chain, TOKEN, &add(&account, 4), &counters);
    let o = w.build(&["--yes"], &much, &more, "");
    assert_eq!(code(&o), "RollOverNeeded");
    assert_eq!(w.sends(), 0, "a refusal sends nothing");
    let o = w.build(&["--yes"], &good, &word, "");
    assert_eq!((code(&o), w.sends()), ("Ok".into(), 1), "{}", err(&o));
}

/// ZTX-0005's refresh rule through `--reported`: what a relayer said reaches the SDK as it was given. A refusal of the rule makes the
/// one read, whose changes the person confirms; any other makes none. No word of it is a value of the payment.
#[test]
fn reported_makes_a_read_never_a_value() {
    let w = World::new("reported");
    let mut p = w.payment("a", "0");
    p["reference"]["seal"] = "Payee".into();
    let (op, _) = w.sent(&p);
    w.tax_account(RELAYER);
    let first = w.word(&p);
    let read = w.reads();
    let said = |why: &str| w.reviewed(&p, &["--reported", why]);
    let refusal = || last(&w.run(&["op", "refusal", "--op", &op]))["refusal"].clone();
    assert_eq!(refusal(), Value::Null, "control: none reported");
    let why = "StaleSendCounter(3, 2)";
    let v = said(why);
    assert_eq!(
        (refusal(), w.reads()),
        (why.into(), read),
        "no refusal of the rule"
    );
    assert_eq!(v["changes"], json!([]));
    let account = |v: &Value| row(&v["fields"], "payment.taxAccount").unwrap();
    assert_eq!(account(&v), hex(&ua(TAX)));
    let why = "TaxAccountMismatch(bytes32,bytes32)";
    let v = said(why);
    assert_eq!((refusal(), w.reads()), (why.into(), read + 1), "one read");
    let change = json!({"item": "tax_account", "was": hex(&ua(TAX)), "now": hex(&ua(RELAYER))});
    let changes = v["changes"].as_array().unwrap();
    assert!(changes.contains(&change), "{changes:?}");
    assert_eq!(account(&v), hex(&ua(RELAYER)), "what the chain says");
    let sends = w.sends();
    let o = w.build(&["--yes"], &p, &first, "");
    assert_eq!(code(&o), "TaxReadUnconfirmed", "the change unseen");
    let o = w.build(&[], &p, v["confirm"].as_str().unwrap(), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "control: {}", err(&o));
    assert_eq!(w.sends(), sends);
}

/// A refusal that a new read does not explain: the operation is named while it may land, and once it cannot the same values are
/// `TaxRefusalStands` until a review reads anew.
#[test]
fn standing_refusal_is_named() {
    let w = World::new("stands");
    let mut p = w.payment("a", "0");
    let (op, _) = w.sent(&p);
    let v = w.reviewed(&p, &["--reported", "TaxTermsMismatch()"]);
    assert_eq!(v["changes"], json!([]));
    let live = row(&v["fields"], "warning.live").unwrap();
    assert!(live.contains(&op), "{live}");
    let word = v["confirm"].as_str().unwrap();
    let build = |word: &str| code(&w.build(&["--yes"], &p, word, ""));
    assert_eq!(build(word), "LaneCommitted", "it may land");
    w.chain.lock().unwrap().timestamp += 7_200;
    let o = w.run(&["op", "state", "--op", &op]);
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let read = w.reads();
    assert_eq!(build(word), "TaxRefusalStands");
    assert_eq!((w.reads(), w.sends()), (read, 1), "nothing read or sent");
    p["envelope"]["valid_until"] = (w.until + 14_400).into();
    w.sent(&p);
    assert_eq!(w.reads(), read + 1, "read anew by the review");
}
