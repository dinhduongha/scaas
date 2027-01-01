// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from a Zether balance through the binary (the Zether L6 plan's Part E, Tasks 19, 20 and 23; ZTX-0005, ZTX-0021,
//! ABS-0007, OPL-0008), on the SDK tests' fake chain and gateway (local only) with the token of `common/zether_world.rs`. What is said not to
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
        let chains = json!({"chain_profiles": [{"key": "local", "family": "Evm", "chain_id": fake_chain::CHAIN_ID,
            "chain_uid": fake_chain::uid(), "rpc": [{"url": rpc}], "gateways": [{"url": gw}], "finality": "Finalized",
            "tx_gas_cap": 16777216, "registry": World::REGISTRY, "factory": World::FACTORY, "router": null,
            "max_valid_secs": null, "gas": gas}]});
        std::fs::write(dir.join("chains"), chains.to_string()).unwrap();
        let mut w = World {
            _rt: rt,
            chain,
            base: vec![],
            dir,
            seed: String::new(),
            until: now + 3_600,
        };
        w.restored("root");
        w
    }

    /// From here on another user profile, in the new data directory `root`, whose seed is the same [`WORDS`] and which knows nothing
    /// of any payment.
    fn restored(&mut self, root: &str) {
        let at = |n: &str| self.dir.join(n).to_str().unwrap().to_owned();
        let (root, chains) = (at(root), at("chains"));
        let base = ["--json", "--data-dir", &root, "--chain-profiles", &chains];
        self.base = base.map(String::from).to_vec();
        let protect = [
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ];
        let o = self.scaas(&[], &protect, "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        self.base
            .extend(["--profile-passphrase-fd", "3"].map(String::from));
        let import = "vault import-words --label m --words-fd 0 --vault-passphrase-fd 4";
        let import: Vec<_> = import.split(' ').collect();
        let o = self.scaas(&[], &import, &format!("{WORDS}\n"));
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        self.seed = last(&o)["id"].as_str().unwrap().into();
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
        let (op, _, job) = self.sent_as(p);
        (op, job)
    }

    /// [`Self::sent`] with the digest the chain names it by, second.
    fn sent_as(&self, p: &Value) -> (String, String, Value) {
        let before = self.sends();
        let o = self.build(&[], p, &self.word(p), "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(self.sends(), before + 1, "one send");
        let body = self.chain.lock().unwrap().bodies.last().unwrap().clone();
        let all = lines(&o);
        let asked = all.iter().find(|l| l["prepared"].is_string()).unwrap();
        (
            last(&o)["op"].as_str().unwrap().into(),
            asked["prepared"].as_str().unwrap().into(),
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
    // the account's next payment waits for its landing (OPL-0005)
    let all = lines(&o);
    let asked = all.iter().find(|l| l["prepared"].is_string()).unwrap();
    w.executed(asked["prepared"].as_str().unwrap());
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
/// review was before the other's send is `PreparedStale` at its own, and one of another reference is not. The two payments are of two
/// accounts of the wallet, which wait for nothing of one another (OPL-0005): the reference alone refuses.
#[test]
fn paid_reference_is_named_or_stale() {
    for same in [false, true] {
        let w = World::new(if same { "paid" } else { "fresh" });
        zether_world::fund(&w.chain, TOKEN, RELAYER, 2_000);
        let invoice = w.invoice(&["--sign", "true"]);
        let other = |id: &str, mut p: Value| {
            (p["account"], p["payment"]) = (RELAYER.into(), id.into());
            p
        };
        let a = w.paying("a", "0", &invoice);
        let b = match same {
            true => other("b", a.clone()),
            false => other("b", w.payment("b", "0")),
        };
        let (word, mut text) = (w.word(&b), String::new());
        for (n, p) in [("a", &a), ("b", &b)] {
            let [flag, v] = w.given(p);
            let build = "prepare-zether-tax-payment";
            let word = w.word(p);
            let q = format!("q{n}");
            for l in [
                json!(["--as", n, "confidential", build, flag, v, "--confirm", word]),
                json!([
                    "--as",
                    q,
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
        for n in ["a", "b"] {
            let l = json!(["op", "submit", "--prepared", n, "--quote", format!("q{n}")]);
            text += &format!("{l}\n");
        }
        let o = w.by(&["--yes"], &["session"], &text);
        if !same {
            assert_eq!(code(&o), "Ok", "another reference: {}", err(&o));
            assert_eq!(w.sends(), 2);
            continue;
        }
        assert_eq!(code(&o), "PreparedStale", "{}", err(&o));
        assert_eq!(w.sends(), 1, "the first alone");
        let all = lines(&o);
        let of = |k: &str| all.iter().find_map(|l| l[k].as_str()).unwrap();
        w.executed(of("prepared"));
        let (free, digest, _) = w.sent_as(&other("c", w.payment("c", "0")));
        w.executed(&digest);
        let v = w.reviewed(&b, &[]);
        let paid = row(&v["fields"], "warning.paid").unwrap();
        assert!(paid.contains(of("op")), "{paid}");
        assert!(!paid.contains(&free), "{paid}");
        let o = w.build(&["--yes"], &b, &word, "");
        assert_eq!(code(&o), "TaxReadUnconfirmed", "the word before it");
        assert_eq!(w.sends(), 2);
        w.sent(&b);
    }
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
    // a review that hands on what a relayer said is one that reads anew
    p["envelope"]["valid_until"] = (w.until + 14_400).into();
    let v = w.reviewed(&p, &["--reported", "TaxTermsMismatch()"]);
    assert_eq!(w.reads(), read + 1, "read anew by the review");
    let o = w.build(&["--yes"], &p, v["confirm"].as_str().unwrap(), "");
    assert_eq!((code(&o), w.sends()), ("Ok".into(), 2), "{}", err(&o));
}

impl World {
    /// The flags every read of account `a`'s own payments takes.
    fn account(&self, cmd: &'static str, a: u32) -> Vec<String> {
        let a = a.to_string();
        let args = [
            &["confidential", cmd, "--seed", &self.seed, "--account", &a][..],
            &["--chain", "local", "--token", TOKEN],
            &["--table-bits", "18", "--bound-bits", "18"],
        ];
        args.concat().into_iter().map(String::from).collect()
    }

    /// `cmd` for account `a` with `more` flags.
    fn read(&self, cmd: &'static str, a: u32, more: &[&str]) -> Output {
        let args = self.account(cmd, a);
        let args: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .chain(more.iter().copied())
            .collect();
        self.run(&args)
    }

    /// The answer of [`Self::read`] as written to a file.
    fn told(&self, cmd: &'static str, a: u32, more: &[&str]) -> Value {
        let args = self.account(cmd, a);
        let args: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .chain(more.iter().copied())
            .collect();
        self.written(&[], &args)
    }

    fn credits(&self, a: u32, handled: &str) -> Value {
        self.told("zether-tax-credits", a, &["--handled", handled])
    }

    fn listed(&self, from: &str) -> Value {
        self.told("zether-tax-sent", BUYER, &["--from", from])
    }

    /// `p` sent and landed, credited to `receivers`: its entry.
    fn landed(&self, p: &Value, receivers: &[u32]) -> [u8; 32] {
        let (_, digest, job) = self.sent_as(p);
        self.executed(&digest);
        zether_world::land(&self.chain, &job["op"]["args"]["args"], receivers)
    }

    /// Three payments to the seller, at the buyer's counters 0, 1 and 64 and the seller's credits 1, 2 and 65: one of an invoice
    /// with a hidden fee and both envelopes, one with the payee's alone, one with none. The invoice, and the entries.
    fn three(&self) -> (Value, [[u8; 32]; 3]) {
        let invoice = self.invoice(&["--sign", "true"]);
        let mut a = self.paying("a", "0", &invoice);
        a["hidden_fee"] = json!({"payee": hex(&ua(RELAYER)), "amount": "5"});
        let sealed = |id: &str, batch: &str, seal: &str| {
            let mut p = self.payment(id, batch);
            p["reference"]["seal"] = seal.into();
            p
        };
        let first = self.landed(&a, &[SELLER, TAX, RELAYER]);
        let second = self.landed(&sealed("b", "1", "Payee"), &[SELLER, TAX]);
        // untaxed ones between, which a read passes over
        self.counters(BUYER, 0..8, 64);
        self.counters(SELLER, 16..24, 64);
        // each a shield, as the token records it (PFS-0001): 1 unit at block 7, another payer
        let shields = map_slot(&ua(SELLER), &add(&ROOT, 25));
        let mut w = [0xa5; 32];
        w[..12].copy_from_slice(&[0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 1]);
        for seq in 3..=64 {
            put(&self.chain, TOKEN, &map_slot(&be(seq), &shields), &w);
        }
        let third = self.landed(&sealed("c", "2", "HandedOver"), &[SELLER, TAX]);
        (invoice, [first, second, third])
    }

    /// The counter at `of` in account `a`'s counters word is `n`.
    fn counters(&self, a: u32, of: std::ops::Range<usize>, n: u64) {
        let at = add(&map_slot(&ua(a), &add(&ROOT, 8)), 4);
        let mut w = word_at(&self.chain, &at);
        w[of].copy_from_slice(&n.to_be_bytes());
        put(&self.chain, TOKEN, &at, &w);
    }

    /// The sender of the entry `e` as the token records it is account `a`.
    fn paid_by(&self, e: &[u8; 32], a: u32) {
        let at = add(&map_slot(e, &add(&ROOT, 18)), 1);
        put(&self.chain, TOKEN, &at, &ua(a));
    }

    /// What `f` answers, and every request made meanwhile, by what it asks.
    fn asking<T>(&self, f: impl FnOnce() -> T) -> (T, Vec<String>) {
        let took = |w: &World| {
            let mut c = w.chain.lock().unwrap();
            let gets = std::mem::take(&mut c.gateway_gets);
            let mut all = vec![format!("gateway {gets}")];
            all.append(&mut c.gw_paths);
            for r in std::mem::take(&mut c.requests) {
                let calls = match serde_json::from_str(&r).unwrap() {
                    Value::Array(calls) => calls,
                    call => vec![call],
                };
                let of = |x: &Value| format!("{} {}", x["method"], x["params"]);
                all.extend(calls.iter().map(of));
            }
            all.sort();
            all
        };
        took(self);
        let t = f();
        (t, took(self))
    }
}

/// `of` each of `rows`, in order.
fn each(rows: &Value, of: &str) -> Vec<Value> {
    let rows = rows.as_array().unwrap().iter();
    rows.map(|r| r[of].clone()).collect()
}

/// Part E's frame: one flag per field of a call's request, a record's file form and an answer's sinks beside them.
#[test]
fn read_flags_are_the_calls_inputs() {
    use scaas_sdk::confidential::*;
    let own = json!({"seed": "s", "account": 0, "chain": "c", "token": "t"});
    let with = |more: Value| {
        let mut v = own.clone();
        let m = more.as_object().unwrap().clone();
        v.as_object_mut().unwrap().extend(m);
        v
    };
    fn fields<T: serde::de::DeserializeOwned + serde::Serialize>(v: Value) -> BTreeSet<String> {
        let t: T = serde_json::from_value(v).unwrap();
        set(keys(&serde_json::to_value(t).unwrap()))
    }
    let credits = fields::<ZetherTaxCreditsRequest>(with(json!({"handled": 0})));
    let sent = fields::<ZetherTaxSentRequest>(with(json!({"from": 0})));
    let invoice = fields::<ZetherTaxInvoiceRequest>(with(json!({"sign": false})));
    for (cmd, mut want) in [
        ("credits", credits),
        ("sent", sent),
        ("invoice", invoice),
        (
            "invoice-check",
            set(["buyer", "chain", "invoice", "invoice_file"]),
        ),
    ] {
        want.extend(set(["out_file", "stdout"]));
        assert_eq!(flags(&format!("confidential zether-tax-{cmd}")), want);
    }
    let want = set(["credit", "meant", "credit_file", "meant_file"]);
    assert_eq!(flags("confidential zether-tax-match"), want);
}

/// ZTX-0023: 65 credits are two calls by the caller's own count; one that does not hold together is named by its position and hides no
/// other; what is asked says nothing of it.
#[test]
fn credits_over_two_pages() {
    let w = World::new("credits");
    let (_, [_, second, _]) = w.three();
    let one = w.credits(SELLER, "0");
    assert_eq!(
        keys(&one),
        keys(
            &json!({"credits": 0, "refused": 0, "handled": 0, "complete": 0, "block": 0, "sources": 0})
        )
    );
    assert_eq!(each(&one["credits"], "pending_seq"), [1, 2]);
    assert_eq!(
        (&one["handled"], &one["complete"]),
        (&json!(64), &json!(false))
    );
    let two = w.credits(SELLER, "64");
    assert_eq!(
        each(&two["credits"], "pending_seq"),
        [65],
        "the second page"
    );
    assert_eq!(
        (&two["handled"], &two["complete"]),
        (&json!(65), &json!(true))
    );
    assert_eq!((&one["refused"], &two["refused"]), (&json!([]), &json!([])));
    // the envelope is not there, and the reference is said to be none
    assert_eq!(
        two["credits"][0].get("reference"),
        Some(&Value::Null),
        "a reference where none opened"
    );

    let (_, whole) = w.asking(|| w.credits(SELLER, "0"));
    assert!(whole.len() > 20, "control: the read asks");
    w.paid_by(&second, TAX);
    let (bad, asked) = w.asking(|| w.credits(SELLER, "0"));
    assert_eq!(bad["refused"], json!([2]), "named by its position");
    assert_eq!(each(&bad["credits"], "pending_seq"), [1]);
    assert_eq!(
        (&bad["handled"], &bad["complete"]),
        (&json!(64), &json!(false))
    );
    assert!(asked == whole, "a request that follows what was opened");

    let sink = ["--out-file", &w.new_path()];
    let read = |more: &[&str]| code(&w.read("zether-tax-credits", SELLER, &[more, &sink].concat()));
    assert_eq!(
        read(&["--handled", "66"]),
        "Argument",
        "past the last credit"
    );
    let (o, asked) = w.asking(|| read(&[]));
    assert_eq!(o, "Argument", "no count is defaulted");
    assert_eq!(asked, ["gateway 0"], "nothing read");
    let other = TOKEN.replace("c1", "c2");
    let args = w.account("zether-tax-credits", SELLER);
    let args = args
        .iter()
        .map(|a| if a == TOKEN { &other } else { a }.as_str());
    let args: Vec<_> = args.chain(["--handled", "0"]).chain(sink).collect();
    assert_eq!(code(&w.run(&args)), "TokenUncatalogued");
}

/// ZTX-0023, ZTX-0003: the payee, the tax account and the fee payee of one payment read it by the same command, each its own leg's amount
/// and no other; the seller's match of it against its invoice gives five booleans and asks nothing.
#[test]
fn one_payment_read_by_each_receiver() {
    let w = World::new("receivers");
    let invoice = w.invoice(&["--sign", "true"]);
    let mut p = w.paying("a", "0", &invoice);
    p["hidden_fee"] = json!({"payee": hex(&ua(RELAYER)), "amount": "5"});
    let entry = w.landed(&p, &[SELLER, TAX, RELAYER]);
    let reference = &invoice["invoice"]["reference"];
    let [salt, no] = ["salt", "pay_no"].map(|k| reference[k].as_str().unwrap());
    let mut credits = vec![];
    for (a, receiver, amount, opens) in [
        (SELLER, "Payee", "500", true),
        (TAX, "TaxAccount", "50", true),
        (RELAYER, "FeePayee", "5", false),
    ] {
        let v = w.credits(a, "0");
        let want = json!({"pending_seq": 1, "receiver": receiver, "amount": amount, "from_ua": hex(&ua(BUYER)),
            "entry_ref": hex(&entry), "nullifier": null, "tax_class": 1, "pay_id": pay_id(salt, no), "payee": hex(&ua(SELLER)),
            "tax_account": hex(&ua(TAX)), "reference": if opens { reference.clone() } else { Value::Null },
            "landing": {"terms": {"id": 1, "retired": false, "mode": 1, "rate_min_ppm": 100_000, "floor": 0,
                "rate_max_ppm": 100_000, "cap": 0}, "min_amt": 0, "fee_rate_min_ppm": 10_000, "fee_floor": 0, "fee": "0"},
            "second_auditor": null});
        assert_eq!(
            v["credits"],
            json!([want]),
            "nothing derived, nothing left out"
        );
        assert_eq!((&v["handled"], &v["complete"]), (&json!(1), &json!(true)));
        credits.push(want);
    }
    let matched = |credit: &Value, net: &str, class: u8, rate: u32, salt: &str| {
        let meant = json!({"net": net, "class": class, "tax_rate_ppm": rate, "tax_amount": null,
            "reference": {"salt": salt, "pay_no": no}});
        let (credit, meant) = (w.file(credit), w.file(&meant));
        let args = ["--credit-file", &credit, "--meant-file", &meant];
        w.asking(|| w.run(&[&["confidential", "zether-tax-match"][..], &args].concat()))
    };
    for (net, class, rate, salt, want) in [
        ("500", 1, 100_000, salt, [true, true, true, true]),
        ("499", 1, 100_000, salt, [false, true, true, true]),
        ("500", 2, 100_000, salt, [true, false, true, true]),
        ("500", 1, 90_000, salt, [true, true, false, true]),
        ("500", 1, 100_000, &hex(&[1; 32]), [true, true, true, false]),
    ] {
        let (o, asked) = matched(&credits[0], net, class, rate, salt);
        let [net, class, tax, reference] = want;
        let paid = net && class && tax && reference;
        let want =
            json!({"net": net, "class": class, "tax": tax, "reference": reference, "paid": paid});
        assert_eq!(last(&o), want, "{}", err(&o));
        assert_eq!(asked, ["gateway 0"], "a match asks nothing");
    }
    for c in &credits[1..] {
        let (o, asked) = matched(c, "500", 1, 100_000, salt);
        assert_eq!(code(&o), "Argument", "{}", c["receiver"]);
        assert_eq!(asked, ["gateway 0"], "a refused match asks nothing");
    }
}

/// ZTX-0033: the payer's list over two calls by the caller's own count, each envelope in one of its three forms; what is asked says
/// nothing of what opened, and a payment that does not hold together is named and hides no other.
#[test]
fn payments_over_two_pages() {
    let w = World::new("sent");
    let (invoice, [first, second, _]) = w.three();
    let one = w.listed("0");
    let fields =
        json!({"payments": 0, "refused": 0, "next": 0, "complete": 0, "block": 0, "block_hash": 0});
    assert_eq!(keys(&one), keys(&fields));
    assert_eq!(each(&one["payments"], "send_counter"), [0, 1]);
    assert_eq!(
        (&one["next"], &one["complete"]),
        (&json!(64), &json!(false))
    );
    let block = w.chain.lock().unwrap().finalized;
    let at = (json!(block), json!(fake_chain::hash_of(block)));
    assert_eq!((&one["block"], &one["block_hash"]), (&at.0, &at.1));
    let two = w.listed("64");
    assert_eq!(
        each(&two["payments"], "send_counter"),
        [64],
        "the second page"
    );
    assert_eq!((&two["next"], &two["complete"]), (&json!(65), &json!(true)));
    let opened = json!({"Opened": {"reference": invoice["invoice"]["reference"]}});
    let paid = &one["payments"][0];
    for (k, want) in [
        ("entry_ref", json!(hex(&first))),
        ("net", json!("500")),
        ("tax", json!("50")),
        ("hidden_fee", json!("5")),
        ("fee_payee", json!(hex(&ua(RELAYER)))),
        ("payee_reference", opened.clone()),
        ("tax_reference", opened.clone()),
    ] {
        assert_eq!(paid[k], want, "{k}");
    }
    let forms = |v: &Value| ["payee_reference", "tax_reference"].map(|k| v[k].clone());
    let other = forms(&one["payments"][1]);
    assert!(other[0]["Opened"].is_object(), "{other:?}");
    assert_eq!(other[1], "NoEnvelope");
    assert_eq!(forms(&two["payments"][0]), ["NoEnvelope", "NoEnvelope"]);

    // the seller's key of that version is the tax account's now: its envelopes do not open again
    let (_, whole) = w.asking(|| w.listed("0"));
    assert!(whole.len() > 20, "control: the read asks");
    {
        let mut c = w.chain.lock().unwrap();
        let of = |a: u32| hex(&[0xb0 + a as u8; 20]);
        let key = c.code[&of(TAX)].clone();
        c.code.insert(of(SELLER), key);
    }
    let (v, asked) = w.asking(|| w.listed("0"));
    assert_eq!(
        forms(&v["payments"][0]),
        [json!("Unavailable"), opened],
        "one that does not open again"
    );
    assert_eq!(forms(&v["payments"][1]), ["Unavailable", "NoEnvelope"]);
    assert_eq!(each(&v["payments"], "net"), ["500", "500"]);
    assert!(asked == whole, "a request that follows what was opened");
    // the salt in the second payment's record is another
    let blob = word_at(&w.chain, &map_slot(&second, &add(&ROOT, 10)));
    {
        let mut c = w.chain.lock().unwrap();
        let code = c.code.get_mut(&hex(&blob[12..])).unwrap();
        code.replace_range(4..6, if &code[4..6] == "00" { "01" } else { "00" });
    }
    let (v, asked) = w.asking(|| w.listed("0"));
    assert_eq!(v["refused"], json!([1]), "named by its counter");
    assert_eq!(each(&v["payments"], "send_counter"), [0]);
    assert_eq!((&v["next"], &v["complete"]), (&json!(64), &json!(false)));
    assert!(asked == whole, "a request that follows a refusal");

    let sink = ["--out-file", &w.new_path()];
    let read = |more: &[&str]| code(&w.read("zether-tax-sent", BUYER, &[more, &sink].concat()));
    assert_eq!(read(&["--from", "66"]), "Argument", "past the counter");
    let (o, asked) = w.asking(|| read(&[]));
    assert_eq!(o, "Argument", "no count is defaulted");
    assert_eq!(asked, ["gateway 0"], "nothing read");
}

/// The invoice asks at every call, says what it states and whether it is signed, and its check reads the file it was written to.
#[test]
fn invoice_made_then_checked() {
    let w = World::new("issued");
    let no = hex(&PAY_NO);
    let make = |more: &[&str], answer: &str| {
        let f = w.new_path();
        let args = [
            &["confidential", "zether-tax-invoice", "--seed", &w.seed][..],
            &["--account", "1", "--chain", "local", "--token", TOKEN],
            &["--amount", "500", "--pay-no", &no, "--out-file", &f],
            more,
        ];
        let o = w.by(&[], &args.concat(), answer);
        let made = std::fs::read(&f).ok();
        (
            o,
            made.map(|b| serde_json::from_slice::<Value>(&b).unwrap()),
        )
    };
    let buyer = hex(&ua(BUYER));
    let check = |v: &Value| {
        let f = w.file(v);
        let args = ["--chain", "local", "--buyer", &buyer, "--invoice-file", &f];
        w.asking(|| w.run(&[&["confidential", "zether-tax-invoice-check"][..], &args].concat()))
    };
    for sign in ["true", "false"] {
        let more = ["--tax-rate-ppm", "100000", "--sign", sign];
        let (o, made) = make(&more, "n\n");
        assert_eq!((code(&o), made), ("NotConfirmed".into(), None));
        let said = out(&o) + &err(&o);
        assert!(
            !said.contains("signature") && !said.contains("chain_uid"),
            "{said}"
        );
        let (o, made) = make(&more, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let made = made.unwrap();
        let i = &made["invoice"];
        assert_eq!(
            (&i["to"], &i["amount"]),
            (&json!(hex(&ua(SELLER))), &json!("500"))
        );
        assert_eq!(
            (&i["tax_rate_ppm"], &i["tax_amount"]),
            (&json!(100_000), &Value::Null)
        );
        assert!(
            keys(i).iter().all(|k| !k.contains("class")),
            "it states no class"
        );
        assert_eq!(made["signed"].is_object(), sign == "true");
        assert_eq!(
            made.get("signed").unwrap().is_null(),
            sign == "false",
            "it says so"
        );
        let (o, asked) = check(&made);
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let v = last(&o);
        assert_eq!(v["signed"], sign == "true");
        assert_eq!(v["invoice"]["amount"], "500");
        assert_eq!(asked, ["gateway 0"], "a check reads nothing");
        if sign == "true" {
            let mut bad = made.clone();
            bad["invoice"]["amount"] = "499".into();
            let (o, asked) = check(&bad);
            assert_eq!(code(&o), "QrSignatureInvalid");
            assert_eq!(out(&o), "");
            assert_eq!(asked, ["gateway 0"], "nothing read");
        }
    }
    // two taxes, which no request has
    let (o, made) = make(
        &[
            "--tax-rate-ppm",
            "100000",
            "--tax-amount",
            "50",
            "--sign",
            "true",
        ],
        "y\n",
    );
    assert_eq!(
        (code(&o), made),
        ("QrMalformed".into(), None),
        "nothing built"
    );
    assert_eq!(w.sends(), 0);
}

/// Task 23: a payment after a restart. Every run of `scaas` is a process of its own that knows of an earlier one what the
/// user profile and the chain tell it, so each run below is the restart of the one before.
impl World {
    /// The operation of the digest `d` landed, final: the next nonce of every lane, which this chain counts as one.
    fn executed(&self, d: &str) {
        let mut c = self.chain.lock().unwrap();
        *c.nonces.entry(TOKEN.into()).or_default() += 1;
        let n = c.finalized;
        c.logs.push(fake_chain::executed_log(TOKEN, d, n, false));
    }

    /// The state `op state` answers of `op`: its variant's name.
    fn state(&self, op: &str) -> String {
        let o = self.run(&["op", "state", "--op", op]);
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        last(&o).as_object().unwrap().keys().next().unwrap().clone()
    }

    /// `o` is refused as `name`, with nothing shown to confirm and nothing sent since `before`, and says no more of the payment: an
    /// exit of 1, as of any refusal whose operation may have been sent, and no word that it was not made.
    fn refused(&self, o: &Output, name: &str, before: usize) {
        let said = format!("{}{}", out(o), err(o));
        assert_eq!(code(o), name, "{said}");
        assert_eq!(o.status.code(), Some(1), "{said}");
        assert!(!said.contains("\"review\""), "something was built: {said}");
        for no in [
            "not paid",
            "nothing",
            "not sent",
            "not signed",
            "failed",
            "cancel",
        ] {
            assert!(!said.to_lowercase().contains(no), "`{no}`: {said}");
        }
        assert_eq!(self.sends(), before, "something was sent");
    }

    /// The review of `p` and its build under `word` are both refused as `name`.
    fn both_refused(&self, p: &Value, word: &str, name: &str) {
        let before = self.sends();
        self.refused(&self.build(&["--yes"], p, word, ""), name, before);
        self.refused(&self.review(p, &[]), name, before);
    }

    /// The chain profiles name a second chain, "far", which nothing is asked of.
    fn and_far(&self) {
        let f = self.dir.join("chains");
        let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        let mut far = v["chain_profiles"][0].clone();
        (far["key"], far["chain_uid"]) = ("far".into(), hex(&[0x77; 32]).into());
        far["rpc"] = json!([{"url": "http://127.0.0.1:9"}]);
        far["gateways"] = far["rpc"].clone();
        v["chain_profiles"].as_array_mut().unwrap().push(far);
        std::fs::write(f, v.to_string()).unwrap();
    }

    /// The user profile exported, and from here on the one imported from that export: its rows are there, what a payment was built
    /// from is not.
    fn imported(&mut self) {
        let x = self.new_path();
        let export = ["profile", "export", "--path", &x];
        let fds = ["--confirm-name-fd", "0", "--export-passphrase-fd", "4"];
        let o = self.scaas(&[], &[export, fds].concat(), "default\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        self.base.truncate(5);
        let preview = ["--as", "r", "profile", "import-preview", "--path", &x];
        let import = ["profile", "import", "--review", "r", "--name", "copy"];
        let text = format!(
            "{}\n{}\n",
            json!([&preview[..], &["--export-passphrase-fd", "3"]].concat()),
            json!([&import[..], &["--new-profile-passphrase-fd", "4"]].concat())
        );
        let o = self.scaas(&[], &["session"], &text);
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let copy = ["--profile", "copy", "--profile-passphrase-fd", "3"];
        self.base.extend(copy.map(String::from));
        let o = self.scaas(&[], &["vault", "seeds"], "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        self.seed = last(&o)[0]["id"].as_str().unwrap().into();
    }
}

/// Sent and not landed: the review goes on, and names what may still land where a relayer refused it; from another account, of
/// another token or of another chain it is `LaneCommitted`. The operation the first process printed is followed by its id, and a
/// resume sends nothing again.
#[test]
fn a_payment_sent_is_not_made_twice() {
    let w = World::new("inflight");
    w.and_far();
    let p = w.payment("a", "0");
    let word = w.word(&p);
    let (op, digest, _) = w.sent_as(&p);
    let sends = w.sends();
    assert_eq!(w.state(&op), "InFlight");
    let o = w.run(&["op", "resume"]);
    assert_eq!(last(&o), json!({"resumed": 0}), "{}", err(&o));
    let live = |v: &Value| row(&v["fields"], "warning.live");
    assert_eq!(live(&w.reviewed(&p, &[])), None, "control: none refused it");
    let v = w.reviewed(&p, &["--reported", "TaxTermsMismatch()"]);
    let want = format!(
        "refused by a relayer and still able to land: {op} until {}",
        w.until
    );
    assert_eq!(live(&v), Some(want));
    for (k, other) in [
        ("account", json!(RELAYER)),
        ("token", TOKEN.replace("c1", "c2").into()),
        ("chain", "far".into()),
    ] {
        let mut p = p.clone();
        p[k] = other;
        w.both_refused(&p, &word, "LaneCommitted");
    }
    // another payment of the account waits for it too, on any lane (OPL-0005), and goes once it landed
    let b = w.payment("b", "1");
    let o = w.build(&["--yes"], &b, &w.word(&b), "");
    w.refused(&o, "LaneCommitted", sends);
    assert_eq!(w.sends(), sends, "a review, a state or a resume sent");
    w.executed(&digest);
    w.sent(&b);
}

/// Landed: the review and the build say so, before a state was asked for and after, on any lane; another payment is sent.
#[test]
fn a_payment_landed_is_said_by_name() {
    let w = World::new("landed");
    let p = w.payment("a", "0");
    let word = w.word(&p);
    let (op, digest, _) = w.sent_as(&p);
    w.executed(&digest);
    for lane in ["0", "1"] {
        let mut p = p.clone();
        p["batch"] = lane.into();
        w.both_refused(&p, &word, "PaymentLanded");
    }
    assert_eq!(w.state(&op), "Landed");
    w.both_refused(&p, &word, "PaymentLanded");
    w.sent(&w.payment("b", "0"));
}

/// The nonce spent and no landing seen: whether it was paid is not known, and neither the text nor the exit says that it was not.
#[test]
fn a_spent_nonce_is_never_said_to_be_unpaid() {
    let w = World::new("spent");
    let p = w.payment("a", "0");
    let word = w.word(&p);
    let (op, _) = w.sent(&p);
    w.chain.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    w.both_refused(&p, &word, "PaymentNonceSpent");
    assert_eq!(w.state(&op), "Consumed");
    w.both_refused(&p, &word, "PaymentNonceSpent");
    w.sent(&w.payment("b", "0"));
}

/// The kept record lost, by an import of the user profile as it was once the payment was sent: the review reads anew and says that an
/// operation of it may still land, the word shown before confirms nothing, and nothing is built beside that operation.
#[test]
fn a_lost_record_is_said_and_waited_for() {
    let mut w = World::new("lost");
    let p = w.payment("a", "0");
    let word = w.word(&p);
    let (op, digest, _) = w.sent_as(&p);
    assert_eq!(
        row(&w.reviewed(&p, &[])["fields"], "warning.record"),
        None,
        "control: the record is there"
    );
    w.imported();
    let mut p = p.clone();
    p["seed"] = w.seed.clone().into();
    let (read, sends) = (w.reads(), w.sends());
    let v = w.reviewed(&p, &[]);
    assert_eq!(w.reads(), read + 1, "read anew");
    let said = "what this payment was built from was lost and is read anew; an operation of it may still land";
    assert_eq!(row(&v["fields"], "warning.record").as_deref(), Some(said));
    assert_eq!(row(&v["fields"], "warning.live"), None, "none refused it");
    let build = |word: &str| w.build(&["--yes"], &p, word, "");
    w.refused(&build(&word), "TaxReadUnconfirmed", sends);
    let again = v["confirm"].as_str().unwrap();
    w.refused(&build(again), "LaneCommitted", sends);
    w.executed(&digest);
    let o = w.run(&["op", "follow-imported", "--op", &op]);
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    w.both_refused(&p, again, "PaymentLanded");
    w.sent(&w.payment("b", "0"));
}

/// Another call changed the payment between its build and its send: `PreparedStale`, review it again. A user profile is one process's
/// at a time, so both builds are of one session; they are of two accounts, of which neither keeps the other back (OPL-0005): what
/// was sent of the payment itself refuses the second.
#[test]
fn a_payment_changed_meanwhile_is_reviewed_again() {
    let w = World::new("stale");
    zether_world::fund(&w.chain, TOKEN, RELAYER, 2_000);
    // the invoice's reference: one drawn here is drawn anew with each record, and is in the word
    let x = w.paying("a", "0", &w.invoice(&["--sign", "true"]));
    let mut y = x.clone();
    y["account"] = RELAYER.into();
    let words = [("x", &x), ("y", &y)].map(|(n, p)| (n, w.given(p), w.word(p)));
    let mut text = String::new();
    let mut add = |l: Value| text += &format!("{l}\n");
    for (n, [flag, v], word) in &words {
        // each account's review replaces the record that the other's build was made from
        add(json!(["confidential", "zether-tax-review", flag, v]));
        let build = ["confidential", "prepare-zether-tax-payment"];
        let given = [flag, v, "--confirm", word];
        add(json!([&["--as", n], &build[..], &given].concat()));
        let quote = ["op", "quote", "--prepared", n, "--path", "Gateway"];
        add(json!([&["--as", &format!("q{n}")], &quote[..]].concat()));
    }
    for n in ["x", "y"] {
        let q = format!("q{n}");
        add(json!(["op", "submit", "--prepared", n, "--quote", q]));
    }
    let o = w.by(&["--yes"], &["session"], &text);
    assert_eq!(code(&o), "PreparedStale", "{}", err(&o));
    assert_eq!(w.sends(), 1, "the first alone");
    w.reviewed(&x, &[]);
}

/// The seller's credits and, on a user profile restored from its seed, the payer's payments: each process goes on from the count the
/// one before gave, none twice and none passed over.
#[test]
fn a_read_goes_on_from_the_last_ones_count() {
    let mut w = World::new("count");
    let (_, entries) = w.three();
    w.restored("again");
    let all = entries.map(|e| json!(hex(&e)));
    for (cmd, a, flag, list, next) in [
        (
            "zether-tax-credits",
            SELLER,
            "--handled",
            "credits",
            "handled",
        ),
        ("zether-tax-sent", BUYER, "--from", "payments", "next"),
    ] {
        let (mut from, mut got, mut runs) = (json!(0), vec![], 0);
        loop {
            let v = w.told(cmd, a, &[flag, &from.to_string()]);
            got.extend(each(&v[list], "entry_ref"));
            assert_eq!(v["refused"], json!([]));
            (from, runs) = (v[next].clone(), runs + 1);
            if v["complete"] == json!(true) {
                break;
            }
            assert!(runs < 3, "{cmd}: never complete");
        }
        assert_eq!((got, runs), (all.to_vec(), 2), "{cmd}");
        let v = w.told(cmd, a, &[flag, &from.to_string()]);
        assert_eq!((&v[list], &v["complete"]), (&json!([]), &json!(true)));
    }
}
