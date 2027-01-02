// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from a PQZ balance through the binary (PQZ pool L6 Task 26; PTX-0034, PTX-0042, PTX-0045, OPL-0010): every
//! command run once and more on the token of [`token`], a record with a salt from a file, the salt where it is asked for by name and
//! nowhere else. UNAUDITED.
use super::fake_chain::{uid, CHAIN_ID};
use super::pqz_world::{self as pqz, token_row, word_of};
use super::registry_world::wallet;
use super::zether_world::{self as zether, add, be, hex, map_slot, put, unhex};
use super::*;
use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::{SolCall, SolValue};
use scaas_ua::facade::pqz_pack::pack;
use scaas_ua::ua_portable::{payment_kem_record_digest, purpose_payment_kem};
use scaas_ua::wallet::ua_sig;
use serde_json::json;

alloy::sol! {
    function kindOf(bytes32 ua) external view returns (uint16);
    function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
    function registrationOf(bytes32 ua) external view returns (uint16 kind, bytes keyData);
    function taxedEntry(bytes32 entryRef) external view returns (address, uint8);
    function taxedBlob(address blob) external view returns (uint8);
}

type W = [u8; 32];
/// ML-DSA-44.
const KIND: u16 = 0x0130;
/// The seed's UA keys of [`KIND`]: the payer, the seller, its tax account, a second payer.
const BUYER: u32 = 0;
const SELLER: u32 = 1;
const TAX: u32 = 2;
const OTHER: u32 = 3;
/// What each payer holds.
const HELD: u64 = 5000;
const PAY_NO: W = [0x9a; 32];

pub fn ua(i: u32) -> W {
    wallet().ua_key(KIND, 0, i).unwrap().ua().unwrap()
}

/// `call` of `to` answered with `ret`, whatever the one before was.
pub fn view<C: SolCall>(w: &World, to: &str, call: C, ret: Vec<u8>) {
    zether::answer(&w.chain, to, call, ret);
}

fn tax_account(w: &World, a: u32) {
    tax_account_of(w, ua(SELLER), ua(a));
}

pub fn tax_account_of(w: &World, seller: W, to: W) {
    let seller = B256::from(seller);
    let r = B256::from(to).abi_encode();
    view(w, TOKEN, zether::taxAccountOfCall { seller }, r);
}

/// The key `i` published version 1 of its payment KEM key: in the views a payment reads and in the storage its payer's list reads.
fn publish(w: &World, i: u32) {
    let (who, family, version) = (ua(i), 2, 1);
    // a key signs while its wallet lives
    let of = wallet();
    let key = of.ua_key(KIND, 0, i).unwrap();
    let pk = wallet()
        .payment_kem_key(who, family, version)
        .unwrap()
        .kem_pk();
    let digest = payment_kem_record_digest(&who, family, version, &pk).unwrap();
    let sig = ua_sig(&key, None, &purpose_payment_kem(), &digest)
        .unwrap()
        .signature;
    let kem = zether::KemKey {
        scheme: pk[0],
        mlkemEk: pk[1..1569].to_vec().into(),
        x25519: B256::from_slice(&pk[1569..]),
    };
    let (id, hash) = (B256::from(who), B256::from(scaas_ua::keccak256(&pk)));
    let bytes = |b: &[u8]| alloy::primitives::Bytes::from(b.to_vec());
    let r = (kem, hash, bytes(&sig)).abi_encode_params();
    let at = zether::paymentKemAtCall {
        ua: id,
        family,
        version,
    };
    view(w, World::REGISTRY, at, r);
    let n = U256::from(1).abi_encode();
    view(
        w,
        World::REGISTRY,
        zether::paymentKemCountCall { ua: id, family },
        n,
    );
    let last = version.abi_encode();
    view(
        w,
        World::REGISTRY,
        zether::paymentKemLatestCall { ua: id, family },
        last,
    );
    let r = (KIND, bytes(&key.key_data())).abi_encode_params();
    view(w, World::REGISTRY, registrationOfCall { ua: id }, r);
    let list = map_slot(&be(family.into()), &map_slot(&who, &be(27)));
    let pieces = map_slot(&be(version), &list);
    let ptr = [0xd0 + i as u8; 20];
    put(&w.chain, World::REGISTRY, &pieces, &be(1));
    put(
        &w.chain,
        World::REGISTRY,
        &scaas_ua::keccak256(&pieces),
        &word_of(&ptr),
    );
    code_at(w, &ptr, &[&pk[..], &sig].concat());
}

fn code_at(w: &World, a: &[u8; 20], data: &[u8]) {
    let code = hex(&[&[0u8][..], data].concat());
    w.chain.lock().unwrap().code.insert(hex(a), code);
}

/// [`TOKEN`] is a regulated one: class 1 exactly 10 %, no floor, a scale of 1.
pub fn regulated(w: &World) {
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (12, 1);
    let of = map_slot(&word_of(&unhex(TOKEN).try_into().unwrap()), &be(8));
    put(&w.chain, World::FACTORY, &add(&of, 1), &rec);
    let terms = zether::TaxTerms {
        mode: 1,
        taxRateLo: 100_000,
        taxFloor: 0,
        taxRateHi: 100_000,
        taxCap: 0,
    };
    let none = zether::TaxTerms {
        mode: 1,
        taxRateLo: 0,
        taxFloor: 0,
        taxRateHi: 0,
        taxCap: 0,
    };
    let class = zether::ConfTaxClass {
        taxClass: 1,
        terms,
        pending: none,
        eta: 0,
        retiresAt: 0,
        version: 1,
    };
    view(
        w,
        TOKEN,
        zether::confTaxClassesCall {},
        vec![class].abi_encode(),
    );
    view(
        w,
        TOKEN,
        zether::confMinAmtCall {},
        (0u64, 0u64, 0u64, 0u16).abi_encode(),
    );
    let floors = (0u32, 0u64, 0u32, 0u64, 0u64, 0u16).abi_encode();
    view(w, TOKEN, zether::confFeeFloorsCall {}, floors);
    view(
        w,
        TOKEN,
        zether::shieldScaleCall {},
        U256::from(1).abi_encode(),
    );
}

/// A regulated PQZ token in the registry's key class: class 1 exactly 10 %, no auditor, no floor, a scale of 1; two payers hold
/// [`HELD`], the seller and its tax account have their payment KEM keys.
fn token(tag: &str) -> World {
    let mut gas = zether::gas();
    gas["verify"][0]["signer"] = KIND.into();
    let w = World::with(tag, |p| p["gas"] = gas);
    pqz::token(&w, TOKEN);
    regulated(&w);
    {
        let mut c = w.chain.lock().unwrap();
        c.block_gas_limit = 1_000_000_000;
        let domain = ("SCaaS PqzToken".into(), uid());
        c.domains.insert(TOKEN.into(), domain);
    }
    tax_account(&w, TAX);
    for i in [BUYER, OTHER] {
        pqz::held(&w, TOKEN, ua(i), i, HELD);
    }
    for i in [SELLER, TAX, OTHER] {
        let (id, ptr) = (B256::from(ua(i)), [0x90 + i as u8; 20]);
        view(
            &w,
            World::REGISTRY,
            kindOfCall { ua: id },
            u32::from(KIND).abi_encode(),
        );
        let r = (1u64, Address::from(ptr), B256::ZERO, true).abi_encode();
        view(&w, World::REGISTRY, pqzKeyOfCall { ua: id }, r);
        let pk = wallet().pqz_key(0, i).unwrap().pk();
        code_at(&w, &ptr, &pk);
        // the same record in the storage the payer's list reads
        let keys = map_slot(&be(1), &map_slot(&ua(i), &be(2)));
        put(&w.chain, World::REGISTRY, &keys, &word_of(&ptr));
    }
    for i in [SELLER, TAX] {
        publish(&w, i);
    }
    w
}

fn signer(w: &World, i: u32) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": KIND, "account": 0, "index": i}})
}

fn valid_until(w: &World) -> u64 {
    w.chain.lock().unwrap().timestamp + 3_600
}

/// 100 net and 10 tax to the seller in class 1 by the payer `by`, `id` on its lane 0.
fn payment(w: &World, by: u32, id: &str) -> Value {
    json!({"signer": signer(w, by), "chain": "local", "token": TOKEN, "batch": "0", "key_version": 0, "payment": id,
        "pay": {"Amounts": {"payee": hex(&ua(SELLER)), "net": "100", "tax": "10", "class": 1}}, "hidden_fee": null,
        "audited": false, "reference": {"pay_no": null, "seal": "HandedOver", "without": false}, "valid_until_block": 1000,
        "envelope": {"valid_until": valid_until(w), "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null},
        "read_with": [], "read_agreed": false, "paid_confirmed": []})
}

fn invoice() -> Value {
    json!({"chain_uid": uid(), "token": TOKEN, "to": hex(&ua(SELLER)), "payer": null, "amount": "100",
        "tax_rate_ppm": 100_000, "tax_amount": null, "valid_until": null, "reference": {"salt": SALT, "pay_no": hex(&PAY_NO)}})
}

/// [`payment`] of [`invoice`], which nobody signed, its reference sealed to the seller and its tax account.
pub fn of_invoice(w: &World, by: u32, id: &str) -> Value {
    let mut p = payment(w, by, id);
    p["pay"] = json!({"Invoice": {"invoice": {"invoice": invoice(), "signed": null},
        "choice": {"price": null, "pay": {"Class": {"id": 1}}, "unsigned_confirmed": true}}});
    p["reference"]["seal"] = "PayeeAndTaxAccount".into();
    p
}

/// `p`'s fields as the flags of `call`, what holds a salt in its file.
fn flags(w: &World, call: &str, p: &Value) -> Vec<String> {
    let mut p = p.clone();
    let file = p["pay"]["Invoice"].is_object().then(|| {
        let pay = p.as_object_mut().unwrap().remove("pay").unwrap();
        w.file("pay", &pay.to_string(), 0o600)
    });
    let mut a = vec!["confidential".to_string(), call.into()];
    a.extend(as_flags(&p));
    a.extend(file.into_iter().flat_map(|f| ["--pay-file".into(), f]));
    a
}

/// `scaas <options> <args>` with the seed open, by the gateway.
fn by(w: &World, args: &[String], more: &[&str], answers: &str) -> Output {
    let open = [
        "--unlock",
        &w.seed,
        "--passphrase-fd",
        "4",
        "--path",
        "Gateway",
    ];
    let a: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .chain(more.iter().copied())
        .collect();
    w.by(&open, &a, answers)
}

fn last(o: &Output) -> Value {
    lines(o).pop().unwrap_or_else(|| panic!("{}", err(o)))
}

fn ok(o: Output) -> Value {
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    last(&o)
}

/// The review before the proof, of which the build takes its record.
fn fit(w: &World, p: &Value) -> Value {
    ok(by(w, &flags(w, "pqz-tax-fit", p), &[], ""))
}

fn build(w: &World, p: &Value, more: &[&str], answers: &str) -> Output {
    by(w, &flags(w, "prepare-pqz-tax-payment", p), more, answers)
}

/// Everything a gateway or a node was sent.
fn sends(w: &World) -> usize {
    let c = w.chain.lock().unwrap();
    c.bodies.len() + c.sent.len()
}

pub fn field(rows: &Value, k: &str) -> String {
    let r = rows.as_array().unwrap().iter().find(|f| f["name"] == k);
    r.unwrap_or_else(|| panic!("no {k}: {rows}"))["value"]
        .as_str()
        .unwrap()
        .into()
}

/// The arguments of the last job a gateway was sent.
fn job(w: &World) -> Value {
    let body = w.chain.lock().unwrap().bodies.last().unwrap().clone();
    let v: Value = serde_json::from_str(&body).unwrap();
    v["op"]["args"]["args"].clone()
}

/// `p` fit, built and sent on `y`: its operation and the digest the chain names it by.
fn sent(w: &World, p: &Value) -> [String; 2] {
    fit(w, p);
    let before = sends(w);
    let o = build(w, p, &[], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert_eq!(sends(w), before + 1, "one send");
    let all = lines(&o);
    let asked = all.iter().find(|l| l["prepared"].is_string()).unwrap();
    [last(&o)["op"].clone(), asked["prepared"].clone()].map(|v| v.as_str().unwrap().into())
}

/// The operation of the digest `d` landed, final.
fn executed(w: &World, d: &str) {
    let mut c = w.chain.lock().unwrap();
    *c.nonces.entry(TOKEN.into()).or_default() += 1;
    let n = c.finalized;
    c.logs.push(fake_chain::executed_log(TOKEN, d, n, false));
}

pub fn file_of(f: &str) -> Value {
    serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()
}

/// The fit before the proof, then the build: its review and quote asked, nothing sent without the answer. The salt the SDK drew for
/// the seller is in no output but the sink asked for by name: in a new file before the question, or on standard output; the job is of
/// that salt, with the sink or without one.
#[test]
fn a_pqz_tax_payment_is_asked_and_its_salt_is_where_it_was_asked_for() {
    let w = token("pqz-tax-pay");
    let p = payment(&w, BUYER, "a");
    let o = build(&w, &p, &[], "y\n");
    assert_eq!(code(&o), "TaxReadUnconfirmed", "not reviewed: {}", err(&o));
    let want = json!({"fit": null, "warnings": [], "paid": [], "second": null});
    assert_eq!(fit(&w, &p), want);
    let o = build(&w, &p, &[], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = last(&o);
    assert_eq!(shown["entry"], "mtxConfidentialPayWithTax");
    assert!(shown["quote"].is_object(), "{shown}");
    for (k, v) in [
        ("payment.payee", hex(&ua(SELLER))),
        ("payment.net", "100".into()),
        ("payment.tax", "10".into()),
        ("payment.taxAccount", hex(&ua(TAX))),
        ("reference.payNo", hex(&[0; 32])),
    ] {
        assert_eq!(field(&shown["review"], k), v, "{k}");
    }
    let held = field(&shown["review"], "reference.salt");
    assert!(
        held.contains("has a salt"),
        "the confirm shows the salt: {held}"
    );
    assert_eq!(sends(&w), 0, "sent on n");

    let o = build(&w, &p, &["--stdout"], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let salt = field(&lines(&o)[0]["review"], "reference.salt");
    assert_eq!(salt.len(), 66, "asked for by name: {salt}");
    let taken = w.file("taken", "", 0o600);
    let before = w.asked();
    let o = build(&w, &p, &["--out-file", &taken], "y\n");
    assert_eq!(code(&o), "Argument", "an existing file: {}", err(&o));
    assert_eq!(w.asked(), before, "refused before anything is read");
    let f = w.dir.join("review").to_str().unwrap().to_string();
    let o = build(&w, &p, &["--out-file", &f], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let whole = file_of(&f);
    let salt = field(&whole["review"], "reference.salt");
    assert_eq!(salt.len(), 66);
    assert!(
        !(out(&o) + &err(&o)).contains(&salt[2..]),
        "the salt is shown"
    );
    let mut again = lines(&o)
        .iter()
        .find(|l| l["prepared"].is_string())
        .unwrap()["review"]
        .clone();
    let mut row = again.as_array_mut().unwrap().iter_mut();
    let row = row.find(|f| f["name"] == "reference.salt").unwrap();
    (row["value"], row["display"]) = (json!(salt), json!(salt));
    assert_eq!(again, whole["review"], "every field but the salt was shown");
    let meta = scaas_ua::pay::PayMeta {
        salt: unhex(&salt).try_into().unwrap(),
        pay_no: [0; 32],
        save: false,
        schema: 0,
        body: vec![],
    };
    let id = scaas_ua::pay::meta_pay_id_v3(&meta).unwrap();
    assert_eq!(job(&w)["payId"], hex(&id), "the job is of this salt");
    assert_eq!(sends(&w), 1);
}

/// In a session the prepared payment's review holds the salt back too, and gives it to the sink named.
#[test]
fn a_prepared_pqz_payment_shows_its_salt_by_name_alone() {
    let w = token("pqz-tax-session");
    let p = payment(&w, BUYER, "a");
    fit(&w, &p);
    let mut make = vec!["--as".to_string(), "p".into()];
    make.extend(flags(&w, "prepare-pqz-tax-payment", &p));
    let review = ["prepared", "review", "--prepared", "p"];
    let f = w.dir.join("of-session").to_str().unwrap().to_string();
    let text: String = [
        json!(make),
        json!(review),
        json!([&review[..], &["--stdout"]].concat()),
        json!([&review[..], &["--out-file", &f]].concat()),
    ]
    .map(|l| format!("{l}\n"))
    .concat();
    let o = w.run(&["session"], &text);
    let v = lines(&o);
    assert_eq!(v.len(), 4, "{} {}", out(&o), err(&o));
    assert!(field(&v[1]["review"], "reference.salt").contains("has a salt"));
    let salt = field(&v[2]["review"], "reference.salt");
    assert_eq!(salt.len(), 66);
    assert!(
        !v[0].to_string().contains(&salt[2..]),
        "the prepare shows the salt"
    );
    assert_eq!(v[3], json!({ "file": f }));
    assert_eq!(file_of(&f), json!({"review": v[2]["review"]}));
}

/// An invoice from its file: what it offers the buyer, and a second payment of it refused before a proof, by the operations that paid
/// it, until the caller hands each back; the CLI fills none in.
#[test]
fn a_paid_pqz_reference_is_refused_until_handed_back() {
    let w = token("pqz-tax-paid");
    let f = w.file(
        "invoice",
        &json!({"invoice": invoice(), "signed": null}).to_string(),
        0o600,
    );
    let buyer = hex(&ua(BUYER));
    let offer = [
        "confidential",
        "pqz-invoice-offer",
        "--chain",
        "local",
        "--buyer",
        &buyer,
        "--invoice-file",
        &f,
    ];
    let v = ok(w.run(&offer, ""));
    let of: scaas_sdk::tax::invoice::InvoiceOffer = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(json!(of), v, "the SDK's answer, nothing added");
    assert!(v.to_string().contains("\"100\""), "{v}");

    let [op, _] = sent(&w, &of_invoice(&w, BUYER, "a"));
    let mut p = of_invoice(&w, OTHER, "b");
    assert_eq!(fit(&w, &p)["paid"], json!([op]));
    for options in [&[][..], &["--yes"]] {
        let args = flags(&w, "prepare-pqz-tax-payment", &p);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let open = [
            "--unlock",
            &w.seed,
            "--passphrase-fd",
            "4",
            "--path",
            "Gateway",
        ];
        let o = w.by(&[&open[..], options].concat(), &args, "y\n");
        assert_eq!(code(&o), "PayIdPaid", "{}", err(&o));
        assert!(
            err(&o).contains(&op),
            "the operations are named: {}",
            err(&o)
        );
        assert_eq!(out(&o), "", "nothing was built");
    }
    assert_eq!(sends(&w), 1);
    p["paid_confirmed"] = json!([op]);
    let v = fit(&w, &p);
    assert_eq!(
        (&v["paid"], &v["warnings"][0]["name"]),
        (&json!([]), &json!("warning.paid"))
    );
    let o = build(&w, &p, &[], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(field(&last(&o)["review"], "warning.paid").contains(&op));
    assert_eq!(sends(&w), 1);
}

/// A new read of what a payment is built from is the caller's to confirm by its word: another word, and `--yes`, change nothing.
#[test]
fn a_pqz_reread_waits_for_its_word() {
    let w = token("pqz-tax-reread");
    let p = payment(&w, BUYER, "a");
    fit(&w, &p);
    tax_account(&w, OTHER);
    let (by_, payee) = (signer(&w, BUYER).to_string(), hex(&ua(SELLER)));
    let of = |call: &'static str| {
        [
            "confidential",
            call,
            "--signer",
            &by_,
            "--payment",
            "a",
            "--payee",
            &payee,
        ]
    };
    let v = ok(w.run(&of("pqz-tax-reread"), ""));
    let told: scaas_sdk::confidential::PqzTaxReread = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(json!(told), v);
    assert!(
        v["changes"].to_string().contains(&hex(&ua(OTHER))[2..]),
        "{v}"
    );
    let unread = |what: &str| {
        let o = build(&w, &p, &[], "y\n");
        assert_eq!(code(&o), "TaxReadUnconfirmed", "{what}: {}", err(&o));
    };
    unread("before the word");
    let word = v["confirm"].as_str().unwrap();
    let confirm = |word: &str| {
        let open = ["--yes", "--unlock", &w.seed, "--passphrase-fd", "4"];
        w.by(
            &open,
            &[&of("pqz-tax-confirm")[..], &["--confirm", word]].concat(),
            "",
        )
    };
    assert_ne!(code(&confirm(&hex(&[1; 32]))), "Ok");
    unread("another word");
    ok(confirm(word));
    let o = build(&w, &p, &[], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let shown = field(&last(&o)["review"], "payment.taxAccount");
    assert_eq!(shown, hex(&ua(OTHER)));
    assert_eq!(sends(&w), 0);
}

fn entry_ref(n: u64) -> W {
    let tag = scaas_ua::keccak256(b"SCAAS-PQZ-ENTRY-V1");
    let id: W = unhex(&uid()).try_into().unwrap();
    let who = [
        id,
        word_of(&unhex(TOKEN).try_into().unwrap()),
        ua(BUYER),
        be(n),
    ]
    .concat();
    scaas_ua::keccak256(&[&tag[..], &be(CHAIN_ID), &who].concat())
}

/// The main blob of the job's arguments `a` as the token stores it at the buyer's counter `n` (PTX-0034), no auditor, no hidden fee.
fn blob(a: &Value, n: u64) -> Vec<u8> {
    let raw = |k: &str| unhex(a[k].as_str().unwrap());
    let packed = |k: &str| pack(&raw(k)).unwrap();
    let version = |k: &str| match &a[k] {
        Value::String(s) => s.parse::<u64>().unwrap(),
        v => v.as_u64().unwrap(),
    };
    let mut b = [
        raw("salt"),
        packed("uPay"),
        packed("vNet"),
        raw("payee"),
        packed("vTax"),
        raw("taxAccount"),
        raw("payId"),
    ]
    .concat();
    for (e, v) in [
        ("envelopePayee", "kemVersionPayee"),
        ("envelopeTax", "kemVersionTax"),
    ] {
        if !raw(e).is_empty() {
            b.extend([&raw(e)[..], &version(v).to_be_bytes()].concat());
        }
    }
    b.extend(
        [
            packed("vFrom"),
            raw("ownTag"),
            1u64.to_be_bytes().repeat(2),
            pqz::from_balance(&ua(BUYER), n),
            vec![2],
        ]
        .concat(),
    );
    b
}

/// The payment of the job's arguments `a` as the token stores it at the buyer's counter `n`: the entry's pointer, its blob with its
/// record, the memo and the debit's record.
fn land(w: &World, a: &Value, n: u64) {
    let at = |field: &str, keys: &[W]| keys.iter().fold(token_row(field).0, |b, k| map_slot(k, &b));
    let c = |slot: &W, word: &W| put(&w.chain, TOKEN, slot, word);
    let mut ptr = [0xc1; 20];
    ptr[19] = n as u8;
    code_at(w, &ptr, &blob(a, n));
    let full = |k: &str| u8::from(a[k] != "0x");
    let mut rec = [0; 32];
    (rec[1], rec[2]) = (full("envelopeTax"), full("envelopePayee"));
    (rec[6], rec[7]) = (1, 1);
    c(&at("taxedBlobs[A].other", &[word_of(&ptr)]), &rec);
    let e = entry_ref(n);
    c(&at("entryPtr[V]", &[e]), &word_of(&ptr));
    // `PqzCore._settleTransfer`: the salt before the sealed memo
    let raw = |k: &str| unhex(a[k].as_str().unwrap());
    let (memo, slot) = (
        [raw("salt"), raw("sealedMemo")].concat(),
        at("memos[V]", &[e]),
    );
    c(&slot, &be(2 * memo.len() as u64 + 1));
    let data = scaas_ua::keccak256(&slot);
    for (i, x) in (0..).zip(memo.chunks(32)) {
        let mut word = [0; 32];
        word[..x.len()].copy_from_slice(x);
        c(&add(&data, i), &word);
    }
    // a wide debit record of the key's version 0, no debit before it
    let debit = at("debitRec[U][7].w0", &[ua(BUYER), be(n)]);
    let mut w0 = [0; 32];
    (w0[30], w0[31]) = (1, 3);
    c(&debit, &w0);
    c(&add(&debit, 1), &[0; 32]);
    counter(w, n + 1);
}

/// The buyer's next debit has the counter `n`.
fn counter(w: &World, n: u64) {
    let slot = map_slot(&ua(BUYER), &token_row("sendCounter[U]").0);
    put(&w.chain, TOKEN, &slot, &be(n));
}

/// The buyer's own list over two calls by its own count: each payment as the SDK opened it, one whose words do not hold together
/// named and hiding no other; the salt an opened reference holds goes to the sink asked for by name alone.
#[test]
fn a_pqz_payers_list_over_two_pages() {
    let w = token("pqz-tax-sent");
    // a token of `HASH`, which keeps the payer's memo and so its amounts
    let (slot, byte) = token_row("disclosureMode");
    let mut mode = [0; 32];
    mode[31 - byte] = 1;
    put(&w.chain, TOKEN, &slot, &mode);
    let mut jobs = vec![];
    for (id, n) in [("a", 0), ("b", 1), ("c", 64)] {
        counter(&w, n);
        let mut p = of_invoice(&w, BUYER, id);
        p["paid_confirmed"] = json!(jobs);
        let [op, digest] = sent(&w, &p);
        executed(&w, &digest);
        jobs.push(op);
        land(&w, &job(&w), n);
    }
    // the payer's own tag in the second's blob, before the two versions, the origin and the count, is another
    {
        let mut c = w.chain.lock().unwrap();
        let mut ptr = [0xc1; 20];
        ptr[19] = 1;
        let code = c.code.get_mut(&hex(&ptr)).unwrap();
        let at = code.len() - 118..code.len() - 116;
        let other = if &code[at.clone()] == "00" {
            "01"
        } else {
            "00"
        };
        code.replace_range(at, other);
    }
    let by_ = signer(&w, BUYER).to_string();
    let list = |more: &[&str]| {
        let call = [
            "confidential",
            "pqz-tax-sent",
            "--signer",
            &by_,
            "--chain",
            "local",
            "--token",
            TOKEN,
        ];
        w.run(&[&call[..], more].concat(), "")
    };
    let before = w.asked();
    for (more, what) in [
        (&["--from", "0"][..], "no sink"),
        (&["--stdout"], "no count is defaulted"),
    ] {
        let o = list(more);
        assert_eq!(code(&o), "Argument", "{what}: {}", err(&o));
    }
    assert_eq!(w.asked(), before, "nothing read");
    let read = |from: &str, name: &str| {
        let f = w.dir.join(name).to_str().unwrap().to_string();
        let o = list(&["--from", from, "--out-file", &f]);
        assert_eq!(ok(o), json!({ "file": f }));
        file_of(&f)
    };
    let one = read("0", "one");
    let of: scaas_sdk::confidential::PqzTaxSent = serde_json::from_value(one.clone()).unwrap();
    assert_eq!(json!(of), one, "the SDK's answer, nothing added");
    assert_eq!(
        (&one["next"], &one["complete"]),
        (&json!(64), &json!(false))
    );
    assert_eq!(one["refused"], json!([1]), "named by its counter");
    let paid = &one["payments"][0];
    let reference = json!({"Opened": {"reference": {"salt": SALT, "pay_no": hex(&PAY_NO)}}});
    for (k, v) in [
        ("send_counter", json!(0)),
        ("payee", json!(hex(&ua(SELLER)))),
        ("fee_payee", Value::Null),
        (
            "amounts",
            json!({"net": "100", "tax": "10", "hidden_fee": "0"}),
        ),
        ("reference", reference.clone()),
    ] {
        assert_eq!(paid[k], v, "{k}");
    }
    let next = one["next"].to_string();
    let o = list(&["--from", &next, "--stdout"]);
    let two = ok(o);
    assert_eq!((&two["next"], &two["complete"]), (&json!(65), &json!(true)));
    assert_eq!(
        two["payments"][0]["reference"], reference,
        "asked for by name"
    );
    let o = list(&["--from", "66", "--stdout"]);
    assert_eq!(code(&o), "Argument", "past the counter: {}", err(&o));
}

/// The seller finds its payment from its own credits by the sink asked for, with its reference and the words it landed under, not those
/// of now; matches it with its invoice from their files, and the match asks nothing of a node.
#[test]
fn a_pqz_seller_reads_and_matches_its_payment() {
    use scaas_ua::facade::pqz_pack::PKP;
    let w = token("pqz-tax-seller");
    sent(&w, &of_invoice(&w, BUYER, "a"));
    let a = job(&w);
    let at_blob = blob(&a, 0);
    let blob = Address::repeat_byte(0xb1);
    code_at(&w, blob.as_slice().try_into().unwrap(), &at_blob);
    let word = B256::with_last_byte;
    // `TaxedBlob` as the view names its fields: part 1, both envelopes, class 1
    let record = [1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0].map(word);
    view(&w, TOKEN, taxedBlobCall { blob }, record.concat());
    // it landed in version 2 of the class, with no least amount, hidden fee or public one; the class is another now
    let landing = [2, 0, 0, 0, 0].map(word);
    let r = [&blob.into_word()[..], &record.concat(), &landing.concat()].concat();
    let entry = B256::from(entry_ref(0));
    view(&w, TOKEN, taxedEntryCall { entryRef: entry }, r);
    let words = |rate: u32| zether::TaxTerms {
        mode: 1,
        taxRateLo: rate,
        taxFloor: 0,
        taxRateHi: rate,
        taxCap: 0,
    };
    let at = zether::confTaxClassAtCall {
        taxClass: 1,
        version: 2,
    };
    view(&w, TOKEN, at, (words(100_000), 5u64).abi_encode());
    let now = zether::ConfTaxClass {
        taxClass: 1,
        terms: words(70_000),
        pending: words(0),
        eta: 0,
        retiresAt: 0,
        version: 3,
    };
    view(
        &w,
        TOKEN,
        zether::confTaxClassesCall {},
        vec![now].abi_encode(),
    );
    // the seller's one credit, of its key's version 1: `blob ‖ uOff ‖ vOff ‖ block`
    let mut versions = [0u8; 32];
    (versions[23], versions[31]) = (1, 1);
    let latest = map_slot(&ua(SELLER), &be(17));
    put(&w.chain, World::REGISTRY, &latest, &versions);
    let account = token_row("acct[U][7].pendingCount").0;
    let account = map_slot(&be(1), &map_slot(&ua(SELLER), &account));
    let mut credit = [0u8; 32];
    credit[..20].copy_from_slice(blob.as_slice());
    (credit[21], credit[31]) = (16, 0x10);
    credit[22..24].copy_from_slice(&(16 + PKP as u16).to_be_bytes());
    put(&w.chain, TOKEN, &account, &be(1));
    put(
        &w.chain,
        TOKEN,
        &map_slot(&be(0), &add(&account, 4)),
        &credit,
    );
    let by_ = signer(&w, SELLER).to_string();
    let read = [
        "confidential",
        "pqz-tax-received",
        "--signer",
        &by_,
        "--chain",
        "local",
        "--token",
        TOKEN,
        "--key-version",
        "0",
        "--handled",
        "0",
        "--payers",
        "0",
    ];
    let before = w.asked();
    let o = w.run(&read, "");
    assert_eq!(code(&o), "Argument", "no sink: {}", err(&o));
    assert_eq!(w.asked(), before, "nothing read");
    let f = w.dir.join("received").to_str().unwrap().to_string();
    let o = w.run(&[&read[..], &["--out-file", &f]].concat(), "");
    assert_eq!(ok(o), json!({ "file": f }));
    let v = file_of(&f);
    let of: scaas_sdk::confidential::PqzTaxReceivedPage =
        serde_json::from_value(v.clone()).unwrap();
    assert_eq!(json!(of), v, "the SDK's answer, nothing added");
    let place = (&v["key_version"], &v["handled"], &v["complete"]);
    assert_eq!(place, (&json!(1), &json!(1), &json!(true)));
    assert_eq!(v["received"].as_array().unwrap().len(), 1);
    let got = &v["received"][0];
    assert_eq!(got["reference"], invoice()["reference"]);
    assert_eq!(
        (&got["from"], &got["block"]),
        (&json!(hex(&ua(BUYER))), &json!(0x10))
    );
    assert_eq!(got["landing"]["terms"]["rate_min_ppm"], 100_000);

    let received = w.file("one", &got.to_string(), 0o600);
    let asked = w.file("asked", &invoice().to_string(), 0o600);
    let matched = |net: u64| {
        let opened = json!({"net": net, "tax": null}).to_string();
        let a = [
            "confidential",
            "pqz-tax-seller-match",
            "--received-file",
            &received,
            "--invoice-file",
            &asked,
            "--opened",
            &opened,
        ];
        ok(w.run(&a, ""))
    };
    let before = w.asked();
    let (good, bad) = (matched(100), matched(99));
    assert_eq!(
        (&good["paid"], &good["differences"]),
        (&json!(true), &json!([]))
    );
    assert_eq!(
        (&bad["paid"], &bad["differences"]),
        (&json!(false), &json!(["Amount"]))
    );
    assert_eq!(w.asked(), before, "a match asks nothing");
}
