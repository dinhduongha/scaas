// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 11, second commit (ZAP-0076 "a published request", ZAP-0054's payer rule, controller calls 79,
//! 93, 94, 102 and 105): the published-request check on the registry's storage words and pointer code, Task 7's rows
//! (`smartcontracts/vectors/ua/payment_request_state.json`, the forge writer `PaymentRequestState.t.sol`), and the
//! request record's check on `ua/payment_request.json` (clientkeys). Public data only. UNAUDITED.
use scaas_ua::facade::zether_pool::published::{
    published_request_check, published_request_step, PublishedCarry, PublishedRequestStep,
    PUB_CODE_MAX, PUB_WORDS_MAX,
};
use scaas_ua::facade::zether_pool::wire::PaymentRequest;
use scaas_ua::ua_portable::{check_payment_request_record, PaymentRequestRecord, UASig};
use scaas_ua::wallet::Wallet;
use serde_json::Value;

type Word = [u8; 32];
type Code = Vec<([u8; 20], Vec<u8>)>;

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn code<T>(r: scaas_ua::wallet::Result<T>) -> String {
    cref(&r)
}
fn cref<T>(r: &scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "built".into(),
        Err(e) => e.code().into(),
    }
}

struct Rows {
    chain_uid: Word,
    token: [u8; 20],
    rows: Vec<Value>,
}

fn state() -> Rows {
    let d = load("ua/payment_request_state.json");
    Rows {
        chain_uid: b32(&d["chainUid"]),
        token: b20(&d["token"]),
        rows: d["rows"].as_array().unwrap().clone(),
    }
}

fn words(r: &Value) -> Vec<(Word, Word)> {
    r["words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (b32(&w[0]), b32(&w[1])))
        .collect()
}
fn ptrs(r: &Value) -> Code {
    r["code"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (b20(&c[0]), bytes(&c[1])))
        .collect()
}

fn check(
    s: &Rows,
    r: &Value,
    w: &[(Word, Word)],
    c: &Code,
) -> scaas_ua::wallet::Result<PaymentRequest> {
    published_request_check(
        w,
        c,
        &s.chain_uid,
        &b32(&r["payee"]),
        &s.token,
        r["seq"].as_u64().unwrap() as u32,
        r["agreed"].as_bool().unwrap(),
    )
}

fn row<'a>(s: &'a Rows, name: &str) -> &'a Value {
    s.rows.iter().find(|r| r["name"] == name).unwrap()
}

/// Every row of Task 7's list with its outcome; a built form names the payee, version 1, `k` 1, the genuine `aK`
/// and the hash of the key record it was built from (key A, or key B for the zero-word request read with B's record).
#[test]
fn every_row_with_its_outcome() {
    let s = state();
    let d = load("zether-pool/derivations.json");
    let a_k = b32(&d["seeds"][0]["versions"][0]["addresses"][0]["a"]);
    let hash = |i: usize| scaas_ua::keccak256(&bytes(&d["paymentKem"][0]["versions"][i]["kemPk"]));
    assert_eq!(s.rows.len(), 23);
    for r in &s.rows {
        let name = r["name"].as_str().unwrap();
        let got = check(&s, r, &words(r), &ptrs(r));
        assert_eq!(cref(&got), r["outcome"].as_str().unwrap(), "{name}");
        if let Ok(q) = got {
            assert_eq!(q.recipient(), b32(&r["payee"]), "{name}");
            assert_eq!((q.kem_version(), q.k(), q.a_k()), (1, 1, a_k), "{name}");
            let key = if name.ends_with("/B-record") { 1 } else { 0 };
            assert_eq!(q.kem_pk_hash(), hash(key), "{name}");
        }
    }
}

/// The payment KEM record's stored signature one byte off (the honest row's pointer code; the request untouched):
/// refused, the request's own signature still valid (the control: the row unchanged, built).
#[test]
fn kem_record_signature_one_byte_off_refused() {
    let s = state();
    let r = row(&s, "secp256k1/honest");
    let mut c = ptrs(r);
    assert!(check(&s, r, &words(r), &c).is_ok());
    let kem = c
        .iter_mut()
        .find(|(_, b)| b.len() > 1 + 1_601 && b[1] == 1)
        .unwrap();
    let last = kem.1.len() - 1;
    kem.1[last] ^= 1;
    assert_eq!(
        code(check(&s, r, &words(r), &c)),
        "AnonRequestUnverified",
        "the KEM record's signature unchecked"
    );
}

/// A node serving a key of its own as the payee's: the honest row's registration blob with another secp256k1 key's
/// data, the payment KEM record and the request signed by that key over the payee's id. Every signature verifies under
/// the served key data, so only the key data hashed whole against the id (ZAP-0076) refuses it. The control: the
/// blob's key data found is the payee's (it derives the id), the row unchanged built.
#[test]
fn another_keys_data_signing_for_the_payee_refused() {
    let s = state();
    let r = row(&s, "secp256k1/honest");
    let (w, mut c) = (words(r), ptrs(r));
    let q = check(&s, r, &w, &c).unwrap();
    let payee = b32(&r["payee"]);
    let kind = r["kind"].as_u64().unwrap() as u16;
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let kd = sk.verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
    let sign = |m: [u8; 32]| {
        let (sig, rec) = sk.sign_prehash_recoverable(&m);
        [sig.to_bytes().as_slice(), &[27 + rec.to_byte()]].concat()
    };
    // the blob `abi.encode(keyRest, ...)`: keyRest at 0x40 + 32, 64 bytes
    let mut head = [0u8; 32];
    head[31] = 0x40;
    let blob = c
        .iter_mut()
        .find(|(_, b)| b.len() > 33 && b[1..33] == head)
        .unwrap();
    assert_eq!(
        scaas_ua::derive_ua(kind, &blob.1[97..161], false).unwrap(),
        payee
    );
    blob.1[97..161].copy_from_slice(&kd);
    let kem = c
        .iter_mut()
        .find(|(_, b)| b.len() == 1 + 1_601 + 65 && b[1] == 1)
        .unwrap();
    let kem_pk = kem.1[1..1 + 1_601].to_vec();
    let m = scaas_ua::ua_portable::payment_kem_record_message(
        kind,
        &payee,
        1,
        q.kem_version(),
        &kem_pk,
    )
    .unwrap();
    kem.1[1 + 1_601..].copy_from_slice(&sign(m));
    let rec = PaymentRequestRecord {
        ua: payee,
        family: 1,
        chain_uid: s.chain_uid,
        token: s.token,
        seq: r["seq"].as_u64().unwrap() as u32,
        kem_version: q.kem_version(),
        kem_pk_hash: scaas_ua::keccak256(&kem_pk),
        k: q.k(),
        a_k: q.a_k().to_vec(),
    };
    let req = c.iter_mut().find(|(_, b)| b.len() == 1 + 65).unwrap();
    req.1[1..].copy_from_slice(&sign(rec.message(kind).unwrap()));
    assert_eq!(
        code(check(&s, r, &w, &c)),
        "AnonRequestUnverified",
        "another key's data signing for the payee accepted"
    );
}

/// The reads are bounded before any is used: one word or one pointer too many, one pointer's code too long, and a
/// slot given twice with two values, each `Argument`; a word the check needs and does not get, `AnonRequestUnverified`.
#[test]
fn reads_bounded_and_consistent() {
    let s = state();
    let r = row(&s, "secp256k1/honest");
    let (w, c) = (words(r), ptrs(r));
    let mut more = w.clone();
    more.resize(PUB_WORDS_MAX + 1, ([0xee; 32], [0; 32]));
    assert_eq!(code(check(&s, r, &more, &c)), "Argument");
    let mut more = c.clone();
    more.resize(PUB_CODE_MAX + 1, ([0xee; 20], vec![0]));
    assert_eq!(code(check(&s, r, &w, &more)), "Argument");
    let mut long = c.clone();
    long[0].1.resize(0x1_0000 + 1, 0);
    assert_eq!(code(check(&s, r, &w, &long)), "Argument");
    let mut twice = w.clone();
    twice.push((w[0].0, [0x55; 32]));
    assert_eq!(code(check(&s, r, &twice, &c)), "Argument");
    for i in 0..w.len() {
        let mut less = w.clone();
        less.remove(i);
        let got = code(check(&s, r, &less, &c));
        assert!(
            got == "AnonRequestUnverified" || got == "built",
            "word {i}: {got}"
        );
    }
    assert_eq!(
        code(check(&s, r, &w[1..], &c)),
        "AnonRequestUnverified",
        "the record's word missing"
    );
}

/// The built form pays only the pool of the registry's chain word and the token asked: a seal into another token's
/// pool `AnonRequestForeign`, into its own pool sealed.
#[test]
fn built_form_pays_its_own_pool_only() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let s = state();
    let q = check(
        &s,
        row(&s, "secp256k1/honest"),
        &words(row(&s, "secp256k1/honest")),
        &ptrs(row(&s, "secp256k1/honest")),
    )
    .unwrap();
    let k = load("ua/keys.json");
    let m = &k["mnemonics"][0];
    let w = Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let own = w.zether_pool_spend([7; 32], s.chain_uid, s.token).unwrap();
    let other = w
        .zether_pool_spend([7; 32], s.chain_uid, [0x33; 20])
        .unwrap();
    let label = [0x11; 32];
    assert_eq!(
        code(
            other
                .seal_delivery(&q, 5, &label, false, 2, 4, false)
                .map(|_| ())
        ),
        "AnonRequestForeign"
    );
    assert!(own.seal_delivery(&q, 5, &label, false, 2, 4, false).is_ok());
}

fn record(r: &Value) -> PaymentRequestRecord {
    PaymentRequestRecord {
        ua: b32(&r["ua"]),
        family: r["family"].as_u64().unwrap() as u8,
        chain_uid: b32(&r["chainUid"]),
        token: b20(&r["token"]),
        seq: r["seq"].as_u64().unwrap() as u32,
        kem_version: r["kemVersion"].as_u64().unwrap(),
        kem_pk_hash: b32(&r["kemPkHash"]),
        k: r["k"].as_u64().unwrap() as u32,
        a_k: bytes(&r["aK"]),
    }
}

/// The request record's check (`check_payment_request_record`, beside `check_payment_kem_record`): every row of
/// `ua/payment_request.json` verified under its signer; the digest rebuilt from a zero and from a non-zero `kemPkHash`
/// equal to the row's; the word changed (zero to non-zero and back) refused.
#[test]
fn request_record_rows() {
    let p = load("ua/payment_request.json");
    let (kind, key) = (
        p["signer"]["kind"].as_u64().unwrap() as u16,
        bytes(&p["signer"]["keyData"]),
    );
    let none = |_: Word| None;
    let at = |_: Word, _: Option<u64>| None;
    let acc = |_: Word, _: u16| false;
    let (mut zero, mut set) = (0, 0);
    for r in p["rows"].as_array().unwrap() {
        let rec = record(&r["record"]);
        if rec.family != 1 {
            continue;
        }
        if rec.kem_pk_hash == [0; 32] {
            zero += 1;
        } else {
            set += 1;
        }
        assert_eq!(rec.digest().unwrap(), b32(&r["digest"]));
        let sig = UASig {
            signature: bytes(&r["signature"]),
            ..UASig::default()
        };
        check_payment_request_record(kind, &key, &rec, &sig, &none, &at, Some(&acc)).unwrap();
        let mut other = rec.clone();
        other.kem_pk_hash = if rec.kem_pk_hash == [0; 32] {
            [9; 32]
        } else {
            [0; 32]
        };
        assert!(
            check_payment_request_record(kind, &key, &other, &sig, &none, &at, Some(&acc)).is_err()
        );
    }
    assert!(zero > 0 && set > 0, "rows of both words");
}

/// An `msig`'s `updateMsig` blob served with version `2^64 - 1` and itself as its `prev`: never a panic (no version
/// arithmetic overflows); the row unchanged built (the control). Whether it is refused is not asked: reads are taken as
/// given under ARCH-POS-0015 (owner 2026-12-23), and a record tagged 0 needs no walk below the current blob.
#[test]
fn msig_blob_of_the_largest_version_no_panic() {
    let s = state();
    let r = row(&s, "msig/version-0-record-at-version-1/agreed");
    let mut c = ptrs(r);
    assert!(check(&s, r, &words(r), &c).is_ok());
    let blob = c
        .iter_mut()
        .find(|(_, b)| b.len() == 1 + 4 + 72 + 60)
        .unwrap();
    blob.1[1 + 76 + 32..1 + 76 + 40].fill(0xff);
    let own = blob.0;
    blob.1[1 + 76 + 40..].copy_from_slice(&own);
    let _ = check(&s, r, &words(r), &c);
}

/// Codex P2-2 (row 9), family 1: the `msig` updated to version 300 with its records at tag 5, read in two steps of
/// resumable reads (the one rule of `wallet::published`; the PQZ suite changes each carry field): built.
#[test]
fn msig_of_300_updates_read_in_two_steps() {
    let s = state();
    let r = row(&s, "msig/300-updates-record-at-5/agreed");
    let (w, c) = (words(r), ptrs(r));
    let ver =
        |b: &[u8]| (b.len() == 137).then(|| u64::from_be_bytes(b[109..117].try_into().unwrap()));
    let (blobs, base): (Code, Code) = c.iter().cloned().partition(|(_, b)| ver(b).is_some());
    let at = |v: u64| {
        blobs
            .iter()
            .find(|(_, b)| ver(b) == Some(v))
            .unwrap()
            .clone()
    };
    let reads = |hi: u64| {
        let mut code = base.clone();
        code.push(at(300));
        code.extend((hi.saturating_sub(249).max(5)..=hi).rev().map(at));
        code
    };
    let step = |code: &Code, carry: Option<&PublishedCarry>| {
        published_request_step(
            &w,
            code,
            &s.chain_uid,
            &b32(&r["payee"]),
            &s.token,
            0,
            true,
            carry,
        )
        .unwrap()
    };
    let PublishedRequestStep::More(k) = step(&reads(299), None) else {
        panic!("a first step")
    };
    assert!(
        matches!(
            step(&reads(k.next.1), Some(&k)),
            PublishedRequestStep::Done(_)
        ),
        "built in two steps"
    );
}
