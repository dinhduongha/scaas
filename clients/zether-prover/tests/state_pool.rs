// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 Task 22 (ZAP-0053 (3), ARCH-POS-0013): the `state` command `poolCredit` reads a hidden withdraw's credit
//! record `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖ D_wa` from the named storage words of `poolCredits[nf]` (inline `record` under
//! BUNDLE, its SSTORE2 code under commit-reveal), checks them and binds `Y_rcpt` to the reader in `prepare`, before any key
//! use; `run` gives `w` within the device's bound. Ciphertext bytes the caller hands are no field of it.
//! L3 Task 23 (ZAP-0074 `zetherPoolLinkRead`): `poolLink` reads a spend's auditor link and its credit's auditor copy
//! from the words of `spends[index]`, `auditorLinks[nf]` and `poolCredits[nf]`; each record's presence first, every
//! present one's `keyEpoch` bound to the reader's key (read in `auditorKeyWords`) in `prepare`. UNAUDITED.
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use zether_prover::curve::{encode_point, keccak256, proof_system_id, Bls12381, Fr, G};
use zether_prover::elgamal::encrypt;
use zether_prover::keys::ZetherKey;
use zether_prover::state::{self, POOL_LAYOUT, POOL_ROOT, ROOT};

type K = ZetherKey<Bls12381>;
type W = [u8; 32];

fn key(x: u64) -> K {
    ZetherKey::from_secret(Fr::<Bls12381>::from(x)).unwrap()
}

fn h(w: &[u8]) -> String {
    format!("0x{}", hex::encode(w))
}

fn plus(a: &W, i: u64) -> W {
    let mut o = *a;
    let mut carry = u128::from(i);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (carry & 0xff);
        *b = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}

/// `poolCredits[nf]`'s first slot.
fn base(nf: &W) -> W {
    keccak256(&[&nf[..], &plus(&POOL_ROOT, 170)].concat())
}

/// `R_w` for the key `y`: `[w]G + [r]Y, [r]G`, no auditor copy (`O, O`).
fn record(y: &G<Bls12381>, w: u64) -> Vec<u8> {
    let ct = encrypt(y, w, &Fr::<Bls12381>::from(77u64)).unwrap();
    let mut r = encode_point(y);
    r.extend(encode_point(&ct.c));
    r.extend(encode_point(&ct.d));
    r.extend([0u8; 256]);
    r
}

/// The words of `poolCredits[nf]`: the pointer / `keyEpoch` word, then the `record` bytes (its length slot, then its data
/// slots); `ptr` an SSTORE2 pointer (then `record` empty and `blob` its code), else `rw` inline.
fn req(k: &K, nf: &W, rw: &[u8], ptr: Option<[u8; 20]>) -> Value {
    let b = base(nf);
    let mut w0 = [0u8; 32];
    w0[8..12].copy_from_slice(&3u32.to_be_bytes());
    let mut words = vec![];
    let rec = plus(&b, 1);
    match ptr {
        Some(p) => {
            w0[12..].copy_from_slice(&p);
            words.push(json!({"slot": h(&b), "word": h(&w0)}));
            words.push(json!({"slot": h(&rec), "word": h(&[0u8; 32])}));
        }
        None => {
            words.push(json!({"slot": h(&b), "word": h(&w0)}));
            let mut len = [0u8; 32];
            len[24..].copy_from_slice(&(2 * rw.len() as u64 + 1).to_be_bytes());
            words.push(json!({"slot": h(&rec), "word": h(&len)}));
            let d = keccak256(&rec);
            for (i, c) in rw.chunks(32).enumerate() {
                let mut w = [0u8; 32];
                w[..c.len()].copy_from_slice(c);
                words.push(json!({"slot": h(&plus(&d, i as u64)), "word": h(&w)}));
            }
        }
    }
    let mut v = json!({"curve": "bls12381", "family": "evm", "chainId": 31337, "chainUid": h(&[7u8; 32]),
        "token": h(&[9u8; 20]), "block": 1, "psid": h(&proof_system_id::<Bls12381>()), "ua": h(&k.ua()),
        "nf": h(nf), "creditWords": words, "entrySecondAuditor": h(&[0; 32]), "entrySecondAuditorMeta": h(&[0; 32]),
        "tableBits": 18, "boundBits": 20});
    if let Some(p) = ptr {
        v["blob"] = json!({"address": h(&p), "code": h(&[&[0u8][..], rw].concat())});
    }
    v
}

fn call(v: &Value, k: &K) -> Result<Value, String> {
    state::call_with_key("poolCredit", v, k, &mut ChaCha20Rng::seed_from_u64(7))
}

/// The table is the pin of `namespaces.json`'s `zetherPool` rows.
#[test]
fn pool_layout_is_the_pin() {
    let p = format!(
        "{}/../../smartcontracts/evm/test/v2/layout/namespaces.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let j: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let l = &j["zetherPool"];
    assert_eq!(l["root"].as_str().unwrap(), h(&POOL_ROOT));
    let labels: Vec<&str> = l["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for (label, slot, inner, byte, width) in POOL_LAYOUT {
        let i = labels.iter().position(|x| x == label).unwrap();
        let at = |k: &str| l[k][i].as_u64().unwrap();
        assert_eq!(
            (
                at("slots"),
                at("inner"),
                at("bytes") as usize,
                at("widths") as usize
            ),
            (*slot, *inner, *byte, *width),
            "{label}"
        );
    }
}

/// ZAP-0010: the deposit record's packed word, every field read at its row, the sender's counter not zero and each value
/// filling its field: no field reads a neighbour's byte.
#[test]
fn deposit_word_read_by_its_rows() {
    let fields: [(&str, u64); 4] = [
        ("deposits[V].leafIndex", 0xF1F2_F3F4),
        ("deposits[V].source", 2),
        ("deposits[V].excluded", 1),
        ("deposits[V].sendCounter", 0xE1E2_E3E4_E5E6_E7E8),
    ];
    let row = |l: &str| POOL_LAYOUT.iter().find(|r| r.0 == l).copied().expect(l);
    // as solc packs `leafIndex ‖ depositIndex ‖ source ‖ excluded ‖ sendCounter` from the low end
    let mut word = [0u8; 32];
    word[14..22].copy_from_slice(&0xE1E2_E3E4_E5E6_E7E8u64.to_be_bytes());
    word[22] = 1;
    word[23] = 2;
    word[24..28].copy_from_slice(&0xD1D2_D3D4u32.to_be_bytes());
    word[28..].copy_from_slice(&0xF1F2_F3F4u32.to_be_bytes());
    for (l, want) in fields {
        let (_, slot, inner, byte, width) = row(l);
        assert_eq!((slot, inner), (72, 2), "{l}");
        let end = 32 - byte;
        let got = word[end - width..end]
            .iter()
            .fold(0u64, |a, b| a << 8 | u64::from(*b));
        assert_eq!(got, want, "{l}");
    }
}

/// `w` from the slots on both forms, at the bound and `above bound` (the prover's `DecryptBound`).
#[test]
fn credit_read_from_its_slots() {
    let k = key(0xC0FFEE);
    let nf = [0x11u8; 32];
    let rw = record(&k.y, 1234);
    let amount = |v: Value| v["amount"].as_str().unwrap().to_string();
    assert_eq!(amount(call(&req(&k, &nf, &rw, None), &k).unwrap()), "1234");
    assert_eq!(
        amount(call(&req(&k, &nf, &rw, Some([0x5a; 20])), &k).unwrap()),
        "1234"
    );
    let at = record(&k.y, 1 << 20);
    assert_eq!(
        amount(call(&req(&k, &nf, &at, None), &k).unwrap()),
        (1u64 << 20).to_string()
    );
    let above = record(&k.y, (1 << 20) + 1);
    assert_eq!(
        call(&req(&k, &nf, &above, None), &k).unwrap_err(),
        zether_prover::ZError::DecryptBound.to_string()
    );
}

/// Every refusal comes from `prepare` (no key): another reader's credit, words of another slot (all of them, or the
/// pointer word alone), a raw ciphertext field
/// beside the words, a pointer beside an inline record, a blob of another address, a record of another length.
#[test]
fn credit_refusals_before_the_key() {
    let k = key(0xC0FFEE);
    let other = key(0xBEEF);
    let nf = [0x11u8; 32];
    let rw = record(&k.y, 5);
    let refused = |what: &str, v: Value| {
        assert!(state::prepare("poolCredit", &v, &k.y).is_err(), "{what}");
    };
    assert!(
        state::prepare("poolCredit", &req(&k, &nf, &rw, None), &k.y).is_ok(),
        "control"
    );
    refused(
        "another reader's credit",
        req(&k, &nf, &record(&other.y, 5), None),
    );
    let mut moved = req(&k, &nf, &rw, None);
    moved["nf"] = json!(h(&[0x12u8; 32]));
    refused("the words of another nf's slots", moved);
    let mut first = req(&k, &nf, &rw, Some([0x5a; 20]));
    first["creditWords"][0]["slot"] = json!(h(&base(&[0x12u8; 32])));
    refused("the pointer word of another nf's slot", first);
    for f in ["record", "credit", "ct", "cW"] {
        let mut raw = req(&k, &nf, &rw, None);
        raw[f] = json!(h(&rw));
        refused(f, raw);
    }
    let mut both = req(&k, &nf, &rw, Some([0x5a; 20]));
    both["creditWords"] = req(&k, &nf, &rw, None)["creditWords"].clone();
    let mut w0 = [0u8; 32];
    w0[12..].copy_from_slice(&[0x5a; 20]);
    both["creditWords"][0]["word"] = json!(h(&w0));
    refused("a pointer beside an inline record", both);
    let mut addr = req(&k, &nf, &rw, Some([0x5a; 20]));
    addr["blob"]["address"] = json!(h(&[0x5b; 20]));
    refused("a blob of another address", addr);
    refused(
        "a record of another length",
        req(&k, &nf, &rw[..rw.len() - 32], None),
    );
    let mut no_blob = req(&k, &nf, &rw, Some([0x5a; 20]));
    no_blob.as_object_mut().unwrap().remove("blob");
    refused("a pointer without its code", no_blob);
}

// ------------------------------------------------------------------ poolLink (L3 Task 23)

/// The spend's position and its nullifier.
const IX: u64 = 4;
const NF: W = [0x21; 32];
/// The link's SSTORE2 pointer.
const LP: [u8; 20] = [0x6c; 20];

fn idx(i: u64) -> W {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&i.to_be_bytes());
    w
}

fn map(key: &W, field: u64) -> W {
    keccak256(&[&key[..], &plus(&POOL_ROOT, field)].concat())
}

/// A long-form `bytes` `b` at slot `s` as `[{slot, word}]` (the length word alone when empty).
fn bytes_words(s: &W, b: &[u8]) -> Vec<Value> {
    let mut len = [0u8; 32];
    if !b.is_empty() {
        len[24..].copy_from_slice(&(2 * b.len() as u64 + 1).to_be_bytes());
    }
    let mut out = vec![json!({"slot": h(s), "word": h(&len)})];
    let d = keccak256(s);
    for (i, c) in b.chunks(32).enumerate() {
        let mut w = [0u8; 32];
        w[..c.len()].copy_from_slice(c);
        out.push(json!({"slot": h(&plus(&d, i as u64)), "word": h(&w)}));
    }
    out
}

/// `[v]G + [r]Y, [r]G` encoded.
fn pair(y: &G<Bls12381>, v: u64, r: u64) -> Vec<u8> {
    let ct = encrypt(y, v, &Fr::<Bls12381>::from(r)).unwrap();
    [encode_point(&ct.c), encode_point(&ct.d)].concat()
}

/// The `poolLink` request of the spend at [`IX`] for the reader `k`: the link record `(C_a, D_a, C_cp)` of `link`
/// (`Some((keyEpoch, label))`, by pointer [`LP`]; `None` the all-zero word), the credit record of `credit` (`Some((keyEpoch,
/// w, copy))` inline; `None` absent), the token at epoch `current`, `key` the words of the key at `key_slot`.
fn link_req(
    k: &K,
    link: Option<(u32, u64)>,
    credit: Option<(u32, u64, bool)>,
    current: u32,
    key_slot: &W,
    key: &G<Bls12381>,
) -> Value {
    let rcpt = key_of(0xBEEF);
    let mut lw = [0u8; 32];
    let mut v = json!({"curve": "bls12381", "family": "evm", "chainId": 31337, "chainUid": h(&[7u8; 32]),
        "token": h(&[9u8; 20]), "block": 1, "psid": h(&proof_system_id::<Bls12381>()), "ua": h(&k.ua()),
        "index": IX, "spendWords": [{"slot": h(&map(&idx(IX), 71)), "word": h(&NF)}],
        "entrySecondAuditor": h(&[0; 32]), "entrySecondAuditorMeta": h(&[0; 32]),
        "tableBits": 18, "boundBits": 20, "labels": [h(&idx(76)), h(&idx(77))]});
    if let Some((e, label)) = link {
        lw[8..12].copy_from_slice(&e.to_be_bytes());
        lw[12..].copy_from_slice(&LP);
        let r = [pair(&k.y, label, 5), encode_point(&k.y)].concat();
        v["linkBlob"] = json!({"address": h(&LP), "code": h(&[&[0u8][..], &r].concat())});
    }
    v["linkWords"] = json!([{"slot": h(&map(&NF, 169)), "word": h(&lw)}]);
    let b = map(&NF, 170);
    let mut w0 = [0u8; 32];
    let rw = match credit {
        Some((e, w, copy)) => {
            w0[8..12].copy_from_slice(&e.to_be_bytes());
            let c = if copy { pair(&k.y, w, 9) } else { vec![0; 256] };
            [encode_point(&rcpt), pair(&rcpt, w, 8), c].concat()
        }
        None => vec![],
    };
    let mut words = vec![json!({"slot": h(&b), "word": h(&w0)})];
    words.extend(bytes_words(&plus(&b, 1), &rw));
    v["creditWords"] = json!(words);
    let mut modes = [0u8; 32];
    modes[6..10].copy_from_slice(&current.to_be_bytes());
    v["modes"] = json!(h(&modes));
    v["auditorKeyWords"] = json!(bytes_words(key_slot, &encode_point(key)));
    v
}

fn key_of(x: u64) -> G<Bls12381> {
    key(x).y
}

/// The current key's slot and `auditorKeys[e]`'s.
fn current_slot() -> W {
    plus(&ROOT, 5)
}

fn old_slot(e: u64) -> W {
    keccak256(&[&idx(e)[..], &plus(&ROOT, 16)].concat())
}

fn link_call(v: &Value, k: &K) -> Result<Value, String> {
    state::call_with_key("poolLink", v, k, &mut ChaCha20Rng::seed_from_u64(7))
}

/// The link's label among the caller's, the copy's `w` (a zero payout too), `above bound`; each record's presence first.
#[test]
fn link_read_from_its_slots() {
    let k = key(0xA0D17);
    let cur = current_slot();
    let r = link_call(
        &link_req(&k, Some((0, 77)), Some((0, 250, true)), 0, &cur, &k.y),
        &k,
    )
    .unwrap();
    assert_eq!(r["nf"], json!(h(&NF)));
    assert_eq!(r["link"], json!({"keyEpoch": 0, "label": h(&idx(77))}));
    assert_eq!(r["credit"], json!({"keyEpoch": 0, "amount": "250"}));
    let none = link_call(&link_req(&k, Some((0, 78)), None, 0, &cur, &k.y), &k).unwrap();
    assert_eq!(
        none["link"],
        json!({"keyEpoch": 0, "label": null}),
        "no label matches"
    );
    assert_eq!(none["credit"], Value::Null, "no credit record");
    let no_copy = link_call(
        &link_req(&k, Some((0, 77)), Some((0, 150, false)), 0, &cur, &k.y),
        &k,
    )
    .unwrap();
    assert_eq!(
        no_copy["credit"],
        Value::Null,
        "a payout without the copy is absent, not 0"
    );
    let zero = link_call(
        &link_req(&k, Some((0, 77)), Some((0, 0, true)), 0, &cur, &k.y),
        &k,
    )
    .unwrap();
    assert_eq!(
        zero["credit"],
        json!({"keyEpoch": 0, "amount": "0"}),
        "a genuine zero payout"
    );
    let above = link_call(
        &link_req(&k, None, Some((0, (1 << 20) + 1, true)), 0, &cur, &k.y),
        &k,
    )
    .unwrap();
    assert_eq!(above["credit"], json!({"keyEpoch": 0, "aboveBound": true}));
    // a credit without a link at a later epoch: the absent link's zero epoch is no record
    let later = link_call(&link_req(&k, None, Some((1, 40, true)), 1, &cur, &k.y), &k).unwrap();
    assert_eq!(
        (later["link"].clone(), later["credit"].clone()),
        (Value::Null, json!({"keyEpoch": 1, "amount": "40"}))
    );
    // an earlier epoch's records under auditorKeys[e]
    let old = link_call(
        &link_req(&k, Some((0, 77)), None, 2, &old_slot(0), &k.y),
        &k,
    )
    .unwrap();
    assert_eq!(old["link"]["label"], json!(h(&idx(77))));
    // nothing present: prepared without an epoch's key
    let mut bare = link_req(&k, None, None, 0, &cur, &k.y);
    bare.as_object_mut().unwrap().remove("auditorKeyWords");
    bare.as_object_mut().unwrap().remove("modes");
    let p = state::prepare("poolLink", &bare, &k.y).unwrap();
    let l = p.pool_link().unwrap();
    assert!(l.link.is_none() && l.copy.is_none());
}

/// Every refusal from `prepare` (no key): a record of another epoch or another auditor key, two epochs, raw record
/// fields beside the words, words of another slot, a link blob of another address or length, a blob beside an absent
/// link, a label not below `r`.
#[test]
fn link_refusals_before_the_key() {
    let k = key(0xA0D17);
    let other = key_of(0xA0D172);
    let cur = current_slot();
    let ok = link_req(&k, Some((0, 77)), Some((0, 250, true)), 0, &cur, &k.y);
    assert!(state::prepare("poolLink", &ok, &k.y).is_ok(), "control");
    let refused = |what: &str, v: Value| {
        assert!(state::prepare("poolLink", &v, &k.y).is_err(), "{what}");
    };
    refused(
        "another auditor key at the records' epoch",
        link_req(&k, Some((0, 77)), None, 0, &cur, &other),
    );
    refused(
        "a credit of another epoch",
        link_req(&k, None, Some((1, 5, true)), 1, &old_slot(0), &k.y),
    );
    refused(
        "a link of another epoch",
        link_req(&k, Some((1, 77)), None, 1, &old_slot(0), &k.y),
    );
    refused(
        "an epoch past the token's",
        link_req(&k, Some((2, 77)), None, 1, &cur, &k.y),
    );
    refused(
        "two epochs",
        link_req(&k, Some((0, 77)), Some((1, 5, true)), 1, &cur, &k.y),
    );
    for f in ["cA", "dA", "linkRecord", "record", "ct", "cWa"] {
        let mut raw = ok.clone();
        raw[f] = json!(h(&[1u8; 128]));
        refused(f, raw);
    }
    let mut s = ok.clone();
    s["index"] = json!(IX + 1);
    refused("spendWords of another position", s);
    let mut l = ok.clone();
    l["linkWords"][0]["slot"] = json!(h(&map(&[0x22; 32], 169)));
    refused("linkWords of another nf", l);
    let mut c = ok.clone();
    c["creditWords"][0]["slot"] = json!(h(&map(&[0x22; 32], 170)));
    refused("creditWords of another nf", c);
    let mut a = ok.clone();
    a["linkBlob"]["address"] = json!(h(&[0x6d; 20]));
    refused("a link blob of another address", a);
    let mut n = ok.clone();
    let code = n["linkBlob"]["code"].as_str().unwrap().to_string();
    n["linkBlob"]["code"] = json!(code[..code.len() - 64].to_string());
    refused("a link record of another length", n);
    let mut nb = ok.clone();
    nb.as_object_mut().unwrap().remove("linkBlob");
    refused("a link pointer without its code", nb);
    let mut extra = link_req(&k, None, Some((0, 250, true)), 0, &cur, &k.y);
    extra["linkBlob"] = ok["linkBlob"].clone();
    refused("a blob beside an absent link", extra);
    let mut big = ok.clone();
    big["labels"] = json!([h(&[0xff; 32])]);
    refused("a label not below r", big);
}
