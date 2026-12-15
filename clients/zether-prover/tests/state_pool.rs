// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 Task 22 (ZAP-0053 (3), ARCH-POS-0013): the `state` command `poolCredit` reads a hidden withdraw's credit
//! record `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖ D_wa` from the named storage words of `poolCredits[nf]` (inline `record` under
//! BUNDLE, its SSTORE2 code under commit-reveal), checks them and binds `Y_rcpt` to the reader in `prepare`, before any key
//! use; `run` gives `w` within the device's bound. Ciphertext bytes the caller hands are no field of it. UNAUDITED.
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use zether_prover::curve::{encode_point, keccak256, proof_system_id, Bls12381, Fr, G};
use zether_prover::elgamal::encrypt;
use zether_prover::keys::ZetherKey;
use zether_prover::state::{self, POOL_LAYOUT, POOL_ROOT};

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
        "nf": h(nf), "creditWords": words, "tableBits": 18, "boundBits": 20});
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
