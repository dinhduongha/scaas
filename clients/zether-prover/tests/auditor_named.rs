// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ABS-0001, ABS-0011 (spec 2026-12-24-auditor-by-sender): a payment names its auditor. The two named fields `auditorUA` and
//! `auditorCheck` of the prove requests: a direct call's proof binds them (`ZTX_V1_DIRECT`, header word 6), a relayed one
//! keeps the envelope's binding, the copy left out takes neither; and the proof of possession an auditor enrols with.
//! The binding word is recomputed here from the spec's formula. UNAUDITED.
#![cfg(feature = "hazmat")] // ARCH-POS-0013: the provers over a caller's ciphertext (api::HAZMAT) exist only under `hazmat`
use serde_json::{json, Value};
use zether_prover::api;
use zether_prover::curve::{encode_point, keccak256, Bls12381, Fr};
use zether_prover::elgamal::encrypt;
use zether_prover::keys::ZetherKey;

type K = ZetherKey<Bls12381>;

fn key(i: u32) -> K {
    ZetherKey::conf(&[3u8; 64], 60, i).unwrap()
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn y(i: u32) -> String {
    hx(&encode_point::<Bls12381>(&key(i).y))
}

fn ok(cmd: &str, v: &Value) -> Value {
    serde_json::from_str(&api::call(cmd, &v.to_string()).unwrap_or_else(|e| panic!("{cmd}: {e}")))
        .unwrap()
}

fn err(cmd: &str, v: &Value) -> String {
    api::call(cmd, &v.to_string()).expect_err("must be refused")
}

fn with(v: &Value, extra: Value) -> Value {
    let mut v = v.clone();
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// Holder 0 with 5000 units, no auditor named yet.
fn base() -> Value {
    let acc = encrypt::<Bls12381>(&key(0).y, 5000, &Fr::<Bls12381>::from(77u64)).unwrap();
    let p = |x| hx(&encode_point::<Bls12381>(&x));
    json!({"curve": "bls12381", "key": {"x": hx(&zether_prover::curve::encode_scalar::<Bls12381>(&key(0).x))},
        "chainId": 31337, "chainUid": hx(&[0x24; 32]), "token": hx(&[0x11; 20]), "sendCounter": 3, "accSeq": 1,
        "validUntilBlock": 100, "acc": {"C": p(acc.c), "D": p(acc.d)}, "balance": 5000})
}

/// The auditor is holder 9: its key and its UA.
fn audited(check: u64) -> Value {
    json!({"yAud": y(9), "auditorUA": hx(&key(9).ua()), "auditorCheck": check})
}

fn single() -> Value {
    with(&base(), json!({"yTo": y(1), "amount": 12}))
}

fn multi() -> Value {
    with(
        &base(),
        json!({"recipients": [{"yTo": y(1), "amount": 5}, {"yTo": y(2), "amount": 0}]}),
    )
}

/// ABS-0011: `keccak256(abi.encode(keccak256("SCAAS-ZETHER-AUDITOR-V1"), auditorUA, auditorCheck))`.
fn word(ua: &[u8; 32], check: u8) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[31] = check;
    keccak256(&[keccak256(b"SCAAS-ZETHER-AUDITOR-V1"), *ua, c].concat())
}

/// Header words 5 and 6 of the answer's statement: the tag and the binding.
fn binding(out: &Value) -> ([u8; 32], [u8; 32]) {
    let st = hex::decode(&out["statement"].as_str().unwrap()[2..]).unwrap();
    (
        st[160..192].try_into().unwrap(),
        st[192..224].try_into().unwrap(),
    )
}

#[test]
fn a_direct_payment_binds_its_auditor_and_flag() {
    let direct = keccak256(b"ZTX_V1_DIRECT");
    let ua = key(9).ua();
    for (cmd, verify, req) in [
        ("proveTransfer", "verifyTransfer", single()),
        ("proveTransferMulti", "verifyTransferMulti", multi()),
    ] {
        for check in [0u8, 1, 2] {
            let out = ok(cmd, &with(&req, audited(check.into())));
            assert_eq!(binding(&out), (direct, word(&ua, check)), "{cmd} {check}");
            let v =
                json!({"curve": "bls12381", "statement": out["statement"], "proof": out["proof"]});
            assert_eq!(ok(verify, &v)["ok"], true, "{cmd} {check}");
            // the word of another flag in the same statement: the proof does not hold
            let mut st = hex::decode(&out["statement"].as_str().unwrap()[2..]).unwrap();
            st[192..224].copy_from_slice(&word(&ua, (check + 1) % 3));
            let v = json!({"curve": "bls12381", "statement": hx(&st), "proof": out["proof"]});
            assert_eq!(ok(verify, &v)["ok"], false, "{cmd}: another flag");
        }
        // the copy left out: word 6 stays 0
        assert_eq!(binding(&ok(cmd, &req)), (direct, [0; 32]), "{cmd} no copy");
    }
}

#[test]
fn a_relayed_payment_keeps_the_envelope_binding() {
    let env = json!({"envelopeBinding": hx(&[0x33; 32]), "uaSigner": "ecdsa"});
    let out = ok(
        "proveTransferMulti",
        &with(&with(&multi(), audited(1)), env),
    );
    assert_eq!(binding(&out), (keccak256(b"ZTX_V1_RELAYED"), [0x33; 32]));
}

/// The calls carry the two fields right after the operation's struct: `(ZetherSingle, bytes32, uint8, bytes)`, a static
/// struct of 29 words, and `(ZetherMulti, bytes32, uint8, bytes)`, one offset word.
#[test]
fn the_calldata_names_the_auditor() {
    let g1 = "(bytes32,bytes32,bytes32,bytes32)";
    let sig = |name: &str, args: &str| {
        keccak256(format!("{name}({args},bytes32,uint8,bytes)").as_bytes())[..4].to_vec()
    };
    let s = format!("(uint64,uint64,uint256,bytes16,bytes32,{g1},{g1},{g1},{g1},{g1},{g1})");
    let m = format!("(uint64,uint64,uint256,bytes16,bytes32,uint256,{g1},{g1},{g1},({g1},{g1},{g1},{g1})[],bytes)");
    let env = json!({"envelopeBinding": hx(&[0x33; 32])});
    for (cmd, req, sel, at) in [
        (
            "proveTransfer",
            single(),
            sig("mtxConfidentialTransferSingle", &s),
            29,
        ),
        (
            "proveTransferMulti",
            multi(),
            sig("mtxConfidentialTransfer", &m),
            1,
        ),
        (
            "proveTransfer",
            with(&single(), env),
            sig("mtxConfidentialTransferSingle", &s),
            29,
        ),
    ] {
        let words = |v: &Value| {
            let cd = hex::decode(&ok(cmd, v)["directCalldata"].as_str().unwrap()[2..]).unwrap();
            assert_eq!(cd[..4], sel, "{cmd}: the entry point");
            let w = |i: usize| <[u8; 32]>::try_from(&cd[4 + 32 * i..36 + 32 * i]).unwrap();
            (w(at), w(at + 1))
        };
        let mut two = [0u8; 32];
        two[31] = 2;
        assert_eq!(words(&with(&req, audited(2))), (key(9).ua(), two), "{cmd}");
        assert_eq!(words(&req), ([0; 32], [0; 32]), "{cmd} no copy");
    }
}

/// What the token refuses is refused before proving, each beside its control; a burn names no auditor, a payment takes no
/// `unwrapBinding`.
#[test]
fn an_auditor_the_token_would_refuse_is_refused_first() {
    for (cmd, req) in [("proveTransfer", single()), ("proveTransferMulti", multi())] {
        let good = with(&req, audited(2));
        ok(cmd, &good);
        let e = err(cmd, &with(&good, json!({"auditorCheck": 3})));
        assert!(e.contains("BadAuditorCheck"), "{cmd}: {e}");
        let e = err(cmd, &with(&good, json!({"auditorUA": hx(&key(8).ua())})));
        assert!(e.contains("AuditorNotListed"), "{cmd}: {e}");
        // the copy names nobody: absent, null or the UA 0, without a flag (review ZT2-01)
        for none in [
            json!({"yAud": y(9)}),
            json!({"yAud": y(9), "auditorUA": null, "auditorCheck": null}),
            json!({"yAud": y(9), "auditorUA": hx(&[0; 32]), "auditorCheck": 0}),
        ] {
            let e = err(cmd, &with(&req, none));
            assert!(e.contains("AuditorNotListed"), "{cmd}: {e}");
        }
        for f in [
            json!({"auditorUA": hx(&key(9).ua())}),
            json!({"auditorCheck": 1}),
        ] {
            let e = err(cmd, &with(&req, f));
            assert!(e.contains("AuditorForbidden"), "{cmd}: {e}");
        }
        let e = err(cmd, &with(&good, json!({"unwrapBinding": hx(&[1; 32])})));
        assert!(e.contains("`proveBurn` only"), "{cmd}: {e}");
    }
    let burn = with(&base(), json!({"amount": 5, "recipient": hx(&[0x44; 20])}));
    ok("proveBurn", &burn);
    for f in [
        json!({"auditorUA": hx(&key(9).ua())}),
        json!({"auditorCheck": 1}),
    ] {
        for b in [json!({}), json!({"unwrapBinding": hx(&[1; 32])})] {
            let e = err("proveBurn", &with(&with(&burn, f.clone()), b));
            assert!(e.contains("payment"), "{e}");
        }
    }
}

/// A direct payment that names its auditor takes the relayed gas column (`gas_limits`: a bundle with the auditor, M = 15:
/// 16,812,229 relayed, 16,650,761 direct; both over the cap less the margin, so the refusal names the column).
#[test]
fn a_named_auditor_takes_the_relayed_gas_column() {
    let many: Vec<Value> = (10..25)
        .map(|i| json!({"yTo": y(i), "amount": 1}))
        .collect();
    let req = with(&multi(), json!({"recipients": many, "mode": "bundle"}));
    let e = err("proveTransferMulti", &with(&req, audited(0)));
    assert!(e.contains("16812229"), "{e}");
}

/// The taxed payment: the same word, and the same refusals.
#[test]
fn a_direct_taxed_payment_binds_its_auditor() {
    let party = |i: u32, a: &str| json!({"ua": hx(&key(i).ua()), "yTo": y(i), "amount": a});
    let req = with(
        &base(),
        json!({"taxClass": 2, "terms": {"taxRateLo": "100000", "taxFloor": "0", "taxRateHi": "100000", "taxCap": "0",
            "minAmt": "0", "feeRateLo": "0", "feeFloor": "0"}, "net": party(1, "1000"), "tax": party(2, "100"),
            "tokenAuditor": y(9), "auditor": true, "auditorUA": hx(&key(9).ua()), "auditorCheck": 1}),
    );
    let out = ok("proveTax", &req);
    let want = (keccak256(b"ZTX_V1_DIRECT"), word(&key(9).ua(), 1));
    assert_eq!(binding(&out), want);
    let v = json!({"curve": "bls12381", "statement": out["statement"], "proof": out["proof"]});
    assert_eq!(ok("verifyTax", &v)["ok"], true);
    let e = err("proveTax", &with(&req, json!({"auditorCheck": 3})));
    assert!(e.contains("BadAuditorCheck"), "{e}");
    let e = err("proveTax", &with(&req, json!({"auditor": false})));
    assert!(e.contains("AuditorForbidden"), "{e}");
    let nobody = json!({"auditorUA": null, "auditorCheck": null});
    let e = err("proveTax", &with(&req, nobody));
    assert!(e.contains("AuditorNotListed"), "{e}");
    let off = json!({"auditor": false, "auditorUA": null, "auditorCheck": null});
    assert_eq!(binding(&ok("proveTax", &with(&req, off))).1, [0; 32]);
}

/// ABS-0006, ABS-0011: `auditorListPop` proves possession over the token's `AuditorListConsent` of the key's own UA, a digest
/// apart from the shared line's `AuditorConsent`.
#[test]
fn the_list_consent_has_its_own_proof_of_possession() {
    let k = key(9);
    let b = base();
    let req = json!({"curve": "bls12381", "key": {"x": hx(&zether_prover::curve::encode_scalar::<Bls12381>(&k.x))},
        "chainId": b["chainId"], "chainUid": b["chainUid"], "token": b["token"]});
    let out = ok("auditorListPop", &req);
    let msg = json!({"token": b["token"], "auditor": hx(&k.ua()), "keyVersion": 0, "chainUid": b["chainUid"]});
    let typed = ok(
        "typedDigest",
        &json!({"op": "AuditorListConsent", "chainId": b["chainId"], "chainUid": b["chainUid"],
        "token": b["token"], "message": msg}),
    );
    assert_eq!(out["digest"], typed["digest"]);
    assert_eq!(out["auditor"], json!(hx(&k.ua())));
    let h = |v: &Value| hex::decode(&v.as_str().unwrap()[2..]).unwrap();
    let verify = |d: &Value| {
        let d: [u8; 32] = h(d).try_into().unwrap();
        zether_prover::schnorr::verify_auditor_pop::<Bls12381>(&k.y, &d, &h(&out["pop"]))
    };
    verify(&out["digest"]).unwrap();
    let shared = ok("auditorPop", &with(&req, json!({"epoch": 1})));
    assert!(verify(&shared["digest"]).is_err(), "no shared-line consent");
}
