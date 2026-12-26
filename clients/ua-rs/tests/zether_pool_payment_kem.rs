// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 9 (ZAP-0054's seed path, the `KemHolder` lift for the payment key only; ZAP-0074's payment-KEM
//! rows): the payment KEM key of each family against `smartcontracts/vectors/zether-pool/derivations.json` `paymentKem`
//! (clientkeys `scripts/zether-pool-derive-vectors.mjs`), its record signed by the UA's own key under
//! `PURPOSE_PAYMENT_KEM`. The root and the per-version seed only through feature `vectors`. UNAUDITED.
use scaas_ua::keccak256;
use scaas_ua::ua_portable::{check_payment_kem_record, payment_kem_record_digest};
use scaas_ua::wallet::{Error, KemVersionShown, PaymentKemKey, Wallet};
use serde_json::Value;

/// The key's own record terms as shown (zether-pool L3 Task 19).
fn shown(k: &PaymentKemKey) -> KemVersionShown {
    KemVersionShown {
        family: k.family(),
        version: k.version(),
        kem_pk_hash: k.kem_pk_hash(),
        custody_terms: false,
    }
}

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
fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn wallet(id: &str) -> Wallet {
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
/// The mnemonic id whose fixture UA is `ua` (derivations.json `seeds`).
fn seed_of(v: &Value, ua: &Value) -> String {
    v["seeds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ua"] == *ua)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .into()
}
const NO_MEMBERS: &scaas_ua::ua_portable::Members = &|_| None;

/// `paymentKem`: both families' keys and hashes at versions 1 and 7, from the product call.
#[test]
fn payment_kem_rows() {
    let v = load("zether-pool/derivations.json");
    let rows = v["paymentKem"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let mut n = 0;
    for r in rows {
        let w = wallet(&seed_of(&v, &r["ua"]));
        let family = num(&r["family"]) as u8;
        for ver in r["versions"].as_array().unwrap() {
            let k = w
                .payment_kem_key(b32(&r["ua"]), family, num(&ver["version"]))
                .unwrap();
            assert_eq!(k.kem_pk(), bytes(&ver["kemPk"]), "family {family}");
            assert_eq!(k.kem_pk_hash(), b32(&ver["kemPkHash"]));
            assert_eq!(keccak256(&k.kem_pk()), k.kem_pk_hash());
            n += 1;
        }
    }
    assert_eq!(n, 4);
}

/// The root and each version's 96-byte seed (secrets: feature `vectors`).
#[cfg(feature = "vectors")]
#[test]
fn payment_kem_seed_rows() {
    let v = load("zether-pool/derivations.json");
    for r in v["paymentKem"].as_array().unwrap() {
        let w = wallet(&seed_of(&v, &r["ua"]));
        let (ua, family) = (b32(&r["ua"]), num(&r["family"]) as u8);
        assert_eq!(
            w.vectors_payment_kem_root(ua, family).unwrap(),
            b32(&r["root"])
        );
        for ver in r["versions"].as_array().unwrap() {
            let k = w.payment_kem_key(ua, family, num(&ver["version"])).unwrap();
            assert_eq!(&k.vectors_seed().unwrap()[..], &bytes(&ver["seed"])[..]);
        }
    }
}

/// The family is 1 or 2; 0 and 3 are `Argument` (the release's list is the registry's).
#[test]
fn payment_kem_family_refused() {
    let w = wallet("pq_kat");
    for f in [0u8, 3, 255] {
        assert_eq!(
            w.payment_kem_key([7; 32], f, 1).err(),
            Some(Error::Argument),
            "family {f}"
        );
    }
    assert!(
        w.payment_kem_key([7; 32], 2, 0).is_ok(),
        "version 0 is a version"
    );
}

/// The `KemHolder` lift is the payment key's only: a classical UA and a Zether UA each hold a payment KEM key while the
/// classical UA's chat KEM key stays `KemHolder` (a Zether UA has no chat KEM call at all).
#[test]
fn payment_kem_holder_lift_for_payment_only() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    assert_eq!(k.kem_key(0).err(), Some(Error::KemHolder));
    let ua = k.ua().unwrap();
    assert_eq!(w.payment_kem_key(ua, 1, 1).unwrap().kem_pk().len(), 1601);
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let z = w.zether_key(60, 0, 7).unwrap();
    assert_eq!(
        w.payment_kem_key(z.ua(), 1, 1).unwrap().kem_pk().len(),
        1601
    );
}

/// For one seed and UA, family 1's key differs from family 2's and from the chat KEM key of the same version.
#[test]
fn payment_kem_distinct_from_chat_and_other_family() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let chat = k.kem_key(1).unwrap().kem_pk();
    let f1 = w.payment_kem_key(ua, 1, 1).unwrap().kem_pk();
    let f2 = w.payment_kem_key(ua, 2, 1).unwrap().kem_pk();
    assert!(f1 != chat && f2 != chat && f1 != f2);
}

/// The record's signature is the UA's own under `PURPOSE_PAYMENT_KEM`: it verifies against its record, and is refused
/// over another family or version (`UAUnauthorized`); another UA's payment key is not signed (`Argument`).
#[test]
fn payment_kem_record_signed() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let pk = w.payment_kem_key(ua, 1, 1).unwrap();
    assert_eq!(
        pk.record_digest().unwrap(),
        payment_kem_record_digest(&ua, 1, 1, &pk.kem_pk()).unwrap()
    );
    let sig = k.sign_payment_kem_record(&pk, &shown(&pk)).unwrap();
    let check = |family: u8, version: u64| {
        check_payment_kem_record(
            0x0108,
            &k.key_data(),
            &ua,
            family,
            version,
            &pk.kem_pk(),
            &sig,
            NO_MEMBERS,
        )
    };
    assert!(check(1, 1).is_ok(), "positive control");
    assert_eq!(
        check(2, 1).err(),
        Some(scaas_ua::UAError::Unauthorized),
        "another family"
    );
    assert_eq!(
        check(1, 2).err(),
        Some(scaas_ua::UAError::Unauthorized),
        "another version"
    );
    let other = w.payment_kem_key([7; 32], 1, 1).unwrap();
    assert_eq!(
        k.sign_payment_kem_record(&other, &shown(&other)).err(),
        Some(Error::Argument)
    );
    // review cx-F-2 (ZAP-0054, CLI-UAL-0014): another seed's key for this same UA (its own record, its own hash shown)
    // is not this UA's key: refused, as registration refuses it
    let theirs = wallet("bip39_test").payment_kem_key(ua, 1, 1).unwrap();
    assert_ne!(theirs.kem_pk_hash(), pk.kem_pk_hash());
    assert_eq!(
        k.sign_payment_kem_record(&theirs, &shown(&theirs)).err(),
        Some(Error::Argument),
        "another seed's key for the same UA"
    );
}

/// ZAP-0074's payment-KEM row, "a Zether UA's Schnorr included": a Zether key signs its own UA's record of either family by
/// the checked call, verified as the registry checks it, by the command of the facade too. `Argument`, nothing signed: each
/// shown term changed alone, another UA's key, another seed's key for this UA. The raw `uaSig` command still refuses the
/// purpose (a digest shows no term).
#[cfg(feature = "zether")]
#[test]
fn zether_key_signs_its_own_payment_kem_record() {
    use scaas_ua::facade::zether::USE_CONF;
    use scaas_ua::facade::zether_pool::cmd::{pool_call, PoolHandles};
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let w = wallet("pq_kat");
    let k = w.zether_key(60, 0, USE_CONF).unwrap();
    let ua = k.ua();
    for family in [1, 2] {
        let pk = w.payment_kem_key(ua, family, 1).unwrap();
        let ok = |sig: &[u8], version: u64| {
            check_payment_kem_record(
                0x0141,
                &k.y(),
                &ua,
                family,
                version,
                &pk.kem_pk(),
                sig,
                NO_MEMBERS,
            )
        };
        let sig = k.sign_payment_kem_record(&pk, &shown(&pk)).unwrap();
        assert!(ok(&sig, 1).is_ok(), "family {family}");
        assert_eq!(ok(&sig, 2).err(), Some(scaas_ua::UAError::Unauthorized));
        let mut terms = [shown(&pk), shown(&pk), shown(&pk)];
        terms[0].family = 3 - family;
        terms[1].version = 2;
        terms[2].kem_pk_hash[0] ^= 1;
        for t in &terms {
            assert_eq!(
                k.sign_payment_kem_record(&pk, t).err(),
                Some(Error::Argument),
                "{t:?}"
            );
        }
        let h = PoolHandles {
            zether: Some(&k),
            payment_kem: Some(&pk),
            ..Default::default()
        };
        let t = shown(&pk);
        let body = serde_json::json!({"shown": {"family": t.family, "version": t.version,
            "kemPkHash": format!("0x{}", hex::encode(t.kem_pk_hash)), "custodyTerms": false}});
        let out = pool_call("poolSignPaymentKemRecord", body.to_string().as_bytes(), &h).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(ok(&bytes(&v["signature"]), 1).is_ok(), "the command");
    }
    let other = w.payment_kem_key([7; 32], 1, 1).unwrap();
    assert_eq!(
        k.sign_payment_kem_record(&other, &shown(&other)).err(),
        Some(Error::Argument),
        "another UA's key"
    );
    let theirs = wallet("bip39_test").payment_kem_key(ua, 1, 1).unwrap();
    assert_eq!(
        k.sign_payment_kem_record(&theirs, &shown(&theirs)).err(),
        Some(Error::Argument),
        "another seed's key for the same UA"
    );
    let raw = serde_json::json!({"curve": "bls12381", "purpose": "payment-kem",
        "digest": format!("0x{}", "11".repeat(32))});
    assert!(k.call("uaSig", raw.to_string().as_bytes()).is_err());
}

/// `lock()` revokes the payment KEM key's handle: its secret is unreadable after it (`KeyRevoked`).
#[cfg(feature = "vectors")]
#[test]
fn payment_kem_revoked_on_lock() {
    let w = wallet("pq_kat");
    let pk = w.payment_kem_key([7; 32], 1, 1).unwrap();
    assert!(pk.vectors_seed().is_ok(), "positive control");
    w.lock();
    assert_eq!(pk.vectors_seed().err(), Some(Error::KeyRevoked));
    assert_eq!(
        w.payment_kem_key([7; 32], 1, 1).err(),
        Some(Error::WalletLocked)
    );
}
