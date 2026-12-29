// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 0a (Q16; VS-0014): the per-key ML-DSA signer. Built from its 32-byte seed ξ with a named kind, or
//! derived from a BIP-39 mnemonic at a kind, account and index into a store of its own; it signs `sign_ua` for the purposes
//! named at build only; its key and UA equal `Wallet::ua_key`'s; it outlives the source wallet, whose arena is wiped by
//! then; its own secret is wiped at its drop. Rows: smartcontracts/vectors/ua/keys.json (`pq_kat`, written by clientkeys).
//! The wipe checks read the arena's release counter (feature `vectors`). UNAUDITED.
use scaas_ua::wallet::{hkdf_sha256, Error, MlDsaSigner, Wallet};
use scaas_ua::{kind_tag_string, purpose_tag, ua_message, verify::verify};
use serde_json::Value;

const MLDSA44: u16 = 0x0130;
const MLDSA65: u16 = 0x0131;
const MLDSA87: u16 = 0x0134;

fn keys() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/ua/keys.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn hexb(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn mnemonic(k: &Value) -> (String, Vec<u8>) {
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    assert_eq!(m["passphrase"], "");
    (m["words"].as_str().unwrap().into(), hexb(&m["seed"]))
}
/// ξ recomputed here from the BIP-39 seed: `HKDF-SHA256(salt "scaas.ua.pq.v1", seed, kind tag ‖ be32(account) ‖ be32(index))`.
fn xi(seed: &[u8], kind: u16, account: u32, index: u32) -> Vec<u8> {
    let info = [
        kind_tag_string(kind).unwrap().as_bytes(),
        &account.to_be_bytes(),
        &index.to_be_bytes(),
    ]
    .concat();
    hkdf_sha256(seed, b"scaas.ua.pq.v1", &info, 32)
        .unwrap()
        .to_vec()
}
fn verdict() -> [u8; 32] {
    purpose_tag("pqz-verdict").unwrap()
}
const DIGEST: [u8; 32] = [0x5a; 32];

fn verifies(kind: u16, key_data: &[u8], purpose: &[u8; 32], sig: &[u8]) -> bool {
    verify(
        kind,
        key_data,
        &ua_message(kind, purpose, &DIGEST).unwrap(),
        sig,
        false,
        false,
    )
}

/// The positive control: a wallet's `ua_key` for `mldsa65` at 0/0 signs a UA authorization the crate's verifier accepts; one
/// signature byte changed is refused.
#[test]
fn wallet_key_signs_positive_control() {
    let (words, _) = mnemonic(&keys());
    let w = Wallet::from_mnemonic(&words, "").unwrap();
    let k = w.ua_key(MLDSA65, 0, 0).unwrap();
    let mut sig = k.sign_ua(&verdict(), &DIGEST).unwrap();
    assert_eq!(sig.len(), 3309);
    assert!(verifies(MLDSA65, &k.key_data(), &verdict(), &sig));
    sig[100] ^= 1;
    assert!(!verifies(MLDSA65, &k.key_data(), &verdict(), &sig));
}

/// From ξ and derived from the mnemonic, at 0/0, 1/0 and 0/1 (each moves one of account and index) and for `mldsa44` and
/// `mldsa87` at 0/0:
/// the same key data and UA as the wallet's key and the committed row, and signatures the verifier accepts.
#[test]
fn same_key_as_the_wallet_by_seed_and_by_mnemonic() {
    let k = keys();
    let (words, seed) = mnemonic(&k);
    let w = Wallet::from_mnemonic(&words, "").unwrap();
    for (kind, account, index) in [
        (MLDSA65, 0, 0),
        (MLDSA65, 1, 0),
        (MLDSA65, 0, 1),
        (MLDSA44, 0, 0),
        // review A-2: the third kind the gate takes
        (MLDSA87, 0, 0),
    ] {
        let at = format!("kind {kind:#06x} {account}/{index}");
        let row = k["ua"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| {
                r["mnemonic"] == "pq_kat"
                    && r["kind"] == kind
                    && r["account"] == account
                    && r["index"] == index
            })
            .unwrap();
        let wk = w.ua_key(kind, account, index).unwrap();
        assert_eq!(
            wk.key_data(),
            hexb(&row["keyData"]),
            "{at}: the wallet's row"
        );
        let by_seed = MlDsaSigner::from_seed(kind, &xi(&seed, kind, account, index), &[verdict()])
            .unwrap_or_else(|e| panic!("{at} from ξ: {e:?}"));
        let by_words = MlDsaSigner::from_mnemonic(&words, "", kind, account, index, &[verdict()])
            .unwrap_or_else(|e| panic!("{at} from the mnemonic: {e:?}"));
        for (s, how) in [(&by_seed, "from ξ"), (&by_words, "from the mnemonic")] {
            assert_eq!(s.kind(), kind, "{at} {how}");
            assert_eq!(s.key_data(), wk.key_data(), "{at} {how}: key data");
            assert_eq!(Some(s.ua()), wk.ua(), "{at} {how}: UA");
            assert_eq!(
                s.ua().to_vec(),
                hexb(&row["ua"]),
                "{at} {how}: the row's UA"
            );
            let sig = s.sign_ua(&verdict(), &DIGEST).unwrap();
            assert!(
                verifies(kind, &s.key_data(), &verdict(), &sig),
                "{at} {how}"
            );
        }
    }
}

/// The refusals, each after its positive control: a seed of another length, a kind that is not ML-DSA (`Argument`); a
/// purpose other than those named at build (`PolicyRefused`), the named one signing.
#[test]
fn refusals_are_named() {
    let (words, seed) = mnemonic(&keys());
    let x = xi(&seed, MLDSA65, 0, 0);
    assert!(MlDsaSigner::from_seed(MLDSA65, &x, &[verdict()]).is_ok());
    for bad in [&x[..31], &[x.as_slice(), &[0]].concat()[..], &[][..]] {
        assert_eq!(
            MlDsaSigner::from_seed(MLDSA65, bad, &[verdict()]).err(),
            Some(Error::Argument),
            "a {}-byte seed",
            bad.len()
        );
    }
    for kind in [0x0108u16, 0x0132, 0x0133, 0x0135, 0x0101] {
        assert_eq!(
            MlDsaSigner::from_seed(kind, &x, &[verdict()]).err(),
            Some(Error::Argument),
            "from ξ, kind {kind:#06x}"
        );
        assert_eq!(
            MlDsaSigner::from_mnemonic(&words, "", kind, 0, 0, &[verdict()]).err(),
            Some(Error::Argument),
            "from the mnemonic, kind {kind:#06x}"
        );
    }
    let s = MlDsaSigner::from_seed(MLDSA65, &x, &[verdict()]).unwrap();
    assert!(s.sign_ua(&verdict(), &DIGEST).is_ok());
    for other in ["metatx", "zether-auth", "member"] {
        let p = purpose_tag(other).unwrap();
        assert_eq!(
            s.sign_ua(&p, &DIGEST).err(),
            Some(Error::PolicyRefused),
            "{other}"
        );
    }
}

/// The derived signer outlives its source: a wallet key is revoked at the wallet's drop (the control), the per-key signer
/// derived from the same mnemonic still signs.
#[test]
fn derived_signer_outlives_the_wallet() {
    let (words, _) = mnemonic(&keys());
    let w = Wallet::from_mnemonic(&words, "").unwrap();
    let wk = w.ua_key(MLDSA65, 0, 0).unwrap();
    let s = MlDsaSigner::from_mnemonic(&words, "", MLDSA65, 0, 0, &[verdict()]).unwrap();
    drop(w);
    assert_eq!(
        wk.sign_ua(&verdict(), &DIGEST).err(),
        Some(Error::KeyRevoked),
        "control: the wallet's key is revoked"
    );
    let sig = s.sign_ua(&verdict(), &DIGEST).unwrap();
    assert!(verifies(MLDSA65, &s.key_data(), &verdict(), &sig));
}

/// The source wallet `from_mnemonic` builds is dropped before it returns: its arena (entropy, BIP-39 seed, mini-secret, the
/// derived slot) released and wiped; the signer's own arena is released and wiped at its drop (feature `vectors`: the
/// arena's release counter, per thread).
#[cfg(feature = "vectors")]
#[test]
fn source_and_signer_arenas_are_wiped() {
    use scaas_ua::wallet::vectors_chunks_released;
    let (words, _) = mnemonic(&keys());
    // the control: a wallet dropped by the test releases its chunks wiped
    let before = vectors_chunks_released();
    drop(Wallet::from_mnemonic(&words, "").unwrap());
    let after = vectors_chunks_released();
    assert!(after.0 > before.0, "control: the wallet's chunks released");
    assert_eq!(
        after.1, before.1,
        "control: a chunk released with a non-zero byte"
    );

    let before = vectors_chunks_released();
    let s = MlDsaSigner::from_mnemonic(&words, "", MLDSA65, 0, 0, &[verdict()]).unwrap();
    let after = vectors_chunks_released();
    assert!(after.0 > before.0, "the source wallet's chunks released");
    assert_eq!(
        after.1, before.1,
        "a source chunk released with a non-zero byte"
    );
    assert!(s.sign_ua(&verdict(), &DIGEST).is_ok());

    let before = vectors_chunks_released();
    drop(s);
    let after = vectors_chunks_released();
    assert!(
        after.0 > before.0,
        "the signer's chunks released at its drop"
    );
    assert_eq!(
        after.1, before.1,
        "a signer chunk released with a non-zero byte"
    );
}

/// Review E-2: the ML-DSA key ua-rs expands for each signature (`pqsign::seed_key`: ξ, and ρ, K, tr, s1, s2, t0 with their
/// NTT forms) is zeroed at its drop only under `ml-dsa`'s `zeroize` feature (ml-dsa 0.1.2 `signing.rs`, the two `Drop`s),
/// which `wallet` turns on. Read here as `ZeroizeOnDrop`, implemented by ml-dsa under that feature only (an inherent method
/// answers when the bound holds, the trait's default otherwise); the control: a type without it answers false.
#[test]
fn the_expanded_key_is_zeroed_at_drop() {
    use std::marker::PhantomData;
    struct Probe<T>(PhantomData<T>);
    trait Not {
        fn wiped(&self) -> bool {
            false
        }
    }
    impl<T> Not for Probe<T> {}
    impl<T: zeroize::ZeroizeOnDrop> Probe<T> {
        fn wiped(&self) -> bool {
            true
        }
    }
    assert!(!Probe::<Vec<u8>>(PhantomData).wiped(), "control");
    assert!(
        Probe::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>(PhantomData).wiped(),
        "mldsa44 SigningKey"
    );
    assert!(
        Probe::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>(PhantomData).wiped(),
        "mldsa65 SigningKey"
    );
    assert!(
        Probe::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>(PhantomData).wiped(),
        "mldsa87 SigningKey"
    );
    assert!(
        Probe::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>(PhantomData).wiped(),
        "mldsa65 ExpandedSigningKey"
    );
}
