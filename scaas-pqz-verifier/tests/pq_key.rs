// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 1 (VS-0014; Q1, Q5, Q8, Q12): the signing seam. An `mldsa65` key from a v3 keystore (its 32 bytes the
//! ML-DSA seed ξ, the configuration naming the kind) signs the verdict through `ua-rs`; `ua-rs`'s own verifier accepts the
//! `UASig` (empty `keyData`, 3,309 bytes, no `members`) as `uaMessage(mldsa65, PURPOSE_PQZ_VERDICT, digest)` over the
//! service's `PqzVerdict` digest, and refuses it with one byte changed. The `secp256k1` control through the same seam gives
//! `verdict.json`'s signatures byte for byte. No keystore refusal carries the password or a byte of the seed. The crate holds
//! no ML-DSA code of its own (Q1's source test). Positive control first. UNAUDITED.

use std::path::PathBuf;

use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::Eip712Domain;
use serde_json::Value;

use scaas_pqz_verifier::{
    load_keystore, purpose_pqz_verdict, registry_domain, VerdictKey, VerdictSigner, MLDSA44,
    MLDSA65, SECP256K1,
};

const PASSWORD: &[u8] = b"pq verdict test password";

fn vectors(file: &str) -> Value {
    let p = format!(
        "{}/../smartcontracts/vectors/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn hexb(v: &Value) -> Vec<u8> {
    alloy::primitives::hex::decode(v.as_str().unwrap()).unwrap()
}
fn word(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

/// `keys.json`'s `pq_kat` row of `kind` at 0/0 and its ξ, recomputed from the row's BIP-39 seed by the UA PQ rule
/// (`HKDF-SHA256(salt "scaas.ua.pq.v1", seed, kind tag ‖ be32(0) ‖ be32(0))`).
fn pq_kat(kind: u16) -> (Vec<u8>, Value) {
    let k = vectors("ua/keys.json");
    let seed = hexb(
        &k["mnemonics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "pq_kat")
            .unwrap()["seed"],
    );
    let row = k["ua"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["mnemonic"] == "pq_kat" && r["kind"] == kind && r["account"] == 0 && r["index"] == 0
        })
        .unwrap()
        .clone();
    let info = [
        scaas_ua::kind_tag_string(kind).unwrap().into_bytes(),
        vec![0; 8],
    ]
    .concat();
    let xi = scaas_ua::wallet::hkdf_sha256(&seed, b"scaas.ua.pq.v1", &info, 32)
        .unwrap()
        .to_vec();
    (xi, row)
}

/// A fresh directory per test under the system temp directory (made at run time).
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "scaas-pqz-verifier-pq-key-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A deterministic rng for eth-keystore's salt, iv and id (as tests/keystore.rs).
struct Counter(u8);
impl rand_core::RngCore for Counter {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dst);
        Ok(())
    }
}
impl rand_core::CryptoRng for Counter {}

/// The v3 keystore of `secret` under `PASSWORD` (eth-keystore's writer, scrypt n = 2^13).
fn keystore(name: &str, secret: &[u8]) -> PathBuf {
    let d = dir(name);
    eth_keystore::encrypt_key(&d, &mut Counter(0), secret, PASSWORD, Some("k")).unwrap();
    d.join("k")
}

/// The verdict vectors (the contracts' writer, the default set's file): its registry domain and rows.
fn verdict_rows() -> (Eip712Domain, Value) {
    // the default set's file at every set (controller call 2026-12-16): these rows are signed as given; nothing asserted
    // here is set-derived (no proof-system id, statement digest or per-set constant is recomputed), and the contracts'
    // writer commits the file for the default set only
    let v = vectors("pqz/n2304-kmax4096/verdict.json");
    let g = &v["registryDomain"];
    let reg = registry_domain(
        g["version"].as_str().unwrap().parse().unwrap(),
        g["chainId"].as_u64().unwrap(),
        g["verifyingContract"]
            .as_str()
            .unwrap()
            .parse::<Address>()
            .unwrap(),
        word(&g["salt"]),
    );
    (reg, v)
}

fn mldsa_verifies(kind: u16, key_data: &[u8], digest: B256, sig: &[u8]) -> bool {
    let msg = scaas_ua::ua_message(kind, &purpose_pqz_verdict().0, &digest.0).unwrap();
    scaas_ua::verify::verify(kind, key_data, &msg, sig, false, false)
}

/// The control: `secp256k1` through the seam signs `verdict.json`'s rows byte for byte (the registry's `UAAuth` digest of
/// the row's verdict digest, the 65-byte signature, `keyData` empty, no `members`).
#[test]
fn secp256k1_control_through_the_seam() {
    let (reg, v) = verdict_rows();
    let k = &v["verifierKey"];
    let secret = B256::from(
        k.as_u64()
            .map(U256::from)
            .unwrap_or_else(|| k.as_str().unwrap().parse::<U256>().unwrap()),
    );
    let key = VerdictKey::from_secret(zeroize::Zeroizing::new(secret.to_vec())).unwrap();
    assert_eq!((key.kind(), key.ua()), (SECP256K1, word(&v["verifierUA"])));
    for r in v["rows"].as_array().unwrap() {
        let s = key.sign_verdict(&reg, word(&r["digest"])).unwrap();
        assert_eq!(s.signature.to_vec(), hexb(&r["signature"]), "{r}");
        assert!(s.key_data.is_empty() && s.members.is_empty(), "{r}");
    }
}

/// An `mldsa65` key from a keystore whose 32 bytes are `pq_kat`'s ξ at 0/0: its kind, key data and UA are the row's, and
/// every row's verdict digest is signed so that `ua-rs`'s verifier accepts it (3,309 bytes, `keyData` empty, no `members`);
/// one signature byte changed is refused; the same keystore read as `secp256k1` is another (native) UA.
#[test]
fn mldsa65_from_the_keystore_signs_the_verdict() {
    let (xi, row) = pq_kat(MLDSA65);
    let path = keystore("mldsa65", &xi);
    let key = load_keystore(&path, PASSWORD, MLDSA65).unwrap();
    assert_eq!(key.kind(), MLDSA65);
    assert_eq!(key.ua(), word(&row["ua"]));
    let pk = hexb(&row["keyData"]);
    let (reg, v) = verdict_rows();
    for r in v["rows"].as_array().unwrap() {
        let digest = word(&r["digest"]);
        let s = key.sign_verdict(&reg, digest).unwrap();
        assert!(s.key_data.is_empty() && s.members.is_empty(), "{r}");
        assert_eq!(s.signature.len(), 3309, "{r}");
        assert!(mldsa_verifies(MLDSA65, &pk, digest, &s.signature), "{r}");
        let mut bad = s.signature.to_vec();
        bad[1000] ^= 1;
        assert!(
            !mldsa_verifies(MLDSA65, &pk, digest, &bad),
            "{r}: one byte changed"
        );
        // not the native form: the UAAuth wrapper is the native key's only
        let auth = scaas_pqz_verifier::verdict_auth_digest(&reg, key.ua(), digest);
        assert!(
            !mldsa_verifies(MLDSA65, &pk, auth, &s.signature),
            "{r}: over uaAuthDigest"
        );
    }
    let native = load_keystore(&path, PASSWORD, SECP256K1).unwrap();
    assert_eq!(native.kind(), SECP256K1);
    assert_ne!(native.ua(), key.ua());
    // `mldsa44` from its own row's ξ: its UA
    let (xi44, row44) = pq_kat(MLDSA44);
    let k44 = load_keystore(keystore("mldsa44", &xi44), PASSWORD, MLDSA44).unwrap();
    assert_eq!((k44.kind(), k44.ua()), (MLDSA44, word(&row44["ua"])));
}

/// A kind without a signer here is a named error at load.
#[test]
fn kind_without_a_signer_refused() {
    let (xi, _) = pq_kat(MLDSA65);
    let path = keystore("other-kind", &xi);
    assert!(load_keystore(&path, PASSWORD, MLDSA65).is_ok(), "control");
    for kind in [0x0101u16, 0x0132, 0x0134] {
        let e = load_keystore(&path, PASSWORD, kind).err().unwrap();
        assert!(format!("{e:#}").contains("no signer"), "{kind:#06x}: {e:#}");
    }
}

/// Whether `text` holds `secret`: as bytes, as lowercase hex and, for a printable secret, as text.
fn leaks(text: &str, secret: &[u8]) -> bool {
    let hex = alloy::primitives::hex::encode(secret);
    text.as_bytes().windows(secret.len()).any(|w| w == secret) || text.to_lowercase().contains(&hex)
}

/// Q5: no keystore refusal of an `mldsa65` key (wrong password, a damaged MAC, ciphertext or KDF field, a missing file)
/// carries the password or a byte string of the seed, in its display or debug form. The search's positive control first:
/// a refusal text with the password, or the seed's hex, planted is found.
#[test]
fn keystore_refusals_leak_nothing() {
    assert!(leaks(
        &format!("bad: {}", String::from_utf8_lossy(PASSWORD)),
        PASSWORD
    ));
    let (xi, _) = pq_kat(MLDSA65);
    assert!(leaks(
        &format!("bad: 0x{}", alloy::primitives::hex::encode(&xi)),
        &xi
    ));
    let path = keystore("leaks", &xi);
    let raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut errors = vec![];
    let mut push = |r: anyhow::Result<Box<dyn VerdictSigner>>| {
        let e = r.err().expect("a refusal");
        errors.push(format!("{e:#} | {e:?}"));
    };
    push(load_keystore(&path, b"wrong password", MLDSA65));
    push(load_keystore(
        path.with_file_name("missing"),
        PASSWORD,
        MLDSA65,
    ));
    for (field, value) in [
        ("mac", Value::from("00".repeat(32))),
        ("ciphertext", Value::from("11".repeat(32))),
        ("ciphertext", Value::from("11".repeat(31))),
        ("cipher", Value::from("aes-256-gcm")),
    ] {
        let mut v = raw.clone();
        v["crypto"][field] = value;
        let p = path.with_file_name(format!("damaged-{field}"));
        std::fs::write(&p, v.to_string()).unwrap();
        push(load_keystore(&p, PASSWORD, MLDSA65));
    }
    assert_eq!(errors.len(), 6);
    for e in &errors {
        assert!(!leaks(e, PASSWORD), "the password in: {e}");
        assert!(!leaks(e, &xi), "the seed in: {e}");
        for w in xi.chunks(4) {
            assert!(!leaks(e, w), "four seed bytes in: {e}");
        }
    }
}

/// Q1's source test: the crate's own sources hold no ML-DSA signing or key-generation call and no ML-DSA crate; signing and
/// key generation of a post-quantum kind are `ua-rs`'s (`MlDsaSigner`). Its control: the scan finds `MlDsaSigner` in key.rs.
#[test]
fn no_signing_code_of_its_own() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut src = String::new();
    for e in std::fs::read_dir(format!("{root}/src")).unwrap() {
        src += &std::fs::read_to_string(e.unwrap().path()).unwrap();
    }
    assert!(
        src.contains("MlDsaSigner::from_seed"),
        "control: the ua-rs signer is used"
    );
    for banned in [
        "ml_dsa",
        "ml-dsa",
        "MlDsa65",
        "MlDsa44",
        "sign_internal",
        "keygen",
        "pqcrypto",
        "fips204",
    ] {
        assert!(!src.contains(banned), "src/ holds `{banned}`");
    }
    let manifest = std::fs::read_to_string(format!("{root}/Cargo.toml")).unwrap();
    let normal = manifest.split("[dev-dependencies]").next().unwrap();
    for banned in ["ml-dsa", "pqcrypto", "fips204", "crystals"] {
        assert!(
            !normal.contains(banned),
            "Cargo.toml's dependencies hold `{banned}`"
        );
    }
}

/// Review F-3 (ARCH-POS-0013): the binary links `ua-rs` `wallet` (KEM decapsulation, vault and seal opening among it); the
/// service's source names only its signer, the word list and its error type, so no opening function is reachable from
/// here without this test going red. The control: the three are found.
#[test]
fn names_only_the_signer_of_ua_rs() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut src = String::new();
    for e in std::fs::read_dir(format!("{root}/src")).unwrap() {
        src += &std::fs::read_to_string(e.unwrap().path()).unwrap();
    }
    let allowed = [
        "scaas_ua::wallet::MlDsaSigner",
        "scaas_ua::wallet::bip39_word_in_list",
        "scaas_ua::wallet::Error",
    ];
    for a in allowed {
        assert!(src.contains(a), "control: `{a}` found");
    }
    for (i, _) in src.match_indices("scaas_ua") {
        let at: String = src[i..].chars().take(60).collect();
        assert!(
            allowed.iter().any(|a| at.starts_with(a)),
            "src/ names `{at}`"
        );
    }
}
