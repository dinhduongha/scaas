// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verdict key's start path (verifier-k256 review VK-1, VK-2, VK-6, VK-8): the password from the environment and the
//! keystore file, with no secret and no file content in any error, and a hostile keystore refused by name, never a panic.

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use scaas_pqz_verifier::{password_from_env, VerdictKey};

const SECRET: [u8; 32] = [0x42; 32];
const PASSWORD: &[u8] = b"correct horse";

/// A deterministic rng for eth-keystore's salt, iv and id: the keystore is the same file on every run.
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

/// A fresh directory per test under the system temp directory (made at run time).
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "scaas-pqz-verifier-keystore-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The keystore of `SECRET` under `PASSWORD`, eth-keystore's own writer (scrypt n = 2^13, r = 8, p = 1).
fn keystore(name: &str) -> PathBuf {
    let d = dir(name);
    eth_keystore::encrypt_key(&d, &mut Counter(0), SECRET, PASSWORD, Some("k")).unwrap();
    d.join("k")
}

fn json(path: &PathBuf) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn write(path: &PathBuf, v: &serde_json::Value) {
    std::fs::write(path, v.to_string()).unwrap();
}

fn err(path: &PathBuf) -> String {
    format!(
        "{:#}",
        VerdictKey::decrypt_keystore(path, PASSWORD)
            .err()
            .expect("refused")
    )
}

#[test]
fn password_not_unicode_is_not_printed() {
    let name = "SCAAS_PQZ_VERIFIER_TEST_PASSWORD_NOT_UNICODE";
    std::env::set_var(name, std::ffi::OsStr::from_bytes(b"hunter2\xff"));
    let r = password_from_env(name);
    std::env::remove_var(name);
    // a non-UTF-8 password is a valid password: its bytes are kept
    if let Ok(p) = &r {
        assert_eq!(&p[..], b"hunter2\xff");
    }
    if let Err(e) = r {
        let e = format!("{e:#} {e:?}");
        assert!(!e.contains("hunter2"), "the password in the error: {e}");
    }
    let e = format!(
        "{:#}",
        password_from_env("SCAAS_PQZ_VERIFIER_TEST_PASSWORD_UNSET")
            .err()
            .unwrap()
    );
    assert_eq!(
        e,
        "the keystore password: env SCAAS_PQZ_VERIFIER_TEST_PASSWORD_UNSET is not set"
    );
}

#[test]
fn keystore_round_trip_and_wrong_password() {
    let path = keystore("round-trip");
    let want = VerdictKey::from_secret(zeroize::Zeroizing::new(SECRET.to_vec()))
        .unwrap()
        .address();
    assert_eq!(
        VerdictKey::decrypt_keystore(&path, PASSWORD)
            .unwrap()
            .address(),
        want
    );
    let e = format!(
        "{:#}",
        VerdictKey::decrypt_keystore(&path, b"wrong").err().unwrap()
    );
    assert_eq!(
        e,
        "the keystore: MAC mismatch (wrong password or a damaged file)"
    );
    assert!(!e.contains(&alloy::primitives::hex::encode(SECRET)));
}

#[test]
fn keystore_parse_error_quotes_no_content() {
    let path = dir("not-json").join("k");
    let hex = alloy::primitives::hex::encode(SECRET);
    std::fs::write(&path, format!("\"{hex}\"")).unwrap();
    let e = err(&path);
    assert!(
        !e.contains(&hex) && !e.contains("4242"),
        "file content in the error: {e}"
    );
    assert_eq!(e, "the keystore: not a keystore JSON");
}

/// One change to a parsed keystore.
type Edit = Box<dyn Fn(&mut serde_json::Value)>;

/// One field of a good keystore changed: refused with the named reason, before eth-keystore runs (no panic, no OOM).
#[test]
fn keystore_bounds() {
    let good = keystore("bounds");
    let base = json(&good);
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "dklen 16",
            Box::new(|v| v["crypto"]["kdfparams"]["dklen"] = 16.into()),
            "kdf dklen not in 32..=64",
        ),
        (
            "iv 8 bytes",
            Box::new(|v| v["crypto"]["cipherparams"]["iv"] = "0102030405060708".into()),
            "iv not 16 bytes",
        ),
        (
            "scrypt n 2^31",
            Box::new(|v| v["crypto"]["kdfparams"]["n"] = (1u64 << 31).into()),
            "scrypt n not a power of two in 2..=2^18",
        ),
        (
            "scrypt n 0",
            Box::new(|v| v["crypto"]["kdfparams"]["n"] = 0.into()),
            "scrypt n not a power of two in 2..=2^18",
        ),
        (
            "scrypt n 3000",
            Box::new(|v| v["crypto"]["kdfparams"]["n"] = 3000.into()),
            "scrypt n not a power of two in 2..=2^18",
        ),
        (
            "scrypt r 64",
            Box::new(|v| v["crypto"]["kdfparams"]["r"] = 64.into()),
            "scrypt r not in 1..=8",
        ),
        (
            "scrypt p 0",
            Box::new(|v| v["crypto"]["kdfparams"]["p"] = 0.into()),
            "scrypt p not in 1..=4",
        ),
        (
            "cipher",
            Box::new(|v| v["crypto"]["cipher"] = "aes-256-gcm".into()),
            "cipher not aes-128-ctr",
        ),
        (
            "kdf",
            Box::new(|v| v["crypto"]["kdf"] = "argon2".into()),
            "kdf not scrypt or pbkdf2",
        ),
        (
            "ciphertext 31 bytes",
            Box::new(|v| v["crypto"]["ciphertext"] = "01".repeat(31).into()),
            "ciphertext not 32 bytes",
        ),
        (
            "mac 16 bytes",
            Box::new(|v| v["crypto"]["mac"] = "01".repeat(16).into()),
            "mac not 32 bytes",
        ),
        (
            "pbkdf2 dklen 16",
            Box::new(|v| {
                v["crypto"]["kdf"] = "pbkdf2".into();
                v["crypto"]["kdfparams"] =
                    serde_json::json!({"c": 1, "dklen": 16, "prf": "hmac-sha256", "salt": "00"});
            }),
            "kdf dklen not in 32..=64",
        ),
        (
            "pbkdf2 c 2^30",
            Box::new(|v| {
                v["crypto"]["kdf"] = "pbkdf2".into();
                v["crypto"]["kdfparams"] = serde_json::json!({"c": 1u64 << 30, "dklen": 32, "prf": "hmac-sha256", "salt": "00"});
            }),
            "pbkdf2 c not in 1..=2^22",
        ),
    ];
    for (what, edit, reason) in cases {
        let mut v = base.clone();
        edit(&mut v);
        write(&good, &v);
        assert_eq!(err(&good), format!("the keystore: {reason}"), "{what}");
    }
    let big = dir("big").join("k");
    std::fs::write(&big, vec![b' '; 64 * 1024 + 1]).unwrap();
    assert_eq!(err(&big), "the keystore: file larger than 64 KiB");
}

/// Review CX-1: a `kdfparams` object of another KDF's shape beside the declared `kdf` (eth-keystore decodes the shape, an
/// untagged enum, and would run that KDF with parameters never bounded here) is refused by name, both ways; the control
/// (eth-keystore's own file, scrypt) loads.
#[test]
fn keystore_kdf_shape_is_the_declared_one() {
    let good = keystore("kdf-shape");
    let base = json(&good);
    assert!(
        VerdictKey::decrypt_keystore(&good, PASSWORD).is_ok(),
        "control"
    );
    // scrypt declared, its bounds held, PBKDF2's keys beside them: decoded as PBKDF2
    let mut v = base.clone();
    v["crypto"]["kdfparams"]["c"] = 1.into();
    v["crypto"]["kdfparams"]["prf"] = "hmac-sha256".into();
    write(&good, &v);
    assert_eq!(err(&good), "the keystore: kdfparams not of kdf scrypt");
    // pbkdf2 declared with scrypt's keys only (no c, no prf): refused by the bounds as before
    let mut v = base.clone();
    v["crypto"]["kdf"] = "pbkdf2".into();
    write(&good, &v);
    assert_eq!(err(&good), "the keystore: pbkdf2 c not in 1..=2^22");
}

/// Re-review FR1-3 (CX-7's class carried to the keystore): the keystore is opened without blocking and must be a regular
/// file: a FIFO with no writer is refused by name at once, never a start that hangs. (CX-2's read-once test fed a FIFO
/// another file on each open; that harness is refused here, and the one open of a regular file answers one snapshot.)
#[test]
fn keystore_not_a_regular_file() {
    let fifo = dir("fifo").join("k");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    // left blocked on an open no writer answers (the red case), it ends with the test process
    std::thread::spawn(move || {
        let r = VerdictKey::decrypt_keystore(&fifo, PASSWORD).map(|k| k.address());
        tx.send(r.map_err(|e| format!("{e:#}"))).unwrap()
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(Err("the keystore: not a regular file".into())),
        "a FIFO keystore refused without blocking"
    );
}

/// Re-review RR1-B-1: the keystore is decoded as eth-keystore's own `EthKeystore` from the bytes read, as its reader does: a
/// field twice (two `crypto` objects, the second another key's under the same password) is refused, never the last one
/// taken; `version` is 3. The control: the same file with one of each loads.
#[test]
fn keystore_one_of_each_field_and_version_3() {
    let good = keystore("dup");
    let base = json(&good);
    let d = dir("dup-other");
    eth_keystore::encrypt_key(&d, &mut Counter(7), [0x43; 32], PASSWORD, Some("k")).unwrap();
    let other = json(&d.join("k"));
    std::fs::write(
        &good,
        format!(
            r#"{{"crypto":{},"crypto":{},"id":{},"version":3}}"#,
            base["crypto"], other["crypto"], base["id"]
        ),
    )
    .unwrap();
    let r = VerdictKey::decrypt_keystore(&good, PASSWORD).map(|k| k.address());
    assert_eq!(
        r.map_err(|e| format!("{e:#}")),
        Err("the keystore: a field missing, twice or of another type".into()),
        "two crypto objects"
    );
    let mut v = base.clone();
    v["version"] = 1.into();
    write(&good, &v);
    assert_eq!(
        VerdictKey::decrypt_keystore(&good, PASSWORD)
            .map(|k| k.address())
            .map_err(|e| format!("{e:#}")),
        Err("the keystore: version not 3".into()),
        "version 1"
    );
    write(&good, &base);
    assert!(
        VerdictKey::decrypt_keystore(&good, PASSWORD).is_ok(),
        "control"
    );
}

/// Re-review RR1-E-1 (= FR1-4): the service's own PBKDF2 arm against the Web3 Secret Storage definition's PBKDF2 test vector
/// (password `testpassword`, c = 262144, its secret `7a28…fe9d`; eth-keystore 0.5.0's `test_decrypt_pbkdf2` file): the secret
/// loads; a wrong password is the MAC refusal.
#[test]
fn keystore_pbkdf2_known_answer() {
    let path = dir("pbkdf2").join("k");
    std::fs::write(
        &path,
        r#"{"crypto":{"cipher":"aes-128-ctr","cipherparams":{"iv":"6087dab2f9fdbbfaddc31a909735c1e6"},
"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","kdf":"pbkdf2",
"kdfparams":{"c":262144,"dklen":32,"prf":"hmac-sha256","salt":"ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd"},
"mac":"517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"},
"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3}"#,
    )
    .unwrap();
    let secret = alloy::primitives::hex::decode(
        "7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d",
    )
    .unwrap();
    let want = VerdictKey::from_secret(zeroize::Zeroizing::new(secret))
        .unwrap()
        .address();
    assert_eq!(
        VerdictKey::decrypt_keystore(&path, b"testpassword")
            .map(|k| k.address())
            .map_err(|e| format!("{e:#}")),
        Ok(want),
        "the PBKDF2 vector's secret"
    );
    assert_eq!(
        format!(
            "{:#}",
            VerdictKey::decrypt_keystore(&path, b"wrongtestpassword")
                .err()
                .unwrap()
        ),
        "the keystore: MAC mismatch (wrong password or a damaged file)"
    );
}
