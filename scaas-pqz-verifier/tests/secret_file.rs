// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! node-verifier-docker Task 1a (P19, P20; owner ruling 3): the keystore password from a secret file. `X_FILE` names a
//! file whose bytes are the password exactly (a trailing newline kept, any bytes); `X` keeps working alone; both set,
//! the file missing, a directory, a FIFO or a device, a file with a group or other permission bit (checked before the
//! read), an empty file or one above the bound are named refusals whose text holds neither the password nor the file's
//! bytes. The positive controls first.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use scaas_pqz_verifier::{password_from_env, VerdictKey, SECRET_FILE_MAX};

const SECRET: [u8; 32] = [0x42; 32];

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

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "scaas-pqz-verifier-secret-file-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The keystore of `SECRET` under `password`.
fn keystore(d: &Path, password: &[u8]) -> PathBuf {
    eth_keystore::encrypt_key(d, &mut Counter(0), SECRET, password, Some("k")).unwrap();
    d.join("k")
}

/// `bytes` written to `d/name` at `mode`.
fn file(d: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

/// `password_from_env(var)` with `var` and `var_FILE` set as given, both removed after (one name per call: tests run
/// in parallel).
fn read(var: &str, env: Option<&[u8]>, path: Option<&Path>) -> anyhow::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let file_var = format!("{var}_FILE");
    if let Some(v) = env {
        std::env::set_var(var, std::ffi::OsStr::from_bytes(v));
    }
    if let Some(p) = path {
        std::env::set_var(&file_var, p);
    }
    let r = password_from_env(var).map(|p| p.to_vec());
    std::env::remove_var(var);
    std::env::remove_var(&file_var);
    r
}

fn address(path: &Path, password: &[u8]) -> alloy::primitives::Address {
    VerdictKey::decrypt_keystore(path, password)
        .unwrap()
        .address()
}

/// Whether `text` holds `bytes` (or, for printable bytes, its text; or its hex).
fn holds(text: &str, bytes: &[u8]) -> bool {
    let hex = alloy::primitives::hex::encode(bytes);
    text.as_bytes().windows(bytes.len()).any(|w| w == bytes) || text.to_lowercase().contains(&hex)
}

/// The refusal of `r`, display and debug, that names `want` and holds none of `secrets`.
fn refused(r: anyhow::Result<Vec<u8>>, want: &str, secrets: &[&[u8]]) {
    let e = r.err().unwrap_or_else(|| panic!("{want}: not refused"));
    let text = format!("{e:#} | {e:?}");
    assert!(text.contains(want), "want `{want}`, got: {text}");
    for s in secrets {
        assert!(!holds(&text, s), "a secret in: {text}");
    }
}

#[test]
fn env_form_alone_works_as_before() {
    let d = dir("env");
    let ks = keystore(&d, b"env password");
    let p = read("SCAAS_PQZ_VERIFIER_T1A_ENV", Some(b"env password"), None).unwrap();
    assert_eq!(address(&ks, &p), address(&ks, b"env password"));
    // neither form: today's refusal text
    let e = read("SCAAS_PQZ_VERIFIER_T1A_NEITHER", None, None)
        .err()
        .unwrap();
    assert_eq!(
        format!("{e:#}"),
        "the keystore password: env SCAAS_PQZ_VERIFIER_T1A_NEITHER is not set"
    );
}

#[test]
fn file_form_is_the_file_bytes_exactly() {
    let d = dir("file");
    for (i, pw) in [
        b"file password".as_slice(),
        b"with newline\n",
        b"not utf-8 \xff\xfe",
    ]
    .into_iter()
    .enumerate()
    {
        let ks = keystore(&dir(&format!("file-ks-{i}")), pw);
        let f = file(&d, &format!("pw{i}"), pw, 0o400);
        let got = read(&format!("SCAAS_PQZ_VERIFIER_T1A_FILE{i}"), None, Some(&f)).unwrap();
        assert_eq!(got, pw, "the file's bytes, nothing trimmed");
        assert_eq!(address(&ks, &got), address(&ks, pw));
    }
    // a newline the password does not hold is not trimmed away: the keystore refuses it
    let ks = keystore(&dir("file-ks-nl"), b"no newline");
    let f = file(&d, "nl", b"no newline\n", 0o400);
    let got = read("SCAAS_PQZ_VERIFIER_T1A_FILE_NL", None, Some(&f)).unwrap();
    assert!(VerdictKey::decrypt_keystore(&ks, &got).is_err());
    // 0600 (owner bits only) opens too
    let f = file(&d, "rw", b"file password", 0o600);
    assert!(read("SCAAS_PQZ_VERIFIER_T1A_FILE_RW", None, Some(&f)).is_ok());
}

#[test]
fn both_forms_refused_never_preferred() {
    let d = dir("both");
    let pw: &[u8] = b"Zq9both-file-secret";
    let f = file(&d, "pw", pw, 0o400);
    assert!(
        read("SCAAS_PQZ_VERIFIER_T1A_BOTH_CTL", None, Some(&f)).is_ok(),
        "control"
    );
    refused(
        read(
            "SCAAS_PQZ_VERIFIER_T1A_BOTH",
            Some(b"Zq9env-secret"),
            Some(&f),
        ),
        "both set",
        &[pw, b"Zq9env-secret"],
    );
}

#[test]
fn bad_files_refused_by_name() {
    let d = dir("bad");
    let marker: &[u8] = b"Zq9marker";
    let ok = file(&d, "ok", marker, 0o400);
    assert!(
        read("SCAAS_PQZ_VERIFIER_T1A_BAD_CTL", None, Some(&ok)).is_ok(),
        "control"
    );
    refused(
        read(
            "SCAAS_PQZ_VERIFIER_T1A_MISSING",
            None,
            Some(&d.join("missing")),
        ),
        "cannot open",
        &[],
    );
    let sub = d.join("sub");
    std::fs::create_dir(&sub).unwrap();
    refused(
        read("SCAAS_PQZ_VERIFIER_T1A_DIR", None, Some(&sub)),
        "not a regular file",
        &[],
    );
    let empty = file(&d, "empty", b"", 0o400);
    refused(
        read("SCAAS_PQZ_VERIFIER_T1A_EMPTY", None, Some(&empty)),
        "empty",
        &[],
    );
    let at = file(
        &d,
        "at",
        &marker.repeat(SECRET_FILE_MAX / marker.len() + 1)[..SECRET_FILE_MAX],
        0o400,
    );
    assert_eq!(
        read("SCAAS_PQZ_VERIFIER_T1A_AT", None, Some(&at))
            .unwrap()
            .len(),
        SECRET_FILE_MAX,
        "control: at the bound"
    );
    let above = file(
        &d,
        "above",
        &marker.repeat(SECRET_FILE_MAX / marker.len() + 2)[..SECRET_FILE_MAX + 1],
        0o400,
    );
    refused(
        read("SCAAS_PQZ_VERIFIER_T1A_ABOVE", None, Some(&above)),
        "above",
        &[marker],
    );
}

/// A FIFO and a device are refused before the read (a read of the FIFO would block the test).
#[test]
fn not_a_regular_file_refused_before_the_read() {
    let d = dir("fifo");
    let fifo = d.join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o400)).unwrap();
    refused(
        read("SCAAS_PQZ_VERIFIER_T1A_FIFO", None, Some(&fifo)),
        "not a regular file",
        &[],
    );
    refused(
        read(
            "SCAAS_PQZ_VERIFIER_T1A_DEV",
            None,
            Some(Path::new("/dev/zero")),
        ),
        "not a regular file",
        &[],
    );
}

/// P20: any group or other bit is refused before the read; 0400 opens.
#[test]
fn group_or_other_bits_refused() {
    let d = dir("mode");
    let pw: &[u8] = b"Zq9mode-secret";
    let f = file(&d, "pw", pw, 0o400);
    assert_eq!(
        read("SCAAS_PQZ_VERIFIER_T1A_MODE_CTL", None, Some(&f)).unwrap(),
        pw,
        "control: 0400"
    );
    // 0o040 and 0o004: the owner cannot read, so a check after the open would answer "cannot open"
    for mode in [
        0o440, 0o404, 0o444, 0o410, 0o401, 0o420, 0o402, 0o040, 0o004,
    ] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        refused(
            read(
                &format!("SCAAS_PQZ_VERIFIER_T1A_MODE_{mode:o}"),
                None,
                Some(&f),
            ),
            "group or other permission",
            &[pw],
        );
    }
}
