// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! include/scaas_ua.h is generated from src/lib.rs and committed; this fails when they drift.
//! `SCAAS_UA_C_BLESS=1 cargo test --locked --test header` rewrites it. ABI v6 (ua-rs-sign T12): the header states its rules,
//! `scaas_ua_kem_key` takes no wallet, and every export of src/lib.rs runs inside the one `catch_unwind` (`run`, `safe`,
//! `json_call`, or the helpers over them, `free` and `restore`) or only calls another export.
use std::path::Path;

#[test]
fn header_matches_src() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = cbindgen::Config::from_file(dir.join("cbindgen.toml")).unwrap();
    let mut generated = Vec::new();
    cbindgen::Builder::new()
        .with_config(config)
        .with_src(dir.join("src/lib.rs"))
        .generate()
        .unwrap()
        .write(&mut generated);
    let path = dir.join("include/scaas_ua.h");
    if std::env::var_os("SCAAS_UA_C_BLESS").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "include/scaas_ua.h drifted from src/lib.rs; regenerate with SCAAS_UA_C_BLESS=1 cargo test --locked --test header"
    );
}

fn header() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("include/scaas_ua.h"))
        .unwrap()
}

/// The declaration of `name` in the committed header: from its name to the `;`.
fn decl(h: &str, name: &str) -> String {
    let at = h
        .find(&format!("{name}("))
        .unwrap_or_else(|| panic!("{name} not in the header"));
    h[at..at + h[at..].find(';').unwrap()].to_owned()
}

#[test]
fn kem_key_takes_no_wallet() {
    let d = decl(&header(), "scaas_ua_kem_key");
    assert!(
        d.contains("const ScaasUaKey *ua_key") && !d.contains("ScaasUaWallet"),
        "{d}"
    );
}

#[test]
fn header_states_its_rules() {
    let h = header();
    for rule in [
        "seal authenticates no sender",
        "no replay protection",
        "_free(NULL) is a no-op",
        "exactly once",
        "undefined",
        "zeroizes",
        "any thread",
        "per thread",
        "the caller zeroizes",
        "SCAAS_UA_ERR_KEY_REVOKED",
        "freeing the wallet before its children is defined",
        "an msig never holds a KEM key", // CTR-UA-0032 (T66a)
        "A handle of another class than the call takes is SCAAS_UA_ERR_ARGUMENT", // pqz-pool L3 T22
    ] {
        assert!(h.contains(rule), "header rule missing: {rule}");
    }
    assert!(
        !h.contains("no allocation crosses the ABI")
            && !h.contains("pure computation over immutable static tables")
    );
}

/// The status table is appended to, never renumbered (pqz-pool L3 Task 22): the committed header's codes, in order.
#[test]
fn status_numbers_append_only() {
    const NAMES: &str = "KEY_DATA ID_IN_NATIVE_SPACE KIND_UNKNOWN KIND_NOT_DERIVED KIND_NOT_NATIVE ID_FORMAT PURPOSE_UNKNOWN \
        ARGUMENT BUFFER INTERNAL PQZ_HOLDER KEM_HOLDER KEM_VERSION KEM_KEY_LENGTH PQZ_POP_HASH PQZ_KEY_SET \
        KEM_SCHEME MEMBER_UNKNOWN POP UNAUTHORIZED SEAL_OPEN SEAL_VERSION KEM_CHECK AEAD VAULT_OPEN \
        VAULT_PARAMS VAULT_VERSION RAW_DIGEST_REFUSED POLICY_REFUSED EXTERNAL_SIGNATURE WALLET_LOCKED \
        KEY_REVOKED CONTAINER_SENDER CONTAINER_REPLAY BACKUP_ROLLBACK WEBAUTHN_ASSERTION KIND_UNAVAILABLE \
        WALLET_MISMATCH RNG PQZ_SET_MISMATCH PQZ_KEY_VERSION KEY_IN_USE WEBAUTHN_TOO_LONG POOL_TRANSCRIPT \
        POOL_CIRCUIT POOL_KEY_MISMATCH POOL_PROOF KEM_HASH_MISMATCH ANON_REQUEST_FOREIGN LEAF_MISMATCH \
        ANON_REQUEST_UNVERIFIED PQZ_SEED_REUSED PQZ_SEALER_UNUSABLE PQZ_OPENING_UNSUPPORTED \
        PQZ_SCOPED_KEY_UNSUPPORTED PQZ_SINK_CREDIT_NEEDED HANDOFF_MISMATCH \
        PROOF_NOT_VALID PAYMENT_KEM_FAMILY PAYMENT_REQUEST_TOKEN PAYMENT_REQUEST_LENGTH \
        PQZ_FEE_UNMATCHED PQZ_KEY_MISMATCH TOKEN_KEY_EXPOSURE_NOT_ACCEPTED";
    let h = header();
    let got: Vec<(&str, usize)> = h
        .lines()
        .filter_map(|l| l.strip_prefix("#define SCAAS_UA_ERR_"))
        .filter_map(|l| l.split_once(' '))
        .map(|(n, v)| (n, v.trim().parse().unwrap()))
        .collect();
    let want: Vec<(&str, usize)> = NAMES.split_whitespace().zip(1..).collect();
    assert_eq!(got.len(), want.len(), "a status added is appended here");
    for w in &want {
        assert!(got.contains(w), "{w:?}");
    }
}

#[test]
fn every_export_is_guarded() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")).unwrap();
    let mut n = 0;
    for (i, _) in src.match_indices("pub extern \"C\" fn ") {
        let name = &src[i + 18..i + 18 + src[i + 18..].find('(').unwrap()];
        // the body: from the signature's `{` (no parameter holds one) to the closing `}` at column 0
        let body_at = i + src[i..].find('{').unwrap();
        let end = src[body_at..]
            .find("\n}\n")
            .map_or(src.len(), |e| body_at + e);
        let body = &src[body_at..end];
        // `free` and `restore` are the guarded helpers (`safe`, `run`) of the `_free` and `restore_backup*` exports
        let guarded = ["run(", "safe(", "json_call(", "free(", "restore("]
            .iter()
            .any(|g| body.contains(g))
            || body
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .any(|l| l.trim_start().starts_with("scaas_ua_"));
        assert!(
            guarded,
            "{name}: not inside run / safe / json_call and not a call of another export"
        );
        n += 1;
    }
    assert!(n > 100, "{n} exports");
}

/// Spec §8.4: the PQZ leaf export is the one call that returns a secret: its own name and a warning in the header.
#[test]
fn export_pqz_leaf_raw_is_warned() {
    let h = header();
    // T15o: the key version's export too
    for f in [
        "scaas_ua_export_pqz_leaf_raw(",
        "scaas_ua_export_pqz_leaf_raw_version(",
    ] {
        let at = h.find(f).unwrap();
        let doc = &h[h[..at].rfind("*/").unwrap().saturating_sub(600)..at];
        assert!(
            doc.contains("WARNING: returns a secret in the clear")
                && doc.contains("The caller zeroizes"),
            "{f}: {doc}"
        );
    }
}
