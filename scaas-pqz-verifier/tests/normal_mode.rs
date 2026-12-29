// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 3 (VS-0014 normal mode; Q4, Q7, Q8): an `mldsa65` or `mldsa44` key starts with no setting; a
//! `secp256k1` key only under `allow_non_post_quantum_key`, a seed in a plain variable only under
//! `allow_seed_in_variable`, two separate keys of the configuration file, each alone not allowing the other's case; the
//! start note names the kind and every setting that is on; a kind without a signer (`p256`, `mldsa87`, `fndsa512`) is
//! refused with or without a setting. The refusal comes before the listener binds: the binary stops with it before it
//! asks any RPC. UNAUDITED.

use std::path::PathBuf;

use scaas_pqz_verifier::{Config, MLDSA65};

/// A valid 24-word seed (tests/seed_file.rs's).
const SEED: &str = "zebra walnut tobacco squirrel quantum pyramid oyster nephew mosquito lobster kangaroo jaguar \
                    hamster giraffe eagle dolphin cactus buffalo avocado vintage ugly lizard pelican laundry";

fn text(extra: &str) -> String {
    format!(
        r#"
bind = "127.0.0.1:0"
rpc_urls = ["http://127.0.0.1:1"]
chain_id = 22779
chain_uid = "0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464"
registry = "0x5CA5000000000000000000000000000000000001"
registry_generation = 1
keystore = "unused.json"
valid_minutes = 5
concurrency = 2
queue = 8
rate_per_minute = 1000
entries = ["mtxUnshield"]
valid_max_secs = 1200
sig_max = 7856
record_store = "unused-in-tests.sqlite"
key_claims_max = 1000
list_max = 100
{extra}
[releases]
"0x5CA5000000000000000000000000000000000002" = "{set}"
"#,
        set = pqz_ffi::stmt::SET
    )
}

fn parse(extra: &str) -> anyhow::Result<Config> {
    Config::parse(&text(extra))
}

fn refused(r: anyhow::Result<Config>, want: &str) {
    let e = r.err().unwrap_or_else(|| panic!("{want}: not refused"));
    assert!(format!("{e:#}").contains(want), "want `{want}`, got: {e:#}");
}

const NON_PQ: &str = "allow_non_post_quantum_key = true";
const PLAIN: &str = "allow_seed_in_variable = true";

/// Q7: the kinds and the non-post-quantum setting.
#[test]
fn normal_mode_kinds() {
    // post-quantum kinds start with no setting; the start note names the kind and no setting
    for k in ["mldsa65", "mldsa44"] {
        let c = parse(&format!("key_kind = \"{k}\"")).unwrap_or_else(|e| panic!("{k}: {e:#}"));
        let n = c.start_note();
        assert!(n.contains(k) && !n.contains("setting"), "{k}: {n}");
    }
    assert!(
        parse("").unwrap().start_note().contains("mldsa65"),
        "the default"
    );
    // secp256k1: refused without its setting, starts with it, and the note says so
    refused(parse("key_kind = \"secp256k1\""), "not post-quantum");
    let c = parse(&format!("key_kind = \"secp256k1\"\n{NON_PQ}")).unwrap();
    let n = c.start_note();
    assert!(
        n.contains("secp256k1") && n.contains("allow_non_post_quantum_key"),
        "{n}"
    );
    // the plain-seed setting does not allow a secp256k1 key
    refused(
        parse(&format!("key_kind = \"secp256k1\"\n{PLAIN}")),
        "not post-quantum",
    );
    // kinds without a signer, with and without the setting
    for k in ["p256", "mldsa87", "fndsa512"] {
        refused(parse(&format!("key_kind = \"{k}\"")), "no signer");
        refused(parse(&format!("key_kind = \"{k}\"\n{NON_PQ}")), "no signer");
    }
}

/// `cfg.verdict_key()` with the plain seed variable set (one name per call).
fn start_plain(cfg: &mut Config, var: &str) -> anyhow::Result<u16> {
    cfg.keystore = None;
    cfg.mnemonic_env = var.into();
    std::env::set_var(var, SEED);
    let r = cfg.verdict_key().map(|k| k.kind());
    std::env::remove_var(var);
    r
}

/// Q4: a seed in a plain variable only under its own setting, and the note says so; the non-post-quantum setting does
/// not allow it.
#[test]
fn plain_seed_under_its_setting_only() {
    let e = start_plain(&mut parse("").unwrap(), "SCAAS_PQZ_VERIFIER_T3_NONE")
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("plain variable"), "{e:#}");
    let e = start_plain(&mut parse(NON_PQ).unwrap(), "SCAAS_PQZ_VERIFIER_T3_NONPQ")
        .err()
        .unwrap();
    assert!(
        format!("{e:#}").contains("plain variable"),
        "the other setting: {e:#}"
    );
    let mut c = parse(PLAIN).unwrap();
    assert_eq!(
        start_plain(&mut c, "SCAAS_PQZ_VERIFIER_T3_PLAIN").unwrap(),
        MLDSA65
    );
    let n = c.start_note();
    assert!(
        n.contains("mldsa65") && n.contains("allow_seed_in_variable"),
        "{n}"
    );
    assert!(!n.contains("allow_non_post_quantum_key"), "{n}");
    // still one source: the plain seed and the keystore both named
    c.keystore = Some("unused.json".into());
    std::env::set_var("SCAAS_PQZ_VERIFIER_T3_BOTH", SEED);
    c.mnemonic_env = "SCAAS_PQZ_VERIFIER_T3_BOTH".into();
    let e = c.verdict_key().err().unwrap();
    std::env::remove_var("SCAAS_PQZ_VERIFIER_T3_BOTH");
    assert!(format!("{e:#}").contains("both named"), "{e:#}");
}

/// The refusal comes before the listener binds and before any RPC: the binary, given a `secp256k1` configuration
/// without its setting, stops with the named refusal (its RPC endpoint would refuse a connection; the positive control:
/// the same configuration with the setting gets past it and fails later, on the keystore).
#[test]
fn binary_refuses_before_it_binds() {
    let d = std::env::temp_dir().join(format!(
        "scaas-pqz-verifier-normal-mode-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let run = |extra: &str| {
        let p: PathBuf = d.join("c.toml");
        std::fs::write(&p, text(extra)).unwrap();
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_scaas-pqz-verifier"))
            .arg(&p)
            .env_remove("SCAAS_PQZ_VERIFIER_PASSWORD")
            .env_remove("SCAAS_PQZ_VERIFIER_PASSWORD_FILE")
            .env_remove("SCAAS_PQZ_VERIFIER_MNEMONIC")
            .env_remove("SCAAS_PQZ_VERIFIER_MNEMONIC_FILE")
            .output()
            .unwrap();
        assert!(!o.status.success());
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let ctl = run(&format!("key_kind = \"secp256k1\"\n{NON_PQ}"));
    assert!(!ctl.contains("not post-quantum"), "control: {ctl}");
    assert!(
        ctl.contains("keystore password"),
        "control: past the kind check: {ctl}"
    );
    let e = run("key_kind = \"secp256k1\"");
    assert!(e.contains("not post-quantum"), "{e}");
}
