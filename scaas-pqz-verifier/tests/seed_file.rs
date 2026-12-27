// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 2 (VS-0014 key source (b); Q2, Q3, Q4, Q5): the verdict key from a BIP-39 seed of 24 words in a
//! secret file the variable `<mnemonic_env>_FILE` names, read by Task 1b's reader, parsed and checked by `ua-rs`, the
//! count of 24 the service's own; the key derived by the UA PQ rule at the configured account and index (0/0 by
//! default, empty BIP-39 passphrase). Q2 against `ua-rs`'s wallet and `keys.json`'s `pq_kat` rows (clientkeys'); Q3 and Q4
//! as named refusals, the positive control first; Q5 a whole-word search of every refusal for each word of a test seed
//! of 24 distinct words, its planted-word control first. UNAUDITED.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use alloy::primitives::B256;
use serde_json::Value;

use scaas_pqz_verifier::{load_mnemonic_file, Config, VerdictSigner, MLDSA44, MLDSA65, SECP256K1};

/// A valid 24-word seed of distinct words, none a word of the service's refusal texts (Q5's seed; its checksum: the
/// 24th word is one of the eight the first 23 allow).
const SEED: &str = "zebra walnut tobacco squirrel quantum pyramid oyster nephew mosquito lobster kangaroo jaguar \
                    hamster giraffe eagle dolphin cactus buffalo avocado vintage ugly lizard pelican laundry";

fn words() -> Vec<&'static str> {
    SEED.split(' ').collect()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "scaas-pqz-verifier-seed-file-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn file(d: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn load(
    path: &Path,
    kind: u16,
    account: u32,
    index: u32,
) -> anyhow::Result<Box<dyn VerdictSigner>> {
    load_mnemonic_file(path, "the seed file (test)", kind, account, index)
}

/// Every refusal text of this file's cases, display and debug, for Q5's search.
static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// `r`'s refusal, which must name `want`; kept for Q5.
fn refused(r: anyhow::Result<Box<dyn VerdictSigner>>, want: &str) -> String {
    let e = r.err().unwrap_or_else(|| panic!("{want}: not refused"));
    let text = format!("{e:#} | {e:?}");
    SEEN.lock().unwrap().push(text.clone());
    assert!(text.contains(want), "want `{want}`, got: {text}");
    text
}

/// The whole words of `text` (letters only, lower case).
fn whole_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// `text` without its ANSI escape sequences (`ESC [` … a letter): the binary's tracing lines are coloured, and a word just
/// after a colour code (`\x1b[0mpelican`) would read as another word (re-review RR1-E-2: such a leak survived the search).
fn no_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            // the escape's body up to its final letter
            for d in it.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The seed words `text` holds as whole words.
fn seed_words_in(text: &str) -> Vec<String> {
    let seed = words();
    whole_words(text)
        .into_iter()
        .filter(|w| seed.contains(&w.as_str()))
        .collect()
}

fn keys() -> Value {
    let p = format!(
        "{}/../smartcontracts/vectors/ua/keys.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Q2: `keys.json`'s `pq_kat` seed in a file gives, at 0/0 (the default), 1/0 and 0/1, the key data and UA of its
/// committed rows (clientkeys') and of `ua-rs`'s wallet; `mldsa44` at 0/0 likewise.
#[test]
fn same_seed_same_key() {
    let k = keys();
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    let phrase = m["words"].as_str().unwrap();
    assert_eq!(m["passphrase"], "");
    let d = dir("q2");
    let f = file(&d, "seed", format!("{phrase}\n").as_bytes(), 0o400);
    let w = scaas_ua::wallet::Wallet::from_mnemonic(phrase, "").unwrap();
    for (kind, account, index) in [
        (MLDSA65, 0u32, 0u32),
        (MLDSA65, 1, 0),
        (MLDSA65, 0, 1),
        (MLDSA44, 0, 0),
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
            .unwrap_or_else(|| panic!("{at}: no row"));
        let s = load(&f, kind, account, index).unwrap_or_else(|e| panic!("{at}: {e:#}"));
        let wk = w.ua_key(kind, account, index).unwrap();
        assert_eq!(s.kind(), kind, "{at}");
        assert_eq!(
            s.ua(),
            row["ua"].as_str().unwrap().parse::<B256>().unwrap(),
            "{at}: the row's UA"
        );
        assert_eq!(Some(s.ua().0), wk.ua(), "{at}: the wallet's UA");
    }
}

/// Q3: one change each against the control (the seed with a trailing newline loads).
#[test]
fn a_seed_is_checked() {
    q3("q3");
}

fn q3(tag: &str) {
    let d = dir(tag);
    let ok = file(&d, "ok", format!("{SEED}\n").as_bytes(), 0o400);
    assert!(load(&ok, MLDSA65, 0, 0).is_ok(), "control");
    let ws = words();
    let mut bad_sum = ws.clone();
    bad_sum[23] = "lemon";
    refused(
        load(
            &file(&d, "sum", bad_sum.join(" ").as_bytes(), 0o400),
            MLDSA65,
            0,
            0,
        ),
        "bad checksum",
    );
    let mut outside = ws.clone();
    outside[4] = "qwerty";
    let t = refused(
        load(
            &file(&d, "out", outside.join(" ").as_bytes(), 0o400),
            MLDSA65,
            0,
            0,
        ),
        "word 5 is not in the BIP-39 English list",
    );
    assert!(!t.contains("qwerty"), "the word itself in: {t}");
    for n in [23usize, 25, 12] {
        let mut v: Vec<&str> = ws.iter().copied().cycle().take(n).collect();
        if n == 25 {
            v[24] = "abandon";
        }
        refused(
            load(
                &file(&d, &format!("n{n}"), v.join(" ").as_bytes(), 0o400),
                MLDSA65,
                0,
                0,
            ),
            &format!("{n} words, want 24"),
        );
    }
    // a valid 12-word seed (`ua-rs` takes it): the service's own count refuses it
    let twelve = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    assert!(scaas_ua::wallet::Wallet::from_mnemonic(twelve, "").is_ok());
    refused(
        load(&file(&d, "twelve", twelve.as_bytes(), 0o400), MLDSA65, 0, 0),
        "12 words, want 24",
    );
    refused(load(&file(&d, "empty", b"", 0o400), MLDSA65, 0, 0), "empty");
    let big = format!("{SEED} ").repeat(8);
    refused(
        load(
            &file(&d, "big", &big.as_bytes()[..1025], 0o400),
            MLDSA65,
            0,
            0,
        ),
        "above 1024 bytes",
    );
    let mut not_utf8 = SEED.as_bytes().to_vec();
    not_utf8.push(0xff);
    refused(
        load(&file(&d, "utf8", &not_utf8, 0o400), MLDSA65, 0, 0),
        "not UTF-8",
    );
    refused(load(&d.join("missing"), MLDSA65, 0, 0), "cannot open");
    let sub = d.join("sub");
    std::fs::create_dir(&sub).unwrap();
    refused(load(&sub, MLDSA65, 0, 0), "not a regular file");
    refused(
        load(&file(&d, "mode", SEED.as_bytes(), 0o440), MLDSA65, 0, 0),
        "group or other permission",
    );
    refused(load(&ok, SECP256K1, 0, 0), "no signer from a seed");
    // review CX-8 / B-1: an account or index of 2^31 or more is its own refusal, never "bad checksum"; 2^31 - 1 loads
    let top = (1u32 << 31) - 1;
    assert!(load(&ok, MLDSA65, top, 0).is_ok(), "account 2^31 - 1");
    assert!(load(&ok, MLDSA65, 0, top).is_ok(), "index 2^31 - 1");
    refused(load(&ok, MLDSA65, top + 1, 0), "account 2147483648");
    refused(load(&ok, MLDSA65, 0, top + 1), "index 2147483648");
}

/// The configuration of `pqz-verifier.example.toml` (the seed-file source, no keystore) with the seed variable `var`.
fn config(var: &str) -> Config {
    let p = format!("{}/pqz-verifier.example.toml", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(p)
        .unwrap()
        .replace(
            "chain_uid = \"0x0000000000000000000000000000000000000000000000000000000000000000\"",
            "chain_uid = \"0x0000000000000000000000000000000000000000000000000000000000000001\"",
        )
        .replace(
            "registry = \"0x0000000000000000000000000000000000000000\"",
            "registry = \"0x0000000000000000000000000000000000000001\"",
        )
        // the release at the compiled set (every case at every set, as tests/service.rs's CONFIG)
        .replace("\"n2304-kmax4096\"", &format!("\"{}\"", pqz_ffi::stmt::SET));
    let mut c = Config::parse(&text).unwrap();
    c.mnemonic_env = var.into();
    c
}

/// `cfg.verdict_key()` with the seed variables set as given, both removed after (one name per call).
fn start(
    cfg: &Config,
    plain: Option<&str>,
    file: Option<&Path>,
) -> anyhow::Result<Box<dyn VerdictSigner>> {
    let file_var = format!("{}_FILE", cfg.mnemonic_env);
    if let Some(v) = plain {
        std::env::set_var(&cfg.mnemonic_env, v);
    }
    if let Some(p) = file {
        std::env::set_var(&file_var, p);
    }
    let r = cfg.verdict_key();
    std::env::remove_var(&cfg.mnemonic_env);
    std::env::remove_var(&file_var);
    r
}

/// Q4: one source per run; a seed in a plain variable is refused (no setting yet: Task 3's).
#[test]
fn one_source_per_run() {
    q4("Q4");
}

/// Q4's cases, under variable names with `tag` (tests run in parallel and share the process environment).
fn q4(tag: &str) {
    let d = dir(tag);
    let f = file(&d, "seed", SEED.as_bytes(), 0o400);
    let config = |v: &str| config(&format!("SCAAS_PQZ_VERIFIER_T2_{tag}_{v}"));
    let c = config("CTL");
    let s = start(&c, None, Some(&f)).expect("control: the seed file alone");
    assert_eq!(s.kind(), MLDSA65);
    let mut both = config("BOTH");
    both.keystore = Some(d.join("keystore.json"));
    refused(start(&both, None, Some(&f)), "both named");
    refused(start(&config("NEITHER"), None, None), "neither");
    refused(start(&config("PLAIN"), Some(SEED), None), "plain variable");
    refused(
        start(&config("PLAIN_FILE"), Some(SEED), Some(&f)),
        "plain variable",
    );
    let mut ks = config("PLAIN_KS");
    ks.keystore = Some(d.join("keystore.json"));
    refused(start(&ks, Some(SEED), None), "plain variable");
    // review B-5: account and index derive from a seed; beside the keystore they are refused, never silently ignored
    for (account, index) in [(1, 0), (0, 1)] {
        let mut ks = config("KS_PATH");
        ks.keystore = Some(d.join("keystore.json"));
        ks.account = account;
        ks.index = index;
        refused(
            start(&ks, None, None),
            "account and index apply to the seed file only",
        );
    }
}

/// Q5: no refusal of Q3's and Q4's cases holds a word of the seed, as a whole word. The search's control first: a
/// refusal text with one word planted is found.
#[test]
fn refusals_hold_no_seed_word() {
    assert_eq!(
        seed_words_in("the seed file: word 5 (pelican) is not in the list"),
        ["pelican"]
    );
    assert!(seed_words_in("the seed file: not a regular file, 23 words, want 24").is_empty());
    // Q3's and Q4's cases once more here (the tests run in any order)
    q3("q5-q3");
    q4("Q5");
    let seen = SEEN.lock().unwrap().clone();
    assert!(seen.len() >= 16, "{} refusals", seen.len());
    for t in &seen {
        assert!(seed_words_in(t).is_empty(), "a seed word in: {t}");
    }
}

/// Review CX-10 (Q5): the binary's own output (stdout and stderr, every tracing level) for the start's refusals holds no
/// seed word: a bad checksum, a word outside the list, a count of 23, a seed in a plain variable, both sources, and
/// (re-review FR1-5) a valid seed taken through the derivation to the RPC connect. The keystore source's password (a
/// seed word) is in none of its outputs (re-review RR1-E-2): not a keystore, a wrong password (the MAC check), and a
/// valid keystore taken through the key's build to the RPC connect. The search's control: a planted leak, a
/// configuration path named after a seed word, is found in that output.
#[test]
fn the_binary_s_output_holds_no_seed_word() {
    let d = dir("binary");
    let config = |name: &str| {
        let p = d.join(name);
        std::fs::write(
            &p,
            format!(
                r#"
bind = "127.0.0.1:0"
rpc_urls = ["http://127.0.0.1:1"]
chain_id = 22779
chain_uid = "0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464"
registry = "0x5CA5000000000000000000000000000000000001"
registry_generation = 1
mnemonic_env = "SEED_T10"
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
[releases]
"0x5CA5000000000000000000000000000000000002" = "{set}"
"#,
                set = pqz_ffi::stmt::SET
            ),
        )
        .unwrap();
        p
    };
    let run = |cfg: &Path, plain: Option<&str>, f: Option<&Path>| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_scaas-pqz-verifier"));
        c.arg(cfg)
            .env("RUST_LOG", "trace")
            .env_remove("SEED_T10")
            .env_remove("SEED_T10_FILE");
        if let Some(v) = plain {
            c.env("SEED_T10", v);
        }
        if let Some(f) = f {
            c.env("SEED_T10_FILE", f);
        }
        let o = c.output().unwrap();
        assert!(!o.status.success(), "refused");
        no_ansi(&format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ))
    };
    let cfg = config("c.toml");
    // the control: a leak planted in the binary's output is found
    let planted = run(&d.join("pelican.toml"), None, None);
    assert_eq!(seed_words_in(&planted), ["pelican"], "control: {planted}");
    // and one against a colour code (tracing colours a field's name and its `=`, the value follows the reset at once)
    assert_eq!(
        seed_words_in(&no_ansi("\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0mpelican")),
        ["pelican"]
    );
    let ws = words();
    let mut sum = ws.clone();
    sum[23] = "lemon";
    let mut outside = ws.clone();
    outside[4] = "qwerty";
    let cases = [
        (
            "bad checksum",
            None,
            Some(file(&d, "sum", sum.join(" ").as_bytes(), 0o400)),
        ),
        (
            "word 5",
            None,
            Some(file(&d, "out", outside.join(" ").as_bytes(), 0o400)),
        ),
        (
            "23 words",
            None,
            Some(file(&d, "n23", ws[..23].join(" ").as_bytes(), 0o400)),
        ),
        ("plain variable", Some(SEED), None),
        // the derivation runs; the start stops at the RPC connect (127.0.0.1:1)
        (
            "rpc_urls[0]",
            None,
            Some(file(&d, "valid", SEED.as_bytes(), 0o400)),
        ),
        (
            "plain variable",
            Some(SEED),
            Some(file(&d, "ok", SEED.as_bytes(), 0o400)),
        ),
    ];
    for (want, plain, f) in cases {
        let out = run(&cfg, plain, f.as_deref());
        assert!(out.contains(want), "want `{want}` in: {out}");
        assert!(
            seed_words_in(&out).is_empty(),
            "a seed word in the binary's output: {out}"
        );
    }
    // the keystore source: its password (a seed word here, so the same search finds it) is in no line of the output
    let kcfg = d.join("k.toml");
    std::fs::write(
        &kcfg,
        std::fs::read_to_string(&cfg).unwrap().replace(
            "mnemonic_env = \"SEED_T10\"",
            &format!(
                "keystore = \"{}\"\nkeystore_password_env = \"PW_T10\"",
                d.join("keystore.json").display()
            ),
        ),
    )
    .unwrap();
    let ks = |content: &[u8]| {
        std::fs::write(d.join("keystore.json"), content).unwrap();
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_scaas-pqz-verifier"))
            .arg(&kcfg)
            .env("RUST_LOG", "trace")
            .env("PW_T10", "pelican")
            .env_remove("PW_T10_FILE")
            .env_remove("SEED_T10")
            .env_remove("SEED_T10_FILE")
            .output()
            .unwrap();
        assert!(!o.status.success(), "refused");
        no_ansi(&format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ))
    };
    // an ML-DSA seed ξ under the password the binary is given, and under another
    let store = |password: &str| {
        let k = dir(&format!("binary-keystore-{password}"));
        eth_keystore::encrypt_key(&k, &mut Fixed, [0x5d; 32], password, Some("k")).unwrap();
        std::fs::read(k.join("k")).unwrap()
    };
    for (want, content) in [
        ("not a keystore JSON", b"{}".to_vec()),
        ("MAC mismatch", store("correct horse")),
        ("rpc_urls[0]", store("pelican")),
    ] {
        let out = ks(&content);
        assert!(out.contains(want), "want `{want}` in: {out}");
        assert!(
            seed_words_in(&out).is_empty(),
            "the password in the binary's output: {out}"
        );
    }
}

/// A fixed rng for eth-keystore's salt, iv and id (the test keystores above).
struct Fixed;
impl rand_core::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        7
    }
    fn next_u64(&mut self) -> u64 {
        7
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        dst.fill(7);
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core::Error> {
        dst.fill(7);
        Ok(())
    }
}
impl rand_core::CryptoRng for Fixed {}
