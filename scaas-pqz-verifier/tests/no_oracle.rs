// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 9: never a decryption oracle (ARCH-POS-0013, VS-0060), and custody (VS-0062, ARCH-POS-0015). Tests only: the service holds
//! no key but its verdict key, calls nothing that opens a ciphertext, and what the outside sees of a request tells nothing of what its
//! ciphertexts hold. Each scan is run on a text that breaks its rule too.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[cfg(not(feature = "set-n2816-kmax65536"))] // no pool at this set
#[path = "common/pool.rs"]
mod pool;
#[path = "common/world.rs"]
mod world;

use lean::*;
use pqz_ffi::INVALID;
use scaas_pqz_verifier::lean::{row_limit, Encoding, SIG_MAX_LEAST};
use scaas_pqz_verifier::mailbox::Store;
use scaas_rpc::verify::VerifyStore;
use scaas_rpc::verify_store::{self, StoreLimits};
use serde_json::{json, Value};
use world::*;

#[cfg(not(feature = "set-n2816-kmax65536"))]
use pool::POOL as SERVED;
#[cfg(feature = "set-n2816-kmax65536")]
use world::CONFIG as SERVED;

// ------------------------------------------------------------------ the sources

/// Every source of the crate, its comments and its unit tests cut.
fn sources() -> Vec<String> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let files = std::fs::read_dir(dir).unwrap();
    let text = |f: std::io::Result<std::fs::DirEntry>| std::fs::read_to_string(f.unwrap().path());
    let all: Vec<String> = files.map(|f| code_of(&text(f).unwrap())).collect();
    assert!(all.len() > 8);
    // the store of what is kept among them (VS-0027)
    assert!(all.iter().any(|c| c.contains("struct Kept {")));
    all
}

fn code_of(text: &str) -> String {
    let code = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
    let line = |l: &str| l.split("//").next().unwrap().to_string();
    code.lines().map(line).collect::<Vec<_>>().join("\n")
}

/// The items of the `use` group that `rest` stands in, to its own closing brace.
fn items(rest: &str) -> Vec<&str> {
    let (mut depth, mut from, mut found) = (0, 0, vec![]);
    for (i, c) in rest.char_indices() {
        match (c, depth) {
            ('{', _) => depth += 1,
            ('}' | ',', 0) => {
                found.push(rest[from..i].trim());
                from = i + 1;
                if c == '}' {
                    break;
                }
            }
            ('}', _) => depth -= 1,
            _ => {}
        }
    }
    found.retain(|i| !i.is_empty());
    found
}

/// The paths into `krate` that `code` names, `use` groups opened one level: `stmt`, `pool::rows`, `selftest::selftest`; `as` where it
/// gives the crate another name, under which no path of it would be seen.
fn paths(code: &str, krate: &str) -> Vec<String> {
    let flat: String = code.split_whitespace().collect::<Vec<_>>().join(" ");
    let renamed = flat.contains(&format!("{krate} as "));
    let mut found: Vec<_> = renamed.then(|| "as".to_string()).into_iter().collect();
    for (at, _) in flat.match_indices(&format!("{krate}::")) {
        let rest = &flat[at + krate.len() + 2..];
        if let Some(group) = rest.strip_prefix('{') {
            // `stmt::{self, Form}` in a group is told by its first name
            let first = |i: &str| i.split("::").next().unwrap().to_string();
            found.extend(items(group).into_iter().map(first));
            continue;
        }
        let end = rest.find(|c: char| !(c.is_alphanumeric() || "_:".contains(c)));
        let path = rest[..end.unwrap_or(rest.len())].trim_end_matches(':');
        found.push(path.to_string());
    }
    found
}

/// What the service takes of the proof library: public constants and layouts, the start's checks, and the one verifying call.
const FROM_THE_CORE: [&str; 15] = [
    "Capacity", // the rest of an `Error::` pattern
    "Error",
    "Error::Capacity",
    "Error::NodeFault",
    "Error::Revert",
    "INVALID",
    "MAX_INPUT",
    "VALID",
    "Word",
    "pool::init",
    // a length: computed from the op byte, the statement's tag and the token's pool id; public, all three stand on chain
    "pool::max_proof_len",
    "pool::rows",
    // a public key: expanded from the hash of a fixed label, `chainUid` and the set's name; public, every pool token points to it
    "pool::sink_key",
    "selftest::selftest",
    "stmt",
];

/// What the verdict key's loading takes of the client library.
const FROM_THE_CLIENT: [&str; 3] = [
    "wallet::Error::Argument",
    "wallet::MlDsaSigner",
    "wallet::bip39_word_in_list",
];

/// The paths of `code` no rule allows: into the core, into its off-chain entry, and into the client library, which signs and reads a seed.
fn not_allowed(code: &str) -> Vec<String> {
    let core = paths(code, "pqz_ffi").into_iter();
    let core = core.filter(|p| !FROM_THE_CORE.contains(&&**p) && !p.starts_with("stmt::"));
    let offchain = paths(code, "pqz_offchain").into_iter();
    let offchain = offchain.filter(|p| p != "verify_offchain");
    let client = paths(code, "scaas_ua").into_iter();
    let client = client.filter(|p| !FROM_THE_CLIENT.contains(&&**p));
    core.chain(offchain).chain(client).collect()
}

/// Words of an operation that opens a ciphertext or holds a key that could, wherever a source names it.
const OPENS: [&str; 7] = [
    "decaps",
    "decrypt_",
    "fn decrypt",
    "unseal",
    "mlkem_dk",
    "secret_opening",
    "dlog",
];

fn opens(code: &str) -> Vec<&'static str> {
    // the verdict key's own keystore: `decrypt_keystore`, and eth-keystore's `decrypt_key` it follows
    let code = code.to_lowercase().replace("decrypt_key", "");
    OPENS.into_iter().filter(|w| code.contains(w)).collect()
}

#[test]
fn only_verify_functions_are_called() {
    let mut calls = 0;
    for code in sources() {
        assert_eq!(not_allowed(&code), Vec::<String>::new());
        assert_eq!(opens(&code), Vec::<&str>::new());
        calls += paths(&code, "pqz_offchain").len() + paths(&code, "pqz_ffi").len();
    }
    assert!(calls >= 8, "the scan reads the calls there are: {calls}");
    // the control: a source that takes an opening or a decapsulation
    for (code, path) in [
        ("let m = pqz_ffi::opening::open(&ct, &sk);", "opening::open"),
        ("use pqz_ffi::{stmt, memo::open_memo};", "memo"),
        ("use pqz_ffi::{stmt::{self, Form}, opening};", "opening"),
        ("use pqz_ffi as core;", "as"),
        ("use {pqz_offchain as x, std::fs};", "as"),
        ("extern crate scaas_ua as ua;", "as"),
        ("use pqz_ffi::{self as core, stmt};", "self as core"),
        ("pqz_offchain::other(x)", "other"),
        ("scaas_ua::kem::decapsulate(&dk, &ct)", "kem::decapsulate"),
    ] {
        assert_eq!(not_allowed(code), [path], "{code}");
    }
    assert_eq!(opens("let k = dk.decapsulate(&ct);"), ["decaps"]);
}

/// The fields of the configuration's type, as its source declares them.
fn fields(code: &str) -> Vec<String> {
    let body = code.split_once("pub struct Config {").unwrap().1;
    let body = body.split_once("\n}").unwrap().0;
    let field = |l: &str| {
        Some(
            l.trim()
                .strip_prefix("pub ")?
                .split_once(':')?
                .0
                .to_string(),
        )
    };
    body.lines().filter_map(field).collect()
}

/// Switches of what the signer keeps, public keys alone (VS-0027).
const KEPT: [&str; 2] = ["keep_pqz_keys", "keep_kem_keys"];
const VERDICT_KEY: [&str; 9] = [
    "keystore",
    "keystore_password_env",
    "mnemonic_env",
    "account",
    "index",
    "allow_non_post_quantum_key",
    "allow_seed_in_variable",
    "key_kind",
    "key_claims_max",
];

/// The fields that speak of a key or a secret and are not the verdict key's.
fn other_secrets(fields: &[String]) -> Vec<&String> {
    let words = [
        "key", "secret", "seed", "sk", "dk", "mnemonic", "password", "kem", "pqz", "zether",
    ];
    let speaks = |f: &&String| f.split('_').any(|w| words.contains(&w));
    let own = |f: &&String| VERDICT_KEY.contains(&&***f) || KEPT.contains(&&***f);
    fields.iter().filter(speaks).filter(|f| !own(f)).collect()
}

/// VS-0062: one key by reference, the verdict's; no field for a PQZ, a Zether or a KEM secret.
#[test]
fn the_only_secret_loaded_is_the_verdict_key() {
    let code = include_str!("../src/lib.rs");
    let own = fields(&code_of(code));
    assert!(own.len() > 20 && own.iter().any(|f| f == "keystore"));
    assert_eq!(other_secrets(&own), Vec::<&String>::new());
    let broken = code.replace(
        "pub struct Config {",
        "pub struct Config {\n    pub kem_seed: PathBuf,",
    );
    assert_eq!(other_secrets(&fields(&code_of(&broken))), ["kem_seed"]);
    // and none is taken without a field for it
    for key in ["pqz_secret", "zether_key", "kem_seed", "auditor_key"] {
        assert!(unknown_key(key), "{key}");
    }
}

/// The configuration with the key `key` is refused for that key.
fn unknown_key(key: &str) -> bool {
    let text = CONFIG.replace("[releases]", &format!("{key} = \"x\"\n[releases]"));
    let e = format!("{:#}", Config::parse(&text).unwrap_err());
    e.contains("unknown field") && e.contains(key)
}

/// ARCH-POS-0015: the nodes are the ones `rpc_urls` names. No key adds another, and no code asks for a list of them.
#[test]
fn config_has_no_node_discovery() {
    for key in [
        "discover",
        "rpc_discovery",
        "rpc_registry",
        "nodes",
        "rpc_url",
        "chain_list",
    ] {
        assert!(unknown_key(key), "{key}");
    }
    let own = fields(&code_of(include_str!("../src/lib.rs")));
    let nodes = own
        .iter()
        .filter(|f| f.contains("rpc") || f.contains("node"));
    assert_eq!(nodes.collect::<Vec<_>>(), ["rpc_urls", "rpc_policy"]);
    let discovers = |code: &str| code.contains("Class::Discovered") || code.contains("discover(");
    assert!(sources().iter().all(|s| !discovers(s)));
    assert!(discovers("vec![Class::Named, Class::Discovered]"));
}

// ------------------------------------------------------------------ what the outside sees

/// All that a request shows of itself: its answer but for its own hashes, the reads in their order, the proof checks, the log.
#[derive(Debug, PartialEq)]
struct Seen {
    status: u16,
    outcome: Value,
    refusal: Value,
    /// the target and the selector of each call; the selector zero for a code
    reads: Vec<(Address, [u8; 4])>,
    /// each check's op byte and size
    checks: Vec<(u8, usize)>,
    log: String,
}

async fn seen(w: World, q: &Value, pqz: Pqz) -> Seen {
    let checks: Arc<Mutex<Vec<(u8, usize)>>> = Arc::default();
    let at = checks.clone();
    let recording: Pqz = Arc::new(move |i: &[u8]| {
        at.lock().unwrap().push((i[0], i.len()));
        pqz(i)
    });
    let l = Lean::new(w, recording, &SERVED);
    let s = Svc {
        app: http::router(l.svc.clone(), &Config::parse(&SERVED).unwrap()),
        fake: l.fake.clone(),
        svc: l.svc.clone(),
        dir: l.dir.clone(),
    };
    let ((status, v), log) = logged(post(&s, "/v1/pqz-verify", q.to_string())).await;
    // its keeping ends with it, not in the next one's log
    l.svc.settled().await;
    // the request's own three hashes, which name it
    let r = decoded(q).unwrap();
    let mut log = log;
    for h in [r.id, keccak256(&r.statement), keccak256(&r.proof)] {
        log = log.replace(&h.to_string(), "(hash)");
    }
    let reads = l.world().calls.clone();
    let checks = checks.lock().unwrap().clone();
    Seen {
        status,
        outcome: v["outcome"].clone(),
        refusal: v["refusal"].clone(),
        reads,
        checks,
        log,
    }
}

/// Two payments of the set's vectors, both proofs right, whose legs hold other amounts: `M2-off` pays one leg, `M2-off-two-real` two.
#[tokio::test]
async fn same_public_validity_same_everything() {
    let of = |case: &str| {
        let (st, proof) = vector("TRANSFER-MULTI", Some(case));
        let w = world(&st, &[A, C, D]);
        (asking_op(&multi(A, &[C, D], false), &st, &proof), w)
    };
    let ((q, w), (r, x)) = (of("M2-off"), of("M2-off-two-real"));
    assert_ne!(q["statement"], r["statement"]);
    let (mut a, mut b) = (seen(w, &q, real_op()).await, seen(x, &r, real_op()).await);
    assert_eq!((a.status, &a.outcome), (200, &json!("verdict")));
    assert!(a.reads.len() > 10 && a.checks.len() == 4 && a.log.contains("pqz verdict signed"));
    // a proof's length is public: it is in the request
    let proof = |q: &Value| bytes(&q["proof"]).len();
    a.checks.last_mut().unwrap().1 -= proof(&q);
    b.checks.last_mut().unwrap().1 -= proof(&r);
    assert_eq!(a, b);
}

/// A guess at a third party's ciphertext: each pair differs in what a right and a wrong guess change, and in nothing else.
fn guesses() -> Vec<(&'static str, [(Value, World); 2])> {
    let junk = [0x5a; 4_096];
    // a disclosure of the leg of `C`, asked by its receiver, the amount guessed in its statement and in its arguments
    let disclosing_leg = |amount: u64| {
        let mut st = vector("DISCLOSE-RECEIVER", None).0;
        st[32 * stmt::DW_AMOUNT..32 * (stmt::DW_AMOUNT + 1)]
            .copy_from_slice(&B256::from(U256::from(amount))[..]);
        let mut w = world(&st, &[]);
        w.blob = blob(false, false, &[C]);
        let at = stmt::DISC_WORDS * 32;
        w.keys.insert((C, 0), key(&st[at..at + PK], &[7; 8]));
        let mut q = disclosure(&st, &junk, 0, 1, 2, C);
        q["op"]["args"]["amount"] = json!(amount.to_string());
        (by(q, C), w)
    };
    // a payment by `A` over ciphertexts of its choice, the last one another in the second
    let paying = |other: bool| {
        let mut st = vector("TRANSFER", None).0;
        if other {
            let n = st.len();
            st[n - 32..].reverse();
        }
        let w = world(&st, &[A, B, AUD]);
        (asking_op(&single(A, 0, B), &st, &junk), w)
    };
    // the same two over a statement the token does not build
    let refused = |other: bool| {
        let (q, mut w) = paying(other);
        w.statement[32 * stmt::H_SHIELD_IN + 31] ^= 1;
        (q, w)
    };
    vec![
        ("a disclosure", [disclosing_leg(5), disclosing_leg(6)]),
        ("a transfer", [paying(false), paying(true)]),
        ("another statement", [refused(false), refused(true)]),
        #[cfg(not(feature = "set-n2816-kmax65536"))]
        ("a payout of the pool", [false, true].map(payout)),
    ]
}

/// Step B of a withdraw, asked by its recipient: the recipient's and the auditor's ciphertexts, the auditor's another in the second.
#[cfg(not(feature = "set-n2816-kmax65536"))]
fn payout(other: bool) -> (Value, World) {
    pqz_ffi::pool::init().unwrap();
    let (mut q, mut w) = pool::case(pool::STEP_B);
    let at = pool::offset(&w.statement, stmt::pool::OP_POOL_NOTE_OUT, "v_a");
    w.statement[at] ^= u8::from(other);
    q["statement"] = json!(hx(&w.statement));
    q["proof"] = json!(hx(&[0x5a; 4_096]));
    (by(q, pool::RECIPIENT), w)
}

/// The row a mailbox gets for each of a pair is the same but for the request's id.
#[tokio::test]
async fn result_row_of_a_refusal_is_the_same() {
    for (name, pair) in guesses() {
        // a disclosure goes through no store
        if name == "a disclosure" {
            continue;
        }
        let mut both = vec![];
        for (q, w) in pair {
            let dir = Arc::new(Dir::new());
            let limits = StoreLimits {
                request_json: row_limit(Encoding::Json, SIG_MAX_LEAST),
                request_abi: row_limit(Encoding::Abi, SIG_MAX_LEAST),
                request_max_secs: 600,
                clock: Arc::new(|| NOW),
            };
            let store = verify_store::Dir::open(&dir.0, limits).unwrap();
            let row = json!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q});
            let row = row.to_string();
            let put = store.put_request(row.as_bytes(), Encoding::Json);
            put.await.unwrap();
            let (at, name) = (Arc::new(store), "box".to_string());
            let l = Lean::at(&dir, w, real_op(), &SERVED, signer(), |s| {
                s.with_stores(vec![Store { name, at }])
            });
            l.svc.pass(&l.svc.stores()[0]).await.unwrap();
            l.svc.publish().await.unwrap();
            let id = decoded(&q).unwrap().id;
            let rows = std::fs::read_dir(dir.0.join("results")).unwrap();
            let rows: Vec<_> = rows.map(|f| f.unwrap().path()).collect();
            let [row] = &rows[..] else { panic!("{rows:?}") };
            let text = std::fs::read_to_string(row).unwrap();
            assert!(text.contains("\"refusal\"") && text.contains(&id.to_string()));
            both.push(text.replace(&id.to_string(), "(id)"));
        }
        assert_eq!(both[0], both[1], "{name}");
    }
}

/// The keys' own proofs pass and no proof of an operation does, by the real verifier.
#[tokio::test]
async fn refusal_carries_nothing_of_the_statement() {
    for (name, pair) in guesses() {
        assert_ne!(pair[0].0["statement"], pair[1].0["statement"], "{name}");
        let mut both = vec![];
        for (q, w) in pair {
            let s = seen(w, &q, real_op()).await;
            assert_eq!((s.status, &s.outcome), (200, &json!("refusal")), "{name}");
            let detail = s.refusal["detail"].as_str().unwrap().to_string();
            // words of ours alone: no number, no run of hex
            assert!(!detail.is_empty() && !detail.contains(|c: char| c.is_ascii_digit()));
            both.push(s);
        }
        assert_eq!(both[0], both[1], "{name}");
    }
}

/// The log of the pair is the same line for line; it is read, for a verdict writes one.
#[tokio::test]
async fn log_line_of_a_refusal_is_the_same() {
    for (name, [(q, w), (r, x)]) in guesses() {
        let [a, b] = [seen(w, &q, real_op()).await, seen(x, &r, real_op()).await];
        assert_eq!(a.log, b.log, "{name}");
        assert!(!a.log.contains("signed"));
    }
    let [(q, w), _] = guesses().remove(1).1;
    assert!(seen(w, &q, all_valid()).await.log.contains("signed"));
}

/// VS-0060 by construction: one verifying call for each of a pair, with the same op byte and size, after the same reads; whether the
/// proof is right or not, nothing else is done before it. No clock is read.
#[tokio::test]
async fn timing_by_construction() {
    for (name, [(q, w), (r, x)]) in guesses() {
        let [a, b] = [seen(w, &q, real_op()).await, seen(x, &r, real_op()).await];
        assert_eq!((&a.checks, &a.reads), (&b.checks, &b.reads), "{name}");
        let of_the_op = a.checks.iter().filter(|c| c.0 != stmt::OP_REGISTER).count();
        assert_eq!(
            of_the_op,
            usize::from(name != "another statement"),
            "{name}"
        );
    }
    let none: Pqz = Arc::new(|i: &[u8]| {
        let key = i[0] == stmt::OP_REGISTER;
        Ok(if key { VALID } else { INVALID })
    });
    let [(q, w), _] = guesses().remove(1).1;
    let bad = seen(w, &q, none).await;
    let [(q, w), _] = guesses().remove(1).1;
    let good = seen(w, &q, all_valid()).await;
    assert_eq!((bad.reads, bad.checks), (good.reads, good.checks));
}
