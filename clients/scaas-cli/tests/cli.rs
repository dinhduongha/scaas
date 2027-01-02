// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T22: the CLI `scaas` (CLI-SDK-0017) as a process: one command per SDK call both ways, no secret flag, no secret from the
//! environment, named JSON output, the one reveal, pinned chain profiles; in a `dev-chain-profiles` build the review and the quote
//! before anything is submitted, against the SDK tests' fake chain and gateway (local only). Plan W6 (CLI-UPR-0016, spec §13,
//! §17 G12): every command inside one user profile of the root (`--data-dir`), never `last`; one descriptor per secret; the
//! commands that open no profile; the root's modes; the migration of today's data directory.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_scaas");
const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const PASS: &str = "river-otter-7 ünï";
/// The profile passphrase every [`run`] offers on descriptor 3 (`--profile-passphrase-fd 3` reads it).
const PPASS: &str = "a profile passphrase, typed 7";

/// A fresh data directory under the system's temp dir (removed by the test).
fn data_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("scaas-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Runs `scaas <args>` with `stdin`, no terminal, and [`PPASS`] on descriptor 3.
fn run(args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
    run_fds(args, stdin, env, &[PPASS])
}

/// Runs `scaas <args>` with `stdin`, no terminal, `fds` on descriptors 3, 4, … (one line each), and `XDG_DATA_HOME` and
/// `XDG_CONFIG_HOME` fresh (no run reaches the user's own root or overlay; `env` may set them).
fn run_fds(args: &[&str], stdin: &str, env: &[(&str, &str)], fds: &[&str]) -> Output {
    run_by("", args, stdin, env, fds)
}

/// [`run_fds`] through the program `by` (`setsid -w `: no controlling terminal; empty: none).
fn run_by(by: &str, args: &[&str], stdin: &str, env: &[(&str, &str)], fds: &[&str]) -> Output {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::env::temp_dir().join(format!("scaas-cli-run-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&t).unwrap();
    let mut redirect = String::new();
    let mut c = Command::new("sh");
    for (i, text) in fds.iter().enumerate() {
        let f = t.join(format!("fd{}", i + 3));
        std::fs::write(&f, format!("{text}\n")).unwrap();
        redirect.push_str(&format!(" {}<\"$SCAAS_TEST_FD{}\"", i + 3, i + 3));
        c.env(format!("SCAAS_TEST_FD{}", i + 3), &f);
    }
    c.arg("-c")
        .arg(format!("exec {by}\"$0\" \"$@\"{redirect}"))
        .arg(BIN)
        .args(args)
        .env("XDG_DATA_HOME", t.join("data"))
        .env("XDG_CONFIG_HOME", t.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut p = c.spawn().unwrap();
    p.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = p.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&t);
    o
}

/// The root `dd` with its "default" protected under [`PPASS`] (`profile set-passphrase`, the default KDF).
fn protect(dd: &str) {
    let o = run(
        &[
            "--data-dir",
            dd,
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn lines(o: &Output) -> Vec<Value> {
    out(o)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn commands() -> Value {
    let o = run(&["--json", "commands"], "", &[]);
    assert!(o.status.success(), "{}", err(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}

/// The SDK's public calls from its source: `Type::fn` of each `pub fn` in an `impl Type` block, `<file>::fn` of a free one, and
/// the macro-made entries of `surface::ENTRY_POINTS`; the test feature's entries (`vectors`) and the binding adapters (`frb`,
/// `binding`, `binding_list`, `sync_cpp`, `wasm`, `profile_binding`) excepted.
fn sdk_calls() -> BTreeSet<String> {
    scan_sdk().calls.into_keys().collect()
}

/// The Zether pool's calls among [`sdk_calls`], by the SDK's source and never by a name: the call, or the module its file is, is
/// declared under a gate the feature `zether-anon` opens, alone or as one of the two pools'.
fn pool_calls() -> BTreeSet<String> {
    scan_sdk().pool
}

/// The PQZ pool's own calls among [`sdk_calls`], by the file that holds each and never by a name: the pool's directory, and the
/// issuer's and the ASP's file. The calls of both pools are among [`pool_calls`].
fn pqz_pool_calls() -> BTreeSet<String> {
    scan_sdk().pqz_pool
}

/// Whether the attribute `l` is a gate that `zether-anon` opens: `any(..)` of it and `pqz` holds a call both pools share.
fn pool_gate(l: &str) -> bool {
    l.starts_with("#[cfg(") && l.contains("feature = \"zether-anon\"") && !l.contains("not(")
}

/// Whether the module of `file` is declared under a [`pool_gate`] in its parent (`mod.rs` of its directory, or `<directory>.rs`).
fn pool_module(file: &std::path::Path) -> bool {
    let dir = file.parent().unwrap();
    let parent = [dir.join("mod.rs"), dir.with_extension("rs")]
        .into_iter()
        .find(|p| p.exists() && p != file);
    let Some(text) = parent.and_then(|p| std::fs::read_to_string(p).ok()) else {
        return false;
    };
    let decl = format!("pub mod {};", file.file_stem().unwrap().to_string_lossy());
    text.lines()
        .zip(text.lines().skip(1))
        .any(|(gate, l)| pool_gate(gate) && l == decl)
}

/// What the SDK's source says of its public calls and types.
#[derive(Default)]
struct Scan {
    /// [`sdk_calls`], each with the words of its answer's type (none for a macro-made entry, which makes an operation)
    calls: BTreeMap<String, BTreeSet<String>>,
    /// [`pool_calls`]
    pool: BTreeSet<String>,
    /// [`pqz_pool_calls`]
    pqz_pool: BTreeSet<String>,
    /// each public type at a file's top level with the words of its fields
    types: BTreeMap<String, BTreeSet<String>>,
}

/// The words of the code `l`, its comment left out.
fn code_words(l: &str) -> impl Iterator<Item = String> + '_ {
    let code = l.split("//").next().unwrap();
    code.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
}

fn scan_sdk() -> Scan {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../scaas-sdk/src");
    let mut files = vec![root.clone()];
    let (mut out, mut pool, mut types) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
    let mut pqz_pool = BTreeSet::new();
    while let Some(p) = files.pop() {
        if p.is_dir() {
            files.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with(".rs")
            || name.ends_with("_tests.rs")
            || name == "tests.rs"
            || name == "frb.rs"
            // the other bindings' adapters (spec §16.1, plan T20b-T20h; the profiles' of user-profiles plan W7): the bindings'
            // own surface over the SDK's calls
            || ["binding.rs", "binding_list.rs", "sync_cpp.rs", "wasm.rs", "profile_binding.rs"]
                .contains(&name.as_str())
            || p.parent().is_some_and(|d| d.ends_with("wasm"))
        {
            continue;
        }
        let stem = name.trim_end_matches(".rs").to_string();
        let pool_file = pool_module(&p);
        let pqz_file =
            p.parent().is_some_and(|d| d.ends_with("pqz_pool")) || p.ends_with("admin/pqz_anon.rs");
        // (type, the impl's indentation)
        let mut ty: Option<(String, String)> = None;
        let mut above = "";
        let text = std::fs::read_to_string(&p).unwrap();
        for (i, l) in text.lines().enumerate() {
            let gated = pool_file || pool_gate(std::mem::replace(&mut above, l).trim_start());
            // the unit tests at the end of a file
            if l.starts_with("mod tests {") {
                break;
            }
            if let Some(s) = ["pub struct ", "pub enum "]
                .iter()
                .find_map(|k| l.strip_prefix(k))
            {
                let end = |l: &&str| **l == *"}" || l.ends_with(';') && !l.starts_with(' ');
                let whole = text.lines().skip(i);
                let last = whole.clone().position(|l| end(&l)).unwrap();
                let name = code_words(s).next().unwrap();
                let fields = whole.take(last + 1).flat_map(code_words).skip(3);
                let of: &mut BTreeSet<String> = types.entry(name).or_default();
                of.extend(fields);
            }
            let body = l.trim_start();
            let indent = &l[..l.len() - body.len()];
            if let Some(rest) = body.strip_prefix("impl") {
                let rest = rest.trim_start_matches(|c| c != ' ').trim();
                let t = rest
                    .trim_end_matches('{')
                    .trim()
                    .rsplit("::")
                    .next()
                    .unwrap()
                    .split('<')
                    .next()
                    .unwrap();
                ty = (!rest.contains(" for ")).then(|| (t.to_string(), indent.to_string()));
                continue;
            }
            if ty.as_ref().is_some_and(|(_, i)| l == format!("{i}}}")) {
                ty = None;
            }
            let f = |s: &str| {
                s.split('(')
                    .next()
                    .unwrap()
                    .split('<')
                    .next()
                    .unwrap()
                    .to_string()
            };
            let method = ty.as_ref().and_then(|(t, i)| {
                let s = l.strip_prefix(&format!("{i}    "))?;
                s.strip_prefix("pub fn ")
                    .or_else(|| s.strip_prefix("pub async fn "))
                    .map(|s| (t.clone(), s))
            });
            let call = if let Some((t, s)) = method {
                format!("{t}::{}", f(s))
            } else if let Some(s) = l
                .strip_prefix("pub fn ")
                .or_else(|| l.strip_prefix("pub async fn "))
            {
                format!("{stem}::{}", f(s))
            } else {
                continue;
            };
            if gated {
                pool.insert(call.clone());
            }
            if pqz_file {
                pqz_pool.insert(call.clone());
            }
            let head = text.lines().skip(i);
            let last = head
                .clone()
                .position(|l| l.ends_with(['{', ';', '}']))
                .unwrap();
            let head: String = head.take(last + 1).collect();
            let answer = head.rsplit_once(" -> ").map_or("", |(_, t)| t);
            let of: &mut BTreeSet<String> = out.entry(call).or_default();
            of.extend(code_words(answer));
        }
    }
    for e in scaas_sdk::surface::ENTRY_POINTS {
        let mut m = e.module.chars();
        let t: String = m.next().unwrap().to_uppercase().chain(m).collect();
        let call = format!("{t}::{}", e.function);
        if e.feature == "zether-anon" {
            pool.insert(call.clone());
        }
        out.entry(call).or_default();
    }
    out.retain(|c, _| !c.contains("vectors"));
    Scan {
        calls: out,
        pool,
        pqz_pool,
        types,
    }
}

/// The commands whose answer's type holds a salt and which print it whole, each with why.
const SALT_PRINTED: [(&str, &str); 3] = [
    (
        "confidential zether-anon-deposit-propose",
        "the deposit's own salt, which the signers rebuild it from and the chain shows",
    ),
    (
        "confidential pqz-anon-deposit-public-propose",
        "the deposit's own salt, a field of the struct the signers sign and the chain shows",
    ),
    (
        "confidential pqz-anon-ragequit-prove",
        "the exit's own salt, a field of the statement the depositor signs and the chain shows",
    ),
];

/// The commands whose prepared operation holds a salt in a row of its review, by name: no type says so.
const SALT_REVIEWED: [&str; 3] = [
    "confidential prepare-pqz-tax-payment",
    "prepared review",
    "pqz-anon-tax-review fields",
];

/// The L6 plan's Part E, and Task 23's rule that a salt is never on standard output by default: every command whose answer holds an
/// invoice's salt has `--out-file` and `--stdout`. By the SDK's types, so a new command or a new field is not forgotten: a type
/// holds a salt where a field of it, however deep, has that name; `ZetherTaxReview`'s and `PqzAnonTaxReview`'s is the value of a row each names.
#[test]
fn every_answer_that_holds_a_salt_has_a_sink() {
    let sdk = scan_sdk();
    let mut holds: BTreeSet<String> = ["salt", "ZetherTaxReview", "PqzAnonTaxReview"]
        .map(String::from)
        .into();
    loop {
        let more =
            |(t, w): &(&String, &BTreeSet<String>)| !holds.contains(*t) && !w.is_disjoint(&holds);
        let more: Vec<_> = sdk
            .types
            .iter()
            .filter(more)
            .map(|(t, _)| t.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        holds.extend(more);
    }
    for t in ["IssuedInvoice", "ZetherAnonNotes", "ZetherTaxSent"] {
        assert!(holds.contains(t), "{t}: the control");
    }
    let (mut want, mut have) = (BTreeSet::new(), BTreeSet::new());
    for x in commands()["commands"].as_array().unwrap() {
        let cmd = x["command"].as_str().unwrap().to_owned();
        if !sdk.calls[x["sdk"].as_str().unwrap()].is_disjoint(&holds) {
            want.insert(cmd.clone());
        }
        let flags = x["flags"].as_array().unwrap();
        if ["out_file", "stdout"]
            .iter()
            .all(|f| flags.contains(&Value::from(*f)))
        {
            have.insert(cmd);
        }
    }
    for (cmd, why) in SALT_PRINTED {
        assert!(want.remove(cmd), "{cmd}: to drop, it holds no salt ({why})");
    }
    want.extend(SALT_REVIEWED.map(String::from));
    // no salt: the item ties whoever hands it over to a withdraw (PFS-0030)
    want.insert("confidential pqz-anon-link-proof".into());
    // the carrier's text holds the invoice, its salt within, which no field's name tells
    want.extend(["qr export", "qr pay-request"].map(String::from));
    assert_eq!(
        have, want,
        "left: with a sink; right: whose answer holds a salt"
    );
}

#[test]
fn one_command_per_sdk_call_both_ways() {
    let c = commands();
    let mut cli = BTreeSet::new();
    let mut names = BTreeSet::new();
    // the QR spec's §8.6 names these four itself
    let named = [
        ("qr import", "Confidential::tax_invoice_read"),
        ("qr export", "Confidential::tax_invoice_carrier"),
        ("qr pay-request", "Confidential::tax_invoice_request"),
        ("qr sign-request", "Confidential::tax_invoice_sign"),
    ];
    for x in c["commands"].as_array().unwrap() {
        assert!(
            cli.insert(x["sdk"].as_str().unwrap().to_string()),
            "two commands run {}",
            x["sdk"]
        );
        let n = x["command"].as_str().unwrap();
        assert!(names.insert(n.to_string()), "command {n} twice");
        // the command shares the call's name (`-` for `_`)
        let call = x["sdk"]
            .as_str()
            .unwrap()
            .rsplit("::")
            .next()
            .unwrap()
            .replace('_', "-");
        assert!(
            n.ends_with(&call)
                || n.ends_with(&call.trim_start_matches("admin-"))
                || named.contains(&(n, x["sdk"].as_str().unwrap())),
            "{n} is not named after {call}"
        );
    }
    let excluded: BTreeSet<String> = c["excluded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["sdk"].as_str().unwrap().to_string())
        .collect();
    let sdk = sdk_calls();
    let missing: Vec<_> = sdk
        .iter()
        .filter(|s| !cli.contains(*s) && !excluded.contains(*s))
        .collect();
    assert!(
        missing.is_empty(),
        "SDK calls without a command: {missing:?}"
    );
    let unknown: Vec<_> = cli.union(&excluded).filter(|s| !sdk.contains(*s)).collect();
    assert!(
        unknown.is_empty(),
        "commands or exclusions naming no SDK call: {unknown:?}"
    );
    assert!(cli.is_disjoint(&excluded));
    // the test feature never reaches the CLI
    assert_eq!(scaas_sdk::features() & scaas_sdk::bits::VECTORS, 0);
    // and an unknown command is refused by name
    let o = run(&["wallet", "prepare-vectors"], "", &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("UnknownCommand"));
}

/// §23.11 "The feature" (ZAP-0077; the L6 plan's open point 1, reading A): the CLI's build has the SDK's bit of the pool, and a
/// command or an `EXCLUDED` row of a pool call is listed only by a build that has it. A build of the SDK without the feature is
/// `clients/scaas-sdk/tests/feature_tree.rs`'s.
#[test]
fn pool_commands_follow_the_feature_bit() {
    assert_ne!(
        scaas_sdk::features() & scaas_sdk::bits::ZETHER_ANON,
        0,
        "the CLI's build has no pool"
    );
    let pool = pool_calls();
    // the scan by the source finds a pool call of each kind, whatever its name, and no other Zether call
    for c in [
        "Confidential::zether_anon_scan",
        "Admin::zether_anon_exclude",
        "Op::resend_linked",
        // of both pools: a call's own gate, and its module's
        "Op::revise",
        "Op::submit_linked",
        "AnonReceive::steps",
    ] {
        assert!(pool.contains(c), "{c}: not a pool call by its source");
    }
    let sdk = sdk_calls();
    for c in [
        "Confidential::zether_balance",
        "Confidential::pqz_anon_scan",
    ] {
        assert!(sdk.contains(c) && !pool.contains(c), "{c}: control");
    }
    // none that has the pool's name leaves the set unseen
    let left = |c: &&String| c.contains("::zether_anon_") && !pool.contains(*c);
    assert_eq!(sdk.iter().find(left), None, "not a pool call by its source");
}

#[test]
fn no_secret_flag_exists() {
    let c = commands();
    let secretish = [
        "pass",
        "word",
        "mnemonic",
        "secret",
        "private",
        "password",
        "signature1",
        "signature2",
    ];
    let mut fds = 0;
    for x in c["commands"].as_array().unwrap() {
        for f in x["flags"].as_array().unwrap() {
            let f = f.as_str().unwrap();
            assert!(
                !secretish.iter().any(|s| f.contains(s)),
                "{}: flag --{f} would take a secret",
                x["command"]
            );
        }
        fds += x["secret_fds"].as_array().unwrap().len();
    }
    assert!(fds > 10, "the secrets are listed as descriptors");
    // a secret given as a value is refused; the same command with the descriptor runs (positive control)
    let d = data_dir("noflag");
    let dd = d.to_str().unwrap();
    let o = run(
        &[
            "--data-dir",
            dd,
            "vault",
            "generate",
            "--label",
            "a",
            "--vault-passphrase",
            PASS,
        ],
        "",
        &[],
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("Argument"), "{}", err(&o));
    // nor is it quoted in the refusal, in either form: `=` for a space, no flag before it, before the command and after it
    let given = format!("--passphrase={PASS}");
    let fd = format!("--passphrase={PASS}-fd");
    let own = format!("--vault-passphrase={PASS}");
    let lines: [(&[&str], &str); 8] = [
        (&[&given, "vault", "seeds"], "UnknownFlag"),
        (&[&fd, "3", "vault", "seeds"], "UnknownFlag"),
        (&["--passphrase", PASS, "vault", "seeds"], "UnknownFlag"),
        (&["vault", "generate", "--label", "a", &own], "Argument"),
        (&["vault", "generate", "--label", "a", PASS], "Argument"),
        (&["vault", "generate", PASS], "Argument"),
        (&["--yes", PASS, "vault", "seeds"], "UnknownCommand"),
        (&["vault", PASS], "UnknownCommand"),
    ];
    for (line, want) in lines {
        for form in [&["--data-dir", dd][..], &["--data-dir", dd, "--json"]] {
            let o = run(&[form, line].concat(), "", &[]);
            let said = out(&o) + &err(&o);
            assert!(!o.status.success() && said.contains(want), "{said}");
            assert!(!said.contains("river-otter"), "a secret is quoted: {said}");
        }
    }
    let line = serde_json::json!(PASS).to_string() + "\n";
    let o = run(&["--data-dir", dd, "--json", "session"], &line, &[]);
    let said = out(&o) + &err(&o);
    assert!(
        said.contains("Argument") && !said.contains("river-otter"),
        "{said}"
    );
    protect(dd);
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "generate",
            "--label",
            "a",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{PASS}\nno\n"),
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    // global options: --passphrase-fd only
    let o = run(&["--passphrase", PASS, "sdk", "api-version"], "", &[]);
    assert!(err(&o).contains("UnknownFlag"));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn secret_never_from_environment() {
    let d = data_dir("env");
    let dd = d.to_str().unwrap();
    let env = [
        ("SCAAS_PASSPHRASE", PASS),
        ("SCAAS_VAULT_PASSPHRASE", PASS),
        ("VAULT_PASSPHRASE", PASS),
        ("PASSPHRASE", PASS),
    ];
    // no descriptor, no terminal: refused whatever the environment holds
    let o = run(
        &["--data-dir", dd, "vault", "generate", "--label", "a"],
        "",
        &env,
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("NoTerminal"), "{}", err(&o));
    let o = run(&["--data-dir", dd, "--json", "vault", "seeds"], "", &[]);
    assert_eq!(
        lines(&o)[0].as_array().map(Vec::len),
        Some(0),
        "nothing was made"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// CLI-CMD-0001: a session's refused step names its command beside the code, the SDK's refusal, the CLI's own and a parse's alike, and
/// no argument of it; a line that names no command is not repeated, nor the step before it; one command alone has no such field.
#[test]
fn a_refused_step_names_its_command() {
    let d = data_dir("step");
    let dd = d.to_str().unwrap();
    protect(dd);
    let base = ["--json", "--data-dir", dd, "--profile-passphrase-fd", "3"];
    let said = |last: &[&str], input: &str| -> Value {
        let o = run(&[&base[..], last].concat(), input, &[]);
        assert!(!o.status.success(), "{input}");
        serde_json::from_str(err(&o).lines().last().unwrap()).unwrap()
    };
    let good = r#"["keystore","is-uuid4","--s","typed"]"#;
    for (line, code, command) in [
        (
            r#"["keystore","parse","--bytes","0x7b"]"#,
            "VaultFormat",
            Some("keystore parse"),
        ),
        (
            r#"["keystore","is-uuid4"]"#,
            "Argument",
            Some("keystore is-uuid4"),
        ),
        (
            r#"["keystore","is-uuid4","typed"]"#,
            "Argument",
            Some("keystore is-uuid4"),
        ),
        (r#"["keystore","typed"]"#, "UnknownCommand", None),
        (r#"["keystore"]"#, "UnknownCommand", None),
        ("typed", "Argument", None),
    ] {
        let v = said(&["session"], &format!("{good}\n{line}\n"));
        assert_eq!(v["error"], code, "{line}: {v}");
        assert_eq!(
            v.get("command").and_then(Value::as_str),
            command,
            "{line}: {v}"
        );
        let named = v["command"].to_string();
        assert!(!named.contains("typed"), "{line}: {v}");
    }
    let v = said(&["keystore", "is-uuid4"], "");
    assert!(
        v["error"] == "Argument" && v.get("command").is_none(),
        "{v}"
    );
}

#[test]
fn json_output_has_named_fields() {
    let d = data_dir("json");
    let dd = d.to_str().unwrap();
    protect(dd);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    assert_eq!(lines(&o), vec![serde_json::json!({"api_version": 1})]);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "keystore",
            "is-uuid4",
            "--s",
            "x",
        ],
        "",
        &[],
    );
    assert_eq!(lines(&o), vec![serde_json::json!({"is_uuid4": false})]);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "generate",
            "--label",
            "Main",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{PASS}\nno\n"),
        &[],
    );
    let l = lines(&o);
    assert_eq!(l.len(), 2, "{}", out(&o));
    assert!(
        l[0]["seed"]["id"].is_string() && l[0]["seed"]["label"] == "Main",
        "{}",
        l[0]
    );
    assert_eq!(l[1], serde_json::json!({"backup": "closed"}));
    // the table form names each row
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    assert_eq!(out(&o), "api_version: 1\n");
    // and an error is a named code on stderr
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "seed",
            "--seed",
            "nope",
        ],
        "",
        &[],
    );
    let e: Value = serde_json::from_str(err(&o).trim().lines().last().unwrap()).unwrap();
    assert!(e["error"].is_string());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn generate_reveals_once() {
    let d = data_dir("reveal");
    let dd = d.to_str().unwrap();
    protect(dd);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "generate",
            "--label",
            "a",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{PASS}\nreveal\n"),
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let l = lines(&o);
    let words = l[1]["words"].as_str().unwrap();
    assert_eq!(words.split(' ').count(), 24);
    assert_eq!(out(&o).matches(words).count(), 1, "the words once");
    // --yes never answers the reveal
    let o = run(
        &[
            "--json",
            "--yes",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "generate",
            "--label",
            "b",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{PASS}\n\n"),
        &[],
    );
    assert!(o.status.success());
    assert_eq!(
        lines(&o)[1],
        serde_json::json!({"backup": "closed"}),
        "{}",
        out(&o)
    );
    assert_eq!(lines(&o).len(), 2);
    // a second process holds no backup: the words are never shown again (the SDK refuses a second reveal, tests/vault.rs)
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn session_passes_objects_by_name() {
    let d = data_dir("session");
    let dd = d.to_str().unwrap();
    let s = format!(
        "{}\n{}\n{}\n",
        serde_json::json!(["--as", "s", "sdk", "subscribe"]),
        serde_json::json!([
            "subscription",
            "next",
            "--subscription",
            "s",
            "--timeout-ms",
            "10"
        ]),
        serde_json::json!([
            "subscription",
            "next",
            "--subscription",
            "nope",
            "--timeout-ms",
            "10"
        ]),
    );
    let o = run(&["--json", "--data-dir", dd, "session"], &s, &[]);
    let l = lines(&o);
    assert_eq!(l[0]["handle"], "s");
    assert_eq!(l[1], serde_json::json!({"event": null}));
    // an unknown name is refused, and the session stops there
    assert_eq!(l.len(), 2);
    assert!(
        err(&o).contains("Argument") && err(&o).contains("no object named"),
        "{}",
        err(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn remove_asks_first() {
    let d = data_dir("remove");
    let dd = d.to_str().unwrap();
    protect(dd);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "generate",
            "--label",
            "a",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{PASS}\nno\n"),
        &[],
    );
    let id = lines(&o)[0]["seed"]["id"].as_str().unwrap().to_string();
    let rm = |answer: &str| {
        run(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "vault",
                "remove",
                "--seed",
                &id,
                "--unbacked",
                "true",
            ],
            &format!("{answer}\n"),
            &[],
        )
    };
    let o = rm("n");
    assert!(err(&o).contains("NotConfirmed"), "{}", err(&o));
    assert_eq!(
        lines(&o)[0],
        serde_json::json!({"remove": id, "unbacked": true})
    );
    let seeds = |dd: &str| {
        lines(&run(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "vault",
                "seeds",
            ],
            "",
            &[],
        ))[0]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(seeds(dd), 1);
    let o = rm("y");
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(seeds(dd), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

// ---- plan W6: user profiles (CLI-UPR-0016, spec §13, §17 G12) ----

fn sec(s: &str) -> std::sync::Arc<scaas_ua::wallet::SecretBytes> {
    std::sync::Arc::new(
        scaas_ua::wallet::SecretBytes::from_zeroizing(zeroize::Zeroizing::new(
            s.as_bytes().to_vec(),
        ))
        .unwrap(),
    )
}

/// The profiles of root `r` as an app opens them (`write_last` true, its default).
async fn app_profiles(r: &str) -> std::sync::Arc<scaas_sdk::user_profile::UserProfiles> {
    use scaas_sdk::user_profile::{ProfilesConfig, UserProfiles};
    UserProfiles::new(ProfilesConfig::new(r.to_string()))
        .await
        .unwrap()
}

/// The id of the visible profile `name`.
async fn id_of(ups: &scaas_sdk::user_profile::UserProfiles, name: &str) -> String {
    ups.list()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.name == name)
        .unwrap()
        .id
}

/// The stderr line naming the profile a command used.
fn profile_line(o: &Output) -> String {
    err(o)
        .lines()
        .find(|l| l.starts_with("profile: "))
        .unwrap_or_default()
        .to_string()
}

/// The CLI never follows `last` (spec §13): an app opened "work" last, the CLI without `--profile` uses "default" and says so;
/// `--profile work` names "work" (positive control).
#[test]
fn cli_never_follows_last() {
    let d = data_dir("last");
    let dd = d.to_str().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let ups = app_profiles(dd).await;
        ups.create("work".into()).await.unwrap();
        let id = id_of(&ups, "work").await;
        ups.open(id.clone(), None).await.unwrap().lock().await;
        let ix = std::fs::read_to_string(d.join("profiles.json")).unwrap();
        assert!(ix.contains(&format!(r#""last":"{id}""#)), "{ix}");
    });
    let o = run(&["--data-dir", dd, "sdk", "api-version"], "", &[]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        profile_line(&o).starts_with("profile: default"),
        "{}",
        err(&o)
    );
    let o = run(
        &["--data-dir", dd, "--profile", "work", "sdk", "api-version"],
        "",
        &[],
    );
    assert!(profile_line(&o).starts_with("profile: work"), "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// The CLI opens with `write_last` false (review E-5): after it opened "work", the index's `last` is still the one an app
/// wrote ("default"). Control: an app's open of "work" writes it.
#[test]
fn write_last_never() {
    let d = data_dir("wlast");
    let dd = d.to_str().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (def, work) = rt.block_on(async {
        let ups = app_profiles(dd).await;
        ups.create("work".into()).await.unwrap();
        let def = id_of(&ups, "default").await;
        ups.open(def.clone(), None).await.unwrap().lock().await;
        (def, id_of(&ups, "work").await)
    });
    let last = || std::fs::read_to_string(d.join("profiles.json")).unwrap();
    let o = run(
        &["--data-dir", dd, "--profile", "work", "sdk", "api-version"],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(last().contains(&format!(r#""last":"{def}""#)), "{}", last());
    rt.block_on(async {
        let ups = app_profiles(dd).await;
        ups.open(work.clone(), None).await.unwrap().lock().await;
    });
    assert!(
        last().contains(&format!(r#""last":"{work}""#)),
        "{}",
        last()
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// A `--profile` name with no visible profile is `ProfileUnknown` before any prompt (no terminal here: a prompt would be
/// `NoTerminal`), for a protected root too. Control: `--profile default` opens with its passphrase.
#[test]
fn profile_unknown_without_a_prompt() {
    let d = data_dir("unknown");
    let dd = d.to_str().unwrap();
    protect(dd);
    for extra in [&[][..], &["--profile-passphrase-fd", "3"][..]] {
        let mut a = vec!["--data-dir", dd, "--profile", "nope"];
        a.extend(extra);
        a.extend(["sdk", "api-version"]);
        let o = run(&a, "", &[]);
        assert!(!o.status.success());
        assert!(err(&o).contains("ProfileUnknown"), "{}", err(&o));
        assert!(
            !err(&o).contains("NoTerminal") && profile_line(&o).is_empty(),
            "{}",
            err(&o)
        );
    }
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile",
            "default",
            "--profile-passphrase-fd",
            "3",
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    // without its descriptor the protected profile asks the terminal: the prompt comes after the name is known
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile",
            "default",
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    assert!(err(&o).contains("NoTerminal"), "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// One descriptor per secret (owner 2026-11-28, CLI-UPR-0016): `change-passphrase` reads the profile passphrase and the new one
/// from two descriptors; one descriptor named for two secrets is `SecretFdReused`, nothing changed (the old passphrase still
/// opens). Control: two descriptors change it (the old one no longer opens, the new one does).
#[test]
fn one_descriptor_per_secret() {
    let d = data_dir("fds");
    let dd = d.to_str().unwrap();
    protect(dd);
    const NEW: &str = "the new profile passphrase 8";
    let change = |new_fd: &str| {
        run_fds(
            &[
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "profile",
                "change-passphrase",
                "--new-profile-passphrase-fd",
                new_fd,
            ],
            "",
            &[],
            &[PPASS, NEW],
        )
    };
    let o = change("3");
    assert!(err(&o).contains("SecretFdReused"), "{}", err(&o));
    let opens = |pass: &str| {
        run_fds(
            &[
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "sdk",
                "api-version",
            ],
            "",
            &[],
            &[pass],
        )
        .status
        .success()
    };
    assert!(opens(PPASS) && !opens(NEW));
    // a command's two secrets on one descriptor: refused the same way, before the SDK call
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "import-words",
            "--label",
            "m",
            "--words-fd",
            "0",
            "--vault-passphrase-fd",
            "0",
        ],
        &format!("{}\n{PASS}\n", WORDS),
        &[],
    );
    assert!(err(&o).contains("SecretFdReused"), "{}", err(&o));
    // review E-16 / H-13: one descriptor by its number, however written
    let o = change("03");
    assert!(err(&o).contains("SecretFdReused"), "{}", err(&o));
    // review H-7: in a session stdin carries the commands: descriptor 0 is `Argument`, nothing read (the next line is not
    // taken as the passphrase); one command reads it (the `import-words` above)
    let o = session(
        &["--data-dir", dd, "--profile-passphrase-fd", "3"],
        &[
            serde_json::json!([
                "profile",
                "change-passphrase",
                "--new-profile-passphrase-fd",
                "0"
            ]),
            serde_json::json!(["sdk", "api-version"]),
        ],
        &[PPASS],
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("stdin"),
        "{}",
        err(&o)
    );
    assert!(opens(PPASS));
    let o = change("4");
    assert!(o.status.success(), "{}", err(&o));
    assert!(!opens(PPASS) && opens(NEW));
    std::fs::remove_dir_all(&d).unwrap();
}

/// The calls of the `import-review` group in the command table (`src/calls.rs`), each named once; at least the five of
/// review D-6.
fn import_review_group() -> BTreeSet<String> {
    let g: BTreeSet<String> = include_str!("../src/calls.rs")
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("\"import-review "))
        .filter_map(|l| l.split('"').next())
        .map(String::from)
        .collect();
    assert!(g.len() >= 5, "{g:?}");
    g
}

/// Every command of `calls::NO_PROFILE` opens no user profile (spec §13; review E-17: one row each): each runs while an app holds
/// "default" open, never `ProfileInUse` and no profile line. Control: a command that opens "default" meets `ProfileInUse`.
#[test]
fn no_profile_commands_open_none() {
    let d = data_dir("noprof");
    let dd = d.to_str().unwrap().to_string();
    const HNAME: &str = "a hidden one";
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let ups = app_profiles(&dd).await;
        let held = ups.open(id_of(&ups, "default").await, None).await.unwrap();
        let dd2 = dd.clone();
        // an export file that does not open: the import's own refusal, not the instance's
        let junk = std::env::temp_dir().join(format!("scaas-cli-junk-{}", std::process::id()));
        std::fs::write(&junk, b"not an export").unwrap();
        let jp = junk.to_str().unwrap().to_string();
        let outs = tokio::task::spawn_blocking(move || {
            let r = |a: &[&str], fds: &[&str]| {
                let mut v = vec!["--json", "--yes", "--data-dir", &dd2];
                v.extend(a);
                run_fds(&v, "", &[], fds)
            };
            vec![
                r(&["sdk", "api-version"], &[]),
                r(&["profile", "list"], &[]),
                r(&["profile", "create", "--name", "second"], &[]),
                r(
                    &[
                        "profile",
                        "create-hidden",
                        "--profile-name-fd",
                        "3",
                        "--new-profile-passphrase-fd",
                        "4",
                    ],
                    &[HNAME, PPASS],
                ),
                r(
                    &[
                        "profile",
                        "hidden-matches",
                        "--profile-name-fd",
                        "3",
                        "--profile-passphrase-fd",
                        "4",
                    ],
                    &[HNAME, PPASS],
                ),
                r(
                    &[
                        "--profile",
                        "second",
                        "profile",
                        "delete-locked",
                        "--unreadable",
                        "true",
                        "--confirm-name-fd",
                        "3",
                    ],
                    &["second"],
                ),
                r(&["profile", "rebuild-index"], &[]),
                r(&["profile", "purge-tombstones"], &[]),
                r(
                    &[
                        "profile",
                        "import-preview",
                        "--path",
                        &jp,
                        "--export-passphrase-fd",
                        "3",
                    ],
                    &[PPASS],
                ),
                r(
                    &[
                        "profile",
                        "import",
                        "--review",
                        "r",
                        "--new-profile-passphrase-fd",
                        "3",
                    ],
                    &[PPASS],
                ),
            ]
            .into_iter()
            // review R2-D-1: every command of the `import-review` group, read from the table (a new one cannot be left out)
            .chain(
                import_review_group()
                    .iter()
                    .map(|c| r(&["import-review", c, "--review", "r"], &[])),
            )
            .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert!(err(&outs[0]).contains("ProfileInUse"), "{}", err(&outs[0]));
        for o in &outs[1..8] {
            assert!(o.status.success(), "{}", err(o));
        }
        assert_eq!(
            lines(&outs[4])[0]["matches"].as_array().map(Vec::len),
            Some(1)
        );
        assert!(
            err(&outs[8]).contains("ProfileImportOpen"),
            "{}",
            err(&outs[8])
        );
        for o in &outs[9..] {
            assert!(err(o).contains("no object named"), "{}", err(o));
        }
        for o in &outs[1..] {
            assert!(
                !err(o).contains("ProfileInUse") && profile_line(o).is_empty(),
                "{}",
                err(o)
            );
        }
        let _ = std::fs::remove_file(&junk);
        let names: BTreeSet<String> = lines(&outs[1])[0]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().into())
            .collect();
        assert_eq!(names, BTreeSet::from(["default".to_string()]));
        held.lock().await;
    });
    std::fs::remove_dir_all(&d).unwrap();
}

/// One instance per profile (spec §9, §13): while an app holds "work", a command on "work" is `ProfileInUse`, a command on
/// another profile runs beside it, and the app's open of a third profile is not refused by the command's start.
#[test]
fn command_beside_an_open_of_another_profile() {
    let d = data_dir("beside");
    let dd = d.to_str().unwrap().to_string();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let ups = app_profiles(&dd).await;
        ups.create("work".into()).await.unwrap();
        ups.create("third".into()).await.unwrap();
        let held = ups.open(id_of(&ups, "work").await, None).await.unwrap();
        let dd2 = dd.clone();
        let (a, b) = tokio::task::spawn_blocking(move || {
            let r = |p: &str| {
                run(
                    &["--data-dir", &dd2, "--profile", p, "sdk", "api-version"],
                    "",
                    &[],
                )
            };
            (r("work"), r("default"))
        })
        .await
        .unwrap();
        assert!(err(&a).contains("ProfileInUse"), "{}", err(&a));
        assert!(b.status.success(), "{}", err(&b));
        ups.open(id_of(&ups, "third").await, None)
            .await
            .unwrap()
            .lock()
            .await;
        held.lock().await;
    });
    std::fs::remove_dir_all(&d).unwrap();
}

/// The profile a command uses is named on stderr (spec §13), and an unprotected one is said so (G3); after
/// `set-passphrase` the line names it without that note. Nothing of it reaches stdout.
#[test]
fn unprotected_announced() {
    let d = data_dir("announce");
    let dd = d.to_str().unwrap();
    let o = run(&["--json", "--data-dir", dd, "sdk", "api-version"], "", &[]);
    assert_eq!(
        profile_line(&o),
        "profile: default (unprotected: no passphrase protects it)"
    );
    assert!(!out(&o).contains("profile"), "{}", out(&o));
    protect(dd);
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    assert_eq!(profile_line(&o), "profile: default");
    std::fs::remove_dir_all(&d).unwrap();
}

/// `--profile-hidden` reads the name and the passphrase from descriptors (spec §13): `profile: hidden` on stderr, the name
/// never printed nor listed. Control: a wrong passphrase is `ProfileOpen`.
#[test]
fn hidden_by_descriptors() {
    let d = data_dir("hidden");
    let dd = d.to_str().unwrap();
    const NAME: &str = "a hidden one";
    let o = run_fds(
        &[
            "--data-dir",
            dd,
            "profile",
            "create-hidden",
            "--profile-name-fd",
            "4",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
        &[PPASS, NAME],
    );
    assert!(o.status.success(), "{}", err(&o));
    let open = |pass: &str| {
        run_fds(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-hidden",
                "--profile-name-fd",
                "4",
                "--profile-passphrase-fd",
                "3",
                "profile",
                "settings",
            ],
            "",
            &[],
            &[pass, NAME],
        )
    };
    let o = open(PPASS);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(profile_line(&o), "profile: hidden");
    assert!(!err(&o).contains(NAME) && !out(&o).contains(NAME));
    let o = open("not the passphrase at all");
    assert!(err(&o).contains("ProfileOpen"), "{}", err(&o));
    let o = run(&["--json", "--data-dir", dd, "profile", "list"], "", &[]);
    assert!(!out(&o).contains(NAME), "{}", out(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// `profile set-settings --file` replaces the withdrawn `--overlay` (spec §13): a weakening change (an added endpoint) and a
/// lowered cap land with the passphrase the open read (spec §7.7), and the profile's `Sdk` opens with them applied (review
/// E-7: `sdk limits`). A field the settings do not hold (a `chain_uid`) is refused; a cap above the build's changes nothing.
#[test]
fn set_settings_weakening_takes_the_open_passphrase() {
    let d = data_dir("settings");
    let dd = d.join("root");
    let dd = dd.to_str().unwrap();
    protect(dd);
    let f = d.join("settings.json");
    let set = |text: &str| {
        std::fs::write(&f, text).unwrap();
        run(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "profile",
                "set-settings",
                "--file",
                f.to_str().unwrap(),
            ],
            "",
            &[],
        )
    };
    let limits = || {
        lines(&run(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "sdk",
                "limits",
            ],
            "",
            &[],
        ))[0]
            .clone()
    };
    // the CLI's build names no total cap: the block gas limit (ARCH-POS-0033); the lib's `apply` test holds a raise above a
    // build's cap
    assert!(limits()["max_gas"].is_null());
    let o = set(
        r#"{"chains":{"local":{"endpoints":[{"list":"rpc","label":"mine","url":"https://rpc.example"}]}},"caps":{"max_gas":1000}}"#,
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(limits()["max_gas"], 1000);
    let shown = lines(&run(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "profile",
            "settings",
        ],
        "",
        &[],
    ))[0]
        .clone();
    assert_eq!(
        shown["chains"]["local"]["endpoints"][0]["label"], "mine",
        "{shown}"
    );
    // review E-12: the file's mistake named (serde's message), an unknown field or a misspelt one
    let o = set(r#"{"chain_uid":"0x00"}"#);
    assert!(
        err(&o).contains("Argument") && err(&o).contains("settings: unknown field `chain_uid`"),
        "{}",
        err(&o)
    );
    // PQP-0143 point 7: no setting gives the holder's word on a key's exposure
    let o = set(r#"{"accept_token_key_exposure":true}"#);
    let said = err(&o);
    assert!(
        said.contains("unknown field `accept_token_key_exposure`"),
        "{said}"
    );
    let o = set(r#"{"caps":{"max_gs":1}}"#);
    assert!(err(&o).contains("unknown field `max_gs`"), "{}", err(&o));
    let o = set(r#"{"caps":{"max_gas":16777216}}"#);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        limits()["max_gas"],
        16777216,
        "held to the block gas limit as well"
    );
    // `--overlay` is withdrawn
    let o = run(
        &[
            "--data-dir",
            dd,
            "--overlay",
            f.to_str().unwrap(),
            "sdk",
            "limits",
        ],
        "",
        &[],
    );
    assert!(err(&o).contains("UnknownFlag"), "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// The migration reads `--data-dir` (spec §12): today's store (an SDK over a `FileStore` there) moves into "default", whose
/// vault is refused until `set-passphrase` seals it with the seeds' count confirmed (`migrated-seeds`); then the seed is there.
/// Control of the confirm: without `--migrated` it is `ConfirmationMissing`.
#[test]
fn migration_from_the_data_dir() {
    let d = data_dir("migrate");
    let dd = d.to_str().unwrap().to_string();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = scaas_sdk::vault::FileStore::new(&dd).unwrap();
        let sdk = scaas_sdk::Sdk::open(scaas_sdk::SdkConfig {
            chain_profiles: vec![],
            store,
            authenticator: None,
            rp_id: None,
            runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Default::default(),
            clock: None,
            gas_tables: vec![],
        })
        .await
        .unwrap();
        sdk.vault()
            .generate(scaas_sdk::vault::Generate {
                label: "old".into(),
                vault_passphrase: sec(PASS),
            })
            .await
            .unwrap();
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // review E-11 / H-15: a legacy data directory wider than 0700 is refused, untouched (scaas-cli.md §5: `chmod 700`)
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let o = run(&["--data-dir", &dd, "profile", "migrated-seeds"], "", &[]);
        assert!(err(&o).contains("ProfileRootUnsafe"), "{}", err(&o));
        assert!(d.join("keystore").exists());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let o = run(
        &["--json", "--data-dir", &dd, "profile", "migrated-seeds"],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        lines(&o)[0],
        serde_json::json!({"migrated": {"seeds": 1, "labels": ["old"]}})
    );
    let o = run(&["--json", "--data-dir", &dd, "vault", "seeds"], "", &[]);
    assert!(err(&o).contains("ProfilePassphraseRequired"), "{}", err(&o));
    let o = run(
        &[
            "--data-dir",
            &dd,
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
    );
    assert!(err(&o).contains("ConfirmationMissing"), "{}", err(&o));
    let o = run(
        &[
            "--data-dir",
            &dd,
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
            "--migrated",
            "1",
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let o = run(
        &[
            "--json",
            "--data-dir",
            &dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "seeds",
        ],
        "",
        &[],
    );
    assert_eq!(lines(&o)[0][0]["label"], "old", "{}", err(&o));
    assert!(!d.join("keystore").exists(), "moved, not copied");
    std::fs::remove_dir_all(&d).unwrap();
}

/// The root's modes (spec §5): an existing root at 0755 holding `p/` is tightened to 0700; a wider directory holding neither
/// `profiles.json` nor `p/` is `ProfileRootUnsafe`, its mode untouched; a symlink as the root is `ProfileRootUnsafe`. Control:
/// the symlink's target given itself opens.
#[cfg(unix)]
#[test]
fn root_modes_and_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let d = data_dir("modes");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let api = |r: &std::path::Path| {
        run(
            &["--data-dir", r.to_str().unwrap(), "sdk", "api-version"],
            "",
            &[],
        )
    };
    let held = d.join("held");
    std::fs::create_dir_all(held.join("p")).unwrap();
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = api(&held);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(mode(&held), 0o700);
    let foreign = d.join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("notes.txt"), "x").unwrap();
    std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = api(&foreign);
    assert!(err(&o).contains("ProfileRootUnsafe"), "{}", err(&o));
    assert_eq!(mode(&foreign), 0o755);
    let link = d.join("link");
    std::os::unix::fs::symlink(&held, &link).unwrap();
    let o = api(&link);
    assert!(err(&o).contains("ProfileRootUnsafe"), "{}", err(&o));
    // review H-10: the same symlink with a trailing slash
    let o = api(&d.join("link/"));
    assert!(err(&o).contains("ProfileRootUnsafe"), "{}", err(&o));
    assert!(api(&held).status.success());
    std::fs::remove_dir_all(&d).unwrap();
}

/// A keychain item store for [`anchor_turns_with_a_keychain_client`].
#[derive(Default)]
struct Keychain(std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>);

impl scaas_sdk::user_profile::ProfileKeychain for Keychain {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, scaas_sdk::user_profile::Error> {
        Ok(self.0.lock().unwrap().get(name).cloned())
    }
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), scaas_sdk::user_profile::Error> {
        self.0.lock().unwrap().insert(name.into(), bytes.to_vec());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<(), scaas_sdk::user_profile::Error> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

/// The anchor (spec §17 "anchor"): the CLI (the file anchor) and a keychain client taking turns on one profile, each writing,
/// open with no event (`ProfileRollback` none) and see each other's writes. (macOS's keychain itself needs a runner: a test
/// keychain here.)
#[test]
fn anchor_turns_with_a_keychain_client() {
    use scaas_sdk::user_profile::{ProfileSettings, ProfileUnlock, ProfilesConfig, UserProfiles};
    let d = data_dir("anchor");
    let dd = d.to_str().unwrap().to_string();
    protect(&dd);
    let kc = std::sync::Arc::new(Keychain::default());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let app = |max_gas: u64| {
        let (dd, kc) = (dd.clone(), kc.clone());
        rt.block_on(async move {
            let mut c = ProfilesConfig::new(dd);
            c.keychain = Some(kc);
            let ups = UserProfiles::new(c).await.unwrap();
            let up = ups
                .open(
                    id_of(&ups, "default").await,
                    Some(ProfileUnlock::Passphrase(sec(PPASS))),
                )
                .await
                .unwrap();
            let seen = up.settings().await.unwrap().caps.max_gas;
            let mut s = ProfileSettings::default();
            s.caps.max_gas = Some(max_gas);
            up.set_settings(s, Some(sec(PPASS))).await.unwrap();
            up.lock().await;
            assert!(!ups.events().contains(&scaas_sdk::Event::ProfileRollback));
            seen
        })
    };
    let cli = |text: &str| {
        let f = d.with_extension("settings.json");
        std::fs::write(&f, text).unwrap();
        let o = run(
            &[
                "--json",
                "--data-dir",
                &dd,
                "--profile-passphrase-fd",
                "3",
                "profile",
                "set-settings",
                "--file",
                f.to_str().unwrap(),
            ],
            "",
            &[],
        );
        assert!(
            o.status.success() && !err(&o).contains("ProfileRollback"),
            "{}",
            err(&o)
        );
        let o = run(
            &[
                "--json",
                "--data-dir",
                &dd,
                "--profile-passphrase-fd",
                "3",
                "profile",
                "settings",
            ],
            "",
            &[],
        );
        lines(&o)[0]["caps"]["max_gas"].as_u64()
    };
    assert_eq!(app(900), None);
    assert_eq!(cli(r#"{"caps":{"max_gas":800}}"#), Some(800));
    assert_eq!(app(700), Some(800));
    assert_eq!(cli(r#"{"caps":{"max_gas":600}}"#), Some(600));
    assert_eq!(app(500), Some(600));
    let _ = std::fs::remove_file(d.with_extension("settings.json"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Two visible profiles with the name asked for (an envelope renamed on disk) are `ProfileNameTaken`: none is picked
/// silently. Control: with the planted copy gone, the name opens its profile.
#[test]
fn two_profiles_one_name_refused() {
    let d = data_dir("twin");
    let dd = d.to_str().unwrap();
    for n in ["alice", "bob"] {
        assert!(run(
            &["--data-dir", dd, "profile", "create", "--name", n],
            "",
            &[]
        )
        .status
        .success());
    }
    let bob = std::fs::read_dir(d.join("p"))
        .unwrap()
        .map(|e| e.unwrap().path().join("profile.envelope"))
        .find(|f| std::fs::read_to_string(f).is_ok_and(|t| t.contains(r#""name":"bob""#)))
        .unwrap();
    let t = std::fs::read_to_string(&bob).unwrap();
    std::fs::write(&bob, t.replace(r#""name":"bob""#, r#""name":"Alice""#)).unwrap();
    std::fs::remove_file(d.join("profiles.json")).unwrap();
    let o = run(
        &["--data-dir", dd, "--profile", "alice", "sdk", "api-version"],
        "",
        &[],
    );
    assert!(err(&o).contains("ProfileNameTaken"), "{}", err(&o));
    std::fs::remove_dir_all(bob.parent().unwrap()).unwrap();
    let o = run(
        &["--data-dir", dd, "--profile", "alice", "sdk", "api-version"],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// `delete-locked` deletes a visible profile without opening it, its name typed again, only with the user's word that its data
/// is lost (`--unreadable true`): without it `ConfirmationMissing`, the profile kept. Control: with it, gone.
#[test]
fn delete_locked_needs_the_word() {
    let d = data_dir("dellocked");
    let dd = d.to_str().unwrap();
    assert!(run(
        &["--data-dir", dd, "profile", "create", "--name", "gone"],
        "",
        &[]
    )
    .status
    .success());
    let del = |word: &str| {
        run_fds(
            &[
                "--data-dir",
                dd,
                "--profile",
                "gone",
                "profile",
                "delete-locked",
                "--unreadable",
                word,
                "--confirm-name-fd",
                "3",
            ],
            "",
            &[],
            &["gone"],
        )
    };
    let listed = || {
        out(&run(
            &["--json", "--data-dir", dd, "profile", "list"],
            "",
            &[],
        ))
        .contains("gone")
    };
    assert!(err(&del("false")).contains("ConfirmationMissing"));
    assert!(listed());
    let o = del("true");
    assert!(o.status.success(), "{}", err(&o));
    assert!(!listed());
    std::fs::remove_dir_all(&d).unwrap();
}

// ---- the W1–W6 review round, the CLI's rows (review E-1 to E-17, H-2, H-6, H-7, H-9, H-13, H-16, B-2, B-3, G-6) ----

/// An export passphrase and a second profile passphrase of these tests.
const XPASS: &str = "an export passphrase, typed 9";
const NPASS: &str = "another profile passphrase 11";

/// `scaas <args> session` with `lines` on stdin (one JSON array each) and `fds` on descriptors 3, 4, … ([`run_fds`]).
fn session(args: &[&str], lines: &[Value], fds: &[&str]) -> Output {
    let mut a = args.to_vec();
    a.push("session");
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    run_fds(&a, &text, &[], fds)
}

/// The visible names of root `dd`.
fn names(dd: &str) -> BTreeSet<String> {
    lines(&run(
        &["--json", "--data-dir", dd, "profile", "list"],
        "",
        &[],
    ))[0]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().into())
        .collect()
}

/// Review E-1 / H-6: a descriptor after the command names one of its own secrets; the user profile's after a command that opens
/// one is `Argument` ("before the command"), nothing renamed, and a misspelt descriptor is refused before or after the
/// command. Control: `--profile-name-fd` before the command opens the visible profile it names (`visible`'s second arm).
#[test]
fn descriptor_after_the_command_checked() {
    let d = data_dir("fdafter");
    let dd = d.to_str().unwrap();
    assert!(run(
        &["--data-dir", dd, "profile", "create", "--name", "work"],
        "",
        &[]
    )
    .status
    .success());
    let fds = [PPASS, "work", "renamed"];
    let o = run_fds(
        &[
            "--data-dir",
            dd,
            "profile",
            "rename",
            "--new-name-fd",
            "5",
            "--profile-name-fd",
            "4",
        ],
        "",
        &[],
        &fds,
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("before the command"),
        "{}",
        err(&o)
    );
    assert_eq!(names(dd), BTreeSet::from(["default".into(), "work".into()]));
    let o = run_fds(
        &[
            "--data-dir",
            dd,
            "--profile-nmae-fd",
            "4",
            "sdk",
            "api-version",
        ],
        "",
        &[],
        &fds,
    );
    assert!(err(&o).contains("UnknownFlag"), "{}", err(&o));
    let o = run_fds(
        &[
            "--data-dir",
            dd,
            "profile",
            "settings",
            "--key-pasphrase-fd",
            "4",
        ],
        "",
        &[],
        &fds,
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("no secret"),
        "{}",
        err(&o)
    );
    let o = run_fds(
        &[
            "--data-dir",
            dd,
            "--profile-name-fd",
            "4",
            "profile",
            "rename",
            "--new-name-fd",
            "5",
        ],
        "",
        &[],
        &fds,
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        profile_line(&o),
        "profile: work (unprotected: no passphrase protects it)"
    );
    assert_eq!(
        names(dd),
        BTreeSet::from(["default".into(), "renamed".into()])
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-8: an unknown command, or a group alone, is `UnknownCommand` before the user profile is opened (a protected one would
/// ask its passphrase: `NoTerminal` here).
#[test]
fn unknown_command_before_the_open() {
    let d = data_dir("unknowncmd");
    let dd = d.to_str().unwrap();
    protect(dd);
    for a in [&["vault", "sedes"][..], &["profile"][..]] {
        let mut v = vec!["--data-dir", dd];
        v.extend(a);
        let o = run(&v, "", &[]);
        assert_eq!(o.status.code(), Some(2), "{}", err(&o));
        assert!(
            err(&o).contains("UnknownCommand") && !err(&o).contains("NoTerminal"),
            "{}",
            err(&o)
        );
        assert!(profile_line(&o).is_empty(), "{}", err(&o));
    }
    // `--unlock` beside a command that opens no user profile is refused, not dropped
    let o = run(
        &["--data-dir", dd, "--unlock", "s", "profile", "list"],
        "",
        &[],
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("--unlock"),
        "{}",
        err(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-2 (and E-17): a session of `export` → `import-preview` → `import-review name` → `import` while an app holds
/// "default": the session opens no user profile, so the import is not `ProfileInUse`; the copy opens with its new passphrase.
/// The review's settings say which endpoint is over plain `http` (S9A-2), its control the one over `https`.
#[test]
fn session_imports_beside_an_open_default() {
    let d = data_dir("simport");
    let dd = d.join("root").to_str().unwrap().to_string();
    protect(&dd);
    let f = d.join("settings.json");
    std::fs::write(
        &f,
        r#"{"chains":{"local":{"endpoints":[{"list":"rpc","label":"open","url":"http://a.example"},
        {"list":"rpc","label":"sealed","url":"https://b.example"}]}}}"#,
    )
    .unwrap();
    let o = run(
        &[
            "--data-dir",
            &dd,
            "--profile-passphrase-fd",
            "3",
            "profile",
            "set-settings",
            "--file",
            f.to_str().unwrap(),
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let x = d.join("default.scaasx");
    let xs = x.to_str().unwrap().to_string();
    let o = run_fds(
        &[
            "--data-dir",
            &dd,
            "--profile-passphrase-fd",
            "3",
            "profile",
            "export",
            "--path",
            &xs,
            "--confirm-name-fd",
            "4",
            "--export-passphrase-fd",
            "5",
        ],
        "",
        &[],
        &[PPASS, "default", XPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use scaas_sdk::user_profile::ProfileUnlock;
        let ups = app_profiles(&dd).await;
        let held = ups
            .open(
                id_of(&ups, "default").await,
                Some(ProfileUnlock::Passphrase(sec(PPASS))),
            )
            .await
            .unwrap();
        let dd2 = dd.clone();
        let o = tokio::task::spawn_blocking(move || {
            session(
                &["--json", "--data-dir", &dd2],
                &[
                    serde_json::json!([
                        "--as",
                        "r",
                        "profile",
                        "import-preview",
                        "--path",
                        xs,
                        "--export-passphrase-fd",
                        "3"
                    ]),
                    serde_json::json!(["import-review", "name", "--review", "r"]),
                    serde_json::json!(["import-review", "settings", "--review", "r"]),
                    serde_json::json!([
                        "profile",
                        "import",
                        "--review",
                        "r",
                        "--name",
                        "copy",
                        "--new-profile-passphrase-fd",
                        "4"
                    ]),
                ],
                &[XPASS, NPASS],
            )
        })
        .await
        .unwrap();
        assert!(o.status.success(), "{}", err(&o));
        assert!(profile_line(&o).is_empty(), "{}", err(&o));
        assert_eq!(lines(&o)[1]["name"], "default");
        let shown = lines(&o)[2]["settings"].clone();
        let http: Vec<_> = shown
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["setting"].get("endpoint"))
            .map(|e| {
                (
                    e["host"].as_str().unwrap(),
                    e["plain_http"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(http, [("a.example", true), ("b.example", false)], "{shown}");
        held.lock().await;
    });
    let o = run_fds(
        &[
            "--data-dir",
            &dd,
            "--profile",
            "copy",
            "--profile-passphrase-fd",
            "3",
            "profile",
            "settings",
        ],
        "",
        &[],
        &[NPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-5: a hidden export's new name at import is a secret: `--name` is `Argument`, nothing imported; `--new-name-fd`
/// imports it hidden under that name (opened by it, never listed).
#[test]
fn hidden_import_named_by_descriptor() {
    let d = data_dir("himport");
    let dd = d.join("root").to_str().unwrap().to_string();
    const NAME: &str = "a hidden one";
    const OTHER: &str = "the hidden copy";
    std::fs::create_dir_all(&d).unwrap();
    let o = run_fds(
        &[
            "--data-dir",
            &dd,
            "profile",
            "create-hidden",
            "--profile-name-fd",
            "4",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
        &[PPASS, NAME],
    );
    assert!(o.status.success(), "{}", err(&o));
    let x = d.join("hidden.scaasx");
    let xs = x.to_str().unwrap().to_string();
    let o = run_fds(
        &[
            "--data-dir",
            &dd,
            "--profile-hidden",
            "--profile-name-fd",
            "4",
            "--profile-passphrase-fd",
            "3",
            "profile",
            "export",
            "--path",
            &xs,
            "--confirm-name-fd",
            "5",
            "--export-passphrase-fd",
            "6",
        ],
        "",
        &[],
        &[PPASS, NAME, NAME, XPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    let preview = serde_json::json!([
        "--as",
        "r",
        "profile",
        "import-preview",
        "--path",
        xs,
        "--export-passphrase-fd",
        "3"
    ]);
    let o = session(
        &["--json", "--data-dir", &dd],
        &[
            preview.clone(),
            serde_json::json!([
                "profile",
                "import",
                "--review",
                "r",
                "--name",
                OTHER,
                "--new-profile-passphrase-fd",
                "4"
            ]),
        ],
        &[XPASS, NPASS],
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("--new-name-fd"),
        "{}",
        err(&o)
    );
    let opens = |name: &str| {
        run_fds(
            &[
                "--data-dir",
                &dd,
                "--profile-hidden",
                "--profile-name-fd",
                "4",
                "--profile-passphrase-fd",
                "3",
                "profile",
                "settings",
            ],
            "",
            &[],
            &[NPASS, name],
        )
        .status
        .success()
    };
    assert!(!opens(OTHER), "nothing imported");
    let o = session(
        &["--json", "--data-dir", &dd],
        &[
            preview,
            serde_json::json!([
                "profile",
                "import",
                "--review",
                "r",
                "--new-name-fd",
                "4",
                "--new-profile-passphrase-fd",
                "5"
            ]),
        ],
        &[XPASS, OTHER, NPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(opens(OTHER));
    assert!(!names(&dd).iter().any(|n| n == OTHER || n == NAME));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-6 (and E-17: hide, show, rename by descriptors): inside a session the remembered passphrase and hidden flag
/// follow the session's own changes. `hide` → `rename` takes the hidden arm (its duplicate search); `show` → the visible
/// arm; `change-passphrase` → `export` takes the new passphrase; `hidden-matches` searches with its own passphrase, never the
/// open profile's.
#[test]
fn session_follows_its_own_changes() {
    let d = data_dir("sfollow");
    let dd = d.join("root").to_str().unwrap().to_string();
    std::fs::create_dir_all(&d).unwrap();
    assert!(run(
        &["--data-dir", &dd, "profile", "create", "--name", "work"],
        "",
        &[]
    )
    .status
    .success());
    let o = run(
        &[
            "--data-dir",
            &dd,
            "--profile",
            "work",
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let j = |v: &[&str]| serde_json::json!(v);
    let o = session(
        &[
            "--json",
            "--data-dir",
            &dd,
            "--profile",
            "work",
            "--profile-passphrase-fd",
            "3",
        ],
        &[
            j(&["profile", "hide"]),
            j(&["profile", "rename", "--new-name-fd", "4"]),
            j(&["profile", "show"]),
            j(&["profile", "rename", "--new-name-fd", "5"]),
        ],
        &[PPASS, "secret work", "work 2"],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        names(&dd),
        BTreeSet::from(["default".into(), "work 2".into()])
    );
    let x = d.join("work.scaasx");
    let o = session(
        &[
            "--json",
            "--data-dir",
            &dd,
            "--profile",
            "work 2",
            "--profile-passphrase-fd",
            "3",
        ],
        &[
            j(&[
                "profile",
                "change-passphrase",
                "--new-profile-passphrase-fd",
                "4",
            ]),
            j(&[
                "profile",
                "export",
                "--path",
                x.to_str().unwrap(),
                "--confirm-name-fd",
                "5",
                "--export-passphrase-fd",
                "6",
            ]),
        ],
        &[PPASS, NPASS, "work 2", XPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(x.exists());
    // a hidden profile under NPASS, searched from a session opened on "work 2" (now under NPASS too) with its own passphrase
    const HNAME: &str = "a hidden one";
    const HPASS: &str = "the hidden profile's passphrase 5";
    let o = run_fds(
        &[
            "--data-dir",
            &dd,
            "profile",
            "create-hidden",
            "--profile-name-fd",
            "4",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
        &[HPASS, HNAME],
    );
    assert!(o.status.success(), "{}", err(&o));
    let o = session(
        &[
            "--json",
            "--data-dir",
            &dd,
            "--profile",
            "work 2",
            "--profile-passphrase-fd",
            "3",
        ],
        &[
            j(&["sdk", "api-version"]),
            j(&[
                "profile",
                "hidden-matches",
                "--profile-name-fd",
                "4",
                "--profile-passphrase-fd",
                "5",
            ]),
        ],
        &[NPASS, HNAME, HPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        lines(&o)[1]["matches"].as_array().map(Vec::len),
        Some(1),
        "{}",
        out(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-6: in a session, `set-passphrase` is remembered: a weakening `set-settings` after it (an endpoint added) takes
/// the new passphrase.
#[test]
fn session_remembers_a_new_passphrase() {
    let d = data_dir("snewpass");
    let dd = d.join("root").to_str().unwrap().to_string();
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("settings.json");
    std::fs::write(&f, r#"{"chains":{"local":{"endpoints":[{"list":"rpc","label":"mine","url":"https://rpc.example"}]}}}"#).unwrap();
    let o = session(
        &["--json", "--data-dir", &dd],
        &[
            serde_json::json!([
                "profile",
                "set-passphrase",
                "--new-profile-passphrase-fd",
                "3"
            ]),
            serde_json::json!(["profile", "set-settings", "--file", f.to_str().unwrap()]),
        ],
        &[PPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    let o = run(
        &[
            "--json",
            "--data-dir",
            &dd,
            "--profile-passphrase-fd",
            "3",
            "profile",
            "settings",
        ],
        "",
        &[],
    );
    assert_eq!(
        lines(&o)[0]["chains"]["local"]["endpoints"][0]["label"],
        "mine",
        "{}",
        out(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-3 (and E-17: `--keep-settings` both ways): `set-passphrase` drops stored settings unless `--keep-settings true`,
/// and says so on stderr; with it the lowered cap stays.
#[test]
fn set_passphrase_keeps_settings_by_word() {
    let d = data_dir("keepset");
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("caps.json");
    std::fs::write(&f, r#"{"caps":{"max_gas":1000}}"#).unwrap();
    let max_gas = |dd: &str| {
        lines(&run(
            &[
                "--json",
                "--data-dir",
                dd,
                "--profile-passphrase-fd",
                "3",
                "sdk",
                "limits",
            ],
            "",
            &[],
        ))[0]["max_gas"]
            .as_u64()
    };
    for keep in [None, Some("true"), Some("false")] {
        let dd = d.join(format!("root-{keep:?}"));
        let dd = dd.to_str().unwrap();
        let o = run(
            &[
                "--data-dir",
                dd,
                "profile",
                "set-settings",
                "--file",
                f.to_str().unwrap(),
            ],
            "",
            &[],
        );
        assert!(o.status.success(), "{}", err(&o));
        let mut a = vec![
            "--data-dir",
            dd,
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ];
        if let Some(k) = keep {
            a.extend(["--keep-settings", k]);
        }
        let o = run(&a, "", &[]);
        assert!(o.status.success(), "{}", err(&o));
        let kept = keep == Some("true");
        assert_eq!(
            err(&o).contains("settings were dropped"),
            !kept,
            "{keep:?}: {}",
            err(&o)
        );
        assert_eq!(max_gas(dd) == Some(1000), kept, "{keep:?}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// Today's store at `dir` (an SDK over a `FileStore` there) holding one generated seed "old", at mode 0700.
fn legacy_store(dir: &std::path::Path) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = scaas_sdk::vault::FileStore::new(dir.to_str().unwrap()).unwrap();
        let sdk = scaas_sdk::Sdk::open(scaas_sdk::SdkConfig {
            chain_profiles: vec![],
            store,
            authenticator: None,
            rp_id: None,
            runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Default::default(),
            clock: None,
            gas_tables: vec![],
        })
        .await
        .unwrap();
        sdk.vault()
            .generate(scaas_sdk::vault::Generate {
                label: "old".into(),
                vault_passphrase: sec(PASS),
            })
            .await
            .unwrap();
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// The old CLI's overlay: a lowered cap and a bearer credential by an environment variable's name.
const OVERLAY: &str = r#"{"limits":{"max_gas":1000},"credentials":[{"profile":"local","list":"rpc","label":"a","kind":"bearer","env":"SCAAS_TEST_TOKEN"}]}"#;

/// Review E-3, B-3 and controller call 7: a migrated "default" holding the old overlay (unprotected, a credential in its
/// settings) refuses its `Sdk` with `ProfilePassphraseRequired`, the setting and the exact protecting command named on
/// stderr; the `profile` commands run without the `Sdk`; `set-passphrase --migrated 1` keeps the migrated settings (the cap
/// stays lowered).
#[test]
fn migrated_overlay_kept_and_named() {
    let d = data_dir("movl");
    let (data, config) = (d.join("data"), d.join("config"));
    std::fs::create_dir_all(config.join("scaas")).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    legacy_store(&data.join("scaas"));
    let ov = config.join("scaas/overlay.json");
    std::fs::write(&ov, OVERLAY).unwrap();
    let env = [
        ("XDG_DATA_HOME", data.to_str().unwrap()),
        ("XDG_CONFIG_HOME", config.to_str().unwrap()),
    ];
    let o = run(&["--json", "sdk", "limits"], "", &env);
    assert!(err(&o).contains("ProfilePassphraseRequired"), "{}", err(&o));
    assert!(
        err(&o).contains("credential local/a")
            && err(&o).contains("scaas profile set-passphrase --keep-settings true --migrated 1 --new-profile-passphrase-fd"),
        "{}",
        err(&o)
    );
    assert!(!ov.exists(), "the overlay moved into the user profile");
    let o = run(&["--json", "profile", "migrated-seeds"], "", &env);
    assert!(o.status.success(), "{}", err(&o));
    let o = run(
        &[
            "profile",
            "set-passphrase",
            "--migrated",
            "1",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &env,
    );
    assert!(
        o.status.success() && !err(&o).contains("dropped"),
        "{}",
        err(&o)
    );
    let o = run(
        &["--json", "--profile-passphrase-fd", "3", "sdk", "limits"],
        "",
        &env,
    );
    assert_eq!(lines(&o)[0]["max_gas"], 1000, "{}", err(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-10 / H-9: the overlay belongs to the default data directory: a `--data-dir` store migrates without it, and the
/// overlay file stays where it is.
#[test]
fn overlay_bound_to_its_data_dir() {
    let d = data_dir("ovldir");
    let config = d.join("config");
    std::fs::create_dir_all(config.join("scaas")).unwrap();
    let other = d.join("other");
    legacy_store(&other);
    let ov = config.join("scaas/overlay.json");
    std::fs::write(&ov, OVERLAY).unwrap();
    let env = [("XDG_CONFIG_HOME", config.to_str().unwrap())];
    let o = run(
        &[
            "--json",
            "--data-dir",
            other.to_str().unwrap(),
            "profile",
            "settings",
        ],
        "",
        &env,
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        lines(&o)[0]["credentials"].as_array().map(Vec::len),
        Some(0),
        "{}",
        out(&o)
    );
    assert!(ov.exists(), "the overlay left in place");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-9: `rebuild-index` and `purge-tombstones` take the user's word: no `--yes` and no `y` is `NotConfirmed`, the
/// confirm printed first; `--yes` runs them.
#[test]
fn rebuild_and_purge_ask_first() {
    let d = data_dir("rbask");
    let dd = d.to_str().unwrap();
    for c in ["rebuild-index", "purge-tombstones"] {
        let o = run(&["--json", "--data-dir", dd, "profile", c], "n\n", &[]);
        assert!(err(&o).contains("NotConfirmed"), "{c}: {}", err(&o));
        assert!(out(&o).starts_with('{'), "{c}: {}", out(&o));
        let o = run(
            &["--json", "--yes", "--data-dir", dd, "profile", c],
            "",
            &[],
        );
        assert!(o.status.success(), "{c}: {}", err(&o));
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review E-15: the start's events are printed when the open fails too: legacy items beside profiles (`ProfileDamaged`) and
/// `--profile` naming none (`ProfileUnknown`).
#[test]
fn events_shown_when_the_open_fails() {
    let d = data_dir("events");
    let dd = d.to_str().unwrap();
    assert!(run(&["--data-dir", dd, "profile", "list"], "", &[])
        .status
        .success());
    std::fs::write(d.join("keystore"), br#"{"rev":1,"seeds":[]}"#).unwrap();
    let o = run(
        &["--data-dir", dd, "--profile", "nope", "sdk", "api-version"],
        "",
        &[],
    );
    assert!(err(&o).contains("ProfileUnknown"), "{}", err(&o));
    assert!(
        err(&o).contains("profile event: ProfileDamaged"),
        "{}",
        err(&o)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review H-2 (and E-17: the profile rows not run elsewhere): `accept-rollback --part pqchat` is the CLI's `Argument`
/// (pqchat-core's remedy is a new device), `--part sdk` reaches the SDK; `delete-preview`; the platform unlock without an
/// authenticator is `AuthenticatorRefused`, its disable runs; a `delete` with the wrong name is `ConfirmationMissing` and
/// keeps the user profile (review E-7), the right one deletes it.
#[test]
fn profile_rows_through_the_binary() {
    let d = data_dir("prows");
    let dd = d.to_str().unwrap();
    assert!(run(
        &["--data-dir", dd, "profile", "create", "--name", "work"],
        "",
        &[]
    )
    .status
    .success());
    let o = run(
        &[
            "--data-dir",
            dd,
            "--profile",
            "work",
            "profile",
            "set-passphrase",
            "--new-profile-passphrase-fd",
            "3",
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let w = |a: &[&str], fds: &[&str]| {
        let mut v = vec![
            "--json",
            "--data-dir",
            dd,
            "--profile",
            "work",
            "--profile-passphrase-fd",
            "3",
        ];
        v.extend(a);
        run_fds(&v, "", &[], fds)
    };
    let o = w(
        &[
            "profile",
            "accept-rollback",
            "--part",
            "pqchat",
            "--name",
            "own/1/2",
        ],
        &[PPASS],
    );
    assert!(
        err(&o).contains("Argument") && err(&o).contains("--part sdk | pqvault"),
        "{}",
        err(&o)
    );
    let o = w(
        &[
            "profile",
            "accept-rollback",
            "--part",
            "sdk",
            "--name",
            "keystore",
        ],
        &[PPASS],
    );
    assert!(!err(&o).contains("--part"), "{}", err(&o));
    let o = w(&["profile", "delete-preview"], &[PPASS]);
    assert_eq!(
        lines(&o)[0],
        serde_json::json!({"seeds": 0, "unbacked": 0}),
        "{}",
        err(&o)
    );
    let o = w(
        &[
            "profile",
            "enable-platform-unlock",
            "--policy.biometry-current-set",
            "true",
            "--policy.invalidated-by-enrollment",
            "true",
        ],
        &[PPASS],
    );
    assert!(err(&o).contains("AuthenticatorRefused"), "{}", err(&o));
    let o = w(&["profile", "disable-platform-unlock"], &[PPASS]);
    assert!(o.status.success(), "{}", err(&o));
    let o = w(
        &[
            "profile",
            "delete",
            "--unbacked",
            "false",
            "--confirm-name-fd",
            "4",
        ],
        &[PPASS, "not work"],
    );
    assert!(err(&o).contains("ConfirmationMissing"), "{}", err(&o));
    assert!(names(dd).contains("work"));
    let o = w(
        &[
            "profile",
            "delete",
            "--unbacked",
            "false",
            "--confirm-name-fd",
            "4",
        ],
        &[PPASS, "work"],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert!(!names(dd).contains("work"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// E-17: the key lock's commands through the binary, in one session (a key-locked import, locked, unlocked by its own
/// passphrase; a plain import moved under its own passphrase).
#[test]
fn key_lock_commands() {
    let d = data_dir("keylock");
    let dd = d.to_str().unwrap();
    protect(dd);
    const KPASS: &str = "a key's own passphrase 13";
    let root = format!(
        "{}/../../smartcontracts/vectors/typed/typed_ops.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(root).unwrap()).unwrap();
    let k1 = v["key"]["private"].as_str().unwrap().to_string();
    let k2 = format!("0x{}", "11".repeat(32));
    let o = run_fds(
        &[
            "--json",
            "--data-dir",
            dd,
            "--profile-passphrase-fd",
            "3",
            "vault",
            "import-words",
            "--label",
            "m",
            "--words-fd",
            "0",
            "--vault-passphrase-fd",
            "4",
        ],
        &format!("{WORDS}\n"),
        &[],
        &[PPASS, PASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    let seed = lines(&o)[0]["id"].as_str().unwrap().to_string();
    let key = |i: u32| serde_json::json!({"network": "evm", "index": i}).to_string();
    let j = |v: &[&str]| serde_json::json!(v);
    // descriptors 3 to 9 only (`sh` reads `10<` as an argument): two sessions
    let args = [
        "--json",
        "--data-dir",
        dd,
        "--profile-passphrase-fd",
        "3",
        "--unlock",
        &seed,
        "--passphrase-fd",
        "4",
    ];
    let o = session(
        &args,
        &[
            j(&[
                "vault",
                "import-key-locked",
                "--seed",
                &seed,
                "--network",
                "evm",
                "--secret-fd",
                "5",
                "--vault-passphrase-fd",
                "6",
                "--key-passphrase-fd",
                "7",
            ]),
            j(&["vault", "lock-key", "--seed", &seed, "--key", &key(0)]),
            j(&["vault", "imported-keys", "--seed", &seed]),
            j(&[
                "vault",
                "unlock-key",
                "--seed",
                &seed,
                "--key",
                &key(0),
                "--key-passphrase-fd",
                "8",
            ]),
            j(&["vault", "imported-keys", "--seed", &seed]),
        ],
        &[PPASS, PASS, &k1, PASS, KPASS, KPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(lines(&o)[0]["index"].as_u64(), Some(0), "{}", out(&o));
    // the seed's imported keys: network, number, locked or not, the address of an open one; never the key
    let rows: Vec<_> = lines(&o).into_iter().filter(|l| l.is_array()).collect();
    let row = |locked: bool, address: serde_json::Value| serde_json::json!([{"network": "evm", "index": 0, "locked": locked, "address": address}]);
    assert_eq!(rows[0], row(true, serde_json::Value::Null));
    let address = rows[1][0]["address"].clone();
    assert!(address.as_str().is_some_and(|a| a.starts_with("0x")));
    assert_eq!(rows[1], row(false, address));
    assert!(!out(&o).contains(k1.trim_start_matches("0x")), "the key");
    let o = session(
        &args,
        &[
            j(&[
                "vault",
                "import-key",
                "--seed",
                &seed,
                "--network",
                "evm",
                "--secret-fd",
                "5",
                "--vault-passphrase-fd",
                "6",
            ]),
            j(&[
                "vault",
                "lock-key-separately",
                "--seed",
                &seed,
                "--key",
                &key(1),
                "--key-passphrase-fd",
                "7",
            ]),
        ],
        &[PPASS, PASS, &k2, PASS, KPASS],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(lines(&o)[0]["index"].as_u64(), Some(1), "{}", out(&o));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Review B-3 (a build that holds the chain profile): a credential reference that cannot be read keeps the `Sdk` from
/// opening (`CredentialMissing`, plan W7's named code, controller call 6), and the `profile` commands still run: `settings` shows it,
/// `set-settings` removes it, and the `Sdk` opens again.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn profile_commands_without_the_sdk() {
    let d = data_dir("nosdk");
    let dd = d.join("root");
    let dd = dd.to_str().unwrap();
    std::fs::create_dir_all(&d).unwrap();
    protect(dd);
    let pf = d.join("chain_profiles.json");
    std::fs::write(&pf, CHAIN_PROFILE).unwrap();
    let f = d.join("settings.json");
    let w = |a: &[&str]| {
        let mut v = vec![
            "--json",
            "--data-dir",
            dd,
            "--chain-profiles",
            pf.to_str().unwrap(),
            "--profile-passphrase-fd",
            "3",
        ];
        v.extend(a);
        run(&v, "", &[])
    };
    std::fs::write(&f, r#"{"credentials":[{"chain_profile":"local","list":"rpc","label":"a","kind":"bearer","env":"SCAAS_TEST_NO_SUCH_VAR"}]}"#).unwrap();
    let o = w(&["profile", "set-settings", "--file", f.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    let o = w(&["sdk", "limits"]);
    assert!(err(&o).contains("CredentialMissing"), "{}", err(&o));
    let o = w(&["profile", "settings"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        lines(&o)[0]["credentials"][0]["env"],
        "SCAAS_TEST_NO_SUCH_VAR"
    );
    std::fs::write(&f, "{}").unwrap();
    let o = w(&["profile", "set-settings", "--file", f.to_str().unwrap()]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(w(&["sdk", "limits"]).status.success());
    std::fs::remove_dir_all(&d).unwrap();
}

const CHAIN_PROFILE: &str = r#"{"chain_profiles":[{"key":"local","family":"Evm","chain_id":31337,"chain_uid":"0x0000000000000000000000000000000000000000000000000000000000000001","rpc":[{"url":"http://127.0.0.1:9","label":"a"}],"finality":"Finalized","tx_gas_cap":null,"registry":null,"factory":null,"router":null,"max_valid_secs":null}]}"#;

#[test]
fn profiles_pinned() {
    let d = data_dir("pinned");
    let root = d.join("root");
    let dd = root.to_str().unwrap();
    std::fs::create_dir_all(&d).unwrap();
    let pf = d.join("chain_profiles.json");
    std::fs::write(&pf, CHAIN_PROFILE).unwrap();
    let o = run(
        &[
            "--data-dir",
            dd,
            "--chain-profiles",
            pf.to_str().unwrap(),
            "sdk",
            "api-version",
        ],
        "",
        &[],
    );
    if cfg!(feature = "dev-chain-profiles") {
        assert!(o.status.success(), "{}", err(&o));
        assert!(
            err(&o).contains("DEVELOPMENT BUILD") && err(&o).contains("sha256"),
            "{}",
            err(&o)
        );
    } else {
        assert!(!o.status.success());
        assert!(err(&o).contains("ChainProfilesPinned"), "{}", err(&o));
        // the release chain profiles are the compiled ones, no banner
        let o = run(&["--data-dir", dd, "sdk", "api-version"], "", &[]);
        assert!(o.status.success() && !err(&o).contains("DEVELOPMENT"));
    }
    // the withdrawn overlay's rules hold for the profile's settings (`set_settings_weakening_asks_the_passphrase`)
    std::fs::remove_dir_all(&d).unwrap();
}

#[cfg(feature = "dev-chain-profiles")]
#[path = "../../scaas-sdk/tests/common/fake_chain.rs"]
mod fake_chain;

/// Without `--yes` an operation prints its review and its quote and stops on `n`, nothing sent; on `y` it is submitted once.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn review_and_quote_before_submit() {
    use fake_chain::{fake, serve, CHAIN_ID};
    use serde_json::json;
    const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
    let root = |p: &str| format!("{}/../../{p}", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(root("smartcontracts/vectors/typed/typed_ops.json")).unwrap(),
    )
    .unwrap();
    let d = &v["ops"]["UACancelNonce"]["domains"]["token"]["domain"];
    // free word (chain-uid-derived T6): the fake's block 0 is its default genesis, the chain profile and the domain name the word it
    // derives (NET-ALL-0022); the vectors give the token's address only
    let (salt, token) = (
        fake_chain::uid(),
        d["verifyingContract"].as_str().unwrap().to_string(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = data_dir("review");
    let dd = dir.join("root").to_str().unwrap().to_string();
    let private = v["key"]["private"].as_str().unwrap().to_string();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let chain = fake();
        {
            let mut c = chain.lock().unwrap();
            c.domains.insert(token.clone(), ("SCaaS MetaToken".into(), salt.clone()));
            c.gw_info["chains"][0]["chain_uid"] = json!(salt);
            c.timestamp = now;
        }
        let rpc = serve(chain.clone()).await;
        let gw = serve(chain.clone()).await;
        let chain_profile = json!({"chain_profiles": [{"key": "local", "family": "Evm", "chain_id": CHAIN_ID, "chain_uid": salt,
            "rpc": [{"url": rpc}], "gateways": [{"url": gw}], "finality": "Finalized", "tx_gas_cap": 16777216,
            "registry": null, "factory": null, "router": null, "max_valid_secs": null}]});
        std::fs::create_dir_all(&dir).unwrap();
        let pf = dir.join("chain_profiles.json");
        std::fs::write(&pf, chain_profile.to_string()).unwrap();
        // the seed and the vector key, written by the CLI itself
        let pfs = pf.to_str().unwrap().to_string();
        protect(&dd);
        let base = vec!["--json".to_string(), "--data-dir".into(), dd.clone(), "--chain-profiles".into(), pfs,
            "--profile-passphrase-fd".into(), "3".into()];
        // one descriptor per secret: 3 the profile's, 4 and 5 a seed's vault passphrase, 6 the imported key
        let fds = [PPASS.to_string(), PASS.into(), PASS.into(), private.clone()];
        let cli = move |extra: Vec<String>, stdin: String| {
            let mut a = base.clone();
            a.extend(extra);
            let fds = fds.clone();
            tokio::task::spawn_blocking(move || {
                let a: Vec<&str> = a.iter().map(String::as_str).collect();
                let fds: Vec<&str> = fds.iter().map(String::as_str).collect();
                run_fds(&a, &stdin, &[], &fds)
            })
        };
        let s = |x: &[&str]| x.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let o = cli(s(&["vault", "import-words", "--label", "m", "--words-fd", "0", "--vault-passphrase-fd", "4"]), format!("{WORDS}\n")).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let seed = lines(&o)[0]["id"].as_str().unwrap().to_string();
        let o = cli(s(&["--unlock", &seed, "--passphrase-fd", "4", "vault", "import-key", "--seed", &seed, "--network", "evm", "--secret-fd", "6", "--vault-passphrase-fd", "5"]), String::new()).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let index = lines(&o)[0]["index"].as_u64().unwrap();
        let signer = json!({"Imported": {"seed": seed, "network": "evm", "index": index}}).to_string();
        let op = |pre: &[&str], answer: &str| {
            let mut a = s(pre);
            a.extend(s(&["--unlock", &seed, "--passphrase-fd", "0", "--path", "Gateway", "wallet", "prepare-cancel-nonce", "--chain", "local", "--contract", &token, "--batch", "0", "--lane", "7"]));
            a.extend(s(&["--signer", &signer, "--envelope.valid-until", &(now + 3600).to_string(), "--envelope.mode", "0", "--envelope.fee", "0"]));
            cli(a, format!("{PASS}\n{answer}\n"))
        };
        let o = op(&[], "n").await.unwrap();
        assert!(!o.status.success());
        assert!(err(&o).contains("NotConfirmed"), "{}", err(&o));
        let shown = &lines(&o)[0];
        assert!(shown["review"].as_array().unwrap().iter().any(|f| f["name"] == "lane"), "{shown}");
        assert!(shown["quote"]["max_cost"].is_string() && shown["quote"]["path"] == "Gateway", "{shown}");
        assert!(chain.lock().unwrap().bodies.is_empty(), "nothing sent on n");
        let o = op(&[], "y").await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let l = lines(&o);
        assert!(l[0]["prepared"].as_str().unwrap().starts_with("0x"), "{}", l[0]);
        assert!(l[1]["op"].is_string(), "{}", l[1]);
        // the send was reported before the process ended
        assert!(l[1]["state"]["InFlight"].is_object(), "{}", l[1]);
        assert_eq!(chain.lock().unwrap().bodies.len(), 1);
        // review H-16 (2) and E-17 (`op follow-imported`): the user profile exported and imported as "copy", where the operation is
        // `imported`; the same operation again on its lane answers with it, sends nothing and names the word that follows it;
        // `op follow-imported` is that word
        let op_id = l[1]["op"].as_str().unwrap().to_string();
        let x = dir.join("default.scaasx").to_str().unwrap().to_string();
        let ddc = dd.clone();
        let o = tokio::task::spawn_blocking(move || {
            run_fds(&["--data-dir", &ddc, "--profile-passphrase-fd", "3", "profile", "export", "--path", &x, "--confirm-name-fd", "4",
                "--export-passphrase-fd", "5"], "", &[], &[PPASS, "default", XPASS]);
            session(&["--json", "--data-dir", &ddc], &[
                json!(["--as", "r", "profile", "import-preview", "--path", x, "--export-passphrase-fd", "3"]),
                json!(["profile", "import", "--review", "r", "--name", "copy", "--new-profile-passphrase-fd", "4"]),
            ], &[XPASS, PPASS])
        }).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let o = cli(s(&["--profile", "copy", "op", "state", "--op", &op_id]), String::new()).await.unwrap();
        assert_eq!(lines(&o)[0], json!({"InFlight": {"detail": "Imported"}}), "{}", err(&o));
        let o = op(&["--profile", "copy"], "y").await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let l = lines(&o);
        assert_eq!(l[1]["op"], op_id.as_str(), "{}", l[1]);
        assert!(l[1]["note"].as_str().is_some_and(|n| n.contains("op follow-imported")), "{}", l[1]);
        assert_eq!(chain.lock().unwrap().bodies.len(), 1, "nothing sent for the imported one");
        let o = cli(s(&["--profile", "copy", "op", "follow-imported", "--op", &op_id]), String::new()).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let o = cli(s(&["--profile", "copy", "op", "state", "--op", &op_id]), String::new()).await.unwrap();
        assert!(o.status.success() && lines(&o)[0] != json!({"InFlight": {"detail": "Imported"}}), "{}", out(&o));
    });
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Linux's `MAX_ARG_STRLEN`: one command-line argument, its closing zero byte in it.
const ARG_MAX: usize = 131_072;
/// The largest output of one command (`main.rs`'s own `OUTPUT_MAX`, §28.9).
const OUTPUT_MAX: usize = 1 << 20;

/// §23.9 and §28.9 "Two fixed limits" for one call: `values` the largest size of each single value its rule bounds, `command` whether
/// it is a command, `why` its `EXCLUDED` reason. A row the limit makes says so, with its question (4 of §23.12, 3 of §28.12).
fn held_to_the_limit(values: &[usize], command: bool, why: Option<&str>) -> Result<(), String> {
    let over = values.iter().any(|v| *v > ARG_MAX);
    match (over, command, why) {
        (true, true, _) => Err("a command, and a value of it cannot pass".into()),
        (true, false, None) => Err("neither a command nor a row, and a value cannot pass".into()),
        (false, _, Some(w)) if w.contains("above one argument's limit") => {
            Err("excluded by the limit, and every value passes".into())
        }
        _ => Ok(()),
    }
}

/// Whether a pool call is a command or an `EXCLUDED` row: the limit decides on a single value, and a list is one flag repeated, an entry
/// an argument (`flex.rs`), so a dedication's own size counts and never the 1,024 together.
#[test]
fn the_limit_decides_the_excluded_pool_calls() {
    let largest = scaas_sdk::confidential::receive::AnonDedication {
        chain_uid: format!("0x{}", "ff".repeat(32)),
        token: format!("0x{}", "ff".repeat(20)),
        version: u64::MAX,
    };
    let entry = serde_json::to_string(&largest).unwrap().len() + 1;
    println!(
        "one dedication {entry} B, {} of them {} B",
        scaas_ua::wallet::POOL_DEDICATIONS_MAX,
        entry * scaas_ua::wallet::POOL_DEDICATIONS_MAX
    );
    let single = |call: &str| match call.trim_start_matches("Confidential::zether_anon_") {
        "dedications_confirm"
        | "view_dedications_confirm"
        | "publish_kem"
        | "request"
        | "publish_request" => vec![entry],
        // no list and no value of a length a rule sets above a word's
        _ => vec![],
    };
    each_pool_call_is_held(&pool_calls(), &single);
    // the rule's own controls: a call no argument carries, and one that passes
    let command = false;
    let row = Some("its value is above one argument's limit (question 4)");
    assert_eq!(held_to_the_limit(&[ARG_MAX + 1], command, row), Ok(()));
    assert!(
        held_to_the_limit(&[ARG_MAX + 1], true, None).is_err(),
        "a command for a value above the limit"
    );
    assert_eq!(held_to_the_limit(&[ARG_MAX], true, None), Ok(()));
    assert!(
        held_to_the_limit(&[ARG_MAX], false, row).is_err(),
        "a row for a value that passes"
    );
}

/// The longest proof of `relation` as it stands in a record: `0x` and two hex digits a byte, by the design set's own table, over every
/// flag and matrix.
fn proof_text(relation: &str) -> usize {
    let table =
        include_str!("../../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/max-proof-len.json");
    let table: Value = serde_json::from_str(table).unwrap();
    let rows = table["rows"].as_array().unwrap().iter();
    let of = rows.filter(|r| r["relation"] == relation);
    let longest = of.map(|r| r["maxProofLen"].as_u64().unwrap()).max();
    2 + 2 * usize::try_from(longest.unwrap()).unwrap()
}

/// The PQZ pool's twin (§28.9; the L6 plan's Task 3): a handed proof is hex in its record, so the proof alone decides for the record
/// that holds it. An output is held to the largest one a command prints; an export has no bound of its rule and keeps `OutputTooLarge`.
#[test]
fn the_limits_decide_the_excluded_pqz_pool_calls() {
    let largest = scaas_sdk::confidential::receive::AnonDedication {
        chain_uid: format!("0x{}", "ff".repeat(32)),
        token: format!("0x{}", "ff".repeat(20)),
        version: u64::MAX,
    };
    let entry = serde_json::to_string(&largest).unwrap().len() + 1;
    let (step_two, exit) = (proof_text("NOTE-IN"), proof_text("RAGEQUIT-PUB"));
    let (link, payout) = (proof_text("LINK"), proof_text("WITHDRAW"));
    println!("a dedication {entry} B; a submitter's handoff {step_two} B; an exit's {exit} B; a link's evidence {link} B");
    let single = |call: &str| match call.trim_start_matches("Confidential::pqz_anon_") {
        "dedications_confirm"
        | "view_dedications_confirm"
        | "publish_kem"
        | "request"
        | "publish_request" => vec![entry],
        // a handoff and a link's item go by a file, below
        _ => vec![],
    };
    each_pool_call_is_held(&pqz_pool_calls(), &single);
    // one link's evidence as its command prints it
    assert!(link + 4_096 < OUTPUT_MAX, "{link}");
    // each handoff as its maker's command prints it, beside its other fields
    for proof in [exit, step_two, payout] {
        assert!(proof + 4_096 < OUTPUT_MAX, "{proof}");
    }
    // the command that takes each has a file form, which holds as much as a command prints (`config.rs` `RECORD_MAX`)
    let c = commands();
    for (of, name) in [
        ("ragequit-sign", "handoff"),
        ("request-auth", "handoff"),
        ("payout-auth", "handoff"),
        ("audit-import", "item"),
    ] {
        let is = |x: &&Value| x["command"] == format!("confidential pqz-anon-{of}");
        let x = c["commands"].as_array().unwrap().iter().find(is).unwrap();
        let flags = x["flags"].as_array().unwrap();
        assert!(flags.contains(&format!("{name}_file").into()), "{of}");
    }
}

/// The excluded pool calls whose reason no ordinary call has: one never offered, the two reviews printed inside their signing's command,
/// and the two that run inside the link's command.
const OWN_REASONS: [&str; 5] = [
    "Confidential::pqz_anon_payout_review",
    "Confidential::pqz_anon_replay",
    "Confidential::pqz_anon_request_review",
    "PqzAnonLinkReview::fields",
    "PqzAnonLinkReview::prove",
];

/// Every call of `pool` that has its command or its row is what [`held_to_the_limit`] makes it of its `single` values.
fn each_pool_call_is_held(pool: &BTreeSet<String>, single: &dyn Fn(&str) -> Vec<usize>) {
    let c = commands();
    let of = |k: &str| -> Vec<(String, Option<String>)> {
        let all = c[k].as_array().unwrap().iter();
        all.map(|x| {
            (
                x["sdk"].as_str().unwrap().into(),
                x["why"].as_str().map(Into::into),
            )
        })
        .collect()
    };
    let (listed, rows) = (of("commands"), of("excluded"));
    for call in OWN_REASONS {
        assert!(rows.iter().any(|(s, _)| s == call), "{call}: no row");
    }
    for call in pool {
        let command = listed.iter().any(|(s, _)| s == call);
        let why = rows.iter().find(|(s, _)| s == call);
        let why = why.and_then(|(_, w)| w.as_deref());
        held_to_the_limit(&single(call), command, why).unwrap_or_else(|e| panic!("{call}: {e}"));
        // any other row's reason is one an ordinary call has
        let known = |w: &str| {
            w.contains("above one argument's limit")
                || OWN_REASONS.contains(&call.as_str())
                || (rows.iter()).any(|(s, x)| !pool.contains(s) && x.as_deref() == Some(w))
        };
        assert!(why.is_none_or(known), "{call}: a reason of its own");
    }
}

/// The confirm a command must have, from its SDK call's name alone (not from the CLI's table): a call that signs or submits
/// asks first (`sign`); a `prepare_*` or `admin_ua_*` call's operation is submitted only after its review and quote are
/// confirmed (`op`: the CLI's one confirm of an operation object); any other call neither signs nor submits (the removal of
/// a seed asks too, as the one destructive local change).
fn confirm_class(sdk: &str) -> Option<&'static str> {
    let f = sdk.rsplit("::").next().unwrap();
    let signs = f.starts_with("sign_")
        || f.contains("_sign_")
        || f.starts_with("submit")
        // T26 A-5 part b: a PqChat record or card prepared (the SDK's review), confirmed, then signed in one command
        || f.starts_with("prepare_pqchat_")
        || f.starts_with("pqchat_prepare_")
        || [
            "member_sign",
            // CLI-SDK-0041: an `msig` member's signature of an order and of a lane's cancel
            "member_sign_order",
            "member_sign_cancel_all",
            "hand_off",
            "place",
            "cancel_all",
            "resend",
            // review B-2: a followed imported operation's self-relay signed by the payer
            "resend_imported",
            "register_bls_multi",
            "bls_multi_part",
            "bls_multi_pop_part",
            "pqchat_seal_message",
            "pqchat_seal_file_message",
            "prepare_app_call",
            "prepare_app_call_measured",
            // T26 A-5: an app record prepared (the SDK's review), confirmed, then signed in one command
            "prepare_app_record",
            "prepare_pqvault_record",
            // SDK plan T41.soroban: the signer's hand-off, the subject's op signed, the payer's native send signed
            "soroban_submit",
            "soroban_hand_off",
            "soroban_submit_native_send",
            // public wraps plan A8 (PWR-0015): the payer's own transactions, signed and sent in the call
            "create_public_wraps",
            // Zether pool L6 T20-0: signed with the account's Zether key, which also spends
            "zether_tax_invoice",
            // SAU-0050: the opening of one amount for a third party
            "zether_second_auditor_disclose",
            "pqz_second_auditor_disclose",
            // the SDK's client calls, Part 2: with the seller's UA key, which also spends
            "pqz_tax_invoice",
            // Part 1: the payee's own key
            "tax_invoice_sign",
        ]
        .contains(&f)
        || sdk == "Vault::remove"
        // review E-9: the index rebuilt, every tombstone purged (a deleted user profile's kept copy opens again)
        || sdk == "UserProfiles::rebuild_index"
        || sdk == "UserProfiles::purge_tombstones";
    if signs {
        Some("sign")
    } else if f.starts_with("prepare_") || f.starts_with("admin_ua_") || f == "import_signed" {
        Some("op")
    } else {
        None
    }
}

/// The Zether pool's calls (and the auditor list's two) that need a confirm, each with its class, whatever its name (§23.11 row 2;
/// ZAP-0082; the L6 plan's controller call 2): a call that can prove, sign, seal or send on any path, a first receive's
/// included, and one that shows a row and acts on the answer. `op`: the CLI's confirm of what the call returns, before it is
/// submitted; `sign`: asked before the SDK call. An `EXCLUDED` call is here too, with the class its command would have.
const POOL_CONFIRMS: [(&str, &str); 32] = [
    ("Admin::sign_zether_auditor_list_consent", "sign"),
    ("Admin::zether_anon_exclude", "op"),
    ("Admin::zether_anon_set_asp_root", "op"),
    ("Confidential::zether_anon_dedications_confirm", "sign"),
    ("Confidential::zether_anon_custody_attest", "sign"),
    // with `approve` it seals what it approved
    ("Confidential::zether_anon_custody_check", "sign"),
    ("Confidential::zether_anon_deposit_hidden", "op"),
    ("Confidential::zether_anon_deposit_propose", "sign"),
    ("Confidential::zether_anon_deposit_public", "op"),
    ("Confidential::zether_anon_publish_kem", "op"),
    ("Confidential::zether_anon_publish_request", "op"),
    ("Confidential::zether_anon_ragequit", "op"),
    ("Confidential::zether_anon_ragequit_prove", "sign"),
    ("Confidential::zether_anon_ragequit_sign", "op"),
    ("Confidential::zether_anon_receive_next", "op"),
    ("Confidential::zether_anon_receive_resume", "sign"),
    ("Confidential::zether_anon_receive_submit", "sign"),
    ("Confidential::zether_anon_request", "op"),
    ("Confidential::zether_anon_resend_opening", "sign"),
    ("Confidential::zether_anon_tax_pay", "op"),
    ("Confidential::zether_anon_view_dedications_confirm", "sign"),
    ("Confidential::zether_anon_view_key_check_confirm", "sign"),
    ("Confidential::zether_anon_view_key_export", "sign"),
    ("Confidential::zether_anon_view_key_import", "sign"),
    ("Confidential::zether_anon_view_request", "sign"),
    ("Confidential::zether_anon_withdraw", "op"),
    ("Confidential::zether_anon_withdraw_hidden", "op"),
    ("Confidential::zether_anon_withdraw_next", "op"),
    ("Op::resend_linked", "sign"),
    ("Op::revise", "op"),
    ("Op::submit_bls_multi_linked", "sign"),
    ("Op::submit_linked", "sign"),
];

/// The others: none proves, signs, seals or sends, so its command asks nothing.
const POOL_READS: [&str; 31] = [
    "Confidential::zether_anon_audit_scan",
    "Confidential::zether_anon_import_opening",
    "Confidential::zether_anon_load_reference",
    "Confidential::zether_anon_notes",
    "Confidential::zether_anon_payee_terms",
    "Confidential::zether_anon_published_request",
    "Confidential::zether_anon_ready",
    "Confidential::zether_anon_reference",
    "Confidential::zether_anon_receive_owed",
    "Confidential::zether_anon_receive_quote",
    "Confidential::zether_anon_relayers",
    "Confidential::zether_anon_replay",
    "Confidential::zether_anon_scan",
    "Confidential::zether_anon_tax_review",
    "Confidential::zether_anon_versions",
    "Confidential::zether_anon_view_import_opening",
    "Confidential::zether_anon_view_key_import_notice",
    "Confidential::zether_anon_view_key_terms",
    "Confidential::zether_anon_view_notes",
    "Confidential::zether_anon_view_scan",
    "Confidential::zether_anon_withdraw_hidden_second_auditor_review",
    "Confidential::zether_anon_withdraw_relayers",
    "Confidential::zether_anon_withdraw_state",
    "Confidential::zether_payment_auditors",
    "AnonReceive::call",
    "AnonReceive::group",
    "AnonReceive::review",
    "AnonReceive::steps",
    "AnonReceive::terms",
    "ZetherAnonViewKey::scope",
    "ZetherAnonViewKey::shown",
];

/// The PQZ pool's own calls that need a confirm (§28.11 row 2; PQP-0122; the L6 plan's controller call 2), by the rule of
/// [`POOL_CONFIRMS`]: a call that can prove, sign, seal or send, one that shows a row and acts on the answer, and one whose answer
/// may be an operation to send (step 2's, the next attempt's, the steps owed). A call of both pools is on that list, once.
const PQZ_POOL_CONFIRMS: &[(&str, &str)] = &[
    ("Admin::pqz_anon_exclude", "op"),
    ("Admin::pqz_anon_post_asp_root", "op"),
    ("Confidential::pqz_anon_custody_attest", "sign"),
    ("Confidential::pqz_anon_custody_check", "sign"),
    ("Confidential::pqz_anon_dedications_confirm", "sign"),
    ("Confidential::pqz_anon_deposit_complete", "op"),
    ("Confidential::pqz_anon_deposit_hidden", "op"),
    ("Confidential::pqz_anon_deposit_hidden_propose", "sign"),
    ("Confidential::pqz_anon_deposit_public", "op"),
    ("Confidential::pqz_anon_deposit_public_propose", "sign"),
    ("Confidential::pqz_anon_link_proof", "sign"),
    ("Confidential::pqz_anon_payout_attach", "sign"),
    ("Confidential::pqz_anon_payout_auth", "sign"),
    ("Confidential::pqz_anon_publish_kem", "op"),
    ("Confidential::pqz_anon_publish_request", "op"),
    ("Confidential::pqz_anon_ragequit", "op"),
    ("Confidential::pqz_anon_ragequit_prove", "sign"),
    ("Confidential::pqz_anon_ragequit_sign", "op"),
    ("Confidential::pqz_anon_receive_next", "op"),
    ("Confidential::pqz_anon_receive_resume", "sign"),
    ("Confidential::pqz_anon_receive_submit", "sign"),
    ("Confidential::pqz_anon_request", "op"),
    ("Confidential::pqz_anon_request_auth", "sign"),
    ("Confidential::pqz_anon_resend_opening", "sign"),
    ("Confidential::pqz_anon_tax_continue", "op"),
    ("Confidential::pqz_anon_tax_pay", "op"),
    ("Confidential::pqz_anon_view_dedications_confirm", "sign"),
    ("Confidential::pqz_anon_view_key_check_confirm", "sign"),
    ("Confidential::pqz_anon_view_key_export", "sign"),
    ("Confidential::pqz_anon_view_key_import", "sign"),
    ("Confidential::pqz_anon_view_request", "sign"),
    ("Confidential::pqz_anon_withdraw", "op"),
    ("Confidential::pqz_anon_withdraw_next", "op"),
    ("Confidential::pqz_anon_withdraw_owed", "op"),
    ("PqzAnonLinkReview::prove", "sign"),
];

/// The PQZ pool's others: none proves, signs, seals or sends.
const PQZ_POOL_READS: &[&str] = &[
    "Confidential::pqz_anon_audit_export",
    "Confidential::pqz_anon_audit_import",
    "Confidential::pqz_anon_audit_scan",
    "Confidential::pqz_anon_availability",
    "Confidential::pqz_anon_import_opening",
    "Confidential::pqz_anon_notes",
    "Confidential::pqz_anon_payee_terms",
    "Confidential::pqz_anon_payout_handoff",
    "Confidential::pqz_anon_payout_review",
    "Confidential::pqz_anon_published_request",
    "Confidential::pqz_anon_receive_owed",
    "Confidential::pqz_anon_receive_quote",
    "Confidential::pqz_anon_replay",
    "Confidential::pqz_anon_request_review",
    "Confidential::pqz_anon_scan",
    // the review asks the account of an own sender alone; the word of a reread is its flag
    "Confidential::pqz_anon_tax_confirm",
    "Confidential::pqz_anon_tax_reread",
    "Confidential::pqz_anon_tax_review",
    "Confidential::pqz_anon_versions",
    "Confidential::pqz_anon_view_import_opening",
    "Confidential::pqz_anon_view_key_import_notice",
    "Confidential::pqz_anon_view_key_terms",
    "Confidential::pqz_anon_view_notes",
    "Confidential::pqz_anon_view_scan",
    "Confidential::pqz_anon_withdraw_relayers",
    "Confidential::pqz_anon_withdraw_state",
    "Confidential::pqz_pool_withdraw_second_auditor_review",
    "PqzAnonLinkReview::fields",
    "PqzAnonTaxReview::fields",
    "PqzAnonTaxReview::one_deposit",
    "PqzAnonViewKey::scope",
    "PqzAnonViewKey::shown",
];

/// The confirm of the command of `sdk`: the lists' for a pool call, else by the call's name ([`confirm_class`]).
fn expected_class(sdk: &str) -> Option<&'static str> {
    for (call, class) in PQZ_POOL_CONFIRMS {
        if *call == sdk {
            return Some(class);
        }
    }
    if PQZ_POOL_READS.contains(&sdk) {
        return None;
    }
    if let Some((_, class)) = POOL_CONFIRMS.iter().find(|(c, _)| *c == sdk) {
        return Some(class);
    }
    if POOL_READS.contains(&sdk) {
        return None;
    }
    confirm_class(sdk)
}

/// `scaas commands` names each command's confirm, and it is the one its SDK call asks for (both ways): a signing command
/// listed without its confirm, or a reading one listed with one, fails here. Every pool call is on one side of the two lists.
#[test]
fn every_command_declares_its_confirm_class() {
    let confirms = POOL_CONFIRMS.iter().chain(PQZ_POOL_CONFIRMS);
    let confirms: BTreeSet<&str> = confirms.map(|(c, _)| *c).collect();
    let reads = POOL_READS.iter().chain(PQZ_POOL_READS);
    let reads: BTreeSet<&str> = reads.copied().collect();
    let sides = |c: &str| usize::from(confirms.contains(c)) + usize::from(reads.contains(c));
    let pqz = pqz_pool_calls();
    assert!(
        pqz.is_disjoint(&pool_calls()),
        "one pool's own call is the other's"
    );
    for call in pool_calls().iter().chain(&pqz) {
        assert_eq!(sides(call), 1, "{call}: a pool call is on one side");
    }
    // none that has the pool's name leaves the set unseen, and no other PQZ call is in it
    let sdk = sdk_calls();
    let left = |c: &&String| c.contains("::pqz_anon_") && !pqz.contains(*c);
    assert_eq!(sdk.iter().find(left), None, "not a pool call by its file");
    let other = "Confidential::pqz_tax_fit";
    assert!(sdk.contains(other) && !pqz.contains(other), "control");
    let sdk = sdk_calls();
    for call in confirms.iter().chain(&reads) {
        assert_eq!(sides(call), 1, "{call}: on both sides");
        assert!(sdk.contains(*call), "{call}: no SDK call");
    }
    let c = commands();
    let (mut sign, mut op) = (0, 0);
    for x in c["commands"].as_array().unwrap() {
        let want = expected_class(x["sdk"].as_str().unwrap());
        assert_eq!(
            x["confirm"].as_str(),
            want,
            "{}: confirm {} (its SDK call {})",
            x["command"],
            x["confirm"],
            x["sdk"]
        );
        match want {
            Some("sign") => sign += 1,
            Some("op") => op += 1,
            _ => {}
        }
    }
    assert!(
        sign >= 30 && op >= 120,
        "{sign} signing, {op} operation commands"
    );
}

/// A command of no confirm class whose body asks says when in `scaas commands`, and no other says so: read from the table's own
/// text, so a new one cannot be left out. A seed's words have a typed answer of their own, which `--yes` never gives.
#[test]
fn a_command_that_asks_in_one_case_says_when() {
    let table = include_str!("../src/calls.rs");
    let table = &table[table.rfind("\ncalls! {").expect("the table")..];
    let asks = [
        "cx.ask(",
        "cx.confirm",
        "cx.exposure(",
        "cx.exposed(",
        "cx.own_",
        "cx.pqz_",
    ];
    let c = commands();
    let mut said = vec![];
    for x in c["commands"].as_array().unwrap() {
        let name = x["command"].as_str().unwrap();
        let (_, row) = table.split_once(&format!("\n    \"{name}\" \"")).unwrap();
        let body = row.split_once("=>").unwrap().1;
        // to the next row
        let end = body.find("\n    \"").unwrap_or(body.len());
        let does = asks.iter().any(|a| body[..end].contains(a));
        let when = x["asks"].as_str();
        assert_eq!(when.is_some(), does && x["confirm"].is_null(), "{name}");
        if let Some(when) = when {
            assert!(when.starts_with("asks when "), "{name}: {when}");
            said.push(name);
        }
    }
    assert!(said.contains(&"confidential pqz-anon-tax-review"));
    assert_eq!(said.len(), 9, "{said:?}");
}

/// A value of `T` with every field at its zero (false, 0, "", empty, absent, an enum's first variant): a signing command
/// confirms before the SDK reads its request, so any value of the type reaches the confirm.
fn zero<T: serde::de::DeserializeOwned + serde::Serialize>() -> Value {
    let mut v = serde_json::to_value(T::deserialize(Zero).unwrap()).unwrap();
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.retain(|_, x| !x.is_null());
                m.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut v);
    v
}

/// [`zero`] with every empty string a zero word (an address field 20 zero bytes, `info_json` `{}`): a request the SDK's
/// prepare accepts, so a signing command that prepares its review before the confirm (T26 A-5) reaches the confirm.
fn zero_words<T: serde::de::DeserializeOwned + serde::Serialize>() -> Value {
    fn fill(k: &str, v: &mut Value) {
        match v {
            Value::String(s) if s.is_empty() => {
                *s = match k {
                    "info_json" => "{}".into(),
                    "home_chat_contract" | "pqchat" => format!("0x{}", "00".repeat(20)),
                    "device" => format!("0x{}", "00".repeat(16)),
                    _ => format!("0x{}", "00".repeat(32)),
                }
            }
            Value::Object(m) => m.iter_mut().for_each(|(k, x)| fill(k, x)),
            Value::Array(a) => a.iter_mut().for_each(|x| fill(k, x)),
            _ => {}
        }
    }
    let mut v = zero::<T>();
    fill("", &mut v);
    v
}

struct Zero;
struct ZSeq(usize);
struct ZFields(std::slice::Iter<'static, &'static str>);
struct ZEnum(&'static str);
type ZErr = serde::de::value::Error;

impl<'de> serde::Deserializer<'de> for Zero {
    type Error = ZErr;
    fn deserialize_any<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_u64(0)
    }
    fn deserialize_bool<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_bool(false)
    }
    fn deserialize_f32<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_f64(0.0)
    }
    fn deserialize_f64<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_f64(0.0)
    }
    fn deserialize_char<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_char('0')
    }
    fn deserialize_str<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_str("")
    }
    fn deserialize_string<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_str("")
    }
    fn deserialize_bytes<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_bytes(&[])
    }
    fn deserialize_byte_buf<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_bytes(&[])
    }
    fn deserialize_option<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_none()
    }
    fn deserialize_unit<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_unit()
    }
    fn deserialize_unit_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_unit()
    }
    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_seq<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_seq(ZSeq(0))
    }
    fn deserialize_tuple<V: serde::de::Visitor<'de>>(
        self,
        n: usize,
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_seq(ZSeq(n))
    }
    fn deserialize_tuple_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        n: usize,
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_seq(ZSeq(n))
    }
    fn deserialize_map<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, ZErr> {
        v.visit_map(ZFields([].iter()))
    }
    fn deserialize_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_map(ZFields(fields.iter()))
    }
    fn deserialize_enum<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_enum(ZEnum(variants[0]))
    }
    serde::forward_to_deserialize_any! { i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 identifier ignored_any }
}

impl<'de> serde::de::SeqAccess<'de> for ZSeq {
    type Error = ZErr;
    fn next_element_seed<S: serde::de::DeserializeSeed<'de>>(
        &mut self,
        s: S,
    ) -> Result<Option<S::Value>, ZErr> {
        if self.0 == 0 {
            return Ok(None);
        }
        self.0 -= 1;
        s.deserialize(Zero).map(Some)
    }
}

impl<'de> serde::de::MapAccess<'de> for ZFields {
    type Error = ZErr;
    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
        &mut self,
        k: K,
    ) -> Result<Option<K::Value>, ZErr> {
        use serde::de::IntoDeserializer;
        self.0
            .next()
            .map(|f| k.deserialize((*f).into_deserializer()))
            .transpose()
    }
    fn next_value_seed<S: serde::de::DeserializeSeed<'de>>(
        &mut self,
        s: S,
    ) -> Result<S::Value, ZErr> {
        s.deserialize(Zero)
    }
}

impl<'de> serde::de::EnumAccess<'de> for ZEnum {
    type Error = ZErr;
    type Variant = Zero;
    fn variant_seed<S: serde::de::DeserializeSeed<'de>>(
        self,
        s: S,
    ) -> Result<(S::Value, Zero), ZErr> {
        use serde::de::IntoDeserializer;
        Ok((s.deserialize(self.0.into_deserializer())?, Zero))
    }
}

impl<'de> serde::de::VariantAccess<'de> for Zero {
    type Error = ZErr;
    fn unit_variant(self) -> Result<(), ZErr> {
        Ok(())
    }
    fn newtype_variant_seed<S: serde::de::DeserializeSeed<'de>>(
        self,
        s: S,
    ) -> Result<S::Value, ZErr> {
        s.deserialize(Zero)
    }
    fn tuple_variant<V: serde::de::Visitor<'de>>(self, n: usize, v: V) -> Result<V::Value, ZErr> {
        v.visit_seq(ZSeq(n))
    }
    fn struct_variant<V: serde::de::Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ZErr> {
        v.visit_map(ZFields(fields.iter()))
    }
}

/// An object's fields as `--name value` flags (text as is, anything else as JSON).
#[cfg(feature = "dev-chain-profiles")]
fn as_flags(v: &Value) -> Vec<String> {
    let mut out = vec![];
    // a field without a value is a flag not given
    for (k, x) in v.as_object().unwrap().iter().filter(|(_, x)| !x.is_null()) {
        out.push(format!("--{}", k.replace('_', "-")));
        out.push(match x {
            Value::String(s) => s.clone(),
            o => o.to_string(),
        });
    }
    out
}

/// `scaas <args> session` without a controlling terminal (`setsid`): a confirm asked in a session reads the terminal only,
/// so here it refuses by name; [`PPASS`] on descriptor 3, the passphrase on descriptor 4 from `pass_file`.
#[cfg(feature = "dev-chain-profiles")]
fn run_session(args: &[String], lines: &[Value], pass_file: &str) -> Output {
    let ppass = format!("{pass_file}.profile");
    std::fs::write(&ppass, format!("{PPASS}\n")).unwrap();
    let mut c = Command::new("setsid");
    c.arg("-w")
        .arg("sh")
        .arg("-c")
        .arg("exec \"$0\" \"$@\" 3<\"$SCAAS_TEST_PPASS_FILE\" 4<\"$SCAAS_TEST_PASS_FILE\"")
        .arg(BIN)
        .args(args)
        .arg("session")
        .env("SCAAS_TEST_PASS_FILE", pass_file)
        .env("SCAAS_TEST_PPASS_FILE", &ppass)
        .env("XDG_CONFIG_HOME", format!("{pass_file}.config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut p = c.spawn().unwrap();
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    p.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    p.wait_with_output().unwrap()
}

/// Every signing command of `scaas commands` (its SDK call signs or submits, [`expected_class`]) shows what it signs and asks
/// before anything is signed or sent: one run each, answered `n` (a session's confirm, with no terminal, refuses by name),
/// against the fake chain and gateway, which receive nothing. A command without its run here fails the test; so does one
/// that signs or sends without asking. Then each operation object (a prepared operation, registry writes, an order, a native
/// send) prepared by one command stops at its confirm the same way.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn every_signing_command_asks_first() {
    /// Their confirm needs a pool's receiver, or a handle an earlier confirm made: run in `view_key_tests` (`an_export_…`,
    /// `every_view_confirm_shows_and_refuses`).
    const ELSEWHERE: [&str; 26] = [
        // asks only where it approves (`read_tests`)
        "confidential zether-anon-custody-check",
        // a pool, a note or an `msig` first (`exit_tests`)
        "confidential zether-anon-custody-attest",
        "confidential zether-anon-ragequit-prove",
        "confidential zether-anon-resend-opening",
        // a withdraw's own (`withdraw_tests`)
        "op submit-linked",
        "op resend-linked",
        // a group's key (`deposit_tests`)
        "confidential zether-anon-deposit-propose",
        "confidential zether-anon-view-key-export",
        "confidential zether-anon-view-key-check-confirm",
        "confidential zether-anon-view-request",
        "confidential zether-anon-view-dedications-confirm",
        // the PQZ pool's, with a key exported first (`pqz_view_key_tests`)
        "confidential pqz-anon-view-key-export",
        "confidential pqz-anon-view-key-check-confirm",
        "confidential pqz-anon-view-request",
        "confidential pqz-anon-view-dedications-confirm",
        // a note, or a payment scanned, first (`pqz_exit_tests`)
        "confidential pqz-anon-ragequit-prove",
        "confidential pqz-anon-resend-opening",
        // a link landed first (`pqz_withdraw_tests`)
        "confidential pqz-anon-link-proof",
        // an `msig` first; the check asks only where it approves (`pqz_group_tests`)
        "confidential pqz-anon-deposit-public-propose",
        "confidential pqz-anon-deposit-hidden-propose",
        "confidential pqz-anon-custody-attest",
        "confidential pqz-anon-custody-check",
        // an operation of an `OFFCHAIN` token handed over first, and a registry's scoped views (`pqz_offchain_tests`)
        "confidential pqz-anon-request-auth",
        "confidential pqz-anon-payout-auth",
        "confidential pqz-anon-payout-attach",
        "account sign-pqz-scoped-key",
    ];
    use fake_chain::{fake, keccak_hex, serve, CHAIN_ID};
    use serde_json::json;
    const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
    const REGISTRY: &str = "0x5ca000000000000000000000000000000000000e";
    const DEX: &str = "0x5ca00000000000000000000000000000000000b4";
    const RECEIVE: &str = "0x5ca00000000000000000000000000000000000b3";
    const FACTORY: &str = "0x5ca000000000000000000000000000000000f0f0";
    const APP_CONTRACT: &str = "0x00000000000000000000000000000000000000aa";
    const APP_ID: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    const ED25519: u16 = 0x0102;
    const MLDSA44: u16 = 0x0130;
    let sel = |sig: &str| keccak_hex(sig.as_bytes())[..10].to_string();
    let word = |hex: &str| format!("{:0>64}", hex.trim_start_matches("0x"));
    let w = |n: u64| format!("{n:064x}");
    let root = |p: &str| format!("{}/../../{p}", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(root("smartcontracts/vectors/typed/typed_ops.json")).unwrap(),
    )
    .unwrap();
    let d = &v["ops"]["UACancelNonce"]["domains"]["token"]["domain"];
    // free word (chain-uid-derived T6): the fake's block 0 is its default genesis, the chain profile and the domain name the word it
    // derives (NET-ALL-0022); the vectors give the token's address only
    let (salt, token) = (
        fake_chain::uid(),
        d["verifyingContract"].as_str().unwrap().to_string(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // the seed's ml-dsa-44 UA, registered on the fake registry with no KEM key; its ed25519 one, from scaas-ua directly
    let kem_ua: String = scaas_ua::wallet::Wallet::from_mnemonic(WORDS, "")
        .unwrap()
        .ua_key(MLDSA44, 0, 0)
        .unwrap()
        .ua()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ua: String = scaas_ua::wallet::Wallet::from_mnemonic(WORDS, "")
        .unwrap()
        .ua_key(ED25519, 0, 0)
        .unwrap()
        .ua()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ua = format!("0x{ua}");
    let dir = data_dir("confirm");
    let dd = dir.join("root").to_str().unwrap().to_string();
    std::fs::create_dir_all(&dir).unwrap();
    protect(&dd);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let chain = fake();
        {
            let mut c = chain.lock().unwrap();
            c.domains.insert(token.clone(), ("SCaaS MetaToken".into(), salt.clone()));
            c.gw_info["chains"][0]["chain_uid"] = json!(salt);
            c.timestamp = now;
            // the DEX order's contracts (tests/dex.rs's fake): each kind's token, the DEX and its factory
            for (k, name) in [("token", "SCaaS MetaToken"), ("zether", "SCaaS ZetherToken"), ("pqz", "SCaaS PqzToken")] {
                let at = v["ops"]["CancelUAOrder"]["domains"][k]["domain"]["verifyingContract"].as_str().unwrap();
                c.domains.insert(at.into(), (name.into(), salt.clone()));
                c.answers.push((FACTORY.into(), format!("{}{}", sel("versionOf(address)"), word(at)), format!("0x{}{}", word("1"), word("1"))));
                c.answers.push((at.into(), sel("minNonce(bytes32,uint256)"), format!("0x{}", word("5"))));
            }
            c.domains.insert(DEX.into(), ("SCaaS Dex".into(), salt.clone()));
            c.answers.push((DEX.into(), sel("factory()"), format!("0x{}", word(FACTORY))));
            c.answers.push((DEX.into(), sel("minNonce(address,uint256)"), format!("0x{}", word("9"))));
            // the app contract: catalogued by the factory as class 7 (tests/app_core.rs's prepare_app_call)
            let app = word(APP_CONTRACT);
            c.answers.push((FACTORY.into(), format!("{}{app}", sel("infoOf(address)")), format!("0x{app}{}{}{}{}{}{}", w(9), w(7), w(1), w(1), w(1), w(1))));
            c.answers.push((FACTORY.into(), sel("versionOf(address)"), format!("0x{}{}", word("0"), word("0"))));
            // the registry: the seed's ed25519 UA not registered (tests/account_ops.rs's fake registry)
            let u = &ua[2..];
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("isRegistered(bytes32)")), format!("0x{}", w(0))));
            c.answers.push((REGISTRY.into(), format!("{}{kem_ua}", sel("isRegistered(bytes32)")), format!("0x{}", w(1))));
            c.answers.push((REGISTRY.into(), format!("{}{kem_ua}", sel("kemKeyAt(bytes32,uint64)")), format!("0x{}{}{}{}{}", w(0x40), w(0xc0), w(0), w(0x60), w(0).repeat(3))));
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("registrationOf(bytes32)")),
                format!("0x{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}", w(1), w(0xa0), w(0xc0), w(0x220), w(0x240), w(0), w(0xa0), w(0), w(0xc0), w(0),
                    w(0x140), w(0), w(0), w(0x60), w(0), w(0), w(0), w(0), w(0))));
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("expandedKeyOf(bytes32)")), format!("0x{}{}{}", w(0xc1), w(0xc2), w(0xc3))));
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("pqzKeyAt(bytes32,uint64)")), format!("0x{}{}{}", w(0), w(0), w(0))));
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("pqzPopOf(bytes32,uint64)")), format!("0x{}{}", w(0x20), w(0))));
            c.answers.push((REGISTRY.into(), format!("{}{u}", sel("kemKeyAt(bytes32,uint64)")), format!("0x{}{}{}{}{}", w(0x40), w(0xc0), w(0), w(0x60), w(0).repeat(3))));
        }
        let rpc = serve(chain.clone()).await;
        let gw = serve(chain.clone()).await;
        let chain_profile = json!({"chain_profiles": [{"key": "local", "family": "Evm", "chain_id": CHAIN_ID, "chain_uid": salt,
            "rpc": [{"url": rpc}], "gateways": [{"url": gw}], "finality": "Finalized", "tx_gas_cap": 16777216,
            "registry": REGISTRY, "factory": FACTORY, "router": null, "max_valid_secs": null,
            "tokens": [{"address": token, "symbol": "VND", "decimals": 0}], "gas_opt_in": ["reference"],
            "dexes": [{"address": DEX, "liquidity": true, "position_readers": []}]}]});
        let pf = dir.join("chain_profiles.json");
        std::fs::write(&pf, chain_profile.to_string()).unwrap();
        let app = dir.join("app.json");
        std::fs::write(&app, json!({"app_id": APP_ID, "name": "My App", "class": 7, "labels": ["scaas/call/v1/"]}).to_string()).unwrap();
        // T26 A-5: the PqChat and PqVault commands prepare in their own scope (A-9, CLI-PQV-0012) before the confirm
        let pqchat_app = dir.join("pqchat-app.json");
        std::fs::write(&pqchat_app, json!({"app_id": null, "name": "PqChat", "class": 3, "labels": ["scaas/pqchat/v1/"]}).to_string()).unwrap();
        let pqv: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/../../smartcontracts/vectors/pqvault/records.json",
            env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap();
        let pqvault_app = dir.join("pqvault-app.json");
        std::fs::write(&pqvault_app, json!({"app_id": pqv["purpose"]["appId"], "name": "PqVault", "class": null,
            "labels": ["scaas/pqvault/v1/"]}).to_string()).unwrap();
        let (pqchat_app, pqvault_app) = (pqchat_app.to_str().unwrap().to_string(), pqvault_app.to_str().unwrap().to_string());
        // a real PqVault record (the vectors' first portable one) in `DS_V`, its types from the vectors' type strings
        let pqv_typed = {
            let r = &pqv["vaults"].as_array().unwrap().iter().find(|v| v["mode"] == 0).unwrap()["records"][0];
            let st = r["struct"].as_str().unwrap();
            let mut types = Map::new();
            for enc in [pqv["typehashes"][st]["type"].as_str().unwrap(), pqv["domains"]["V"]["type"].as_str().unwrap()] {
                let mut rest = enc;
                while let Some(open) = rest.find('(') {
                    let close = open + rest[open..].find(')').unwrap();
                    let fields: Vec<Value> = rest[open + 1..close].split(',').filter(|f| !f.is_empty())
                        .map(|f| { let (t, n) = f.split_once(' ').unwrap(); json!({"name": n, "type": t}) }).collect();
                    types.insert(rest[..open].to_string(), Value::Array(fields));
                    rest = &rest[close + 1..];
                }
            }
            let d = &pqv["domains"]["V"];
            json!({"types": types, "primaryType": st, "domain": {"name": d["name"], "version": d["version"], "salt": d["salt"]},
                "message": r["record"]}).to_string()
        };
        let pass_file = dir.join("pass");
        std::fs::write(&pass_file, format!("{PASS}\n")).unwrap();
        let base = vec!["--json".to_string(), "--data-dir".into(), dd.clone(), "--chain-profiles".into(),
            pf.to_str().unwrap().to_string(), "--app".into(), app.to_str().unwrap().to_string(),
            "--profile-passphrase-fd".into(), "3".into()];
        // one descriptor per secret: 3 the profile's, 4 and 5 a seed's vault passphrase, 6 the imported key
        let private = v["key"]["private"].as_str().unwrap().to_string();
        let fds = [PPASS.to_string(), PASS.into(), PASS.into(), private];
        let one = {
            let base = base.clone();
            move |mut extra: Vec<String>, stdin: String| {
                let mut a = base.clone();
                // a command's own `--chain-profiles`, then its own `--app`, first replace the base's
                if extra.first().map(String::as_str) == Some("--chain-profiles") {
                    a[4] = extra[1].clone();
                    extra.drain(..2);
                }
                if extra.first().map(String::as_str) == Some("--app") {
                    a[6] = extra[1].clone();
                    extra.drain(..2);
                }
                a.extend(extra);
                let fds = fds.clone();
                tokio::task::spawn_blocking(move || {
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    let fds: Vec<&str> = fds.iter().map(String::as_str).collect();
                    run_fds(&a, &stdin, &[], &fds)
                })
            }
        };
        let s = |x: &[&str]| x.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let o = one(s(&["vault", "import-words", "--label", "m", "--words-fd", "0", "--vault-passphrase-fd", "4"]), format!("{WORDS}\n")).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let seed = lines(&o)[0]["id"].as_str().unwrap().to_string();
        let o = one(s(&["--unlock", &seed, "--passphrase-fd", "4", "vault", "import-key", "--seed", &seed, "--network", "evm", "--secret-fd", "6", "--vault-passphrase-fd", "5"]), String::new()).await.unwrap();
        assert!(o.status.success(), "{}", err(&o));
        let index = lines(&o)[0]["index"].as_u64().unwrap();
        let signer = json!({"Imported": {"seed": seed, "network": "evm", "index": index}});
        let native = json!({"Native": {"seed": seed, "network": "evm", "index": 0}});
        let ua_key = json!({"Ua": {"seed": seed, "kind": ED25519, "account": 0, "index": 0}});
        let (sg, nk) = (signer.to_string(), native.to_string());
        // S1 / S2 and the card take the signer's UA (`account_ua`): a UA key, not an imported one
        let (ua_id, ua) = (ua.clone(), ua_key.to_string());
        let valid = (now + 3600).to_string();
        // the objects a session's signing command takes, made by the commands that make them
        let prepared = || vec![
            json!(["--as", "p", "wallet", "prepare-cancel-nonce", "--chain", "local", "--contract", token, "--batch", "0", "--lane", "7",
                "--signer", sg, "--envelope.valid-until", valid, "--envelope.mode", "0", "--envelope.fee", "0"]),
            json!(["--as", "q", "op", "quote", "--prepared", "p", "--path", "Gateway"]),
        ];
        let order = json!(["--as", "o", "dex", "prepare-trade-order", "--signer", sg, "--chain", "local", "--sell-token", token, "--dex", DEX,
            "--receive-token", RECEIVE, "--amount", "1000", "--receive-amount", "2000", "--min-fill", "250", "--fee", "3000",
            "--relayer", "0x000000000000000000000000000000000000beef", "--flags", "0", "--batch", "7", "--valid-until", valid]);
        let register = json!(["--as", "w", "account", "prepare-register", "--key", ua_key.to_string(), "--chain", "local",
            "--attrs", "{\"pqz_key\":false,\"kem\":false,\"payment_kem\":{\"zether_pool\":false,\"pqz_pool\":false}}", "--payer", nk]);
        // a registry write a session makes without asking (`prepare-register` shows its review and asks, ZAP-0077): the KEM key's
        // next version, for version 0 is `register`'s
        let set_kem = json!(["--as", "w", "account", "prepare-set-kem-key", "--key",
            json!({"Ua": {"seed": seed, "kind": MLDSA44, "account": 0, "index": 0}}).to_string(), "--chain", "local", "--version", "1", "--payer", nk]);
        let app_key = |n: &str| json!(["--as", n, "app-core", "random-key", "--seed", seed, "--usage", "Derive"]);
        enum Run {
            /// one command, stdin answers `n`
            One(Vec<String>),
            /// a session: the lines before the signing command, then it
            Session(Vec<Value>, Value),
        }
        let zf = |pre: &[&str], z: Value| {
            let mut a = s(pre);
            a.extend(as_flags(&z));
            Run::One(a)
        };
        let rec = |cmd: &str, z: Value| {
            let mut a = s(&["--app", &pqchat_app, "app-core", cmd, "--account", &sg]);
            a.extend(["--r".to_string(), z.to_string()]);
            Run::One(a)
        };
        use scaas_sdk::pqchat_records::*;
        let fixture = |cmd: &str| -> Option<Run> {
            Some(match cmd {
                "vault remove" => Run::One(s(&["vault", "remove", "--seed", &seed, "--unbacked", "true"])),
                "op submit" => Run::Session(prepared(), json!(["op", "submit", "--prepared", "p", "--quote", "q"])),
                "op resend" => Run::Session(prepared(), json!(["op", "resend", "--op", "x", "--quote", "q"])),
                "op resend-imported" => Run::Session(prepared(), json!(["op", "resend-imported", "--op", "x", "--quote", "q", "--contract", token])),
                "profile rebuild-index" => Run::One(s(&["profile", "rebuild-index"])),
                "profile purge-tombstones" => Run::One(s(&["profile", "purge-tombstones"])),
                "op member-sign" => Run::Session(prepared(), json!(["op", "member-sign", "--prepared", "p"])),
                "op hand-off" => Run::Session(prepared(), json!(["op", "hand-off", "--prepared", "p"])),
                "op bls-multi-part" => Run::Session(prepared(), json!(["op", "bls-multi-part", "--prepared", "p", "--member", sg])),
                "op submit-bls-multi" => Run::Session(prepared(), json!(["op", "submit-bls-multi", "--prepared", "p", "--quote", "q", "--parts", "[]", "--surplus", "false"])),
                "op submit-bls-multi-linked" => Run::Session(prepared(), json!(["op", "submit-bls-multi-linked", "--prepared", "p", "--quote", "q", "--parts", "[]", "--surplus", "false"])),
                "op bls-multi-pop-part" => Run::One(s(&["op", "bls-multi-pop-part", "--member", &sg])),
                "op register-bls-multi" => Run::Session(prepared(), json!(["op", "register-bls-multi", "--chain", "local", "--key-data", "0x00", "--parts", "[]", "--quote", "q"])),
                "account submit-registry-write" => {
                    let mut l = prepared();
                    l.push(set_kem.clone());
                    Run::Session(l, json!(["account", "submit-registry-write", "--write", "w.0", "--quote", "q"]))
                }
                "wallet submit-native-send" => zf(&["wallet", "submit-native-send"], zero::<scaas_sdk::wallet::NativeQuote>()),
                "wallet soroban-submit" => zf(&["wallet", "soroban-submit"], json!({"prepared": zero::<scaas_sdk::wallet::SorobanPrepared>(),
                    "quote": zero::<scaas_sdk::wallet::SorobanQuote>()})),
                "wallet soroban-hand-off" => zf(&["wallet", "soroban-hand-off"], zero::<scaas_sdk::wallet::SorobanPrepared>()),
                "wallet soroban-submit-native-send" => zf(&["wallet", "soroban-submit-native-send"], zero::<scaas_sdk::wallet::SorobanNativeQuote>()),
                "wallet create-public-wraps" => zf(&["wallet", "create-public-wraps"], zero::<scaas_sdk::wallet::CreatePublicWraps>()),
                "dex sign-order" => Run::Session(vec![order.clone()], json!(["dex", "sign-order", "--order", "o"])),
                "dex member-sign-order" => Run::Session(vec![order.clone()], json!(["dex", "member-sign-order", "--order", "o"])),
                "dex place" => Run::Session(vec![order.clone()], json!(["dex", "place", "--order", "o"])),
                "dex cancel-all" => zf(&["dex", "cancel-all"], zero::<scaas_sdk::dex::CancelAll>()),
                "dex member-sign-cancel-all" => zf(&["dex", "member-sign-cancel-all"], zero::<scaas_sdk::dex::CancelAll>()),
                "admin sign-rescue-vault" => zf(&["admin", "sign-rescue-vault"], zero::<scaas_sdk::admin::RescueVault>()),
                "admin sign-pqz-auditor-consent" => zf(&["admin", "sign-pqz-auditor-consent"], zero::<scaas_sdk::admin::AuditorConsent>()),
                "admin sign-zether-auditor-consent" => zf(&["admin", "sign-zether-auditor-consent"], zero::<scaas_sdk::admin::AuditorConsent>()),
                "admin sign-zether-auditor-list-consent" => zf(&["admin", "sign-zether-auditor-list-consent"], zero::<scaas_sdk::admin::AuditorListConsent>()),
                "confidential zether-anon-receive-submit" => {
                    let plan = json!(["--as", "r", "confidential", "zether-anon-publish-kem", "--seed", seed, "--key", ua, "--chain", "local",
                        "--token", token, "--version", "1", "--payer", nk]);
                    let quote = json!(["--as", "q", "confidential", "zether-anon-receive-quote", "--plan", "r"]);
                    Run::Session(vec![plan, quote], json!(["confidential", "zether-anon-receive-submit", "--plan", "r", "--quote", "q"]))
                }
                "confidential zether-anon-receive-resume" => {
                    let req = json!({"seed": seed, "key": ua_key, "chain": "local", "token": token, "version": 1});
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "confidential", "zether-anon-receive-resume", "--req", &req.to_string(),
                        "--group", "g"]))
                }
                "confidential zether-anon-dedications-confirm" => zf(&["confidential", "zether-anon-dedications-confirm"],
                    json!({"req": zero::<scaas_sdk::confidential::receive::AnonReceiveRequest>(), "entries": []})),
                "confidential pqz-anon-receive-submit" => {
                    let plan = json!(["--as", "r", "confidential", "pqz-anon-publish-kem", "--seed", seed, "--key", ua, "--chain", "local",
                        "--token", token, "--version", "1", "--payer", nk]);
                    let quote = json!(["--as", "q", "confidential", "pqz-anon-receive-quote", "--plan", "r"]);
                    Run::Session(vec![plan, quote], json!(["confidential", "pqz-anon-receive-submit", "--plan", "r", "--quote", "q"]))
                }
                "confidential pqz-anon-receive-resume" => {
                    let req = json!({"seed": seed, "key": ua_key, "chain": "local", "token": token, "version": 1});
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "confidential", "pqz-anon-receive-resume", "--req", &req.to_string(),
                        "--group", "g"]))
                }
                "confidential pqz-anon-dedications-confirm" => zf(&["confidential", "pqz-anon-dedications-confirm"],
                    json!({"req": zero::<scaas_sdk::confidential::receive::AnonReceiveRequest>(), "entries": []})),
                // asked before the file is opened
                "confidential zether-anon-view-key-import" => zf(&["confidential", "zether-anon-view-key-import"],
                    json!({"scope": {"seed": seed, "ua": ua_id, "chain": "local", "token": token, "tier": "Incoming"}, "file": "none"})),
                "confidential pqz-anon-view-key-import" => zf(&["confidential", "pqz-anon-view-key-import"],
                    json!({"scope": {"seed": seed, "ua": ua_id, "chain": "local", "tier": "Incoming"}, "file": "none"})),
                "confidential zether-tax-invoice" => {
                    let mut a = s(&["confidential", "zether-tax-invoice", "--stdout"]);
                    a.extend(as_flags(&zero::<scaas_sdk::confidential::ZetherTaxInvoiceRequest>()));
                    Run::One(a)
                }
                "confidential zether-second-auditor-disclose" => {
                    let entry = zero::<scaas_sdk::confidential::ZetherSecondAuditorReadRequest>();
                    let mut a = s(&["confidential", "zether-second-auditor-disclose"]);
                    a.extend(s(&["--entry", &entry.to_string(), "--index", "0"]));
                    Run::One(a)
                }
                "confidential pqz-second-auditor-disclose" => {
                    let entry = zero::<scaas_sdk::confidential::PqzSecondAuditorReadRequest>();
                    let mut a = s(&["confidential", "pqz-second-auditor-disclose"]);
                    a.extend(s(&["--entry", &entry.to_string(), "--index", "0"]));
                    Run::One(a)
                }
                "qr sign-request" => zf(&["qr", "sign-request", "--stdout"],
                    json!({"chain": "local", "signer": {"Holder": {"key": {"Ua": {"seed": seed, "kind": 0x0101, "account": 0, "index": 0}}}},
                        "invoice": zero::<scaas_sdk::tax::invoice::TaxInvoice>()})),
                "confidential pqz-tax-invoice" => {
                    let mut a = s(&["confidential", "pqz-tax-invoice", "--stdout"]);
                    a.extend(as_flags(&zero::<scaas_sdk::confidential::PqzTaxInvoiceRequest>()));
                    Run::One(a)
                }
                "app-core prepare-app-record" => {
                    // T26 A-5: the SDK prepares (its review) before the confirm, so the request is a record of the scope
                    let rec = json!({"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                        {"name": "salt", "type": "bytes32"}], "Note": [{"name": "body", "type": "string"}]}, "primaryType": "Note",
                        "domain": {"name": "My App", "version": "1", "salt": APP_ID}, "message": {"body": "hello"}});
                    Run::One(s(&["app-core", "prepare-app-record", "--account", &sg, "--path", "Portable", "--typed-json", &rec.to_string()]))
                }
                "app-core prepare-pqvault-record" => Run::One(s(&["--app", &pqvault_app, "app-core", "prepare-pqvault-record", "--account", &sg,
                    "--path", "Portable", "--typed-json", &pqv_typed])),
                "app-core prepare-pqchat-card" => Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "--app", &pqchat_app, "app-core", "prepare-pqchat-card", "--account", &ua, "--kem-version", "1", "--matrix-id", ""])),
                "app-core prepare-app-call" => {
                    let entry = json!({"type": "function", "name": "ping", "stateMutability": "nonpayable", "outputs": [],
                        "inputs": [{"name": "x", "type": "uint64"}]});
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "app-core", "prepare-app-call", "--chain", "local",
                        "--contract", APP_CONTRACT, "--entry", &entry.to_string(), "--args", "{\"x\":1}", "--payer", &nk,
                        // review D-7: the record's signer, which selects the gas rows of the call
                        "--signer", &ua]))
                }
                "app-core prepare-app-call-measured" => {
                    let entry = json!({"type": "function", "name": "ping", "stateMutability": "nonpayable", "outputs": [],
                        "inputs": [{"name": "x", "type": "uint64"}]});
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "app-core", "prepare-app-call-measured", "--chain", "local",
                        "--contract", APP_CONTRACT, "--entry", &entry.to_string(), "--args", "{\"x\":1}", "--payer", &nk,
                        "--regular", "100000", "--state", "200000"]))
                }
                "app-core pqchat-seal-message" => Run::Session(vec![app_key("k")], json!(["app-core", "pqchat-seal-message", "--account", sg, "--k", "k",
                    "--pos", "k", "--header", zero::<scaas_sdk::pqchat_keys::PqMessageHeader>().to_string(), "--content-json", "{}"])),
                "app-core pqchat-seal-file-message" => Run::Session(vec![app_key("k")], json!(["app-core", "pqchat-seal-file-message", "--account", sg,
                    "--k", "k", "--pos", "k", "--header", zero::<scaas_sdk::pqchat_keys::PqMessageHeader>().to_string(), "--fields-json", "{}",
                    "--file-key", "k"])),
                "app-core pqchat-prepare-session" => Run::Session(vec![app_key("k")], json!(["app-core", "pqchat-prepare-session", "--account", ua, "--k", "k",
                    "--r", zero_words::<scaas_sdk::pqchat_keys::PqSessionNew>().to_string()])),
                "app-core pqchat-prepare-epoch" => Run::Session(vec![app_key("k")], json!(["app-core", "pqchat-prepare-epoch", "--account", ua, "--k", "k",
                    "--r", zero_words::<scaas_sdk::pqchat_keys::PqEpochNew>().to_string()])),
                "app-core prepare-pqchat-session" => rec("prepare-pqchat-session", zero_words::<PqChatSession>()),
                "app-core prepare-pqchat-epoch" => rec("prepare-pqchat-epoch", zero_words::<PqChatEpoch>()),
                "app-core prepare-pqchat-leave" => rec("prepare-pqchat-leave", zero_words::<PqChatLeave>()),
                "app-core prepare-pqchat-remove" => rec("prepare-pqchat-remove", zero_words::<PqChatRemove>()),
                "app-core prepare-pqchat-message" => rec("prepare-pqchat-message", zero_words::<PqChatMessage>()),
                "app-core prepare-pqchat-topic" => rec("prepare-pqchat-topic", zero_words::<PqTopic>()),
                "app-core prepare-pqchat-topic-update" => rec("prepare-pqchat-topic-update", zero_words::<PqTopicUpdate>()),
                "app-core prepare-pqchat-topic-writer" => rec("prepare-pqchat-topic-writer", zero_words::<PqTopicWriter>()),
                "app-core prepare-pqchat-topic-entry" => rec("prepare-pqchat-topic-entry", zero_words::<PqTopicEntry>()),
                "app-core prepare-pqchat-topic-edit" => rec("prepare-pqchat-topic-edit", zero_words::<PqTopicEdit>()),
                "app-core prepare-pqchat-topic-vote" => rec("prepare-pqchat-topic-vote", zero_words::<PqTopicVote>()),
                "app-core prepare-pqchat-tree-session" => {
                    let z = format!("0x{}", "11".repeat(32));
                    let record = json!({"creator": ua_id, "nonce": 1, "homeChain": z, "homeChatContract": APP_CONTRACT,
                        "groupMode": 1, "admins": [ua_id], "members": [{"ua": ua_id, "keyId": 0, "via": format!("0x{}", "00".repeat(32))}],
                        "wrapHashes": [z], "sealedInfo": "0x01", "pathRefreshBound": 20, "confirmTag": z, "treeLeaves": 512});
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "--app", &pqchat_app, "app-core", "prepare-pqchat-tree-session", "--account", &ua,
                        "--record", &record.to_string()]))
                }
                "app-core prepare-pqchat-tree-leave" => {
                    let z = format!("0x{}", "11".repeat(32));
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "--app", &pqchat_app, "app-core", "prepare-pqchat-tree-leave", "--account", &ua, "--session-id", &z,
                        "--tree-id", &z, "--epoch-id", &z, "--nonce", "1"]))
                }
                "app-core prepare-pqchat-tree-remove" => {
                    let z = format!("0x{}", "11".repeat(32));
                    let members = json!([format!("0x{}", "22".repeat(32))]).to_string();
                    Run::One(s(&["--unlock", &seed, "--passphrase-fd", "0", "--app", &pqchat_app, "app-core", "prepare-pqchat-tree-remove", "--account", &ua, "--session-id", &z,
                        "--tree-id", &z, "--epoch-id", &z, "--next-epoch", "1", "--members", &members, "--nonce", "1"]))
                }
                _ => return None,
            })
        };
        let sent = |c: &fake_chain::Fake| {
            let c = c.lock().unwrap();
            (c.sent.len(), c.bodies.len())
        };
        let mut ran = 0;
        let mut failures = vec![];
        for x in commands()["commands"].as_array().unwrap() {
            if expected_class(x["sdk"].as_str().unwrap()) != Some("sign") {
                continue;
            }
            let cmd = x["command"].as_str().unwrap();
            if ELSEWHERE.contains(&cmd) {
                continue;
            }
            let Some(f) = fixture(cmd) else {
                failures.push(format!("{cmd}: no confirm run (add one here)"));
                continue;
            };
            let (shown, refused) = match f {
                Run::One(a) => {
                    let stdin = if a.first().map(String::as_str) == Some("--unlock") { format!("{PASS}\nn\n") } else { "n\n".into() };
                    let o = one(a, stdin).await.unwrap();
                    (out(&o).lines().next().is_some_and(|l| l.starts_with('{')),
                        !o.status.success() && err(&o).contains("NotConfirmed") || { failures.push(format!("{cmd}: {}", err(&o))); false })
                }
                Run::Session(pre, last) => {
                    let mut a = base.clone();
                    // T26 A-5: S1 / S2 prepare in PqChat's scope (A-9) before the confirm
                    if cmd.starts_with("app-core pqchat-prepare-") {
                        a[6] = pqchat_app.clone();
                    }
                    a.extend(s(&["--unlock", &seed, "--passphrase-fd", "4"]));
                    let mut l = pre.clone();
                    l.push(last);
                    let (a, pf) = (a, pass_file.to_str().unwrap().to_string());
                    let o = tokio::task::spawn_blocking(move || run_session(&a, &l, &pf)).await.unwrap();
                    let n = lines(&o).len();
                    (n == pre.len() + 1,
                        err(&o).contains("NoTerminal") && err(&o).contains("no terminal to confirm on") || { failures.push(format!("{cmd}: {} | {}", err(&o), out(&o))); false })
                }
            };
            if refused && !shown {
                failures.push(format!("{cmd}: asked without showing what it signs"));
            }
            assert_eq!(sent(&chain), (0, 0), "{cmd}: something was sent");
            ran += 1;
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(ran >= 30, "{ran} signing commands");
        // each kind of operation object stops at its confirm in one command: registry writes, an order, a native send (the
        // prepared operation: review_and_quote_before_submit)
        let objects = [
            register.as_array().unwrap()[2..].iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>(),
            order.as_array().unwrap()[2..].iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            s(&["wallet", "prepare-native-send", "--key", &nk, "--chain", "local", "--to", APP_CONTRACT, "--value", "1"]),
        ];
        for o in objects {
            let mut a = s(&["--unlock", &seed, "--passphrase-fd", "0"]);
            a.extend(o.clone());
            let r = one(a, format!("{PASS}\nn\n")).await.unwrap();
            assert!(!r.status.success() && err(&r).contains("NotConfirmed"), "{o:?}: {}", err(&r));
            assert!(lines(&r)[0].is_object(), "{o:?}: shown first");
            assert_eq!(sent(&chain), (0, 0), "{o:?}: something was sent");
        }
        // review D-7: `--signer` reaches the SDK: on a chain profile with the call's `app_7` row, the transaction row and the
        // signer kind's verify row, the call is quoted by the rows (its gas limit theirs, above the estimate); without the
        // option, by the estimate, whole
        let mut rows = chain_profile.clone();
        rows["chain_profiles"][0]["gas"] = json!({"base": [
            {"entry": "transaction", "kind": "evm", "fresh": false, "gas": 21000, "per_byte": {"input": "calldata", "gas": 64}},
            {"entry": "ping", "kind": "app_7", "fresh": false, "gas": 900000}],
            "verify": [{"signer": ED25519, "gas": 3000, "sig_bytes": 64, "margin": 0}]});
        let pf2 = dir.join("chain_profiles_rows.json");
        std::fs::write(&pf2, rows.to_string()).unwrap();
        let pf2 = pf2.to_str().unwrap().to_string();
        let entry = json!({"type": "function", "name": "ping", "stateMutability": "nonpayable", "outputs": [],
            "inputs": [{"name": "x", "type": "uint64"}]})
        .to_string();
        let gas_limit = |signer: bool| {
            let mut a = s(&["--chain-profiles", &pf2, "--unlock", &seed, "--passphrase-fd", "0", "app-core", "prepare-app-call",
                "--chain", "local", "--contract", APP_CONTRACT, "--entry", &entry, "--args", "{\"x\":1}", "--payer", &nk]);
            if signer {
                a.extend(s(&["--signer", &ua]));
            }
            let run = one(a, format!("{PASS}\nn\n"));
            async move {
                let r = run.await.unwrap();
                assert!(err(&r).contains("NotConfirmed"), "{}", err(&r));
                let shown = lines(&r)[0].clone();
                shown["quote"]["quote"]["gas_limit"].as_u64().unwrap_or_else(|| panic!("{shown}"))
            }
        };
        let (with, without) = (gas_limit(true).await, gas_limit(false).await);
        assert!(with >= 900_000 && without < 900_000, "D-7: the rows with the signer ({with}), the estimate without ({without})");
        assert_eq!(sent(&chain), (0, 0), "D-7: something was sent");
    });
    std::fs::remove_dir_all(&dir).unwrap();
}

/// T41.evm: the hand-off blob's two commands (its bounds are the SDK's, `tests/handoff.rs`): `from-json` reads a blob's text
/// into its named fields, `to-json` writes them back, the same blob; an unknown field is the SDK's `Argument`. And `op
/// import-signed` of a blob for a chain the CLI does not hold is `ChainUnknown`, nothing read (the import's checks are the
/// SDK's, `tests/handoff.rs`).
#[test]
fn signed_op_blob_commands() {
    let blob = serde_json::json!({"v": 1, "chain_uid": format!("0x{}", "60".repeat(32)), "family": "evm",
        "contract": "0x5ca00000000000000000000000000000000000a1", "entry": "mtxCancelNonce", "struct": "UACancelNonce",
        "kind": "token", "message": {"lane": "7"}, "extra": {}, "signature": "0x01", "signer": format!("0x{}", "00".repeat(32)),
        "signer_kind": 0, "ids": false});
    let o = run(
        &[
            "--json",
            "signed-op-blob",
            "from-json",
            "--text",
            &blob.to_string(),
        ],
        "",
        &[],
    );
    assert!(o.status.success(), "{}", err(&o));
    let read = lines(&o)[0].clone();
    assert_eq!(read, blob, "the named fields");
    let mut a = vec![
        "--json".to_string(),
        "signed-op-blob".into(),
        "to-json".into(),
    ];
    for (k, x) in read.as_object().unwrap() {
        a.push(format!("--{}", k.replace('_', "-")));
        a.push(x.as_str().map_or_else(|| x.to_string(), String::from));
    }
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let o = run(&a, "", &[]);
    assert!(o.status.success(), "{}", err(&o));
    let text = lines(&o)[0]["json"].as_str().unwrap().to_string();
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        blob,
        "the same blob back"
    );
    let mut bad = blob.clone();
    bad["unknown"] = serde_json::json!(1);
    let o = run(
        &[
            "--json",
            "signed-op-blob",
            "from-json",
            "--text",
            &bad.to_string(),
        ],
        "",
        &[],
    );
    assert!(
        !o.status.success() && err(&o).contains("Argument"),
        "{}",
        err(&o)
    );
    let expect = serde_json::json!({"chain": "nowhere", "payee": [], "payer": {"Native": {"seed": "s", "network": "evm", "index": 0}}});
    let dd = data_dir("import-signed");
    let o = run(
        &[
            "--json",
            "--data-dir",
            dd.to_str().unwrap(),
            "op",
            "import-signed",
            "--blob",
            &blob.to_string(),
            "--expect",
            &expect.to_string(),
        ],
        "",
        &[],
    );
    assert!(
        !o.status.success() && err(&o).contains("ChainUnknown"),
        "{}",
        err(&o)
    );
}

/// A user profile with the seed [`WORDS`] on the chain profile "local" of one fake chain (its node and its gateway).
#[cfg(feature = "dev-chain-profiles")]
struct World {
    // the fake chain is served on it
    _rt: tokio::runtime::Runtime,
    chain: fake_chain::Fake,
    dir: std::path::PathBuf,
    base: Vec<String>,
    seed: String,
}

#[cfg(feature = "dev-chain-profiles")]
impl World {
    fn new(tag: &str) -> World {
        World::with(tag, |_| ())
    }

    /// [`Self::new`] on a chain profile changed by `f`.
    fn with(tag: &str, f: impl FnOnce(&mut Value)) -> World {
        use serde_json::json;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let chain = fake_chain::fake();
        {
            let mut c = chain.lock().unwrap();
            c.gw_info["chains"][0]["chain_uid"] = json!(fake_chain::uid());
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            c.timestamp = now.unwrap().as_secs();
        }
        let (rpc, gw) = rt.block_on(async {
            (
                fake_chain::serve(chain.clone()).await,
                fake_chain::serve(chain.clone()).await,
            )
        });
        let dir = data_dir(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("chain_profiles.json");
        let mut chains = json!({"chain_profiles": [{"key": "local", "family": "Evm", "chain_id": fake_chain::CHAIN_ID,
            "chain_uid": fake_chain::uid(), "rpc": [{"url": rpc}], "gateways": [{"url": gw}], "finality": "Finalized",
            "tx_gas_cap": 16777216, "registry": World::REGISTRY, "factory": World::FACTORY, "router": null, "max_valid_secs": null}]});
        f(&mut chains["chain_profiles"][0]);
        std::fs::write(&file, chains.to_string()).unwrap();
        let root = dir.join("root").to_str().unwrap().to_string();
        protect(&root);
        let base = [
            "--json",
            "--data-dir",
            &root,
            "--chain-profiles",
            file.to_str().unwrap(),
            "--profile-passphrase-fd",
            "3",
        ];
        let mut w = World {
            _rt: rt,
            chain,
            dir,
            base: base.map(String::from).to_vec(),
            seed: String::new(),
        };
        let import = "vault import-words --label m --words-fd 0 --vault-passphrase-fd 4";
        let o = w.by(
            &[],
            &import.split(' ').collect::<Vec<_>>(),
            &format!("{WORDS}\n"),
        );
        assert!(o.status.success(), "{}", err(&o));
        w.seed = lines(&o)[0]["id"].as_str().unwrap().into();
        w
    }

    const REGISTRY: &'static str = "0x5ca00000000000000000000000000000000000e0";
    const FACTORY: &'static str = "0x5ca00000000000000000000000000000000000f0";

    /// `scaas <options> <args>` with no terminal, the profile's passphrase on descriptor 3 and the seed's on 4.
    fn by(&self, options: &[&str], args: &[&str], stdin: &str) -> Output {
        let mut a: Vec<&str> = self.base.iter().map(String::as_str).collect();
        a.extend(options);
        a.extend(args);
        run_by("setsid -w ", &a, stdin, &[], &[PPASS, PASS])
    }

    /// [`Self::by`] with the seed open.
    fn run(&self, args: &[&str], stdin: &str) -> Output {
        self.by(
            &["--unlock", &self.seed, "--passphrase-fd", "4"],
            args,
            stdin,
        )
    }

    /// How many requests the chain's node and gateway were sent.
    fn asked(&self) -> usize {
        let c = self.chain.lock().unwrap();
        c.requests.len() + c.gw_paths.len()
    }

    /// A file of `mode` with `text`: its path.
    fn file(&self, name: &str, text: &str, mode: u32) -> String {
        use std::os::unix::fs::PermissionsExt;
        let f = self.dir.join(name);
        std::fs::write(&f, text).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        f.to_str().unwrap().into()
    }
}

#[cfg(feature = "dev-chain-profiles")]
impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The code of a refusal, `Ok` without one.
#[cfg(feature = "dev-chain-profiles")]
fn code(o: &Output) -> String {
    if o.status.success() {
        return "Ok".into();
    }
    let e = err(o);
    // a prompt answered before it is on the same line
    let l = e.lines().last().unwrap();
    let v: Value = serde_json::from_str(&l[l.find('{').unwrap()..]).unwrap();
    v["error"].as_str().unwrap().into()
}

#[cfg(feature = "dev-chain-profiles")]
const TOKEN: &str = "0x5ca00000000000000000000000000000000000c1";

/// docs/clients/pqchat-core.md, message-cost, from the command line: `quote-app-class-calls` answers each call in its own place, a
/// quote or the code it was refused with; `app-class-call-measured` says which of them has a figure and asks nothing;
/// `pqchat-envelope-len` gives the length to ask for. Control: on a chain whose `l1_fee` is `Linea` the same call is `GasUnquoted`.
#[test]
#[cfg(feature = "dev-chain-profiles")]
fn class_calls_are_quoted_each_in_its_place() {
    use serde_json::json;
    let entry = json!({"type": "function", "name": "storeMessage", "stateMutability": "nonpayable", "outputs": [],
        "inputs": [{"name": "env", "type": "bytes"}]})
    .to_string();
    let env = |n: usize| json!({"env": format!("0x{}", "00".repeat(n))});
    for (l1, want) in [(None, "Ok"), (Some("Linea"), "GasUnquoted")] {
        let w = World::with("class-calls", |p| {
            p["gas_opt_in"] = json!(["reference"]);
            if let Some(l1) = l1 {
                p["l1_fee"] = json!(l1);
            }
        });
        // `storeMessage` is measured up to 24,416 bytes of `env`
        let app =
            json!({"app_id": null, "name": "PqChat", "class": 3, "labels": ["scaas/pqchat/v1/"]});
        let app = w.file("app.json", &app.to_string(), 0o600);
        let core = |args: &[&str]| {
            let o = w.by(
                &["--unlock", &w.seed, "--passphrase-fd", "4", "--app", &app],
                &[&["app-core"], args].concat(),
                "",
            );
            assert!(o.status.success(), "{args:?}: {}", err(&o));
            lines(&o)[0].clone()
        };
        let measured = |n: usize| {
            let args = env(n).to_string();
            let a = ["--chain", "local", "--entry", &entry, "--args", &args];
            core(&[&["app-class-call-measured"], &a[..]].concat())["measured"].clone()
        };
        let quiet = w.asked();
        assert_eq!(measured(64), want == "Ok", "{l1:?}");
        assert_eq!(measured(24_417), false, "{l1:?}: above the measured length");
        assert_eq!(w.asked(), quiet, "{l1:?}: no request");

        let payer = json!({"Native": {"seed": w.seed, "network": "evm", "index": 0}}).to_string();
        let args = json!([env(64), env(24_417), env(65)]).to_string();
        let got = core(&[
            "quote-app-class-calls",
            "--chain",
            "local",
            "--entry",
            &entry,
            "--args",
            &args,
            "--payer",
            &payer,
        ]);
        let said = |x: &Value| x["error"].as_str().unwrap_or("Ok").to_string();
        let codes: Vec<_> = got.as_array().unwrap().iter().map(said).collect();
        assert_eq!(codes, [want, "GasCountUnknown", want], "{l1:?}: {got}");
        if want == "Ok" {
            let gas = |i: usize| got[i]["quote"]["gas"].as_u64().unwrap();
            assert!(gas(2) > gas(0), "each its own figure: {got}");
        }
    }
}

/// The envelope's length grows by what it pads and by 32 bytes a parent; a kind whose single key signs no message has none.
#[test]
fn an_envelope_length_without_an_envelope() {
    let len = |kind: &str, padded: &str, parents: &str| {
        let d = data_dir("envelope-len");
        let flags = ["--kind", kind, "--padded", padded, "--parents", parents];
        let base = ["--json", "--data-dir", d.to_str().unwrap()];
        let args = [&base[..], &["app-core", "pqchat-envelope-len"], &flags].concat();
        let o = run(&args, "", &[]);
        assert!(o.status.success(), "{}", err(&o));
        lines(&o)[0]["len"].clone()
    };
    let ecdsa = len("257", "256", "0").as_u64().unwrap();
    assert!(ecdsa > 256);
    assert_eq!(len("257", "512", "0"), ecdsa + 256);
    assert_eq!(len("257", "256", "2"), ecdsa + 64);
    assert_eq!(len("65535", "256", "0"), Value::Null);
}

/// A receive request of the seed's UA (kind `0x0101`, account 0) for [`TOKEN`].
#[cfg(feature = "dev-chain-profiles")]
fn receive_request(seed: &str, version: u64) -> Value {
    serde_json::json!({"seed": seed, "key": {"Ua": {"seed": seed, "kind": 0x0101, "account": 0, "index": 0}}, "chain": "local",
        "token": TOKEN, "version": version})
}

/// The registry of `w` lists `versions` as the payment KEM versions of the seed's UA, at the storage layout's pinned rows.
#[cfg(feature = "dev-chain-profiles")]
fn list_versions(w: &World, versions: impl Iterator<Item = u64>) {
    use alloy::primitives::U256;
    let hex = |b: &[u8]| -> String {
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!("0x{h}")
    };
    let be = |n: u64| U256::from(n).to_be_bytes::<32>();
    let map = |key: &[u8; 32], base: &[u8; 32]| scaas_ua::keccak256(&[&key[..], base].concat());
    let pins = format!(
        "{}/../../smartcontracts/evm/test/v2/layout/namespaces.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let pins: Value = serde_json::from_str(&std::fs::read_to_string(pins).unwrap()).unwrap();
    let pins = &pins["uaStore"];
    let base = |label: &str| {
        let mut labels = pins["labels"].as_array().unwrap().iter();
        let i = labels.position(|l| l == label).unwrap();
        be(pins["slots"][i].as_u64().unwrap())
    };
    let wallet = scaas_ua::wallet::Wallet::from_mnemonic(WORDS, "").unwrap();
    let ua = wallet.ua_key(0x0101, 0, 0).unwrap().ua().unwrap();
    let of = |label: &str| map(&be(1), &map(&ua, &base(label)));
    let (list, hash) = (of("payKemList[U][1].length"), of("payKemHash[U][1][7]"));
    let first = U256::from_be_bytes(scaas_ua::keccak256(&list));
    let mut c = w.chain.lock().unwrap();
    let mut put = |slot: [u8; 32], word: [u8; 32]| {
        let at = (World::REGISTRY.to_string(), hex(&slot));
        c.storage.insert(at, hex(&word));
    };
    put(map(&ua, &base("records[U].kind")), be(0x0101));
    let mut n = 0;
    for v in versions {
        put((first + U256::from(n)).to_be_bytes(), be(v));
        put(map(&be(v), &hash), be(v));
        n += 1;
    }
    put(list, be(n));
}

/// A wallet restored through the CLI confirms its dedications (ZAP-0087), each entry one `--entries` flag: the most the rule allows
/// pass at their largest size. The confirm says how many there are, and nothing is read before its answer.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn dedications_confirmed_by_repeated_flags() {
    const MOST: u64 = scaas_ua::wallet::POOL_DEDICATIONS_MAX as u64;
    let w = World::new("dedications");
    list_versions(&w, u64::MAX - MOST..=u64::MAX);
    let req = receive_request(&w.seed, 1).to_string();
    let entries: Vec<String> = (0..=MOST)
        .map(|i| {
            serde_json::json!({"chain_uid": fake_chain::uid(), "token": format!("0xffffffff{:032x}", u128::MAX - u128::from(i)),
                "version": u64::MAX - i})
            .to_string()
        })
        .collect();
    let confirm = |n: usize, answer: &str| {
        let mut a = vec![
            "confidential",
            "zether-anon-dedications-confirm",
            "--req",
            &req,
        ];
        for e in &entries[..n] {
            a.extend(["--entries", e]);
        }
        w.run(&a, answer)
    };
    let most = MOST as usize;
    let before = w.asked();
    let o = confirm(most, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert_eq!(w.asked(), before, "something was read before the answer");
    let shown = lines(&o);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["dedications"], MOST, "{}", shown[0]);
    assert!(out(&o).len() < 2_000, "the entries are not listed");
    let o = confirm(most, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let versions = lines(&o)[1]["versions"].as_array().unwrap().clone();
    let own = |v: &&Value| v["used"]["Dedicated"].is_object();
    assert_eq!(versions.iter().filter(own).count(), most);
    assert_eq!(versions.len(), most + 1, "one listed version is shared");
    // one entry above the most is the SDK's refusal; a flag given once is a list of one
    let o = confirm(most + 1, "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    let o = confirm(1, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
}

/// The salt of every taxed record here: in no output, and in no flag.
#[cfg(feature = "dev-chain-profiles")]
const SALT: &str = "0x5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17e5a17";

/// The taxed commands' records that hold a [`SALT`]: `(the command, the record's flag, the record, the command's other flags)`.
#[cfg(feature = "dev-chain-profiles")]
fn salted_records(w: &World) -> Vec<(Vec<&'static str>, &'static str, Value, Vec<String>)> {
    use serde_json::json;
    let word = |b: &str| format!("0x{}", b.repeat(32));
    let reference = json!({"salt": SALT, "pay_no": word("07")});
    let to_buyer = || {
        ["--chain", "local", "--buyer", &word("cd")]
            .map(String::from)
            .to_vec()
    };
    let issued = json!({"signed": null, "invoice": {"chain_uid": fake_chain::uid(), "token": format!("0x{}", "c1".repeat(20)),
        "to": word("ab"), "payer": null, "amount": "100", "tax_rate_ppm": 100_000, "tax_amount": null, "reference": reference,
        "valid_until": null}});
    let payment = json!({"seed": w.seed, "account": 0, "chain": "local", "token": format!("0x{}", "c1".repeat(20)), "batch": "1",
        "payment": "p-1", "pay": {"Invoice": {"invoice": issued, "choice": {"price": null, "pay": {"Class": {"id": 1}},
        "unsigned_confirmed": true}}}, "hidden_fee": null, "relayers": [], "auditor": null, "auditor_of": null,
        "auditor_check": 0, "reference": {"pay_no": null, "seal": "Payee", "without": false}, "valid_until_block": 1000,
        "envelope": {"valid_until": 4_000_000_000u64, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null},
        "read_with": [], "table_bits": null, "bound_bits": null});
    let credit = json!({"pending_seq": 1, "receiver": "Payee", "amount": "100", "from_ua": word("cd"), "entry_ref": word("01"),
        "tax_class": 1, "pay_id": word("02"), "payee": word("ab"), "tax_account": word("03"), "reference": reference,
        "landing": {"terms": {"id": 1, "retired": false, "mode": 1, "rate_min_ppm": 100_000, "floor": 0, "rate_max_ppm": 100_000,
        "cap": 0}, "min_amt": 0, "fee_rate_min_ppm": 0, "fee_floor": 0, "fee": "0"}});
    let meant = json!({"net": "100", "class": 1, "tax_rate_ppm": null, "tax_amount": null, "reference": reference});
    let other = |n: &str, v: &Value| vec![format!("--{n}-file"), w.file(n, &v.to_string(), 0o600)];
    let c = "confidential";
    let pool = json!({"scan": {"seed": w.seed, "ua": word("ab"), "chain": "local", "token": format!("0x{}", "c1".repeat(20))},
        "note": {"Root": {"root": 0}}, "payment": "p-2", "pay": payment["pay"], "valid_blocks": 128});
    let mut tax = pqz_tax_tests::of_invoice(w, 0, "a");
    let pay = tax.as_object_mut().unwrap().remove("pay").unwrap();
    let terms = json!({"pay": pay, "reference": tax["reference"]});
    let scan: Value = serde_json::from_str(&pqz_read_tests::scan_req(w, 0x0131)).unwrap();
    let by = json!({"Relayer": {"relayer": {"relayer": format!("0x{}", "11".repeat(20)), "fee_recipient": word("cd"), "fee": "0"}}});
    let from_pool = json!({"scan": scan, "note": {"Deposit": {"deposit_no": 0}}, "position": 0, "payment": "p-3", "terms": terms,
        "by": by, "valid_blocks": 100, "after_blocks": 100});
    let goes_on = json!({"scan": scan, "nullifier": format!("0x{}", "0e".repeat(64)), "payment": "p-3", "payee": word("ab"),
        "valid_blocks": 100, "terms": terms});
    let received = json!({"chain_uid": fake_chain::uid(), "token": format!("0x{}", "c1".repeat(20)), "entry_ref": word("01"),
        "block": 1, "from": word("cd"), "payee": word("ab"), "tax_account": word("03"), "pay_id": word("02"), "tax_class": 1,
        "landing": credit["landing"], "reference": reference, "shield_scale": "1"});
    let invoice = issued["invoice"].clone();
    let meta = json!({"salt": SALT, "pay_no": null, "save": false, "body": "None"});
    let public = |more: Value| {
        let mut p = json!({"signer": tax["signer"], "chain": "local", "token": tax["token"]});
        p.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        as_flags(&p)
    };
    let of = json!({"to": word("ab"), "value": "5", "envelope": tax["envelope"]});
    let mut taxed = of.clone();
    (taxed["tax_mode"], taxed["tax"]) = (1.into(), "1".into());
    let relayer = format!("0x{}", "11".repeat(20));
    let fee = json!({"payment": {"from": word("ab"), "to": word("cd"), "value": "5", "valid_until": 4_000_000_000u64, "relayer": relayer},
        "payer_auth": {"key_data": "0x", "signature": "0x"}, "fee": "1", "fee_recipient": word("cd"), "valid_until": 4_000_000_000u64});
    let mandate = json!({"wallet": relayer, "payee": word("cd"), "amount": "5", "epoch": "0", "batch": "0",
        "envelope": tax["envelope"]});
    let paid = |call: &'static str, more: Value| {
        (vec!["wallet", call], "meta", meta.clone(), public(more))
    };
    vec![
        paid("prepare-pay", of),
        paid("prepare-pay-with-tax", taxed),
        paid("prepare-payee-fee", fee),
        paid("prepare-pay-under-mandate", mandate),
        (
            vec![c, "prepare-pqz-tax-payment"],
            "pay",
            pay.clone(),
            as_flags(&tax),
        ),
        (vec![c, "pqz-tax-fit"], "pay", pay, as_flags(&tax)),
        (
            vec![c, "pqz-invoice-offer"],
            "invoice",
            issued.clone(),
            to_buyer(),
        ),
        (
            vec![c, "pqz-tax-seller-match"],
            "received",
            received.clone(),
            other("invoice", &invoice),
        ),
        (
            vec![c, "pqz-tax-seller-match"],
            "invoice",
            invoice,
            other("received", &received),
        ),
        (
            vec![c, "zether-tax-review"],
            "payment",
            payment.clone(),
            vec![],
        ),
        (
            vec![c, "prepare-zether-tax-payment"],
            "payment",
            payment,
            ["--confirm", "a word"].map(String::from).to_vec(),
        ),
        (
            vec![c, "zether-tax-match"],
            "credit",
            credit.clone(),
            other("meant", &meant),
        ),
        (
            vec![c, "zether-tax-match"],
            "meant",
            meant,
            other("credit", &credit),
        ),
        (
            vec![c, "zether-tax-invoice-check"],
            "invoice",
            issued.clone(),
            to_buyer(),
        ),
        (
            vec![c, "pqz-tax-invoice-check"],
            "invoice",
            issued.clone(),
            to_buyer(),
        ),
        (
            vec![c, "zether-invoice-offer"],
            "invoice",
            issued,
            to_buyer(),
        ),
        (
            vec![c, "zether-anon-tax-review"],
            "req",
            pool.clone(),
            vec![],
        ),
        (
            vec![c, "zether-anon-tax-pay"],
            "req",
            pool,
            ["--confirm", "a word"].map(String::from).to_vec(),
        ),
        (vec![c, "pqz-anon-tax-review"], "req", from_pool, vec![]),
        (vec![c, "pqz-anon-tax-continue"], "req", goes_on, vec![]),
    ]
}

/// The L6 plan's Part E, "A `salt` is never a flag's value": a taxed record that holds one comes from a file its owner alone
/// can open or from stdin; inline it is refused before anything is read, and no refusal quotes it.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn salt_never_in_a_flag() {
    let w = World::new("salt");
    // its first digits: a refusal's text is cut, so the whole salt is in none
    let digits = &SALT[2..10];
    let quiet = |o: &Output, what: &str| {
        let said = out(o) + &err(o);
        assert!(!said.contains(digits), "{what}: the salt is shown: {said}");
    };
    for (cmd, name, record, other) in salted_records(&w) {
        let what = format!("{} --{name}", cmd.join(" "));
        let (flag, file) = (format!("--{name}"), format!("--{name}-file"));
        let text = record.to_string();
        let run = |pre: &[&str], extra: &[&str], stdin: &str| {
            let mut a: Vec<&str> = cmd.clone();
            a.extend(other.iter().map(String::as_str));
            a.extend(extra);
            let mut o = vec!["--unlock", &w.seed, "--passphrase-fd", "4"];
            o.extend(pre);
            w.by(&o, &a, stdin)
        };
        // the record reached the SDK's call: its answer, or for a payment what the call read of the chain
        let ran = |o: &Output, before: usize| {
            quiet(o, &what);
            match name {
                // never shown: its prepare is refused over the SDK's kept record alone
                "payment" | "pay" if cmd[1].starts_with("prepare") => {
                    assert_eq!(code(o), "TaxReadUnconfirmed", "{what}: {}", err(o))
                }
                // the token names no kind of ours: refused once its domain was read
                "meta" => {
                    assert_eq!(code(o), "Argument", "{what}: {}", err(o));
                    assert!(w.asked() > before, "{what}: nothing read");
                }
                "payment" | "pay" | "invoice"
                    if ![
                        "zether-tax-invoice-check",
                        "pqz-tax-invoice-check",
                        "pqz-tax-seller-match",
                    ]
                    .contains(&cmd[1]) =>
                {
                    assert_eq!(code(o), "TokenUncatalogued", "{what}: {}", err(o));
                    assert!(w.asked() > before, "{what}: nothing read");
                }
                // this chain names no source of the reference string: both stop there
                "req" if cmd[1] == "pqz-anon-tax-review" => {
                    assert_eq!(code(o), "TokenUncatalogued", "{what}: {}", err(o));
                    assert!(w.asked() > before, "{what}: nothing read");
                }
                // no scan here has the spend it asks for
                "req" if cmd[1] == "pqz-anon-tax-continue" => {
                    assert_eq!(code(o), "Ok", "{what}: {}", err(o));
                    assert_eq!(lines(o).pop().unwrap()["owed"], "Waits", "{what}");
                }
                "req" => assert_eq!(code(o), "PoolTranscript", "{what}: {}", err(o)),
                _ => assert_eq!(code(o), "Ok", "{what}: {}", err(o)),
            }
        };
        let refused = |o: Output, want: &str, before: usize, how: &str| {
            quiet(&o, &what);
            assert_eq!(code(&o), want, "{what}, {how}: {}", err(&o));
            assert_eq!(w.asked(), before, "{what}, {how}: something was read");
        };
        let before = w.asked();
        refused(run(&[], &[&flag, &text], ""), "Argument", before, "inline");
        refused(
            run(&[], &[&flag, &format!(" {text}")], ""),
            "Argument",
            before,
            "inline as text",
        );
        refused(
            run(&[], &[&format!("{flag}.a.b.salt"), SALT], ""),
            "Argument",
            before,
            "a nested flag",
        );
        for mode in [0o640, 0o604] {
            let f = w.file("open", &text, mode);
            refused(
                run(&[], &[&file, &f], ""),
                "FileUnreadable",
                before,
                "a file others can read",
            );
        }
        let f = w.file("big", &format!("{text}{}", " ".repeat(OUTPUT_MAX)), 0o600);
        refused(
            run(&[], &[&file, &f], ""),
            "FileTooLarge",
            before,
            "too large",
        );
        let f = w.file("own", &text, 0o600);
        ran(&run(&[], &[&file, &f], ""), before);
        let before = w.asked();
        ran(&run(&["--yes"], &[&file, "-"], &text), before);
        // a value of another type is not quoted, from a file or inline, nor is a word that no flag names
        let field = match name {
            "payment" => "account",
            "credit" => "tax_class",
            "meant" => "class",
            "req" => "valid_blocks",
            "pay" => "Amounts",
            "meta" => "save",
            "received" => "tax_class",
            _ => "signed",
        };
        let mut bad = record.clone();
        bad[field] = SALT.into();
        let bad = w.file("bad", &bad.to_string(), 0o600);
        let inline = format!("{flag}.{field}");
        for extra in [&[&file[..], &bad][..], &[&inline, SALT], &[SALT]] {
            let o = run(&[], extra, "");
            quiet(&o, &what);
            assert_eq!(code(&o), "Argument", "{what}: {}", err(&o));
        }
        // the form for a person says no more than the JSON one
        let plain: Vec<&str> = (w.base.iter().map(String::as_str))
            .filter(|a| *a != "--json")
            .chain(cmd.iter().copied())
            .chain([&flag[..], &text])
            .collect();
        let o = run_by("setsid -w ", &plain, "", &[], &[]);
        quiet(&o, &what);
        let want = format!("error: Argument --{name}: holds a salt");
        assert!(err(&o).contains(&want), "{what}: {}", err(&o));
        // stdin that gave the record answers no confirm, and in a session it carries the commands
        let before = w.asked();
        // the review of a PQZ payment asks the account of an own sender, which only its record names
        if cmd[1].starts_with("prepare")
            || cmd[1] == "pqz-anon-tax-review"
            || ["-pay", "-continue"].iter().any(|e| cmd[1].ends_with(e))
        {
            let o = run(&[], &[&file, "-"], &format!("{text}\ny\n"));
            refused(o, "NoTerminal", before, "stdin, no terminal");
        }
        let mut line = cmd.clone();
        line.extend(other.iter().map(String::as_str));
        line.extend([&file[..], "-"]);
        let line = serde_json::json!(line).to_string() + "\n";
        let o = w.by(&[], &["session"], &(line + &text));
        refused(o, "Argument", before, "stdin in a session");
        let o = w.by(
            &["--unlock", &w.seed, "--passphrase-fd", "0"],
            &{
                let mut a = cmd.clone();
                a.extend(other.iter().map(String::as_str));
                a.extend([&file[..], "-"]);
                a
            },
            &text,
        );
        refused(o, "Argument", before, "stdin gives a passphrase");
    }
}

/// The QR spec's §8.6 for an invoice: signed by its payee once asked, exported as a `.scaasqr` text and read back as it was; the
/// salt only where it is told to go; reading asks nothing, of a node or of the person, with `--yes` too.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn qr_commands_carry_an_invoice() {
    use serde_json::json;
    let w = World::new("qr");
    let (_, _, issued, _) = (salted_records(&w).into_iter())
        .find(|r| r.0[1] == "zether-tax-invoice-check")
        .unwrap();
    let mut invoice = issued["invoice"].clone();
    let mut n = 0;
    let mut new = || {
        n += 1;
        w.dir.join(format!("qr-{n}")).to_str().unwrap().to_string()
    };
    let quiet = |o: &Output, what: &str| {
        assert!(
            !(out(o) + &err(o)).contains(&SALT[2..10]),
            "{what}: the salt is shown"
        );
    };
    let read = |f: &str| std::fs::read_to_string(f).unwrap();
    // the payee is the signer's own UA
    let key = |kind: u16| {
        json!({"Holder": {"key": {"Ua": {"seed": w.seed, "kind": kind, "account": 0, "index": 0}}}})
            .to_string()
    };
    const MLDSA44: u16 = 0x0130;
    invoice["to"] = zether_world::hex(&registry_world::ua(MLDSA44)).into();
    let plain = w.file("plain", &invoice.to_string(), 0o600);
    let open = ["--unlock", &w.seed, "--passphrase-fd", "4"];
    let sign_by = |kind: u16, options: &[&str], f: &str, answer: &str| {
        let key = key(kind);
        let a = [
            "qr",
            "sign-request",
            "--chain",
            "local",
            "--signer",
            &key,
            "--invoice-file",
            &plain,
            "--out-file",
            f,
        ];
        w.by(&[&open, options].concat(), &a, answer)
    };
    let sign = |options: &[&str], f: &str, answer: &str| sign_by(MLDSA44, options, f, answer);
    let before = w.asked();
    let f = new();
    let o = sign(&[], &f, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    quiet(&o, "the question");
    assert_eq!(
        lines(&o)[0]["invoice"]["amount"],
        "100",
        "what is signed is shown"
    );
    assert!(std::fs::metadata(&f).is_err(), "a file without the answer");
    // a kind that can hold no PQZ key signs no invoice of one
    let o = sign_by(registry_world::P256, &["--yes"], &f, "");
    assert_eq!(code(&o), "Argument");
    let signed = new();
    let o = sign(&["--yes"], &signed, "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    quiet(&o, "the signature");
    let v: Value = serde_json::from_str(&read(&signed)).unwrap();
    assert_eq!((&v["invoice"], v["signed"].is_object()), (&invoice, true));
    // its carrier: a text file as it is, no readable form for what is signed, and nowhere without a sink
    let export = |f: &[&str]| {
        w.run(
            &[
                &[
                    "qr",
                    "export",
                    "--chain",
                    "local",
                    "--invoice-file",
                    &signed,
                ],
                f,
            ]
            .concat(),
            "",
        )
    };
    let text = new();
    assert_eq!(
        code(&export(&["--format", "text", "--out-file", &text])),
        "Ok"
    );
    assert!(read(&text).starts_with("scaas:") && read(&text).ends_with('\n'));
    assert_eq!(
        code(&export(&["--format", "uri", "--stdout"])),
        "QrNoReadableForm"
    );
    assert_eq!(code(&export(&["--format", "png", "--stdout"])), "Argument");
    assert_eq!(code(&export(&[])), "Argument");
    let import = |g: &[&str], from: &str, more: &[&str], stdin: &str| {
        let a = ["qr", "import", "--chain", "local", "--file", from];
        w.by(
            &[&["--unlock", &w.seed, "--passphrase-fd", "4"], g].concat(),
            &[&a, more].concat(),
            stdin,
        )
    };
    for g in [&[][..], &["--yes"]] {
        let back = new();
        let o = import(g, &text, &["--out-file", &back], "");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(lines(&o), [json!({ "file": back })], "nothing else is done");
        let v: Value = serde_json::from_str(&read(&back)).unwrap();
        let whole: Value = serde_json::from_str(&read(&signed)).unwrap();
        assert_eq!(
            v,
            json!({"invoice": whole, "signature": "Present", "from_chat": false})
        );
    }
    let o = import(&[], "-", &["--stdout"], &read(&text));
    assert_eq!(lines(&o)[0]["signature"], "Present", "{}", err(&o));
    assert_eq!(code(&import(&[], &text, &[], "")), "Argument", "no sink");
    // not a request, and one past the format's bound
    for (body, why) in [
        ("https://example.org".to_string(), "QrNotScaas"),
        ("a".repeat(512 * 1024 + 1), "FileTooLarge"),
    ] {
        let f = w.file("other", &body, 0o600);
        assert_eq!(code(&import(&[], &f, &["--stdout"], "")), why);
    }
    // one nobody signed: from its named fields
    let o = w.run(
        &[
            "qr",
            "pay-request",
            "--chain",
            "local",
            "--invoice-file",
            &plain,
            "--format",
            "text",
            "--stdout",
        ],
        "",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let f = w.file("unsigned", lines(&o)[0].as_str().unwrap(), 0o600);
    let v = lines(&import(&[], &f, &["--stdout"], ""))[0].clone();
    assert_eq!(
        (&v["signature"], &v["invoice"]["invoice"]),
        (&json!("Absent"), &invoice)
    );
    // the readable form of one without a reference: taken as a paste, never as a line of a file
    let mut bare = invoice.clone();
    (bare["reference"], bare["tax_rate_ppm"]) = (Value::Null, Value::Null);
    let bare = w.file("bare", &bare.to_string(), 0o600);
    let a = [
        "qr",
        "pay-request",
        "--chain",
        "local",
        "--invoice-file",
        &bare,
        "--format",
        "uri",
        "--stdout",
    ];
    let o = w.run(&a, "");
    let line = lines(&o)[0].as_str().unwrap().to_string();
    let o = import(&[], "-", &["--stdout"], &line);
    assert_eq!(lines(&o)[0]["signature"], "Absent", "{}", err(&o));
    let f = w.file("line", &line, 0o600);
    assert_eq!(code(&import(&[], &f, &["--stdout"], "")), "QrMalformed");
    assert_eq!(w.asked(), before, "a node was asked");
    assert!(w.chain.lock().unwrap().bodies.is_empty());
}

/// The L6 plan's Part E: `scaas commands` says of every flag of the taxed Zether commands whose value names a payment that the
/// process list shows it, and of no other; a record's file form is listed beside its flag.
#[test]
fn amount_flags_name_the_process_list() {
    let want = |sdk: &str| -> Vec<&str> {
        match sdk.strip_prefix("Confidential::").unwrap_or_default() {
            "zether_tax_review" | "prepare_zether_tax_payment" => vec!["payment"],
            "zether_anon_tax_review" | "zether_anon_tax_pay" => vec!["req"],
            "zether_tax_match" => vec!["credit", "meant"],
            "zether_tax_invoice_check" | "pqz_tax_invoice_check" => vec!["invoice"],
            "tax_invoice_carrier" | "tax_invoice_request" | "tax_invoice_sign" => vec!["invoice"],
            "zether_tax_invoice" | "pqz_tax_invoice" => vec!["amount", "pay_no", "tax_amount"],
            // the amounts the pool hides; a withdraw's own amount is public
            "zether_anon_deposit_hidden" => vec!["amount"],
            "pqz_anon_deposit_hidden" => vec!["amount", "group"],
            "zether_anon_ragequit_sign"
            | "pqz_anon_ragequit_sign"
            | "pqz_anon_request_auth"
            | "pqz_anon_payout_auth" => vec!["handoff"],
            "pqz_anon_audit_import" => vec!["item"],
            "zether_anon_withdraw_hidden"
            | "zether_anon_withdraw_hidden_second_auditor_review"
            | "pqz_anon_withdraw" => vec!["amount", "change"],
            "zether_anon_withdraw" => vec!["change"],
            // a hidden exit states no amount on the chain
            "pqz_anon_ragequit" => vec!["value"],
            "prepare_pqz_tax_payment" | "pqz_tax_fit" => vec!["hidden_fee", "pay", "reference"],
            // a group's deposit in the request, its amount or its denomination and payee
            "pqz_anon_deposit_hidden_propose"
            | "pqz_anon_custody_attest"
            | "pqz_anon_custody_check"
            | "pqz_anon_tax_review"
            | "pqz_anon_tax_continue" => vec!["req"],
            "pqz_invoice_offer" | "zether_invoice_offer" => vec!["invoice"],
            "pqz_tax_seller_match" => vec!["invoice", "opened", "received"],
            _ if sdk.starts_with("Wallet::prepare_pay") => vec!["meta"],
            _ if sdk == "Op::revise" => vec!["change", "payout"],
            _ => vec![],
        }
    };
    let c = commands();
    let mut noted = 0;
    for x in c["commands"].as_array().unwrap() {
        let sdk = x["sdk"].as_str().unwrap();
        let notes = x["notes"].as_object().unwrap();
        let mut got: Vec<&str> = notes.keys().map(String::as_str).collect();
        got.sort_unstable();
        assert_eq!(got, want(sdk), "{sdk}");
        let flags: Vec<&str> = (x["flags"].as_array().unwrap().iter())
            .map(|f| f.as_str().unwrap())
            .collect();
        for (f, note) in notes {
            assert!(flags.contains(&f.as_str()), "{sdk}: no flag {f}");
            assert!(note.as_str().unwrap().contains("process list"), "{sdk}");
            let file = format!("{f}_file");
            let record = ![
                "change",
                "payout",
                "amount",
                "pay_no",
                "tax_amount",
                "hidden_fee",
                "reference",
                "value",
            ]
            .contains(&f.as_str());
            assert_eq!(flags.contains(&file.as_str()), record, "{sdk}: {file}");
            noted += 1;
        }
    }
    // 51, the two amounts of the review of a hidden withdraw with a second auditor, and the `handoff` of
    // `pqz-anon-request-auth` and of `pqz-anon-payout-auth` (PQP-0143 point 4, PQP-0172)
    assert_eq!(noted, 55);
}

#[cfg(feature = "dev-chain-profiles")]
#[path = "common/audit_tests.rs"]
mod audit_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/deposit_tests.rs"]
mod deposit_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/exit_tests.rs"]
mod exit_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/issuer_tests.rs"]
mod issuer_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/own_account_tests.rs"]
mod own_account_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pool_tax_tests.rs"]
mod pool_tax_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pool_world.rs"]
mod pool_world;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_anon_tax_tests.rs"]
mod pqz_anon_tax_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_deposit_tests.rs"]
mod pqz_deposit_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_read_tests.rs"]
mod pqz_read_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_receive_tests.rs"]
mod pqz_receive_tests;

#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_exit_tests.rs"]
mod pqz_exit_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_group_tests.rs"]
mod pqz_group_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_issuer_tests.rs"]
mod pqz_issuer_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_offchain_tests.rs"]
mod pqz_offchain_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_op_tests.rs"]
mod pqz_op_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_own_account_tests.rs"]
mod pqz_own_account_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_preview_tests.rs"]
mod pqz_preview_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_refusal_tests.rs"]
mod pqz_refusal_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_tax_tests.rs"]
mod pqz_tax_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_view_key_tests.rs"]
mod pqz_view_key_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_withdraw_tests.rs"]
mod pqz_withdraw_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/pqz_world.rs"]
mod pqz_world;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/read_tests.rs"]
mod read_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/receive_tests.rs"]
mod receive_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/registration_tests.rs"]
mod registration_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/registry_world.rs"]
mod registry_world;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/view_key_tests.rs"]
mod view_key_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/withdraw_tests.rs"]
mod withdraw_tests;
#[cfg(feature = "dev-chain-profiles")]
#[path = "common/zether_world.rs"]
mod zether_world;

/// `cmd` with `flags`, each `--name value`.
#[cfg(feature = "dev-chain-profiles")]
fn taxed<'a>(cmd: &'a str, flags: &[&'a str]) -> Vec<&'a str> {
    [&["confidential", cmd], flags].concat()
}

/// The L6 plan's controller call of 2026-12-26: `zether-tax-invoice` signs with the key that also spends, so it asks at every call;
/// answered `n` there is no invoice anywhere.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn signed_invoice_asks_first() {
    let w = World::new("invoice-asks");
    let no = format!("0x{}", "07".repeat(32));
    for sign in ["true", "false"] {
        let run = |options: &[&str], name: &str, answer: &str| {
            let f = w.dir.join(format!("{sign}-{name}"));
            let path = f.to_str().unwrap().to_string();
            let a = taxed(
                "zether-tax-invoice",
                &[
                    "--seed",
                    &w.seed,
                    "--account",
                    "1",
                    "--chain",
                    "local",
                    "--token",
                    TOKEN,
                    "--amount",
                    "100",
                    "--pay-no",
                    &no,
                    "--sign",
                    sign,
                    "--out-file",
                    &path,
                ],
            );
            let open = ["--unlock", &w.seed, "--passphrase-fd", "4"];
            (w.by(&[&open, options].concat(), &a, answer), f)
        };
        let (o, f) = run(&[], "n", "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(!f.exists(), "a file without the answer");
        assert!(
            !(out(&o) + &err(&o)).contains("salt"),
            "an invoice before the answer"
        );
        let shown = lines(&o);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0]["invoice"]["amount"], "100");
        assert!(shown[0]["key"].as_str().unwrap().contains("also spends"));
        for (options, name, answer) in [(&[][..], "y", "y\n"), (&["--yes"][..], "yes", "")] {
            let (o, f) = run(options, name, answer);
            assert_eq!(code(&o), "Ok", "{}", err(&o));
            let v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
            assert_eq!(v["invoice"]["reference"]["pay_no"], no);
            assert_eq!(v["signed"].is_object(), sign == "true", "{v}");
        }
    }
}

/// A taxed payment refused for a missing payment key says whose, and what then: the same payment id goes on once the key is there.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn a_missing_payment_key_names_its_account() {
    use zether_world::{publish, ua, unpublished, SELLER, TAX};
    let w = World::with("no-key", |p| p["gas"] = zether_world::gas());
    zether_world::state(&w.chain);
    let until = w.chain.lock().unwrap().timestamp + 3_600;
    let pay = zether_world::payment(&w.seed, "p-1", until).to_string();
    let a = [
        "confidential",
        "zether-tax-review",
        "--payment",
        &pay,
        "--stdout",
    ];
    let review = || w.run(&a, "");
    for a in [SELLER, TAX] {
        unpublished(&w.chain, a);
    }
    for a in [SELLER, TAX] {
        let o = review();
        let said: Value = serde_json::from_str(err(&o).lines().last().unwrap()).unwrap();
        assert_eq!(said["error"], "PAY_ENVELOPE_NO_KEY");
        let detail = said["detail"].as_str().unwrap();
        assert!(
            detail.starts_with(&zether_world::hex(&ua(a))),
            "whose: {detail}"
        );
        assert!(detail.contains("no envelope to it") && detail.contains("a new payment id"));
        publish(&w.chain, a);
    }
    assert_eq!(code(&review()), "Ok");
}

/// Every confirm over a prepared operation shows `review_op`'s rows: a taxed payment's salt is in none of the signers' own (the
/// hand-off, an `msig` member's, a BLS group's part), and no command that takes a prepared operation prints another review of it.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn a_signers_confirm_shows_no_salt() {
    use serde_json::json;
    let w = World::with("signers", |p| p["gas"] = zether_world::gas());
    zether_world::state(&w.chain);
    let until = w.chain.lock().unwrap().timestamp + 3_600;
    let pay = zether_world::payment(&w.seed, "p-1", until).to_string();
    let c = "confidential";
    let o = w.run(&[c, "zether-tax-review", "--payment", &pay, "--stdout"], "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let shown = lines(&o).pop().unwrap();
    let of = |v: &Value, name: &str| -> String {
        let rows = v.as_array().unwrap();
        let row = rows.iter().find(|f| f["name"] == name).unwrap();
        row["value"].as_str().unwrap().into()
    };
    let clear = of(&shown["fields"], "reference.salt");
    assert!(clear.starts_with("0x"), "the control: there is one");
    let word = shown["confirm"].as_str().unwrap();
    let build = json!([
        "--as",
        "p",
        c,
        "prepare-zether-tax-payment",
        "--payment",
        pay,
        "--confirm",
        word
    ]);
    let member = json!({"Ua": {"seed": w.seed, "kind": 256, "account": 0, "index": 0}}).to_string();
    for signs in [
        json!(["op", "hand-off", "--prepared", "p"]),
        json!(["op", "member-sign", "--prepared", "p"]),
        json!([
            "op",
            "bls-multi-part",
            "--prepared",
            "p",
            "--member",
            member
        ]),
    ] {
        let options = ["--unlock", &w.seed, "--passphrase-fd", "4", "--yes"];
        let o = w.by(&options, &["session"], &format!("{build}\n{signs}\n"));
        let all = lines(&o);
        let asked = all.iter().rev().find(|l| l["sign"].is_string());
        let asked = asked.unwrap_or_else(|| panic!("{signs}: {}", err(&o)));
        assert!(
            of(&asked["review"], "reference.salt").contains("has a salt"),
            "{signs}"
        );
        assert!(
            of(&asked["review"], "reference.payNo").starts_with("0x"),
            "{signs}"
        );
        assert!(
            !(out(&o) + &err(&o)).contains(&clear[2..]),
            "{signs}: the salt"
        );
    }
    let rows = include_str!("../src/calls.rs").split("\n    \"");
    let of: Vec<&str> = rows.filter(|r| r.contains("H<Arc<Prepared>>")).collect();
    assert!(of.len() > 9, "the table's rows are read");
    for r in of {
        let named = r.split('"').next().unwrap();
        // whole here, for the sink it names: `run_one` takes the salt out of what it prints without one
        if named == "prepared review" {
            assert!(r.contains("named(\"review\", crate::review("));
            continue;
        }
        assert!(
            !r.replace("review_op(&", "").contains("review(&"),
            "{named}: not by `review_op`"
        );
    }
}

/// The L6 plan's Part E, "An answer that holds a `salt` is written as the invoice is": the invoice, the seller's credits and the
/// payer's list go to a new file of the owner's alone or, asked for by name, to standard output; without either nothing is asked,
/// read or signed. A review, and the confirm of the payment it is of, say that the reference has a salt and show it only there.
#[cfg(feature = "dev-chain-profiles")]
#[test]
fn invoice_goes_to_an_owner_only_file() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let w = World::with("sinks", |p| p["gas"] = zether_world::gas());
    zether_world::state(&w.chain);
    let until = w.chain.lock().unwrap().timestamp + 3_600;
    let pay = zether_world::payment(&w.seed, "p-1", until).to_string();
    // the salt of the payment's reference, as the review wrote it where it was told to
    let mut n = 0;
    let mut path = |w: &World| {
        n += 1;
        w.dir.join(format!("new-{n}")).to_str().unwrap().to_string()
    };
    let salt_of = |f: &str| {
        let v: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        let fields = v["fields"].as_array().unwrap().clone();
        let field = fields.iter().find(|f| f["name"] == "reference.salt");
        let salt = field.unwrap()["value"].as_str().unwrap().to_string();
        assert_eq!(salt.len(), 66);
        (v["confirm"].as_str().unwrap().to_string(), salt)
    };
    let review = taxed("zether-tax-review", &["--payment", &pay]);
    let whole = path(&w);
    let o = w.run(&[&review[..], &["--out-file", &whole]].concat(), "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let (word, salt) = salt_of(&whole);
    let said = |o: &Output| (out(o) + &err(o)).contains(&salt[2..]);
    assert!(!said(&o), "the review's file is named, not its salt");
    let o = w.run(&review, "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(!said(&o), "a review shows the salt unasked");
    assert!(out(&o).contains("the reference has a salt"));
    let o = w.run(&[&review[..], &["--stdout"]].concat(), "");
    assert!(said(&o), "control: asked for by name");
    let build = taxed(
        "prepare-zether-tax-payment",
        &["--payment", &pay, "--confirm", &word],
    );
    let open = [
        "--unlock",
        &w.seed,
        "--passphrase-fd",
        "4",
        "--path",
        "Gateway",
    ];
    let o = w.by(&open, &build, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert!(!said(&o), "the confirm shows the salt");
    assert!(out(&o).contains("the reference has a salt") && out(&o).contains("reference.payNo"));
    assert!(w.chain.lock().unwrap().bodies.is_empty(), "sent on n");
    let o = w.by(&open, &build, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let body = w.chain.lock().unwrap().bodies.pop().unwrap();
    let body: Value = serde_json::from_str(&body).unwrap();
    let args = &body["op"]["args"]["args"];
    zether_world::land(&w.chain, args, &[zether_world::SELLER, zether_world::TAX]);

    let no = format!("0x{}", "07".repeat(32));
    let own = |account: &'static str| {
        vec![
            "--seed",
            w.seed.as_str(),
            "--account",
            account,
            "--chain",
            "local",
            "--token",
            TOKEN,
        ]
    };
    let small = ["--table-bits", "18", "--bound-bits", "18"];
    let cases = [
        taxed(
            "zether-tax-invoice",
            &[
                &own("1")[..],
                &["--amount", "100", "--pay-no", &no, "--sign", "true"],
            ]
            .concat(),
        ),
        taxed(
            "zether-tax-credits",
            &[&own("1")[..], &["--handled", "0"], &small].concat(),
        ),
        taxed(
            "zether-tax-sent",
            &[&own("0")[..], &["--from", "0"], &small].concat(),
        ),
    ];
    for cmd in &cases {
        let what = cmd[1];
        let with = |sink: &[&str]| w.run(&[&cmd[..], sink].concat(), "y\n");
        let before = w.asked();
        let refused = |o: &Output, how: &str| {
            assert_eq!(code(o), "Argument", "{what}, {how}: {}", err(o));
            assert_eq!(out(o), "", "{what}, {how}: something was asked");
            assert_eq!(w.asked(), before, "{what}, {how}: something was read");
        };
        refused(&with(&[]), "no sink");
        refused(&with(&["--stdout", "--out-file", &path(&w)]), "both sinks");
        let there = w.file("there", "as it was", 0o644);
        let (link, nowhere) = (path(&w), path(&w));
        symlink(&there, &link).unwrap();
        symlink(w.dir.join("nothing"), &nowhere).unwrap();
        for f in [&there, &link, &nowhere] {
            refused(&with(&["--out-file", f]), "an existing path");
        }
        assert_eq!(std::fs::read_to_string(&there).unwrap(), "as it was");
        let mode = |f: &str| std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&there), 0o644);
        assert!(!w.dir.join("nothing").exists());
        // to a file: there alone, and the answer names it
        let f = path(&w);
        let o = with(&["--out-file", &f]);
        assert_eq!(code(&o), "Ok", "{what}: {}", err(&o));
        assert_eq!(mode(&f), 0o600, "{what}");
        let text = std::fs::read_to_string(&f).unwrap();
        let key = "\"salt\":\"0x";
        let at = text.find(key).unwrap_or_else(|| panic!("{what}: {text}")) + key.len();
        let its = &text[at..at + 64];
        assert!(!(out(&o) + &err(&o)).contains(its), "{what}: the salt");
        let answer = lines(&o).pop().unwrap();
        assert_eq!(answer, serde_json::json!({ "file": f }), "{what}");
        if what != "zether-tax-invoice" {
            assert_eq!(its, &salt[2..], "{what}: the payment's own reference");
        }
        // asked for by name: there
        let o = with(&["--stdout"]);
        assert_eq!(code(&o), "Ok", "{what}: {}", err(&o));
        assert!(out(&o).contains(key), "{what}: {}", out(&o));
    }
    // the match's answer holds no salt: printed as every other
    let credit = salted_records(&w).into_iter().find(|r| r.1 == "credit");
    let (_, _, credit, other) = credit.unwrap();
    let f = w.file("credit", &credit.to_string(), 0o600);
    let mut a = taxed("zether-tax-match", &["--credit-file", &f]);
    a.extend(other.iter().map(String::as_str));
    let o = w.run(&a, "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let answer = lines(&o).pop().unwrap();
    for k in ["net", "class", "tax", "reference", "paid"] {
        assert!(answer[k].is_boolean(), "{answer}");
    }
}
