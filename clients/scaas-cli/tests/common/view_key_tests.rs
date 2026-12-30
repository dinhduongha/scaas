// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's view keys through the binary (ZAP-0082, ZAP-0087; Zether pool L6 Task 9): the key's bytes go to a new file of the
//! owner's alone and come from a file or a descriptor, after the notice of who watches is answered. Every refusal beside its
//! control. UNAUDITED.
use super::receive_tests::{confirm_dedications, world, Live};
use super::registry_world::*;
use super::zether_world::{be, hex, map_slot, put};
use super::*;
use scaas_ua::wallet::{POOL_DEDICATIONS_MAX, POOL_VIEW_KEY_MAX};
use serde_json::json;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;

const FULL: &str = "Full";
const IN: &str = "Incoming";

fn scope(w: &World, tier: &str, version: Option<u64>) -> Value {
    json!({"seed": w.seed, "ua": hex(&ua(P256)), "chain": "local", "token": TOKEN, "tier": tier, "version": version})
}

/// The shell line's descriptors: the profile's passphrase, the seed's, and the file `key` on 5.
pub fn command(w: &World, options: &[&str], args: &[&str], key: Option<&str>) -> Command {
    let on = |n: &str, t: &str| w.file(n, &format!("{t}\n"), 0o600);
    let mut c = Command::new("setsid");
    c.args([
        "-w",
        "sh",
        "-c",
        "exec \"$0\" \"$@\" 3<\"$SCAAS_TEST_P\" 4<\"$SCAAS_TEST_Q\" 5<\"$SCAAS_TEST_K\"",
        BIN,
    ])
    .args(&w.base)
    .args(["--unlock", &w.seed, "--passphrase-fd", "4"])
    .args(options)
    .args(args)
    .env("SCAAS_TEST_P", on("p", PPASS))
    .env("SCAAS_TEST_Q", on("q", PASS))
    .env("SCAAS_TEST_K", key.unwrap_or("/dev/null"))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    c
}

/// `scaas <options> <args>` with the seed open and no terminal, `stdin` whole on descriptor 0 (what it does not read is dropped).
pub fn go(w: &World, options: &[&str], args: &[&str], stdin: &[u8], key: Option<&str>) -> Output {
    let mut p = command(w, options, args, key).spawn().unwrap();
    let mut say = p.stdin.take().unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            let _ = say.write_all(stdin);
        });
        p.wait_with_output().unwrap()
    })
}

/// `scaas <args>` up to the first line it prints; `act` on that line, then `answer`.
pub fn between(
    w: &World,
    options: &[&str],
    args: &[&str],
    act: impl FnOnce(&Value),
    answer: &str,
) -> Output {
    let mut p = command(w, options, args, None).spawn().unwrap();
    let mut out = BufReader::new(p.stdout.take().unwrap());
    let mut first = String::new();
    out.read_line(&mut first).unwrap();
    act(&serde_json::from_str(&first).unwrap_or(Value::Null));
    let _ = p.stdin.take().unwrap().write_all(answer.as_bytes());
    let mut rest = first.into_bytes();
    out.read_to_end(&mut rest).unwrap();
    let mut o = p.wait_with_output().unwrap();
    o.stdout = rest;
    o
}

/// The import `args` with `key` piped to descriptor 0 on a terminal of its own where `answer` is typed: its output, and how many
/// bytes of the pipe it left unread.
pub fn piped_on_a_terminal(w: &World, args: &[&str], key: &str, answer: &str) -> (Output, usize) {
    let on = |n: &str, t: &str| w.file(n, t, 0o600);
    let (p, q) = (
        on("p", &format!("{PPASS}\n")),
        on("q", &format!("{PASS}\n")),
    );
    let (o, e, rc, left) = (on("o", ""), on("e", ""), on("rc", ""), on("left", ""));
    let all = [
        &w.base[..],
        &["--unlock", &w.seed, "--passphrase-fd", "4"].map(String::from),
    ]
    .concat();
    let quoted: Vec<String> = all
        .iter()
        .map(String::as_str)
        .chain(args.iter().copied())
        .map(|a| format!("'{a}'"))
        .collect();
    let line = format!(
        "cat '{key}' | {{ '{BIN}' {} 3<'{p}' 4<'{q}' >'{o}' 2>'{e}'; echo $? >'{rc}'; wc -c >'{left}'; }}",
        quoted.join(" ")
    );
    let mut c = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin
        .as_mut()
        .unwrap()
        .write_all(answer.as_bytes())
        .unwrap();
    c.wait().unwrap();
    let number = |f: &str| {
        std::fs::read_to_string(f)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap()
    };
    let status = std::os::unix::process::ExitStatusExt::from_raw(number(&rc) << 8);
    let read = |f: &str| std::fs::read(f).unwrap();
    (
        Output {
            status,
            stdout: read(&o),
            stderr: read(&e),
        },
        number(&left) as usize,
    )
}

pub fn path(w: &World, name: &str) -> String {
    w.dir.join(name).to_str().unwrap().into()
}

const EXPORT: [&str; 2] = ["confidential", "zether-anon-view-key-export"];
const IMPORT: [&str; 2] = ["confidential", "zether-anon-view-key-import"];

/// The key of `scope` exported to the new file `name`: its path, and the check both sides show.
fn exported(w: &World, scope: &Value, name: &str) -> (String, String) {
    let f = path(w, name);
    let o = w.run(
        &[
            &EXPORT[..],
            &["--scope", &scope.to_string(), "--out-file", &f],
        ]
        .concat(),
        "y\n",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    (f, lines(&o)[1]["check"].as_str().unwrap().into())
}

/// An export shows its terms and asks before the key exists; the key goes to a new file only its owner opens, and no byte of it but
/// `check` to stdout, stderr or the answer.
#[test]
fn an_export_writes_its_key_to_a_new_file_alone() {
    let (w, _r) = world("vk-export", &[1], None);
    confirm_dedications(&w);
    for (tier, version, taxed) in [(IN, Some(1), true), (IN, None, false), (FULL, None, false)] {
        let s = scope(&w, tier, version);
        let terms = w.run(
            &[
                "confidential",
                "zether-anon-view-key-terms",
                "--scope",
                &s.to_string(),
            ],
            "",
        );
        assert_eq!(code(&terms), "Ok", "{}", err(&terms));
        let terms = lines(&terms)[0].clone();
        let f = path(&w, &format!("key-{tier}-{}", version.is_some()));
        let s = s.to_string();
        let args = [&EXPORT[..], &["--scope", &s, "--out-file", &f]].concat();
        let o = w.run(&args, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(
            std::fs::symlink_metadata(&f).is_err(),
            "written before the answer"
        );
        let shown = lines(&o)[0].clone();
        assert_eq!(shown["export"], terms);
        assert_eq!(shown["export"]["taxed_envelopes"], taxed);
        assert_eq!(shown["warning"].is_string(), taxed, "{shown}");
        let o = w.run(&args, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        assert_eq!(
            lines(&o)[1],
            json!({"file": f, "tier": tier, "check": terms["check"]})
        );
        let m = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600, "{m:o}");
        let key = std::fs::read(&f).unwrap();
        let (body, check) = key.split_at(key.len() - 32);
        assert_eq!(hex(check), terms["check"], "the file holds the key");
        // the scope's own words are shown; what follows them is the key
        let secret = &body[86..];
        let text = [&o.stdout[..], &o.stderr[..]].concat();
        let lower = String::from_utf8_lossy(&text).to_lowercase();
        for at in secret[..64].windows(8) {
            assert!(!lower.contains(&hex(at)[2..]), "the key's bytes in hex");
            assert!(!text.windows(8).any(|x| x == at), "the key's raw bytes");
        }
    }
}

/// An export replaces nothing: an existing file or a symlink is refused before anything is read or asked, and one made while the
/// question stood is refused at the write.
#[test]
fn an_export_replaces_nothing() {
    let (w, _r) = world("vk-taken", &[1], None);
    confirm_dedications(&w);
    let s = scope(&w, IN, Some(1)).to_string();
    let args = |f: &str| [EXPORT[0], EXPORT[1], "--scope", &s, "--out-file", f].map(String::from);
    let old = w.file("old", "mine", 0o644);
    let (link, dangling) = (path(&w, "link"), path(&w, "dangling"));
    std::os::unix::fs::symlink(&old, &link).unwrap();
    std::os::unix::fs::symlink(path(&w, "nowhere"), &dangling).unwrap();
    let kept = || {
        assert_eq!(std::fs::read(&old).unwrap(), b"mine");
        assert_eq!(
            std::fs::metadata(&old).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(!w.dir.join("nowhere").exists());
    };
    for f in [&old, &link, &dangling] {
        let before = w.asked();
        let o = w.run(&args(f).each_ref().map(String::as_str), "y\n");
        assert_eq!(code(&o), "Argument", "{}", err(&o));
        assert_eq!(
            (w.asked(), out(&o)),
            (before, String::new()),
            "asked for a taken path"
        );
        kept();
    }
    for (n, make) in [("late", false), ("late-link", true)] {
        let f = path(&w, n);
        let act = |_: &Value| match make {
            false => std::fs::write(&f, "mine").unwrap(),
            true => std::os::unix::fs::symlink(&old, &f).unwrap(),
        };
        let o = between(
            &w,
            &[],
            &args(&f).each_ref().map(String::as_str),
            act,
            "y\n",
        );
        assert_eq!(code(&o), "Argument", "{}", err(&o));
        assert_eq!(std::fs::read(&f).unwrap(), b"mine");
        kept();
    }
    let o = w.run(
        &args(&path(&w, "new")).each_ref().map(String::as_str),
        "y\n",
    );
    assert_eq!(code(&o), "Ok", "control: {}", err(&o));
}

/// The key comes from a private file or a descriptor, never from a flag's value or the environment.
#[test]
fn an_import_reads_a_file_or_a_descriptor_alone() {
    let (w, _r) = world("vk-import", &[1], None);
    confirm_dedications(&w);
    let s = scope(&w, IN, Some(1));
    let (f, check) = exported(&w, &s, "key");
    let s = s.to_string();
    let import = |more: &[&str], stdin: &str, key: Option<&str>| {
        go(
            &w,
            &[],
            &[&IMPORT[..], &["--scope", &s], more].concat(),
            stdin.as_bytes(),
            key,
        )
    };
    let value = hex(&std::fs::read(&f).unwrap());
    let o = import(&["--view-key", &value], "y\n", None);
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!err(&o).contains(&value[2..40]), "echoed");
    let mut c = command(&w, &[], &[&IMPORT[..], &["--scope", &s]].concat(), None);
    c.env("SCAAS_VIEW_KEY", &value).env("VIEW_KEY", &value);
    let mut p = c.spawn().unwrap();
    let _ = p.stdin.take().unwrap().write_all(b"y\n");
    assert_eq!(
        code(&p.wait_with_output().unwrap()),
        "Argument",
        "from the environment"
    );
    let o = import(&["--file", &f, "--view-key-fd", "5"], "y\n", Some(&f));
    assert_eq!(code(&o), "Argument", "two sources");
    for (more, key) in [
        (vec!["--file", &f], None),
        (vec!["--view-key-fd", "5"], Some(f.as_str())),
    ] {
        let o = import(&more, "y\n", key);
        assert_eq!(code(&o), "Ok", "{more:?}: {}", err(&o));
        assert_eq!(
            lines(&o)[1]["value"]["check"],
            check,
            "both sides show one value"
        );
        assert_eq!(code(&import(&more, "n\n", key)), "NotConfirmed");
    }
    let open = w.file("open", "", 0o600);
    std::fs::copy(&f, &open).unwrap();
    for mode in [0o640, 0o604] {
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            code(&import(&["--file", &open], "y\n", None)),
            "FileUnreadable",
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        code(&import(&["--file", &open], "y\n", None)),
        "Ok",
        "control"
    );
    assert_eq!(
        code(&import(&["--file", &path(&w, "none")], "y\n", None)),
        "FileUnreadable"
    );
    let long = w.file("long", &"k".repeat(POOL_VIEW_KEY_MAX + 1), 0o600);
    assert_eq!(
        code(&import(&["--file", &long], "y\n", None)),
        "FileTooLarge"
    );
    assert_eq!(
        code(&import(&["--view-key-fd", "5"], "y\n", Some(&long))),
        "FileTooLarge"
    );
    let most = w.file("most", &"k".repeat(POOL_VIEW_KEY_MAX), 0o600);
    assert_eq!(
        code(&import(&["--file", &most], "y\n", None)),
        "Argument",
        "control: the SDK's refusal"
    );
}

/// The notice names the UA watched and is answered before the key is opened or a node is asked.
#[test]
fn the_watching_notice_is_answered_before_anything_is_read() {
    let (w, _r) = world("vk-notice", &[1], None);
    confirm_dedications(&w);
    let s = scope(&w, FULL, None);
    let (f, _) = exported(&w, &s, "key");
    let s = s.to_string();
    let args = |f: &str| [IMPORT[0], IMPORT[1], "--scope", &s, "--file", f].map(String::from);
    let before = w.asked();
    let call = "zether-anon-view-key-import-notice";
    let o = w.run(&["confidential", call, "--scope", &s], "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let notice = lines(&o)[0]["notice"].clone();
    assert!(
        notice.as_str().unwrap().contains(&hex(&ua(P256))),
        "{notice}"
    );
    for file in [&f, &path(&w, "absent")] {
        let o = w.run(&args(file).each_ref().map(String::as_str), "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(err(&o).contains("nothing was read"));
        let v = lines(&o);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["notice"], notice, "the SDK's words");
    }
    assert_eq!(w.asked(), before, "a node was asked before the answer");
    let o = w.run(&args(&f).each_ref().map(String::as_str), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(w.asked() > before, "control");
}

/// The registry is read under the UA the user named; a key of another UA is refused with no read under the one its bytes name.
#[test]
fn an_import_reads_under_the_named_ua_alone() {
    let (w, _r) = world("vk-other-ua", &[1], None);
    confirm_dedications(&w);
    let (f, _) = exported(&w, &scope(&w, IN, None), "key");
    let (own, other) = (ua(P256), ua(ED25519));
    put(
        &w.chain,
        World::REGISTRY,
        &map_slot(&other, &be(0)),
        &be(ED25519.into()),
    );
    let list = |ua: &[u8; 32]| hex(&map_slot(&be(1), &map_slot(ua, &be(29))))[2..].to_string();
    let import = |ua: &[u8; 32]| {
        let mut s = scope(&w, IN, None);
        s["ua"] = json!(hex(ua));
        w.chain.lock().unwrap().requests.clear();
        let o = w.run(
            &[&IMPORT[..], &["--scope", &s.to_string(), "--file", &f]].concat(),
            "y\n",
        );
        let c = w.chain.lock().unwrap();
        let read = |ua| c.requests.iter().any(|q| q.contains(&list(ua)));
        (read(&own), read(&other), code(&o))
    };
    assert_eq!(import(&other), (false, true, "Argument".into()));
    assert_eq!(import(&own), (true, false, "Ok".into()), "control");
}

/// The largest shared key, over a terminal's line and over a pipe's buffer: through a file, a descriptor and stdin. A key on stdin is
/// never taken as the notice's answer: `--yes` or the terminal gives it, else `NoTerminal`, and answered `n` no byte of it is read.
#[test]
fn a_large_key_never_answers_its_own_notice() {
    let most = POOL_DEDICATIONS_MAX as u64;
    let versions: Vec<u64> = (1..=most + 1).collect();
    let (w, _r) = world("vk-large", &versions, None);
    let req = receive_request(&w.seed, 1).to_string();
    let entries: Vec<String> = (2..=most + 1)
        .map(|v| {
            json!({"chain_uid": fake_chain::uid(), "token": format!("0x{v:040x}"), "version": v})
                .to_string()
        })
        .collect();
    let mut a = vec![
        "confidential",
        "zether-anon-dedications-confirm",
        "--req",
        &req,
    ];
    entries.iter().for_each(|e| a.extend(["--entries", e]));
    let o = w.run(&a, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let s = scope(&w, IN, None);
    let (f, check) = exported(&w, &s, "key");
    let key = std::fs::read(&f).unwrap();
    assert!(key.len() > 1 << 16, "{} B", key.len());
    let s = s.to_string();
    let args = |more: &[&'static str]| [&IMPORT[..], &["--scope", s.as_str()], more].concat();
    let same = |o: &Output| {
        assert_eq!(code(o), "Ok", "{}", err(o));
        assert_eq!(lines(o)[1]["value"]["check"], check);
    };
    same(&w.run(
        &[&IMPORT[..], &["--scope", &s, "--file", &f]].concat(),
        "y\n",
    ));
    same(&go(
        &w,
        &[],
        &args(&["--view-key-fd", "5"]),
        b"y\n",
        Some(&f),
    ));
    let zero = args(&["--view-key-fd", "0"]);
    same(&go(&w, &["--yes"], &zero, &key, None));
    let before = w.asked();
    let o = go(&w, &[], &zero, &key, None);
    assert_eq!(code(&o), "NoTerminal", "{}", err(&o));
    let o = go(&w, &[], &zero, &[b"y\n", &key[..]].concat(), None);
    assert_eq!(code(&o), "NoTerminal", "stdin's first line is the key's");
    let (o, left) = piped_on_a_terminal(&w, &zero, &f, "n\n");
    assert_eq!(
        (code(&o).as_str(), left),
        ("NotConfirmed", key.len()),
        "{}",
        err(&o)
    );
    assert_eq!(w.asked(), before, "a node was asked before the answer");
    let (o, left) = piped_on_a_terminal(&w, &zero, &f, "y\n");
    same(&o);
    assert_eq!(left, 0);
}

pub fn say(more: &[&str]) -> Value {
    json!([&["confidential"], more].concat())
}

/// The session line that imports the key in `f` as `v`.
fn imported(s: &Value, source: [&str; 2]) -> Value {
    json!([
        "--as",
        "v",
        IMPORT[0],
        IMPORT[1],
        "--scope",
        s.to_string(),
        source[0],
        source[1]
    ])
}

/// A handle lives in its session by its name: its scope, what it shows, its check confirmed, a request, its dedications. Stdin carries
/// the session's commands, so no key comes by it; a descriptor is read once.
#[test]
fn a_view_handle_is_kept_by_its_name() {
    let (w, _r) = world("vk-session", &[1], None);
    confirm_dedications(&w);
    let s = scope(&w, FULL, None);
    let (f, check) = exported(&w, &s, "key");
    let line = imported(&s, ["--file", &f]);
    let mut live = Live::new(&w);
    let v = live.say(line.clone(), 2);
    assert_eq!(
        (&v[1]["handle"], &v[1]["value"]["check"]),
        (&json!("v"), &json!(check))
    );
    let one = |live: &mut Live, call: &str| {
        live.say(json!(["zether-anon-view-key", call, "--view", "v"]), 1)
            .remove(0)
    };
    assert_eq!(one(&mut live, "scope"), s);
    assert_eq!(one(&mut live, "shown"), v[1]["value"]);
    let confirm = say(&[
        "zether-anon-view-key-check-confirm",
        "--view",
        "v",
        "--check",
        &check,
    ]);
    assert_eq!(live.say(confirm, 2)[0]["check"], check);
    // an export below the handle's tier, from the handle
    let below = path(&w, "below");
    let incoming = scope(&w, IN, None).to_string();
    let export = say(&[
        "zether-anon-view-key-export",
        "--scope",
        &incoming,
        "--from",
        "v",
        "--out-file",
        &below,
    ]);
    assert_eq!(live.say(export, 2)[1]["file"], below);
    let entries = say(&[
        "zether-anon-view-dedications-confirm",
        "--view",
        "v",
        "--entries",
        "[]",
    ]);
    assert_eq!(live.say(entries, 2)[0]["dedications"], 0);
    let request = say(&["zether-anon-view-request", "--view", "v", "--version", "1"]);
    let v = live.say(request, 2);
    assert!(
        v[0]["address"]
            .as_str()
            .unwrap()
            .contains("own seed spends"),
        "{}",
        v[0]
    );
    let form: Value = serde_json::from_str(v[1]["request"].as_str().unwrap()).unwrap();
    assert_eq!(form["kemVersion"], "0x0000000000000001");
    // not below the handle's own tier
    let above = path(&w, "above");
    let export = say(&[
        "zether-anon-view-key-export",
        "--scope",
        &s.to_string(),
        "--from",
        "v",
        "--out-file",
        &above,
    ]);
    assert_eq!(live.refused(export), "AnonTierRefused");
    assert!(!w.dir.join("above").exists());

    let by = |fd: &'static str| imported(&s, ["--view-key-fd", fd]);
    let session = |l: &[Value]| {
        let text: String = l.iter().map(|x| format!("{x}\n")).collect();
        go(&w, &["--yes"], &["session"], text.as_bytes(), Some(&f))
    };
    assert_eq!(code(&session(&[by("0")])), "Argument");
    assert_eq!(code(&session(&[by("5"), by("5")])), "SecretFdReused");
    assert_eq!(
        code(&session(&[by("4")])),
        "SecretFdReused",
        "the seed's passphrase was on it"
    );
    assert_eq!(code(&session(&[by("5")])), "Ok", "control");
}

/// Each command of a handle that acts on an answer shows what it is about and does nothing on `n`; a request under an address that is
/// not this wallet's own seed's is confirmed as such.
#[test]
fn every_view_confirm_shows_and_refuses() {
    let (mut w, _r) = world("vk-asks", &[1], None);
    confirm_dedications(&w);
    let (f, check) = exported(&w, &scope(&w, FULL, None), "key");
    let import = imported(&scope(&w, FULL, None), ["--file", &f]);
    let confirm = say(&[
        "zether-anon-view-key-check-confirm",
        "--view",
        "v",
        "--check",
        &check,
    ]);
    let request = say(&["zether-anon-view-request", "--view", "v", "--version", "1"]);
    let entries = say(&[
        "zether-anon-view-dedications-confirm",
        "--view",
        "v",
        "--entries",
        "[]",
    ]);
    for (l, key) in [(&confirm, "check"), (&entries, "dedications")] {
        let o = registration_tests::typed(&w, &[import.clone(), l.clone()], "y\nn\n");
        assert_eq!(code(&o), "NotConfirmed", "{l}: {}", err(&o));
        assert!(!lines(&o)[2][key].is_null(), "{l}");
    }
    let not = say(&[
        "zether-anon-view-key-check-confirm",
        "--view",
        "v",
        "--check",
        &hex(&[2; 32]),
    ]);
    let o = registration_tests::typed(&w, &[import.clone(), not], "y\ny\n");
    assert_eq!(code(&o), "Argument", "another check");
    let o = registration_tests::typed(&w, &[import.clone(), request.clone()], "y\ny\n");
    assert_eq!(code(&o), "ViewKeyCheckUnconfirmed", "{}", err(&o));
    // beside another seed
    let o = w.by(
        &[],
        &[
            "vault",
            "generate",
            "--label",
            "b",
            "--vault-passphrase-fd",
            "4",
        ],
        "no\n",
    );
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    w.seed = lines(&o)[0]["seed"]["id"].as_str().unwrap().into();
    let import = imported(&scope(&w, FULL, None), ["--file", &f]);
    let l = [import, confirm, request];
    let o = registration_tests::typed(&w, &l, "y\ny\nn\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let v = lines(&o);
    assert_eq!(v[1]["value"]["own_seed"], false);
    assert!(
        v[4]["address"]
            .as_str()
            .unwrap()
            .contains("another holder's"),
        "{}",
        v[4]
    );
    let o = registration_tests::typed(&w, &l, "y\ny\ny\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(lines(&o)[5]["request"].is_string());
}

/// The scan and the notes of a handle run on the pool's pages; an opening of no form is refused by the SDK.
#[test]
fn a_view_handle_scans_the_pool() {
    let (w, _r) = world("vk-scan", &[1], None);
    let token = pool_world::pool(&w, "lineage_bundle", "final");
    let req = json!({"seed": w.seed, "key": {"Ua": {"seed": w.seed, "kind": P256, "account": 0, "index": 0}}, "chain": "local",
        "token": token, "version": 1});
    let args = [
        "confidential",
        "zether-anon-dedications-confirm",
        "--req",
        &req.to_string(),
        "--entries",
        "[]",
    ];
    assert_eq!(code(&w.run(&args, "y\n")), "Ok");
    let mut s = scope(&w, FULL, None);
    s["token"] = json!(token);
    let (f, _) = exported(&w, &s, "key");
    let mut live = Live::new(&w);
    live.say(imported(&s, ["--file", &f]), 2);
    let scan = live.say(say(&["zether-anon-view-scan", "--view", "v"]), 1);
    assert!(scan[0].is_object(), "{}", scan[0]);
    let notes = live.say(say(&["zether-anon-view-notes", "--view", "v"]), 1);
    assert!(!notes[0].is_null(), "{}", notes[0]);
    let bad = say(&[
        "zether-anon-view-import-opening",
        "--view",
        "v",
        "--opening",
        "{}",
    ]);
    assert_eq!(live.refused(bad), "OpeningRefused");
}

/// No spending command takes a view handle (the tier's refusal is the handle's type): a handle is an input of the view calls alone.
#[test]
fn no_spending_command_takes_a_view_handle() {
    let mut n = 0;
    for x in commands()["commands"].as_array().unwrap() {
        let has = |f: &str| x["flags"].as_array().unwrap().iter().any(|y| y == f);
        let sdk = x["sdk"].as_str().unwrap();
        // the PQZ pool's have their own test
        let pqz = sdk.contains("::pqz_anon_view_") || sdk.starts_with("PqzAnonViewKey::");
        if has("view") && !pqz {
            assert!(
                sdk.contains("::zether_anon_view_") || sdk.starts_with("ZetherAnonViewKey::"),
                "{sdk}"
            );
            n += 1;
        }
    }
    assert_eq!(n, 8);
}
