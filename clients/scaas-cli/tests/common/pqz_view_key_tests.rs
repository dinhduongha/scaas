// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's view keys through the binary (PQP-0114, PQP-0122, PQP-0126; PQZ pool L6 Task 9): the key's bytes go to a new file of
//! the owner's alone and come from a file or a descriptor, after the SDK's own notice of who watches is answered. The file's write and
//! read are both pools' ([`super::view_key_tests`]). Every refusal beside its control. UNAUDITED.
use super::pqz_receive_tests::{confirm_dedications, on, FAMILY};
use super::receive_tests::Live;
use super::registry_world::*;
use super::view_key_tests::{between, command, go, path, piped_on_a_terminal, say};
use super::zether_world::{be, hex, map_slot, put};
use super::*;
use scaas_ua::facade::pqz_pool::{POOL_VIEW_DEDICATIONS_MAX, POOL_VIEW_KEY_MAX};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const EXPORT: [&str; 2] = ["confidential", "pqz-anon-view-key-export"];
const IMPORT: [&str; 2] = ["confidential", "pqz-anon-view-key-import"];

/// The seed's UA has the payment KEM versions `versions`, on a chain with the token's pool.
fn world(tag: &str, versions: &[u64]) -> World {
    let (w, _r) = super::pqz_receive_tests::world(tag, versions, None);
    pqz_world::pool(&w, TOKEN).lock().unwrap().kems = kems(versions);
    w
}

fn scope(w: &World, tier: &str, version: Option<u64>) -> Value {
    json!({"seed": w.seed, "ua": hex(&ua(P256)), "chain": "local", "tier": tier, "version": version})
}

/// The key of `scope` exported to the new file `name`: its path, and the check both sides show.
fn exported(w: &World, scope: &Value, name: &str) -> (String, String) {
    let (f, s) = (path(w, name), scope.to_string());
    let args = [&EXPORT[..], &["--scope", &s, "--out-file", &f]].concat();
    let o = w.run(&args, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    (f, lines(&o)[1]["check"].as_str().unwrap().into())
}

/// An export shows the SDK's terms and lines and what a key of its tier means, and asks before the key exists; the key goes to a new
/// file only its owner opens, and no byte of it but `check` to stdout, stderr or the answer.
#[test]
fn a_pqz_export_writes_its_key_to_a_new_file_alone() {
    let w = world("pqz-vk-export", &[1]);
    confirm_dedications(&w);
    for (tier, version, reads) in [
        ("Incoming", Some(1), "one payment KEM version"),
        ("Incoming", None, "every payment KEM version"),
        ("Full", None, "in every pool on every chain"),
    ] {
        let s = scope(&w, tier, version).to_string();
        let o = w.run(
            &["confidential", "pqz-anon-view-key-terms", "--scope", &s],
            "",
        );
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let terms = lines(&o)[0].clone();
        assert!(terms["means"].to_string().contains(reads), "{terms}");
        assert!(terms["means"].to_string().contains("cannot be revoked"));
        let said = terms["lines"].to_string();
        assert!(
            said.contains("pqz_anon_publish_kem"),
            "the SDK's lines: {said}"
        );
        assert_eq!(terms["terms"]["check"], terms["check"]);
        let f = path(&w, &format!("key-{tier}-{}", version.is_some()));
        let args = [&EXPORT[..], &["--scope", &s, "--out-file", &f]].concat();
        let o = w.run(&args, "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(
            std::fs::symlink_metadata(&f).is_err(),
            "written before the answer"
        );
        assert_eq!(
            lines(&o)[0]["export"],
            terms,
            "what the call without a key shows"
        );
        let o = w.run(&args, "y\n");
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        let want = json!({"file": f, "scope": scope(&w, tier, version), "check": terms["check"]});
        assert_eq!(lines(&o)[1], want);
        let m = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600, "{m:o}");
        let key = std::fs::read(&f).unwrap();
        let (body, check) = key.split_at(key.len() - 32);
        assert_eq!(hex(check), terms["check"], "the file holds the key");
        // the tier, the scope and the UA are shown; the seed and the keys that follow them are not
        let secret = &body[34..34 + 96];
        let text = [&o.stdout[..], &o.stderr[..]].concat();
        let lower = String::from_utf8_lossy(&text).to_lowercase();
        for at in secret.windows(8) {
            assert!(!lower.contains(&hex(at)[2..]), "the key's bytes in hex");
            assert!(!text.windows(8).any(|x| x == at), "the key's raw bytes");
        }
    }
}

/// An export replaces nothing: a taken path is refused before anything is read or asked, one taken while the question stood at the write.
#[test]
fn a_pqz_export_replaces_nothing() {
    let w = world("pqz-vk-taken", &[1]);
    confirm_dedications(&w);
    let s = scope(&w, "Incoming", Some(1)).to_string();
    let args = |f: &str| [EXPORT[0], EXPORT[1], "--scope", &s, "--out-file", f].map(String::from);
    let old = w.file("old", "mine", 0o644);
    let link = path(&w, "link");
    std::os::unix::fs::symlink(&old, &link).unwrap();
    let kept = || {
        assert_eq!(std::fs::read(&old).unwrap(), b"mine");
        let m = std::fs::metadata(&old).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o644);
    };
    for f in [&old, &link] {
        let before = w.asked();
        let o = w.run(&args(f).each_ref().map(String::as_str), "y\n");
        assert_eq!(code(&o), "Argument", "{}", err(&o));
        let asked = (w.asked(), out(&o));
        assert_eq!(asked, (before, String::new()), "asked for a taken path");
        kept();
    }
    let late = path(&w, "late");
    let takes = |_: &Value| std::os::unix::fs::symlink(&old, &late).unwrap();
    let all = args(&late);
    let o = between(&w, &[], &all.each_ref().map(String::as_str), takes, "y\n");
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    kept();
    let new = args(&path(&w, "new"));
    let o = w.run(&new.each_ref().map(String::as_str), "y\n");
    assert_eq!(code(&o), "Ok", "control: {}", err(&o));
}

/// The key comes from a private file or a descriptor within the wire form's own length, never from a flag's value or the environment.
#[test]
fn a_pqz_import_reads_a_file_or_a_descriptor_alone() {
    let w = world("pqz-vk-import", &[1]);
    confirm_dedications(&w);
    let s = scope(&w, "Incoming", Some(1));
    let (f, check) = exported(&w, &s, "key");
    let s = s.to_string();
    let import = |more: &[&str], stdin: &str, key: Option<&str>| {
        let args = [&IMPORT[..], &["--scope", &s], more].concat();
        go(&w, &[], &args, stdin.as_bytes(), key)
    };
    let value = hex(&std::fs::read(&f).unwrap());
    let o = import(&["--view-key", &value], "y\n", None);
    assert_eq!(code(&o), "Argument", "{}", err(&o));
    assert!(!err(&o).contains(&value[2..40]), "echoed");
    let mut c = command(&w, &[], &[&IMPORT[..], &["--scope", &s]].concat(), None);
    c.env("SCAAS_VIEW_KEY", &value).env("VIEW_KEY", &value);
    let mut p = c.spawn().unwrap();
    let _ = p.stdin.take().unwrap().write_all(b"y\n");
    let o = p.wait_with_output().unwrap();
    assert_eq!(code(&o), "Argument", "from the environment");
    let o = import(&["--file", &f, "--view-key-fd", "5"], "y\n", Some(&f));
    assert_eq!(code(&o), "Argument", "two sources");
    let ways: [(&[&str], _); 2] = [
        (&["--file", &f], None),
        (&["--view-key-fd", "5"], Some(f.as_str())),
    ];
    for (more, key) in ways {
        let o = import(more, "y\n", key);
        assert_eq!(code(&o), "Ok", "{more:?}: {}", err(&o));
        let got = lines(&o)[1]["value"].clone();
        assert_eq!(got["check"], check, "both sides show one value");
        assert_eq!(got["confirmed"], false, "{got}");
        assert_eq!(code(&import(more, "n\n", key)), "NotConfirmed");
    }
    let open = w.file("open", "", 0o600);
    std::fs::copy(&f, &open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o640)).unwrap();
    let from = |f: &str| code(&import(&["--file", f], "y\n", None));
    assert_eq!(from(&open), "FileUnreadable", "the group reads it");
    let long = w.file("long", &"k".repeat(POOL_VIEW_KEY_MAX + 1), 0o600);
    assert_eq!(from(&long), "FileTooLarge");
    let o = import(&["--view-key-fd", "5"], "y\n", Some(&long));
    assert_eq!(code(&o), "FileTooLarge");
    let most = w.file("most", &"k".repeat(POOL_VIEW_KEY_MAX), 0o600);
    assert_eq!(from(&most), "Argument", "control: the SDK's refusal");
}

/// The notice is the SDK's, names the UA watched and is answered before the key is opened or a node is asked.
#[test]
fn a_pqz_import_is_told_who_watches_before_anything_is_read() {
    let w = world("pqz-vk-notice", &[1]);
    confirm_dedications(&w);
    let s = scope(&w, "Full", None);
    let (f, _) = exported(&w, &s, "key");
    let s = s.to_string();
    let call = "pqz-anon-view-key-import-notice";
    let o = w.run(&["confidential", call, "--scope", &s], "");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let notice = lines(&o)[0]["notice"].clone();
    assert!(
        notice.as_str().unwrap().contains(&hex(&ua(P256))),
        "{notice}"
    );
    let args = |f: &str| [IMPORT[0], IMPORT[1], "--scope", &s, "--file", f].map(String::from);
    let before = w.asked();
    for file in [&f, &path(&w, "absent")] {
        let o = w.run(&args(file).each_ref().map(String::as_str), "n\n");
        assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
        assert!(err(&o).contains("nothing was read"));
        assert_eq!(lines(&o)[0]["notice"], notice, "the SDK's words");
    }
    assert_eq!(w.asked(), before, "a node was asked before the answer");
    let o = w.run(&args(&f).each_ref().map(String::as_str), "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(w.asked() > before, "control");
}

/// The registry is read under the UA the user named; a key of another UA is refused with no read under the one its bytes name.
#[test]
fn a_pqz_import_reads_under_the_named_ua_alone() {
    let w = world("pqz-vk-other-ua", &[1]);
    confirm_dedications(&w);
    let (f, _) = exported(&w, &scope(&w, "Incoming", None), "key");
    let (own, other) = (ua(P256), ua(ED25519));
    let kind = map_slot(&other, &be(0));
    put(&w.chain, World::REGISTRY, &kind, &be(ED25519.into()));
    let list = |ua: &[u8; 32]| hex(&map_slot(&be(FAMILY), &map_slot(ua, &be(29))))[2..].to_string();
    let import = |ua: &[u8; 32]| {
        let mut s = scope(&w, "Incoming", None);
        s["ua"] = json!(hex(ua));
        w.chain.lock().unwrap().requests.clear();
        let s = s.to_string();
        let args = [&IMPORT[..], &["--scope", &s, "--file", &f]].concat();
        let o = w.run(&args, "y\n");
        let c = w.chain.lock().unwrap();
        // the list as a storage word, or by its view
        let named = |ua: &[u8; 32]| (list(ua), hex(ua)[2..].to_string());
        let read = |ua| {
            let (slot, word) = named(ua);
            let mut q = c.requests.iter();
            q.any(|q| q.contains(&slot) || q.contains(&word))
        };
        (read(&own), read(&other), code(&o))
    };
    assert_eq!(import(&other), (false, true, "Argument".into()));
    assert_eq!(import(&own), (true, false, "Ok".into()), "control");
}

/// The largest shared key goes through a file, a descriptor and stdin. A key on stdin is never taken as the notice's answer: `--yes` or
/// the terminal gives it, else `NoTerminal`, and answered `n` no byte of it is read.
#[test]
fn a_large_pqz_key_never_answers_its_own_notice() {
    let most = POOL_VIEW_DEDICATIONS_MAX as u64;
    let versions: Vec<u64> = (1..=most + 1).collect();
    let w = world("pqz-vk-large", &versions);
    let entry = |v: u64| {
        json!({"chain_uid": fake_chain::uid(), "token": format!("0x{v:040x}"), "version": v})
            .to_string()
    };
    let entries: Vec<String> = (2..=most + 1).map(entry).collect();
    let more: Vec<&str> = entries.iter().flat_map(|e| ["--entries", e]).collect();
    let o = on(&w, "dedications-confirm", &more, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let s = scope(&w, "Incoming", None);
    let (f, check) = exported(&w, &s, "key");
    let key = std::fs::read(&f).unwrap();
    assert!(key.len() > 1 << 16, "{} B", key.len());
    let s = s.to_string();
    let args = |more: &[&'static str]| [&IMPORT[..], &["--scope", s.as_str()], more].concat();
    let same = |o: &Output| {
        assert_eq!(code(o), "Ok", "{}", err(o));
        assert_eq!(lines(o)[1]["value"]["check"], check);
    };
    let file = [&IMPORT[..], &["--scope", &s, "--file", &f]].concat();
    same(&w.run(&file, "y\n"));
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
    for stdin in [key.clone(), [b"y\n", &key[..]].concat()] {
        let o = go(&w, &[], &zero, &stdin, None);
        assert_eq!(code(&o), "NoTerminal", "{}", err(&o));
    }
    let (o, left) = piped_on_a_terminal(&w, &zero, &f, "n\n");
    let got = (code(&o), left);
    assert_eq!(got, ("NotConfirmed".into(), key.len()), "{}", err(&o));
    assert_eq!(w.asked(), before, "a node was asked before the answer");
    let (o, left) = piped_on_a_terminal(&w, &zero, &f, "y\n");
    same(&o);
    assert_eq!(left, 0);
}

/// The session line that imports the key in `f` as `v`.
fn imported(s: &Value, source: [&str; 2]) -> Value {
    let [call, of] = [IMPORT[1], &s.to_string()];
    json!([
        "--as",
        "v",
        "confidential",
        call,
        "--scope",
        of,
        source[0],
        source[1]
    ])
}

/// A handle lives in its session by its name: its scope, what it shows, its check confirmed, an export below its tier, a request, its
/// dedications, a scan and its notes. A request waits for the confirmed check. Stdin carries the session's commands, so no key comes by it.
#[test]
fn a_pqz_view_handle_is_kept_by_its_name() {
    let w = world("pqz-vk-session", &[1]);
    confirm_dedications(&w);
    let s = scope(&w, "Full", None);
    let (f, check) = exported(&w, &s, "key");
    let line = imported(&s, ["--file", &f]);
    let request = [
        "pqz-anon-view-request",
        "--view",
        "v",
        "--token",
        TOKEN,
        "--version",
        "1",
    ];
    let mut early = Live::new(&w);
    early.say(line.clone(), 2);
    assert_eq!(early.refused(say(&request)), "ViewKeyCheckUnconfirmed");

    let mut live = Live::new(&w);
    let v = live.say(line, 2);
    assert_eq!(v[1]["handle"], "v");
    let shown = v[1]["value"].clone();
    assert_eq!(shown["check"], check);
    let mut one = |call: &str| {
        let line = json!(["pqz-anon-view-key", call, "--view", "v"]);
        live.say(line, 1).remove(0)
    };
    assert_eq!((one("scope"), one("shown")), (s.clone(), shown));
    let call = "pqz-anon-view-key-check-confirm";
    let v = live.say(say(&[call, "--view", "v", "--check", &check]), 2);
    assert_eq!(v[0]["check"], check);
    let (below, incoming) = (path(&w, "below"), scope(&w, "Incoming", None).to_string());
    let export = |s: &str, f: &str| {
        let head = [EXPORT[1], "--scope", s, "--from", "v", "--out-file", f];
        say(&head)
    };
    assert_eq!(live.say(export(&incoming, &below), 2)[1]["file"], below);
    let call = "pqz-anon-view-dedications-confirm";
    let entries = say(&[call, "--view", "v", "--entries", "[]"]);
    assert_eq!(live.say(entries, 2)[0]["dedications"], json!([]));
    let v = live.say(say(&request), 2);
    assert_eq!(v[0]["token"], TOKEN);
    let form: Value = serde_json::from_str(v[1]["request"].as_str().unwrap()).unwrap();
    assert_eq!(form["kemVersion"], "0x0000000000000001");
    let on = |call: &str| say(&[call, "--view", "v", "--token", TOKEN]);
    for call in ["pqz-anon-view-scan", "pqz-anon-view-notes"] {
        let got = live.say(on(call), 1).remove(0);
        assert_eq!(got["notes"], json!([]), "{call}: {got}");
        assert!(got["block"].is_u64(), "{call}: {got}");
    }
    let above = path(&w, "above");
    let got = live.refused(export(&s.to_string(), &above));
    assert_eq!(got, "AnonTierRefused");
    assert!(std::fs::metadata(&above).is_err());

    let by = |fd: &str| imported(&s, ["--view-key-fd", fd]);
    let session = |l: &[Value]| {
        let text: String = l.iter().map(|x| format!("{x}\n")).collect();
        code(&go(&w, &["--yes"], &["session"], text.as_bytes(), Some(&f)))
    };
    assert_eq!(session(&[by("0")]), "Argument");
    assert_eq!(session(&[by("5"), by("5")]), "SecretFdReused");
    assert_eq!(session(&[by("5")]), "Ok", "control");
}

/// The payment KEM versions of the receiver, with their hashes.
pub fn kems(versions: &[u64]) -> Vec<([u8; 32], u64, [u8; 32])> {
    let (w, ua) = (wallet(), ua(P256));
    let one = |v: &u64| {
        let k = w.payment_kem_key(ua, FAMILY as u8, *v).unwrap();
        (ua, *v, k.kem_pk_hash())
    };
    versions.iter().map(one).collect()
}

/// Each command of a handle that acts on an answer shows what it is about and does nothing on `n`.
#[test]
fn every_pqz_view_confirm_shows_and_refuses() {
    let w = world("pqz-vk-asks", &[1]);
    confirm_dedications(&w);
    let s = scope(&w, "Full", None);
    let (f, check) = exported(&w, &s, "key");
    let import = imported(&s, ["--file", &f]);
    let asks = |l: &[Value], answers: &str| registration_tests::typed(&w, l, answers);
    let confirm = |c: &str| {
        say(&[
            "pqz-anon-view-key-check-confirm",
            "--view",
            "v",
            "--check",
            c,
        ])
    };
    let request = [
        "pqz-anon-view-request",
        "--view",
        "v",
        "--token",
        TOKEN,
        "--version",
        "1",
    ];
    let call = "pqz-anon-view-dedications-confirm";
    let entries = say(&[call, "--view", "v", "--entries", "[]"]);
    for (l, key) in [
        (confirm(&check), "check"),
        (say(&request), "address"),
        (entries, "dedications"),
    ] {
        let o = asks(&[import.clone(), l.clone()], "y\nn\n");
        assert_eq!(code(&o), "NotConfirmed", "{l}: {}", err(&o));
        assert!(!lines(&o)[2][key].is_null(), "{l}");
    }
    let o = asks(&[import.clone(), confirm(&hex(&[2; 32]))], "y\ny\n");
    assert_eq!(code(&o), "Argument", "another check");
    let o = asks(&[import, confirm(&check), say(&request)], "y\ny\ny\n");
    assert_eq!(code(&o), "Ok", "control: {}", err(&o));
    // the check compared once holds for the same bytes imported again
    let s = s.to_string();
    let args = [&IMPORT[..], &["--scope", &s, "--file", &f]].concat();
    let o = w.run(&args, "y\n");
    assert_eq!(lines(&o)[1]["value"]["confirmed"], true, "{}", err(&o));
}

/// No spending command takes a view handle (the tier's refusal is the handle's type): a handle is an input of the view calls, and of the
/// four over a group's records: three refuse it by name (`AnonTierRefused`), and the custody check, which reads with it, approves nothing.
#[test]
fn no_pqz_spending_command_takes_a_view_handle() {
    let all = commands();
    let takes = |x: &&Value| {
        let f = x["flags"].as_array().unwrap();
        x["sdk"].as_str().unwrap().contains("pqz_anon_")
            && f.iter().any(|y| y == "view" || y == "from")
    };
    let (of, group): (Vec<&str>, Vec<&str>) = all["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter(takes)
        .map(|x| x["sdk"].as_str().unwrap())
        .partition(|s| !s.ends_with("_propose") && !s.contains("_custody_"));
    assert_eq!(group.len(), 4, "{group:?}");
    assert!(of.iter().all(|s| s.contains("::pqz_anon_view_")), "{of:?}");
    assert_eq!(of.len(), 8, "{of:?}");
}
