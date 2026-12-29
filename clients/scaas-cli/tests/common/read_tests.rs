// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's reading commands through the binary (ZAP-0077, ZAP-0078, ZAP-0082; Zether pool L6 Task 4): each state and amount as the
//! SDK names it, an ASP's list from a file, an opening taken with no request after it, a custody check that approves nothing by
//! itself. UNAUDITED.
use super::pool_world::*;
use super::receive_tests::world;
use super::registry_world::*;
use super::zether_world::{add, be, hex, map_slot, put};
use super::*;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::ua_portable::{MsigMember, MsigStructure};
use scaas_ua::wallet::{Network, Signer};
use serde_json::json;

pub const V: u64 = 1000;

/// What a wallet would have to be told to read again.
pub const REREADS: [&str; 5] = ["replay", "reread", "read again", "scan again", "rescan"];

pub fn scan_req(w: &World, token: &str) -> String {
    json!({"seed": w.seed, "ua": hex(&ua(P256)), "chain": "local", "token": token}).to_string()
}

pub fn pool_cmd(w: &World, call: &str, args: &[&str]) -> Output {
    let call = format!("zether-anon-{call}");
    w.run(&[&["confidential", &call], args].concat(), "")
}

pub fn only(o: &Output) -> Value {
    assert_eq!(code(o), "Ok", "{}", err(o));
    lines(o)[0].clone()
}

fn line(v: &Value, root: u64) -> Value {
    let all = v["notes"].as_array().unwrap();
    all.iter()
        .find(|n| n["root"] == root)
        .cloned()
        .unwrap_or(Value::Null)
}

/// What the chain was asked since the last call, each request without its id, in one order.
pub fn requests(w: &World) -> Vec<String> {
    let sent = std::mem::take(&mut w.chain.lock().unwrap().requests);
    let mut all = vec![];
    for r in sent {
        let v: Value = serde_json::from_str(&r).unwrap();
        let of = |q: &Value| json!([q["method"], q["params"]]).to_string();
        match v.as_array() {
            Some(b) => all.extend(b.iter().map(of)),
            None => all.push(of(&v)),
        }
    }
    all.sort();
    all
}

/// `w`'s user profile as it is now, kept under `name`.
pub fn keep(w: &World, name: &str) {
    let to = w.dir.join(name);
    let o = Command::new("cp")
        .args(["-a", &w.base[2]])
        .arg(&to)
        .status();
    assert!(o.unwrap().success());
}

/// `w` on the user profile kept under `name`.
pub fn back(w: &mut World, name: &str) {
    w.base[2] = w.dir.join(name).to_str().unwrap().into();
}

/// The files of the directory `d`: their paths and lengths.
pub fn stored(d: &std::path::Path) -> Vec<(String, u64)> {
    let mut all = vec![];
    for e in std::fs::read_dir(d).unwrap() {
        let e = e.unwrap();
        match e.metadata().unwrap() {
            m if m.is_dir() => all.extend(stored(&e.path())),
            m => all.push((e.path().to_string_lossy().into_owned(), m.len())),
        }
    }
    all.sort();
    all
}

/// The length of the user profile's export, and what its preview lists.
pub fn export(w: &World, name: &str) -> (u64, String) {
    let file = w.dir.join(format!("{name}.scaasx"));
    let (x, dd) = (file.to_str().unwrap(), w.base[2].as_str());
    let make = [
        "--data-dir",
        dd,
        "--profile-passphrase-fd",
        "3",
        "profile",
        "export",
        "--path",
        x,
        "--confirm-name-fd",
        "4",
        "--export-passphrase-fd",
        "5",
    ];
    let o = run_fds(&make, "", &[], &[PPASS, "default", XPASS]);
    assert!(o.status.success(), "{}", err(&o));
    let list = [
        "--json",
        "--data-dir",
        dd,
        "profile",
        "import-preview",
        "--path",
        x,
        "--export-passphrase-fd",
        "3",
    ];
    let o = run_fds(&list, "", &[], &[XPASS]);
    assert!(o.status.success(), "{}", err(&o));
    (std::fs::metadata(&file).unwrap().len(), out(&o))
}

/// A world whose seed holds one public deposit of [`V`] in the pool, and nothing scanned yet.
fn holding(tag: &str) -> (World, String, Deposit) {
    let (w, _r) = world(tag, &[1], None);
    let token = pool(&w, "lineage_bundle", "final");
    let me = ua(P256);
    let d = deposited(
        &w,
        &token,
        (&handle(WORDS, me, &token), &me),
        V,
        None,
        false,
    );
    (w, token, d)
}

/// The scan prints a note with its state and its amount under the SDK's names; the notes are the last scan's, read from no node.
#[test]
fn a_scan_prints_the_notes_and_the_notes_ask_nothing() {
    let (w, token, d) = holding("rd-scan");
    let req = scan_req(&w, &token);
    let none = only(&pool_cmd(
        &w,
        "notes",
        &as_flags(&serde_json::from_str(&req).unwrap())
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    ));
    assert_eq!((&none["block"], &none["notes"]), (&Value::Null, &json!([])));
    let got = only(&pool_cmd(&w, "scan", &["--req", &req]));
    let n = line(&got, d.at);
    assert_eq!(n["state"], "Spendable", "{got}");
    assert_eq!(
        (&n["value"], &n["live_value"]),
        (
            &json!({"Value": {"amount": "1000"}}),
            &json!({"Value": {"amount": "1000"}})
        )
    );
    assert_eq!(n["label"], hex(&d.label));
    assert!(
        got.get("older_root").is_none() && got.get("asp_files_refused").is_none(),
        "{got}"
    );
    requests(&w);
    let kept = only(&pool_cmd(
        &w,
        "notes",
        &as_flags(&serde_json::from_str(&req).unwrap())
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    ));
    assert_eq!(kept, got);
    assert!(
        !requests(&w)
            .iter()
            .any(|r| r.to_lowercase().contains(&token[2..])),
        "the notes asked a node"
    );
    assert_eq!(
        only(&pool_cmd(&w, "replay", &["--req", &req])),
        got,
        "the whole pool read again"
    );
}

/// ZAP-0026's lists from files: a newer list that is missing, too large or malformed is refused alone, by its file and code, and the
/// scan runs: the older list's note is spendable using an older root, with what that means; no older list, no verified witness.
#[test]
fn an_asp_list_file_is_refused_alone() {
    let small = |n: u8| -> [u8; 32] {
        let mut w = [0; 32];
        w[31] = n;
        w
    };
    for (i, (bad, held, state)) in [
        (Some("FileUnreadable"), true, "SpendableOlderRoot"),
        (Some("FileTooLarge"), true, "SpendableOlderRoot"),
        (Some("AspListRefused"), true, "SpendableOlderRoot"),
        (Some("FileUnreadable"), false, "NoVerifiedWitness"),
        (Some("FileTooLarge"), false, "NoVerifiedWitness"),
        (Some("AspListRefused"), false, "NoVerifiedWitness"),
        (None, true, "Spendable"),
    ]
    .into_iter()
    .enumerate()
    {
        let (w, token, d) = holding(&format!("rd-asp-{i}"));
        let old = leaf_list(&[(0, small(1)), (7, if held { d.label } else { small(9) })]);
        let new = leaf_list(&[(0, small(2)), (3, d.label)]);
        posted(&w, &token, &[old.1, new.1]);
        let at = |n: &str| w.dir.join(n).to_str().unwrap().to_owned();
        let (older, newer) = (at("older"), at("newer"));
        std::fs::write(&older, &old.0).unwrap();
        match bad {
            Some("FileUnreadable") => {}
            Some("FileTooLarge") => {
                // the valid list, and more after it than a list may have
                std::fs::write(&newer, &new.0).unwrap();
                std::fs::File::options()
                    .write(true)
                    .open(&newer)
                    .unwrap()
                    .set_len(360_001)
                    .unwrap();
            }
            Some(_) => std::fs::write(&newer, &new.0[..35]).unwrap(),
            None => std::fs::write(&newer, &new.0).unwrap(),
        }
        // the refused one first: it stops nothing after it
        let req = scan_req(&w, &token);
        let got = only(&pool_cmd(
            &w,
            "scan",
            &["--req", &req, "--asp-file", &newer, "--asp-file", &older],
        ));
        assert_eq!(line(&got, d.at)["state"], state, "{i}: {got}");
        let refused = bad.map(|c| json!([{"file": newer, "code": c}]));
        assert_eq!(got.get("asp_files_refused"), refused.as_ref(), "{i}");
        let risk = got["older_root"].as_str().unwrap_or("");
        assert_eq!(
            risk.contains("at risk"),
            state == "SpendableOlderRoot",
            "{i}: {got}"
        );
    }
}

/// ZAP-0078's Change of 2026-12-27 through the binary: a spend record that does not read leaves its line `Waiting`, with no amount
/// and no word of another read, and asks what one that reads asks, in this process and in the next on the same user profile.
#[test]
fn a_line_that_does_not_read_waits_and_says_no_more() {
    let (mut w, token, d) = holding("rd-waits");
    let me = ua(P256);
    let nf = nullifier(&w, &token, &handle(WORDS, me, &token), &d);
    let req = scan_req(&w, &token);
    let (storage, head) = {
        let c = w.chain.lock().unwrap();
        (c.storage.clone(), (c.finalized, c.head))
    };
    keep(&w, "reads");
    keep(&w, "not");
    let mut sent = vec![];
    // a ragequit of the note ends its line; a withdraw cannot leave its change at the leaf it spends,
    // and no public word says otherwise
    for (name, kind, change) in [("reads", 2, 0), ("not", 1, d.at as u32)] {
        back(&mut w, name);
        {
            let mut c = w.chain.lock().unwrap();
            c.storage = storage.clone();
            (c.finalized, c.head) = head;
        }
        spent(&w, &token, &nf, kind, change, V);
        requests(&w);
        for _ in 0..2 {
            let o = pool_cmd(&w, "scan", &["--req", &req]);
            let got = only(&o);
            sent.push(requests(&w));
            let n = line(&got, d.at);
            if kind == 2 {
                assert!(
                    n.is_null() || n["position"].is_null(),
                    "the control reads: {n}"
                );
            } else {
                assert_eq!(n["state"], "Waiting", "{got}");
                assert_eq!(n["live_value"], "Unknown");
                let said = format!("{}{}", out(&o), err(&o)).to_lowercase();
                for r in REREADS {
                    assert!(!said.contains(r), "{r}: {said}");
                }
            }
            let mut c = w.chain.lock().unwrap();
            c.finalized += 2;
            c.head += 2;
        }
    }
    assert!(!sent[0].is_empty());
    assert_eq!(sent[0], sent[2], "this scan");
    assert_eq!(sent[1], sent[3], "the next one");
}

/// An opening resent by its payer (ZAP-0054): merged or refused, the binary asks the chain the same and nothing after its answer.
#[test]
fn an_import_asks_the_same_whatever_it_took() {
    let (mut w, _r) = world("rd-import", &[1], None);
    let token = pool(&w, "lineage_bundle", "final");
    let mine = handle(WORDS, ua(P256), &token);
    let payer = wallet().ua_key(P256, 0, 1).unwrap().ua().unwrap();
    let h = handle(WORDS, payer, &token);
    let hash = mine.kem_pk_hash(1).unwrap();
    let ask = mine.issue_request(1, 1, &hash).unwrap();
    let d = deposited(&w, &token, (&h, &payer), V, Some(&ask), true);
    let all = leaves(&w, &token);
    let opening = call(&h, "poolResend", &json!({"request": ask, "keptKemPkHash": hex(&hash),
        "from": {"deposit": {"v": V, "source": 2, "nonce": d.nonce, "salt": d.salt}}, "leafIndex": d.at,
        "run": {"start": 0, "pages": [all.iter().map(|l| hex(l)).collect::<Vec<_>>()], "nextIndex": all.len(), "deliveries": []},
        "creator": false}))["resend"].clone();
    let mut other = opening.clone();
    other["leafIndex"] = json!(format!("0x{:016x}", d.at - 1));
    let req = scan_req(&w, &token);
    assert!(
        line(&only(&pool_cmd(&w, "scan", &["--req", &req])), d.at).is_null(),
        "its delivery is lost"
    );
    keep(&w, "took");
    keep(&w, "refused");
    let mut sent = vec![];
    for (name, o) in [("took", &opening), ("refused", &other)] {
        back(&mut w, name);
        requests(&w);
        let o = pool_cmd(
            &w,
            "import-opening",
            &["--req", &req, "--opening", &o.to_string()],
        );
        sent.push(requests(&w));
        if name == "took" {
            let n = only(&o);
            assert_eq!(
                (&n["root"], &n["value"]),
                (&json!(d.at), &json!({"Value": {"amount": "1000"}}))
            );
        } else {
            assert_eq!(code(&o), "OpeningRefused", "{}", err(&o));
            assert_eq!(out(&o), "");
        }
    }
    assert!(!sent[0].is_empty());
    assert_eq!(sent[0], sent[1]);
}

/// The other reads answer by name: a payee with no published request, the versions of the seed's own UA, the auditor's scan with an
/// amount only where the chain or this key gives one, the reference string with no source and with none that answers.
#[test]
fn the_other_reads_answer_by_name() {
    let (w, token, d) = holding("rd-other");
    let o = pool_cmd(
        &w,
        "published-request",
        &[
            "--chain",
            "local",
            "--payee",
            &hex(&ua(P256)),
            "--token",
            &token,
        ],
    );
    assert_eq!(code(&o), "AnonRequestNone", "{}", err(&o));
    let mut r = receive_request(&w.seed, 1);
    r["token"] = json!(token);
    let flags = |v: &Value| as_flags(v);
    let args = flags(&r);
    let v = only(&pool_cmd(
        &w,
        "versions",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ));
    let listed = v["versions"].as_array().unwrap();
    assert_eq!((listed.len(), &listed[0]["version"]), (1, &json!(1)), "{v}");
    let args = flags(&json!({"seed": w.seed, "account": 0, "chain": "local", "token": token}));
    let v = only(&pool_cmd(
        &w,
        "audit-scan",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ));
    let rows = v["deposits"].as_array().unwrap();
    let own = rows.iter().find(|x| x["label"] == hex(&d.label)).unwrap();
    assert_eq!(own["amount"], json!({"Public": {"amount": "1000"}}));
    // no copy, or not this key's: a word, never an amount
    let words: Vec<&Value> = rows
        .iter()
        .map(|x| &x["amount"])
        .filter(|a| a.get("Public").is_none())
        .collect();
    assert!(
        !words.is_empty() && words.iter().all(|a| **a == "Absent" || **a == "Refused"),
        "{words:?}"
    );
    assert_eq!(only(&pool_cmd(&w, "ready", &[])), json!({"ready": false}));
    assert_eq!(
        code(&pool_cmd(&w, "load-reference", &["--chain", "local"])),
        "PoolTranscript"
    );
    let w = World::with("rd-dead", |p| {
        p["zether_pool"] = json!({"transcript": [{"url": "http://127.0.0.1:1"}], "transcript_sha256": format!("0x{}", "ab".repeat(32)),
            "valid_blocks": [64, 128]});
    });
    let o = pool_cmd(&w, "load-reference", &["--chain", "local"]);
    assert!(
        ["EndpointAllFailed", "PoolTranscript"].contains(&code(&o).as_str()),
        "{}",
        err(&o)
    );
}

/// The reference string's bytes.
fn reference() -> Vec<u8> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
    );
    std::fs::read(file).unwrap()
}

/// A source of `bytes`, slow, asked once: the first `parts` fifths of them, then it hangs up.
fn source(bytes: Vec<u8>, parts: usize) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read as _, Write as _};
    let size = bytes.len();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let serve = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let _ = c.read(&mut [0; 4096]).unwrap();
        let head =
            format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n");
        c.write_all(head.as_bytes()).unwrap();
        for part in bytes.chunks(size.div_ceil(5)).take(parts) {
            c.write_all(part).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    });
    (url, serve)
}

/// The load of the reference string says on stderr what it does, a line as it advances, and its answer is the one it had.
#[test]
fn the_reference_load_says_how_far_it_is() {
    let bytes = reference();
    let (size, sha) = (bytes.len(), hex(&scaas_ua::sha256(&bytes)));
    let (url, serve) = source(bytes, 5);
    let w = World::with("rd-load", |p| {
        p["zether_pool"] = json!({"transcript": [{"url": url}], "transcript_sha256": sha, "valid_blocks": [64, 128]});
    });
    let v = only(&pool_cmd(&w, "reference", &["--chain", "local"]));
    assert_eq!(
        v,
        json!({"size": size, "received": 0, "start": 0, "loaded": false})
    );
    let o = pool_cmd(&w, "load-reference", &["--chain", "local"]);
    serve.join().unwrap();
    assert_eq!(only(&o), json!({"ok": true}), "{}", err(&o));
    let said = err(&o);
    let told: Vec<&str> = said
        .lines()
        .filter(|l| l.starts_with("reference string: "))
        .collect();
    assert_eq!(told[0], format!("reference string: {size} bytes to load"));
    assert_eq!(
        told[told.len() - 1],
        format!("reference string: loaded, {size} bytes")
    );
    assert!((3..=13).contains(&told.len()), "{told:?}");
    assert!(!said.contains("another source"), "one source: {told:?}");
}

/// A source that breaks off: the load goes on at the next one and says so, once.
#[test]
fn the_reference_load_says_another_source() {
    let bytes = reference();
    let sha = hex(&scaas_ua::sha256(&bytes));
    let (first, broke) = source(bytes.clone(), 2);
    let (second, whole) = source(bytes, 5);
    let w = World::with("rd-load-2", |p| {
        p["zether_pool"] = json!({"transcript": [{"url": first}, {"url": second}], "transcript_sha256": sha,
            "valid_blocks": [64, 128]});
    });
    let o = pool_cmd(&w, "load-reference", &["--chain", "local"]);
    broke.join().unwrap();
    whole.join().unwrap();
    assert_eq!(only(&o), json!({"ok": true}), "{}", err(&o));
    let said = err(&o);
    let anew = said.matches(", another source").count();
    assert_eq!(anew, 1, "the second source is said once: {said}");
}

/// An `msig` 2 of 2 of the seed's native keys 0 and 1 on `w`'s registry, its Zether payment KEM version 1 published: its UA.
pub fn msig(w: &World) -> [u8; 32] {
    msig_of(w, [0, 1].map(|i| (1, native(i))), 1)
}

/// The same of any two `members`, a kind and an id each, version 1 of `family` published.
pub fn msig_of(w: &World, members: [(u16, [u8; 32]); 2], family: u8) -> [u8; 32] {
    let mut members: Vec<MsigMember> = members
        .map(|(kind, id)| MsigMember {
            kind,
            id,
            weight: 1,
        })
        .to_vec();
    members.sort_by_key(|m| m.id);
    let s = MsigStructure {
        threshold: 2,
        members,
    };
    let first = s.key_data();
    let me = scaas_ua::derive_ua(0x0120, &first, false).unwrap();
    let n = |x: u64| hex(&be(x))[2..].to_owned();
    let mut kd = hex(&first)[2..].to_owned();
    while !kd.len().is_multiple_of(64) {
        kd.push('0');
    }
    let mut of = format!("0x{}{}{}{}", n(0x20), n(2), n(0x40), n(2));
    for m in &s.members {
        of += &format!(
            "{}{}{}",
            n(m.kind.into()),
            &hex(&m.id)[2..],
            n(m.weight.into())
        );
    }
    let view = |sig: &str| {
        format!(
            "{}{}",
            &hex(&scaas_ua::keccak256(sig.as_bytes()))[..10],
            &hex(&me)[2..]
        )
    };
    let rows = [
        (
            view("registrationOf(bytes32)"),
            format!("0x{}{}{}{kd}", n(0x120), n(0x40), n(first.len() as u64)),
        ),
        (view("msigOf(bytes32)"), of),
        (
            view("msigStateOf(bytes32)"),
            format!("0x{}{}{}", n(0), n(0b11), n(0b11)),
        ),
        (view("isRegistered(bytes32)"), format!("0x{}", n(1))),
    ];
    for (call, out) in rows {
        w.chain
            .lock()
            .unwrap()
            .answers
            .push((World::REGISTRY.into(), call, out));
    }
    let key = wallet().payment_kem_key(me, family, 1).unwrap();
    let reg = |slot: [u8; 32], x: [u8; 32]| put(&w.chain, World::REGISTRY, &slot, &x);
    let of = |base: u64| map_slot(&be(family.into()), &map_slot(&me, &be(base)));
    reg(map_slot(&me, &be(0)), be(0x120));
    reg(of(29), be(1));
    reg(add(&scaas_ua::keccak256(&of(29)), 0), be(1));
    reg(map_slot(&be(1), &of(28)), key.kem_pk_hash());
    me
}

/// The member id of the seed's native EVM key `i`.
pub fn native(i: u32) -> [u8; 32] {
    let a = wallet()
        .native_key(Network::Evm, i, None)
        .unwrap()
        .address()
        .unwrap();
    let mut id = [0; 32];
    id[12..].copy_from_slice(&super::zether_world::unhex(&a.to_lowercase()));
    id
}

/// The slot of the seed's native key `i` in the `msig` of [`msig`]: its place there, and the key.
pub fn slot(w: &World, i: u32) -> (usize, Value) {
    let mut ids = [native(0), native(1)];
    ids.sort();
    let at = ids.iter().position(|x| *x == native(i)).unwrap();
    let key = json!({"Native": {"seed": w.seed, "network": "evm", "index": i}});
    (at, json!({"Member": {"index": at, "key": key}}))
}

/// Member 0's attestation of `record`, as `ua-rs` signs it once shown.
fn attested(
    h: &scaas_ua::wallet::ZetherPoolSpend,
    me: &[u8; 32],
    role: u8,
    record: &Value,
) -> Value {
    let shown = call(
        h,
        "poolCustodyAttest",
        &json!({"record": record, "shown": {}}),
    )["record"]
        .clone();
    let body = json!({"record": record, "shown": {"msig": hex(me), "member": hex(&native(0)), "role": role, "record": shown}});
    let key = kept(WORDS).native_key(Network::Evm, 0, None).unwrap();
    let signers: [&dyn Signer; 1] = [&key];
    let on = PoolHandles {
        signers: &signers,
        ..PoolHandles::default()
    };
    let out = h
        .pool_call("poolCustodyAttest", body.to_string().as_bytes(), &on)
        .unwrap();
    serde_json::from_str::<Value>(&out).unwrap()["attestation"].clone()
}

/// A custody check prints the attesting member, or none where the version's member is not verified; it approves only where the
/// request says so, and then asks; an attestation of another record is refused by name.
#[test]
fn a_custody_check_names_a_member_or_none() {
    let w = World::new("rd-custody");
    let token = pool(&w, "lineage_bundle", "final");
    let me = msig(&w);
    let h = handle(WORDS, me, &token);
    let key = wallet().payment_kem_key(me, 1, 1).unwrap();
    let (pk, hash) = (hex(&key.kem_pk()), hex(&key.kem_pk_hash()));
    let ask = h.issue_request(1, 3, &key.kem_pk_hash()).unwrap();
    let zero = hex(&[0; 32]);
    let version = json!({"KemVersion": {"version": 1, "kem_pk": pk, "kem_pk_hash": hash}});
    let request = json!({"Request": {"seq": 0, "kem_version": 1, "kem_pk_hash": zero, "k": 3, "a_k": ask["aK"]}});
    let of_version = attested(
        &h,
        &me,
        2,
        &json!({"kemRecord": {"ua": hex(&me), "family": 1, "version": 1, "kemPk": pk, "kemPkHash": hash}}),
    );
    let of_request = attested(
        &h,
        &me,
        3,
        &json!({"request": {"record": {"ua": hex(&me), "family": 1, "chainUid": fake_chain::uid(),
        "token": token, "seq": 0, "kemVersion": 1, "kemPkHash": zero, "k": 3, "aK": ask["aK"]}, "registered": hash}}),
    );
    let check = |record: &Value, a: &Value, approve: bool, answer: &str| {
        let req = json!({"seed": w.seed, "chain": "local", "token": token, "msig": hex(&me), "record": record, "attestation": a,
            "approve": approve});
        w.run(
            &[
                "confidential",
                "zether-anon-custody-check",
                "--req",
                &req.to_string(),
            ],
            answer,
        )
    };
    let member = |o: &Output| -> Value {
        assert_eq!(code(o), "Ok", "{}", err(o));
        lines(o).pop().unwrap()["member"].clone()
    };
    assert_eq!(
        member(&check(&request, &of_request, false, "")),
        Value::Null,
        "no attestation of the version is kept"
    );
    let o = check(&version, &of_version, false, "");
    assert_eq!(member(&o), hex(&native(0)));
    let v = lines(&o).pop().unwrap();
    assert_eq!(
        (&v["spends"], &v["recovers"], &v["ragequits"]),
        (&json!("Member"), &json!("Member"), &json!("Nobody"))
    );
    assert_eq!(
        code(&check(&version, &of_request, false, "")),
        "CustodyAttestationRefused"
    );
    assert_eq!(
        code(&check(&version, &of_version, true, "n\n")),
        "NotConfirmed"
    );
    assert_eq!(
        member(&check(&request, &of_request, false, "")),
        Value::Null,
        "neither the check nor a no keeps one"
    );
    assert_eq!(
        member(&check(&version, &of_version, true, "y\n")),
        hex(&native(0))
    );
    assert_eq!(
        member(&check(&request, &of_request, false, "")),
        hex(&native(0))
    );
}
