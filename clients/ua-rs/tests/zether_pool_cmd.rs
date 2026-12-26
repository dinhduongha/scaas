// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 24 (ZAP-0076's first paragraph; plan review U-13; controller call 12): the pool's command door.
//! Every command of `POOL_COMMANDS` on every door it is on refuses an unknown field (a `transcript`, a `key` object), a
//! too-deep object and an oversized body; under feature `vectors` the dispatch and parse counters show where (the
//! allow-list before any field is read, the reader's caps before any parse), with `{}` as the positive control that
//! reaches the dispatch. The largest command (a run of `POOL_RUN_PAGES` pages, its delivery records at the largest code,
//! `POOL_KEPT_MAX` entries) is read under `CMD_MAX`; one page more and one entry more are refused before any entry is
//! parsed. A set of commands answers as the call it names does, and the same body with one field more is refused.
//! UNAUDITED.
use scaas_ua::facade::zether::CMD_MAX;
use scaas_ua::facade::zether_pool::cmd::{
    pool_call, pool_commands_json, pool_view_import, PoolCommand, PoolHandles, FREE, FULL,
    INCOMING, POOL_COMMANDS, POOL_RUN_PAGES, POOL_RUN_RECORDS, POOL_RUN_WORDS, SPEND,
};
use scaas_ua::facade::zether_pool::{tree, typed};
use scaas_ua::wallet::{
    Error, Wallet, ZetherPoolSpend, ZetherPoolViewHandle, POOL_ENTRY_LEN, POOL_KEPT_MAX,
    POOL_KNOWN_VERSIONS_MAX,
};
use serde_json::{json, Value};

type Word = [u8; 32];

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn rows() -> Value {
    load("zether-pool/derivations.json")
}
fn row(list: &str, name: &str) -> Value {
    rows()[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone()
}
fn wallet() -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

/// The three handles' doors: seed A's spend handle on the rows' pool, the rows' genuine full and shared imports.
struct Doors {
    spend: ZetherPoolSpend,
    full: ZetherPoolViewHandle,
    incoming: ZetherPoolViewHandle,
}

fn import_body(name: &str) -> String {
    let r = row("viewKeyImport", name);
    json!({"named": r["named"], "kemRecords": r["kemRecords"]}).to_string()
}
/// A row's import: its bytes by their own argument, the rest as the command's JSON.
fn import_of(name: &str) -> scaas_ua::wallet::Result<(ZetherPoolViewHandle, String)> {
    pool_view_import(
        &bytes(&row("viewKeyImport", name)["bytes"]),
        import_body(name).as_bytes(),
    )
}

fn doors() -> Doors {
    let d = rows();
    // the wallet lives for the test: a dropped wallet revokes its handles
    let w: &'static Wallet = Box::leak(Box::new(wallet()));
    Doors {
        spend: w
            .zether_pool_spend(
                b32(&d["seeds"][0]["ua"]),
                b32(&d["fixture"]["chainUid"]),
                b20(&d["fixture"]["token"]),
            )
            .unwrap(),
        full: import_of("genuine/full").unwrap().0,
        incoming: import_of("genuine/shared").unwrap().0,
    }
}

fn on(d: &Doors, door: u8, cmd: &str, body: &[u8]) -> scaas_ua::wallet::Result<String> {
    let h = PoolHandles::default();
    match door {
        FREE if cmd == "poolViewKeyImport" => pool_view_import(&[], body).map(|(_, j)| j),
        FREE => pool_call(cmd, body, &h),
        SPEND => d.spend.pool_call(cmd, body, &h),
        FULL => d.full.pool_call(cmd, body, &h),
        _ => d.incoming.pool_call(cmd, body, &h),
    }
}

fn doors_of(c: &PoolCommand) -> Vec<u8> {
    [FREE, SPEND, FULL, INCOMING]
        .into_iter()
        .filter(|d| c.doors & d != 0)
        .collect()
}

fn refused(r: scaas_ua::wallet::Result<String>, what: &str) {
    assert_eq!(r.err(), Some(Error::Argument), "{what}");
}

#[cfg(feature = "vectors")]
fn dispatched() -> usize {
    scaas_ua::facade::zether_pool::cmd::vectors_pool_dispatched()
}
#[cfg(feature = "vectors")]
fn parsed() -> usize {
    scaas_ua::wallet::bounded::vectors_parsed()
}

/// ZAP-0076's calls, one command each (Task 25's wrappers read this list from the library, not from here).
#[test]
fn the_command_list() {
    let names: Vec<&str> = POOL_COMMANDS.iter().map(|c| c.name).collect();
    assert_eq!(names.len(), 54, "{names:?}");
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len(), "a name twice");
    // no command takes a key object, a seed, a nonce, a secret-returning flag or the transcript
    for c in POOL_COMMANDS {
        for f in [
            "key",
            "seed",
            "secret",
            "nonceSeed",
            "rng",
            "revealSecret",
            "includeWitness",
            "transcript",
            "srs",
        ] {
            assert!(!c.fields.contains(&f), "{} takes {f}", c.name);
        }
    }
}

#[test]
fn every_command_refuses_an_unknown_field_a_deep_object_an_oversized_body() {
    let d = doors();
    let mut n = 0;
    for c in POOL_COMMANDS {
        for door in doors_of(c) {
            let what = format!("{} on door {door}", c.name);
            // positive control: no field at all passes the allow-list (and then fails, or not, on the call's own
            // inputs)
            #[cfg(feature = "vectors")]
            let before = dispatched();
            let _ = on(&d, door, c.name, b"{}");
            #[cfg(feature = "vectors")]
            assert_eq!(dispatched(), before + 1, "{what}: {{}} not dispatched");

            // every listed field null, plus one the command does not name
            for extra in ["transcript", "key", "revealSecret", "x"] {
                let mut o = serde_json::Map::new();
                for f in c.fields {
                    o.insert((*f).into(), Value::Null);
                }
                o.insert(extra.into(), json!({}));
                #[cfg(feature = "vectors")]
                let before = dispatched();
                refused(
                    on(&d, door, c.name, Value::Object(o).to_string().as_bytes()),
                    &format!("{what}: {extra}"),
                );
                #[cfg(feature = "vectors")]
                assert_eq!(dispatched(), before, "{what}: {extra} dispatched");
            }

            // too deep (the reader's depth 8) and oversized (CMD_MAX + 1): refused before any parse
            let f0 = c.fields[0];
            let deep = format!(r#"{{"{f0}":[[[[[[[[[0]]]]]]]]]}}"#);
            let pad = "0".repeat(CMD_MAX + 1 - f0.len() - 7);
            let big = format!(r#"{{"{f0}":"{pad}"}}"#);
            assert_eq!(big.len(), CMD_MAX + 1);
            for (body, why) in [(deep, "deep"), (big, "oversized")] {
                #[cfg(feature = "vectors")]
                let before = parsed();
                refused(
                    on(&d, door, c.name, body.as_bytes()),
                    &format!("{what}: {why}"),
                );
                #[cfg(feature = "vectors")]
                assert_eq!(parsed(), before, "{what}: {why} parsed");
            }
            n += 1;
        }
        // a command off its doors is unknown there
        for door in [FREE, SPEND, FULL, INCOMING] {
            if c.doors & door == 0 && !(door == FREE && c.name == "poolViewKeyImport") {
                refused(
                    on(&d, door, c.name, b"{}"),
                    &format!("{} off door {door}", c.name),
                );
            }
        }
    }
    assert!(n > POOL_COMMANDS.len(), "{n}");
    refused(on(&d, FREE, "noSuchCommand", b"{}"), "unknown command");
}

/// The run of the reading commands at its bound: `pages` pages of `PAGE_MAX` leaves, as many delivery records at the
/// largest code a record has (1,744 bytes: a delivery with a creator memo; state.json's largest), `entries` entries.
fn largest(pages: usize, entries: usize) -> serde_json::Map<String, Value> {
    let leaf = hx(&[0x11; 32]);
    let page: Vec<Value> = (0..tree::PAGE_MAX).map(|_| json!(leaf)).collect();
    let deliveries: Vec<Value> = (0..POOL_RUN_RECORDS)
        .map(|i| json!({"leafIndex": u64::MAX - i as u64, "code": hx(&[0xab; 1744])}))
        .collect();
    let entry = "e".repeat(POOL_ENTRY_LEN);
    let mut m = serde_json::Map::new();
    m.insert(
        "run".into(),
        json!({"start": u64::MAX, "pages": vec![page; pages], "nextIndex": u64::MAX, "deliveries": deliveries}),
    );
    m.insert("entries".into(), json!(vec![entry; entries]));
    m
}

/// The largest `recoverTransfer` words request of zether-prover `state` that a recovery reads (review A-7): a hidden
/// deposit's transfer has one leg, to the sink (ZAP-0015 (2), `PoolDepositLegs`), so its BUNDLE record `R = salt ‖ 5
/// points` (656 bytes) inline is `entryWords`' length slot and 21 data slots, every other field at its widest (a
/// commit-reveal entry's `blob` and `memoWords` are smaller). A transfer of more legs is no deposit's: `recover` skips
/// it, and the cap may refuse a command of many.
fn largest_transfer() -> Value {
    let w = hx(&[0x55; 32]);
    let slots =
        |n: usize| -> Vec<Value> { (0..n).map(|_| json!({"slot": w, "word": w})).collect() };
    let record: usize = 16 + 5 * 128;
    json!({"curve": "bls12381", "family": "evm", "chainId": u64::MAX, "chainUid": w, "token": hx(&[0x55; 20]),
        "block": u64::MAX, "psid": w, "ua": w, "fromUA": w, "sendCounter": u64::MAX,
        "entryWords": slots(1 + record.div_ceil(32)), "entryPtr": w, "tableBits": u64::MAX, "boundBits": u64::MAX,
        "allowLargeTable": false, "modes": w, "entryAuditorMeta": w, "entryAuditorUA": w, "auditorKeyWords": slots(1 + 128 / 32)})
}

/// The largest `poolCredit` words request (review A-7): `R_w` (5 points, 640 bytes) inline after the pointer word.
fn largest_credit() -> Value {
    let w = hx(&[0x66; 32]);
    let slots =
        |n: usize| -> Vec<Value> { (0..n).map(|_| json!({"slot": w, "word": w})).collect() };
    json!({"curve": "bls12381", "family": "evm", "chainId": u64::MAX, "chainUid": w, "token": hx(&[0x66; 20]),
        "block": u64::MAX, "psid": w, "ua": w, "nf": w, "creditWords": slots(2 + 640 / 32),
        "tableBits": u64::MAX, "boundBits": u64::MAX, "allowLargeTable": false})
}

#[test]
fn the_largest_command_fits_the_cap() {
    let d = doors();
    let versions: Vec<String> = (0..POOL_KNOWN_VERSIONS_MAX)
        .map(|_| u64::MAX.to_string())
        .collect();
    let scan = |pages, entries| {
        let mut m = largest(pages, entries);
        m.insert("versions".into(), json!(versions));
        m.insert("creator".into(), json!(true));
        Value::Object(m).to_string()
    };
    let record = json!({"label": hx(&[0x22; 32]), "depositor": hx(&[0x22; 32]), "reference": hx(&[0x22; 32]),
        "leafIndex": u64::MAX, "source": 255});
    let spend = json!({"nf": hx(&[0x33; 32]), "record": hx(&[0x33; 32]), "wMemo": hx(&[0x33; 32])});
    let recover = |pages, entries| {
        let mut m = largest(pages, entries);
        for (k, v) in [
            ("creator", json!(true)),
            ("group", json!(true)),
            ("deliveryFirst", json!(u64::MAX)),
            ("deliveryCount", json!(u64::MAX)),
            ("deposits", json!(vec![record.clone(); POOL_RUN_RECORDS])),
            ("spends", json!(vec![spend.clone(); POOL_RUN_RECORDS])),
            ("publicNonces", json!(u64::MAX)),
            ("transfers", json!(vec![largest_transfer(); POOL_RUN_WORDS])),
            ("credits", json!(vec![largest_credit(); POOL_RUN_WORDS])),
            ("zetherY", json!(hx(&[0x44; 128]))),
            ("versions", json!(versions)),
            (
                "words",
                json!(vec![
                    json!({"index": u64::MAX, "word": hx(&[0x77; 32])});
                    POOL_KEPT_MAX + POOL_RUN_RECORDS
                ]),
            ),
        ] {
            m.insert(k.into(), v);
        }
        Value::Object(m).to_string()
    };
    let kept = |pages: usize, entries| {
        let page: Vec<Value> = (0..tree::PAGE_MAX)
            .map(|_| json!(hx(&[0x11; 32])))
            .collect();
        json!({"positions": vec![u64::MAX; POOL_KEPT_MAX], "entries": vec!["e".repeat(POOL_ENTRY_LEN); entries],
            "start": u64::MAX, "pages": vec![page; pages], "nextIndex": u64::MAX})
        .to_string()
    };
    for (cmd, body, more_page, more_entry) in [
        (
            "poolScan",
            scan(POOL_RUN_PAGES, POOL_KEPT_MAX),
            scan(POOL_RUN_PAGES + 1, POOL_KEPT_MAX),
            scan(POOL_RUN_PAGES, POOL_KEPT_MAX + 1),
        ),
        (
            "poolRecover",
            recover(POOL_RUN_PAGES, POOL_KEPT_MAX),
            recover(POOL_RUN_PAGES + 1, POOL_KEPT_MAX),
            recover(POOL_RUN_PAGES, POOL_KEPT_MAX + 1),
        ),
        (
            "poolKeptRead",
            kept(POOL_RUN_PAGES, POOL_KEPT_MAX),
            kept(POOL_RUN_PAGES + 1, POOL_KEPT_MAX),
            kept(POOL_RUN_PAGES, POOL_KEPT_MAX + 1),
        ),
    ] {
        eprintln!(
            "{cmd}: the largest command {} bytes of CMD_MAX {CMD_MAX} ({} pages, {} records, {} entries)",
            body.len(),
            POOL_RUN_PAGES,
            POOL_RUN_RECORDS,
            POOL_KEPT_MAX
        );
        assert!(body.len() <= CMD_MAX, "{cmd}: {}", body.len());
        // read under the cap: the reader and the allow-list pass it (its words are no note's: the call refuses after)
        #[cfg(feature = "vectors")]
        let before = dispatched();
        let _ = on(&d, SPEND, cmd, body.as_bytes());
        #[cfg(feature = "vectors")]
        assert_eq!(dispatched(), before + 1, "{cmd}: not read under the cap");
        // one page more and one entry more: refused before any entry is parsed
        for (b, why) in [(more_page, "one page more"), (more_entry, "one entry more")] {
            assert!(
                b.len() <= CMD_MAX,
                "{cmd} {why}: past the cap, not the count"
            );
            #[cfg(feature = "vectors")]
            let (before, door) = (
                scaas_ua::wallet::vectors_pool_entry_parses(),
                scaas_ua::facade::zether_pool::cmd::vectors_pool_count_refusals(),
            );
            refused(on(&d, SPEND, cmd, b.as_bytes()), &format!("{cmd}: {why}"));
            #[cfg(feature = "vectors")]
            assert_eq!(
                scaas_ua::wallet::vectors_pool_entry_parses(),
                before,
                "{cmd}: {why} parsed an entry"
            );
            // the door's own count refused it (the wallet's bound behind it is a second guard, not this one)
            #[cfg(feature = "vectors")]
            assert_eq!(
                scaas_ua::facade::zether_pool::cmd::vectors_pool_count_refusals(),
                door + 1,
                "{cmd}: {why} not refused by the door's count"
            );
        }
    }
}

/// The door answers as the call it names; the same body with one field more is refused (the allow-list's positive
/// control, per command).
#[test]
fn door_answers_equal_the_calls() {
    let d = doors();
    let r = rows();
    let seed = &r["seeds"][0];
    let v1 = &seed["versions"][0];
    let check = |door: u8, cmd: &str, body: Value| -> Value {
        let mut more = body.as_object().unwrap().clone();
        more.insert("transcript".into(), json!("0x00"));
        refused(
            on(&d, door, cmd, Value::Object(more).to_string().as_bytes()),
            &format!("{cmd}: one field more"),
        );
        serde_json::from_str(&on(&d, door, cmd, body.to_string().as_bytes()).unwrap()).unwrap()
    };

    let o = check(
        FREE,
        "poolTypeString",
        json!({"name": "ZetherPoolRagequit"}),
    );
    assert_eq!(
        o["typeString"],
        typed::type_string("ZetherPoolRagequit").unwrap()
    );

    for door in [SPEND, FULL] {
        let o = check(door, "poolAddress", json!({"version": 1, "k": 1}));
        assert_eq!(o["address"], v1["addresses"][0]["a"], "door {door}");
    }

    let reg = v1["kemPkHash"].clone();
    let issued = check(
        SPEND,
        "poolIssueRequest",
        json!({"version": "1", "k": 1, "registered": reg}),
    );
    assert_eq!(
        issued,
        d.spend.issue_request(1, 1, &b32(&reg)).unwrap(),
        "issued request"
    );
    let o = check(
        FREE,
        "poolRequestCheck",
        json!({"request": issued, "chainUid": r["fixture"]["chainUid"], "token": r["fixture"]["token"]}),
    );
    assert_eq!(o["aK"], v1["addresses"][0]["a"]);
    assert_eq!(o["kemPkHash"], reg);

    let sealed = check(
        SPEND,
        "poolSealRecord",
        json!({"recordType": 1, "uaScope": false, "plaintext": "0x0102"}),
    );
    let o = check(
        SPEND,
        "poolOpenRecord",
        json!({"recordType": 1, "uaScope": false, "record": sealed["record"]}),
    );
    assert_eq!(o["plaintext"], "0x0102");

    let label = hx(&[0x05; 32]);
    let o = check(FREE, "poolAssociationLeaf", json!({"label": label}));
    assert_eq!(o["leaf"], hx(&tree::association_leaf(&[0x05; 32]).unwrap()));

    let (l1, l2) = ([0x07; 32], [0x08; 32]);
    let o = check(
        FREE,
        "poolNoteTree",
        json!({"pages": [[hx(&l1), hx(&l2)]], "follow": 1}),
    );
    let page = [l1, l2].concat();
    let run = tree::note_tree(
        &tree::TreeState::empty(),
        &[&page],
        Some(&tree::PathFollow::new(1)),
    )
    .unwrap();
    assert_eq!(o["root"], hx(&run.root));
    let path: Vec<String> = run.path().unwrap().iter().map(|w| hx(w)).collect();
    assert_eq!(o["path"], json!(path));
    let o = check(
        FREE,
        "poolPathRoot",
        json!({"leaf": hx(&l2), "index": 1, "siblings": path}),
    );
    assert_eq!(o["root"], hx(&run.root));

    // the import: its check is the row's, its handle answers on its own door
    let g = row("viewKeyImport", "genuine/full");
    let mut more: serde_json::Map<String, Value> =
        serde_json::from_str(&import_body("genuine/full")).unwrap();
    more.insert("transcript".into(), json!("0x00"));
    refused(
        pool_view_import(
            &bytes(&g["bytes"]),
            Value::Object(more).to_string().as_bytes(),
        )
        .map(|(_, j)| j),
        "poolViewKeyImport: one field more",
    );
    let (h, j) = import_of("genuine/full").unwrap();
    let j: Value = serde_json::from_str(&j).unwrap();
    assert_eq!(j["check"], g["check"]);
    let o: Value = serde_json::from_str(
        &h.pool_call(
            "poolAddress",
            br#"{"version":7,"k":2}"#,
            &PoolHandles::default(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(o["address"], seed["versions"][1]["addresses"][1]["a"]);

    // a nested object reads its own list: a domain with one field more
    let dom = json!({"contract": hx(&[1; 20]), "chainId": 1, "chainUid": hx(&[2; 32]), "x": 0});
    refused(
        on(
            &d,
            FREE,
            "poolTypedAspRoot",
            json!({"domain": dom, "fields": {}}).to_string().as_bytes(),
        ),
        "nested domain: one field more",
    );
}

/// Review B-10: one text of the command list for every binding (`ua-c`, `ua-cxx`, `ua-dart-frb` call it): it parses as
/// JSON, one row per `POOL_COMMANDS` entry, in order, with its name, doors and fields.
#[test]
fn pool_commands_json_lists_every_command() {
    let v: Value = serde_json::from_str(&pool_commands_json()).unwrap();
    let rows = v.as_array().unwrap();
    assert_eq!(rows.len(), POOL_COMMANDS.len());
    for (r, c) in rows.iter().zip(POOL_COMMANDS) {
        assert_eq!(
            r,
            &json!({"name": c.name, "doors": c.doors, "fields": c.fields}),
            "the row of {}",
            c.name
        );
    }
}

/// Review cx-F-7 (CLI-UAL-0005; ZAP-0076's Change of 2026-12-14: no KEM secret through a bridge's codec): a view key's
/// bytes never cross the JSON door. `poolViewKeyExport` answers the terms on every door, confirmed or not; the bytes
/// leave by `pool_view_key_export`, each binding's secret route, and come back by `pool_view_import`'s own argument.
#[test]
fn view_key_bytes_leave_by_the_secret_route_only() {
    let d = doors();
    let r = row("viewKeys", "full");
    let body = json!({"tier": 2, "dedications": r["dedications"], "knownVersions": r["knownVersions"],
        "confirmed": r["check"]});
    let o: Value = serde_json::from_str(
        &on(&d, SPEND, "poolViewKeyExport", body.to_string().as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(o["terms"]["check"], r["check"]);
    assert!(
        o.get("bytes").is_none(),
        "cx-F-7: the JSON door answers the terms only: {o}"
    );
    // the secret route: the row's bytes once confirmed; unconfirmed `Argument`, another check `PolicyRefused`
    let got = d
        .spend
        .pool_view_key_export(body.to_string().as_bytes())
        .unwrap();
    assert_eq!(hx(&got), r["bytes"], "the spend handle's bytes");
    let mut un = body.clone();
    un.as_object_mut().unwrap().remove("confirmed");
    assert_eq!(
        d.spend
            .pool_view_key_export(un.to_string().as_bytes())
            .err(),
        Some(Error::Argument),
        "unconfirmed"
    );
    let mut other = body.clone();
    other["confirmed"] = json!(hx(&[0x55; 32]));
    assert_eq!(
        d.spend
            .pool_view_key_export(other.to_string().as_bytes())
            .err(),
        Some(Error::PolicyRefused),
        "another check"
    );
    assert!(got.len() <= scaas_ua::wallet::POOL_VIEW_KEY_MAX);
    // a view handle's export below its tier, the same split on its door; the bytes import by their own argument
    let ded = row("viewKeys", "incoming/version")["dedications"].clone();
    for (h, door, b) in [
        (
            &d.full,
            FULL,
            json!({"dedications": [], "knownVersions": ["1"]}),
        ),
        (
            &d.incoming,
            INCOMING,
            json!({"version": "1", "dedications": ded}),
        ),
    ] {
        let o: Value = serde_json::from_str(
            &on(&d, door, "poolViewKeyExport", b.to_string().as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(o.get("bytes").is_none(), "door {door}: {o}");
        let mut c = b.clone();
        c["confirmed"] = o["terms"]["check"].clone();
        let o2: Value = serde_json::from_str(
            &on(&d, door, "poolViewKeyExport", c.to_string().as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(o2.get("bytes").is_none(), "door {door}, confirmed: {o2}");
        let got = h.pool_view_key_export(c.to_string().as_bytes()).unwrap();
        let t = &o["terms"];
        let named = json!({"named": {"ua": t["ua"], "chainUid": t["chainUid"], "token": t["token"],
            "tier": t["tier"], "scope": t["scope"], "version": t["version"]},
            "kemRecords": row("viewKeyImport", "genuine/version")["kemRecords"]});
        let (_, j) = pool_view_import(&got, named.to_string().as_bytes()).unwrap();
        let j: Value = serde_json::from_str(&j).unwrap();
        assert_eq!(j["check"], t["check"], "door {door}: the bytes import");
    }
    // the import's JSON names no bytes: the genuine key by its argument, a `bytes` field beside it refused
    let g = row("viewKeyImport", "genuine/full");
    let mut with = serde_json::from_str::<Value>(&import_body("genuine/full")).unwrap();
    with["bytes"] = g["bytes"].clone();
    refused(
        pool_view_import(&bytes(&g["bytes"]), with.to_string().as_bytes()).map(|(_, j)| j),
        "poolViewKeyImport: bytes in the JSON",
    );
}

/// Every `trees.json` `asp.rows` row through the free door's `poolAspTree` (review C-6, RFP-0004: the count, the exact
/// code; position 2^32 − 1 through the JSON path): the refused row's code, each accepted row's root and path.
#[test]
fn asp_rows_through_the_door() {
    let t = load("zether-pool/trees.json");
    let rows = t["asp"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    let mut refused = 0;
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let mut body = json!({"list": r["list"]});
        if let Some(l) = r.get("label") {
            body["label"] = l.clone();
        }
        match pool_call(
            "poolAspTree",
            body.to_string().as_bytes(),
            &PoolHandles::default(),
        ) {
            Err(e) => {
                assert_eq!(format!("{e:?}"), r["outcome"].as_str().unwrap(), "{name}");
                refused += 1;
            }
            Ok(o) => {
                let o: Value = serde_json::from_str(&o).unwrap();
                assert_eq!(r["outcome"], "accept", "{name}");
                assert_eq!((&o["root"], &o["path"]), (&r["root"], &r["path"]), "{name}");
            }
        }
    }
    assert_eq!(refused, 1);
}
